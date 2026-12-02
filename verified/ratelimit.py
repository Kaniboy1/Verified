"""Limits on failed short-code tries.

Short codes are unsigned, so a guesser's only protection is a limit on wrong
tries. `AttemptLimiter` is the simple in-process version for one worker.

`LayeredLimiter` (ticket C2) counts misses per IP and per network (a /24 for
IPv4, a /56 for IPv6) in a store shared by every worker, normally Redis, so
the limit holds however many workers or servers there are. If Redis cannot be
reached it falls back to counting in each worker's memory for a while rather
than taking the public check down; the limit is then looser, never absent.
"""

import ipaddress
import logging
import math
import threading
import time
import uuid
from collections import defaultdict, deque
from typing import Callable, Deque, Dict, List, Optional, Tuple

log = logging.getLogger("verified.ratelimit")


class AttemptLimiter:
    def __init__(self, max_failures: int = 20, window_seconds: float = 600.0,
                 clock: Callable[[], float] = time.monotonic):
        self._max = max_failures
        self._window = window_seconds
        self._clock = clock
        self._failures: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _trim(self, key: str, now: float) -> Deque[float]:
        q = self._failures[key]
        while q and now - q[0] >= self._window:
            q.popleft()
        if not q:
            self._failures.pop(key, None)
            return deque()
        return q

    def blocked(self, key: str) -> bool:
        with self._lock:
            return len(self._trim(key, self._clock())) >= self._max

    def record_failure(self, key: str) -> None:
        with self._lock:
            now = self._clock()
            self._trim(key, now)
            self._failures[key].append(now)


# ---------------------------------------------------------------- C2 (shared limits)

IP_LIMIT = 20       # wrong tries per IP in the window
NET_LIMIT = 200     # per /24 (IPv4) or /56 (IPv6): a shared network gets a larger allowance
KEY_LIMIT = 20      # a client key that is not an IP address
WINDOW_SECONDS = 600.0


class MemoryWindowStore:
    """Sliding-window counts in this process's memory."""

    def __init__(self, clock: Callable[[], float] = time.time):
        self._clock = clock
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _trim(self, key: str, window: float) -> Deque[float]:
        q = self._hits[key]
        cutoff = self._clock() - window
        while q and q[0] <= cutoff:
            q.popleft()
        if not q:
            self._hits.pop(key, None)
            return deque()
        return q

    def hit(self, key: str, window: float) -> None:
        with self._lock:
            self._trim(key, window)
            self._hits[key].append(self._clock())

    def count(self, key: str, window: float) -> int:
        with self._lock:
            return len(self._trim(key, window))


class RedisWindowStore:
    """The same sliding window in Redis (one sorted set per key), shared by all workers."""

    def __init__(self, client, prefix: str = "verified:rl:", clock: Callable[[], float] = time.time):
        self._r = client
        self._prefix = prefix
        self._clock = clock

    def hit(self, key: str, window: float) -> None:
        now = self._clock()
        k = self._prefix + key
        pipe = self._r.pipeline()
        pipe.zremrangebyscore(k, 0, now - window)
        pipe.zadd(k, {f"{now}:{uuid.uuid4().hex[:8]}": now})
        pipe.expire(k, math.ceil(window) + 1)
        pipe.execute()

    def count(self, key: str, window: float) -> int:
        now = self._clock()
        k = self._prefix + key
        pipe = self._r.pipeline()
        pipe.zremrangebyscore(k, 0, now - window)
        pipe.zcard(k)
        return int(pipe.execute()[1])


class ResilientStore:
    """Use the shared store; if it fails, count in memory and try it again later."""

    def __init__(self, primary, fallback: Optional[MemoryWindowStore] = None,
                 retry_after: float = 30.0, clock: Callable[[], float] = time.monotonic):
        self._primary = primary
        self._fallback = fallback or MemoryWindowStore()
        self._retry_after = retry_after
        self._clock = clock
        self._down_until = 0.0
        self.degraded = False

    def _use_primary(self) -> bool:
        return self._clock() >= self._down_until

    def _failed(self, exc: Exception) -> None:
        self._down_until = self._clock() + self._retry_after
        if not self.degraded:
            log.warning("rate limit store unreachable (%s); counting in memory", type(exc).__name__)
        self.degraded = True

    def hit(self, key: str, window: float) -> None:
        self._fallback.hit(key, window)  # always kept, so a brief outage loses little
        if self._use_primary():
            try:
                self._primary.hit(key, window)
                self.degraded = False
            except Exception as exc:  # any store or network error
                self._failed(exc)

    def count(self, key: str, window: float) -> int:
        local = self._fallback.count(key, window)
        if self._use_primary():
            try:
                shared = self._primary.count(key, window)
                self.degraded = False
                return max(shared, local)
            except Exception as exc:
                self._failed(exc)
        return local


def network_keys(client: str) -> List[Tuple[str, str, int]]:
    """(layer, store key, limit) for a client string. An IP address counts per
    address and per network; anything else counts as one opaque client key."""
    try:
        ip = ipaddress.ip_address(client.strip())
    except ValueError:
        return [("key", f"key:{client}", KEY_LIMIT)]
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv4Address):
        net = ipaddress.ip_network(f"{ip}/24", strict=False)
    else:
        net = ipaddress.ip_network(f"{ip}/56", strict=False)
    return [("ip", f"ip:{ip}", IP_LIMIT), ("net", f"net:{net}", NET_LIMIT)]


class LayeredLimiter:
    """Same two methods as `AttemptLimiter`, so the app takes either."""

    def __init__(self, store, window_seconds: float = WINDOW_SECONDS):
        self._store = store
        self._window = window_seconds

    def blocked(self, client: str) -> bool:
        return any(self._store.count(key, self._window) >= limit
                   for _, key, limit in network_keys(client))

    def record_failure(self, client: str) -> None:
        for _, key, _ in network_keys(client):
            self._store.hit(key, self._window)


def build_limiter(redis_url: Optional[str] = None) -> LayeredLimiter:
    """The limiter the service uses: Redis when a URL is given, otherwise
    counts kept in this worker's memory."""
    if not redis_url:
        return LayeredLimiter(MemoryWindowStore())
    import redis

    client = redis.Redis.from_url(redis_url, socket_timeout=0.2, socket_connect_timeout=0.2)
    return LayeredLimiter(ResilientStore(RedisWindowStore(client)))
