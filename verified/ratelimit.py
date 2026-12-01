"""A small in-process limiter for failed short-code tries.

Short codes are unsigned, so a guesser's only protection is a limit on wrong
tries. This one counts misses per client key in a sliding window. It lives in
one worker's memory: with several workers each keeps its own count, so the
effective limit is a little looser. The shared limits (per IP, per /24, per
/56, kept in Redis) are ticket C2.
"""

import threading
import time
from collections import defaultdict, deque
from typing import Callable, Deque, Dict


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
