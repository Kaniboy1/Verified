"""Reads go to a replica; the primary is the fallback (B3).

The public check only reads. Given replica connection strings it sends each read to one
replica in turn. A replica is skipped, and the read goes on to the next one or to the
primary, when it cannot be reached or when it is more than `max_lag_s` seconds behind
(a code that was just held or sold must not read as genuine for long). A skipped replica
is left alone for `cooldown_s` seconds. With no replicas every read goes to the primary,
so a single-server setup works unchanged. Only the check service uses replicas: anything
that must see its own writes (the till check, issuing) keeps reading the primary.

Real replication is set up on the servers; this is the routing code that waits for it.
"""
import threading
import time
from typing import Callable, Optional, Sequence

import psycopg

# seconds behind the primary; zero when the replica has replayed everything it received
LAG_SQL = (
    "SELECT COALESCE(CASE WHEN pg_last_wal_receive_lsn() = pg_last_wal_replay_lsn() THEN 0"
    " ELSE EXTRACT(EPOCH FROM now() - pg_last_xact_replay_timestamp()) END, 0)"
)


class ReadRouter:
    def __init__(self, primary: str, replicas: Sequence[str] = (), max_lag_s: float = 5.0,
                 connect_timeout: int = 2, cooldown_s: float = 10.0,
                 clock: Callable[[], float] = time.monotonic):
        self._primary = primary
        self._replicas = list(replicas)
        self._max_lag = max_lag_s
        self._timeout = connect_timeout
        self._cooldown = cooldown_s
        self._clock = clock
        self._skip_until = {}
        self._next = 0
        self._lock = threading.Lock()
        self.stats = {"replica": 0, "primary": 0, "skipped_down": 0, "skipped_lag": 0}

    def _lag(self, conn) -> float:
        return float(conn.execute(LAG_SQL).fetchone()[0])

    def _order(self) -> list:
        with self._lock:
            n = len(self._replicas)
            if n == 0:
                return []
            start = self._next % n
            self._next += 1
            now = self._clock()
            return [r for r in self._replicas[start:] + self._replicas[:start]
                    if self._skip_until.get(r, 0) <= now]

    def _skip(self, dsn: str, why: str) -> None:
        with self._lock:
            self._skip_until[dsn] = self._clock() + self._cooldown
            self.stats[why] += 1

    def fetchone(self, sql: str, params: tuple = ()):
        for dsn in self._order():
            try:
                with psycopg.connect(dsn, connect_timeout=self._timeout) as conn:
                    if self._lag(conn) > self._max_lag:
                        self._skip(dsn, "skipped_lag")
                        continue
                    row = conn.execute(sql, params).fetchone()
                with self._lock:
                    self.stats["replica"] += 1
                return row
            except psycopg.OperationalError:
                self._skip(dsn, "skipped_down")
        with psycopg.connect(self._primary) as conn:
            row = conn.execute(sql, params).fetchone()
        with self._lock:
            self.stats["primary"] += 1
        return row
