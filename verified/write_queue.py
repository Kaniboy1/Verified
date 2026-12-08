"""The write queue (C1): writes go in, one worker applies them to the primary.

An interface with three implementations. MemoryQueue is for tests and development; PgQueue
keeps jobs in the `write_queue` table; MirroredQueue sends every job to two queues (one at
each site) so a job survives the loss of either. Jobs carry an idempotency key, so a job
sent twice, or to both sites, is applied once. A job that fails is tried again after a
growing wait, and set aside as dead after `max_attempts` so a bad job cannot block the rest.

Not everything is queued. A till scan reserves a code and must answer in the moment, so it
writes straight to the primary. The queue is for writes that can wait a second or two.
"""
import json
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, List, Optional, Protocol

import psycopg

from .registry import RegistryError

VISIBILITY_SECONDS = 60       # a claimed job not finished by then is offered again
MAX_ATTEMPTS = 5
MAX_BACKOFF_SECONDS = 300


class PermanentError(Exception):
    """A job that can never succeed: set aside at once, not retried."""


@dataclass
class Job:
    id: int
    kind: str
    payload: dict
    idem_key: str
    attempts: int = 0


class WriteQueue(Protocol):
    def enqueue(self, kind: str, payload: dict, idem_key: str) -> bool:
        """True if added, False if a job with this key was already there."""

    def claim(self, n: int = 10, now: Optional[datetime] = None) -> List[Job]: ...

    def complete(self, job: Job, now: Optional[datetime] = None) -> None: ...

    def fail(self, job: Job, error: str, permanent: bool = False,
             max_attempts: int = MAX_ATTEMPTS, now: Optional[datetime] = None) -> None: ...

    def counts(self) -> Dict[str, int]: ...


def _now(now):
    return now or datetime.now(timezone.utc)


def _backoff(attempts: int) -> timedelta:
    return timedelta(seconds=min(MAX_BACKOFF_SECONDS, 5 * 2 ** attempts))


class MemoryQueue:
    def __init__(self):
        self._jobs: Dict[str, dict] = {}
        self._seq = 0
        self._lock = threading.Lock()

    def enqueue(self, kind, payload, idem_key) -> bool:
        with self._lock:
            if idem_key in self._jobs:
                return False
            self._seq += 1
            self._jobs[idem_key] = {"id": self._seq, "kind": kind, "payload": payload, "status": "pending",
                                    "attempts": 0, "run_after": datetime.min.replace(tzinfo=timezone.utc),
                                    "claimed_at": None}
            return True

    def claim(self, n=10, now=None) -> List[Job]:
        t = _now(now)
        out = []
        with self._lock:
            for key, j in sorted(self._jobs.items(), key=lambda kv: kv[1]["id"]):
                stale = j["status"] == "running" and j["claimed_at"] <= t - timedelta(seconds=VISIBILITY_SECONDS)
                if (j["status"] == "pending" and j["run_after"] <= t) or stale:
                    j["status"], j["claimed_at"] = "running", t
                    out.append(Job(j["id"], j["kind"], j["payload"], key, j["attempts"]))
                    if len(out) >= n:
                        break
        return out

    def complete(self, job, now=None):
        with self._lock:
            self._jobs[job.idem_key]["status"] = "done"

    def fail(self, job, error, permanent=False, max_attempts=MAX_ATTEMPTS, now=None):
        t = _now(now)
        with self._lock:
            j = self._jobs[job.idem_key]
            j["attempts"] += 1
            if permanent or j["attempts"] >= max_attempts:
                j["status"] = "dead"
            else:
                j["status"], j["run_after"] = "pending", t + _backoff(j["attempts"])

    def counts(self):
        with self._lock:
            c = {"pending": 0, "running": 0, "done": 0, "dead": 0}
            for j in self._jobs.values():
                c[j["status"]] += 1
            return c


class PgQueue:
    def __init__(self, dsn: str):
        self._dsn = dsn

    def enqueue(self, kind, payload, idem_key) -> bool:
        with psycopg.connect(self._dsn) as conn:
            return conn.execute(
                "INSERT INTO write_queue (kind, payload, idem_key) VALUES (%s,%s::jsonb,%s)"
                " ON CONFLICT (idem_key) DO NOTHING RETURNING 1",
                (kind, json.dumps(payload), idem_key),
            ).fetchone() is not None

    def claim(self, n=10, now=None) -> List[Job]:
        t = _now(now)
        with psycopg.connect(self._dsn) as conn:
            rows = conn.execute(
                "UPDATE write_queue SET status='running', claimed_at=%s WHERE id IN ("
                " SELECT id FROM write_queue WHERE (status='pending' AND run_after <= %s)"
                " OR (status='running' AND claimed_at <= %s) ORDER BY id LIMIT %s FOR UPDATE SKIP LOCKED)"
                " RETURNING id, kind, payload, idem_key, attempts",
                (t, t, t - timedelta(seconds=VISIBILITY_SECONDS), n),
            ).fetchall()
        return [Job(r[0], r[1], r[2], r[3], r[4]) for r in sorted(rows)]

    def complete(self, job, now=None):
        with psycopg.connect(self._dsn) as conn:
            conn.execute("UPDATE write_queue SET status='done', done_at=%s WHERE id=%s", (_now(now), job.id))

    def fail(self, job, error, permanent=False, max_attempts=MAX_ATTEMPTS, now=None):
        t = _now(now)
        with psycopg.connect(self._dsn) as conn:
            n = conn.execute(
                "UPDATE write_queue SET attempts=attempts+1, last_error=%s WHERE id=%s RETURNING attempts",
                (error[:500], job.id),
            ).fetchone()[0]
            if permanent or n >= max_attempts:
                conn.execute("UPDATE write_queue SET status='dead' WHERE id=%s", (job.id,))
            else:
                conn.execute("UPDATE write_queue SET status='pending', run_after=%s WHERE id=%s",
                             (t + _backoff(n), job.id))

    def counts(self):
        c = {"pending": 0, "running": 0, "done": 0, "dead": 0}
        with psycopg.connect(self._dsn) as conn:
            for status, n in conn.execute("SELECT status, count(*) FROM write_queue GROUP BY status"):
                c[status] = n
        return c


class MirroredQueue:
    """Two queues, one at each site. A job is accepted when at least one site takes it, and is
    sent to the other whenever it can be (`catch_up`). The worker at each site drains its own
    queue; the idempotency key makes a job that both sites apply a single change."""

    def __init__(self, local: WriteQueue, remote: WriteQueue):
        self._local = local
        self._remote = remote
        self._unsent: List[tuple] = []

    def enqueue(self, kind, payload, idem_key) -> bool:
        added = False
        failed = 0
        for name, q in (("local", self._local), ("remote", self._remote)):
            try:
                added = q.enqueue(kind, payload, idem_key) or added
            except psycopg.Error:
                failed += 1
                self._unsent.append((name, kind, payload, idem_key))
        if failed == 2:
            self._unsent = self._unsent[:-2]
            raise RegistryError("neither site accepted the job")
        return added

    def catch_up(self) -> int:
        """Send jobs a site missed. Returns how many are still waiting."""
        left = []
        for name, kind, payload, key in self._unsent:
            try:
                (self._local if name == "local" else self._remote).enqueue(kind, payload, key)
            except psycopg.Error:
                left.append((name, kind, payload, key))
        self._unsent = left
        return len(left)

    def claim(self, n=10, now=None):
        return self._local.claim(n, now)

    def complete(self, job, now=None):
        self._local.complete(job, now)

    def fail(self, job, error, permanent=False, max_attempts=MAX_ATTEMPTS, now=None):
        self._local.fail(job, error, permanent, max_attempts, now)

    def counts(self):
        return self._local.counts()


Handler = Callable[[dict], None]


class QueueWorker:
    def __init__(self, queue: WriteQueue, handlers: Dict[str, Handler], max_attempts: int = MAX_ATTEMPTS):
        self._q = queue
        self._handlers = handlers
        self._max = max_attempts

    def run_once(self, n: int = 10, now: Optional[datetime] = None) -> Dict[str, int]:
        done = retried = dead = 0
        for job in self._q.claim(n, now):
            handler = self._handlers.get(job.kind)
            try:
                if handler is None:
                    raise PermanentError(f"no handler for {job.kind}")
                handler(job.payload)
            except PermanentError as e:
                self._q.fail(job, str(e), permanent=True, now=now)
                dead += 1
            except Exception as e:  # noqa: BLE001 - any failure is retried, then set aside
                self._q.fail(job, f"{type(e).__name__}: {e}", max_attempts=self._max, now=now)
                retried += 1
            else:
                self._q.complete(job, now)
                done += 1
        return {"done": done, "retried": retried, "dead": dead}


def registry_handlers(registry) -> Dict[str, Handler]:
    """What the worker can apply today: a sale recorded by code. A code that cannot be sold
    (not live, or already sold) will never succeed, so that job is set aside, not retried."""
    def mark_sold(payload):
        try:
            registry.mark_sold(payload["code"])
        except RegistryError as e:
            raise PermanentError(str(e))
    return {"mark_sold": mark_sold}
