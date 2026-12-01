"""Hash-chained audit log (ticket D2).

Every entry's hash covers the previous entry's hash, so changing, removing or
reordering an entry breaks every hash after it. The hash is an HMAC under an
audit key, so someone who can write to the database but does not hold the key
cannot rebuild a chain that verifies. Triggers already refuse UPDATE, DELETE
and TRUNCATE; the chain is what shows it if they are bypassed.

Cutting entries off the end leaves a valid chain, so `head()` is meant to be
copied somewhere else regularly (a second site, a regulator's mailbox). Pass
it back to `verify(expected_head=...)` to catch a truncated tail.
"""

import hashlib
import hmac
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional, Tuple

import psycopg

DOMAIN_TAG = b"VERIFIED-AUDIT-V1"
GENESIS = bytes(32)  # stands in for "no previous entry" inside the hash
_LOCK_ID = 7_201_981  # advisory lock: one writer at a time keeps the chain linear


def _field(text: str) -> bytes:
    raw = text.encode("utf-8")
    return len(raw).to_bytes(4, "big") + raw


def _stamp(at: datetime) -> str:
    return at.astimezone(timezone.utc).isoformat(timespec="microseconds")


def entry_hash(key: bytes, prev_hash: Optional[bytes], at: datetime, actor: str, action: str, obj: str) -> bytes:
    message = (
        DOMAIN_TAG
        + (prev_hash if prev_hash is not None else GENESIS)
        + _field(_stamp(at))
        + _field(actor)
        + _field(action)
        + _field(obj)
    )
    return hmac.new(key, message, hashlib.sha256).digest()


@dataclass(frozen=True)
class AuditEntry:
    id: int
    hash: bytes


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    checked: int
    first_bad_id: Optional[int] = None
    reason: Optional[str] = None


class AuditLog:
    def __init__(self, dsn: str, key: bytes):
        if len(key) < 16:
            raise ValueError("audit key must be at least 16 bytes")
        self._dsn = dsn
        self._key = key

    def append(self, actor: str, action: str, obj: str, at: Optional[datetime] = None) -> AuditEntry:
        at = (at or datetime.now(timezone.utc)).astimezone(timezone.utc)
        with psycopg.connect(self._dsn) as conn:
            conn.execute("SELECT pg_advisory_xact_lock(%s)", (_LOCK_ID,))
            row = conn.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev = bytes(row[0]) if row else None
            digest = entry_hash(self._key, prev, at, actor, action, obj)
            new_id = conn.execute(
                "INSERT INTO audit_log (at, actor, action, object, prev_hash, hash)"
                " VALUES (%s,%s,%s,%s,%s,%s) RETURNING id",
                (at, actor, action, obj, prev, digest),
            ).fetchone()[0]
        return AuditEntry(new_id, digest)

    def head(self) -> Optional[Tuple[int, bytes]]:
        """The newest entry's id and hash. Keep copies outside this database."""
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute("SELECT id, hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        return (row[0], bytes(row[1])) if row else None

    def verify(self, expected_head: Optional[Tuple[int, bytes]] = None) -> VerifyResult:
        prev: Optional[bytes] = None
        checked = 0
        last: Optional[Tuple[int, bytes]] = None
        with psycopg.connect(self._dsn) as conn:
            with conn.cursor(name="audit_walk") as cur:
                cur.execute("SELECT id, at, actor, action, object, prev_hash, hash FROM audit_log ORDER BY id")
                for id_, at, actor, action, obj, stored_prev, stored_hash in cur:
                    stored_prev = bytes(stored_prev) if stored_prev is not None else None
                    if stored_prev != prev:
                        reason = (
                            "chain does not start at the first entry"
                            if prev is None
                            else "entry does not follow the one before it"
                        )
                        return VerifyResult(False, checked, id_, reason)
                    expected = entry_hash(self._key, prev, at, actor, action, obj)
                    if not hmac.compare_digest(expected, bytes(stored_hash)):
                        return VerifyResult(False, checked, id_, "entry was changed")
                    prev = bytes(stored_hash)
                    last = (id_, prev)
                    checked += 1
        if expected_head is not None and last != (expected_head[0], bytes(expected_head[1])):
            return VerifyResult(False, checked, None, "log is shorter than, or differs from, the saved head")
        return VerifyResult(True, checked)
