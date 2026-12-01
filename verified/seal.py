"""Carton seal codes: 10 digits, stored as a keyed hash, with an attempt limit
per account per carton."""

import hashlib
import hmac
import secrets
import threading
from enum import Enum
from typing import Dict, Set, Tuple

SEAL_DIGITS = 10
MAX_WRONG_TRIES = 5


def generate_seal_code() -> str:
    return "".join(secrets.choice("0123456789") for _ in range(SEAL_DIGITS))


class KeyedHasher:
    """Versioned keyed hash, one key set per data type. Interim for D3."""

    def __init__(self, keys_by_type: Dict[str, Dict[int, bytes]], current: Dict[str, int]):
        self._keys = keys_by_type
        self._current = current

    def hash(self, data_type: str, value: str) -> str:
        version = self._current[data_type]
        return f"v{version}:" + self._digest(data_type, version, value)

    def verify(self, data_type: str, value: str, stored: str) -> bool:
        version_text, _, digest = stored.partition(":")
        version = int(version_text.lstrip("v"))
        return hmac.compare_digest(self._digest(data_type, version, value), digest)

    def _digest(self, data_type: str, version: int, value: str) -> str:
        key = self._keys[data_type][version]
        return hmac.new(key, value.encode(), hashlib.sha256).hexdigest()


class SealResult(Enum):
    OK = "ok"
    WRONG = "wrong"
    LOCKED = "locked"


class SealGuard:
    """Five wrong tries lock the carton for that account only.

    In production the counters live in Redis; this is the in-memory version.
    """

    def __init__(self, hasher: KeyedHasher):
        self._hasher = hasher
        self._wrong: Dict[Tuple[str, str], int] = {}
        self._locked: Set[Tuple[str, str]] = set()
        self._lock = threading.Lock()

    def enter(self, account: str, carton: str, entered: str, stored_hash: str) -> SealResult:
        key = (account, carton)
        with self._lock:
            if key in self._locked:
                return SealResult.LOCKED
            if self._hasher.verify("seal", entered, stored_hash):
                self._wrong.pop(key, None)
                return SealResult.OK
            self._wrong[key] = self._wrong.get(key, 0) + 1
            if self._wrong[key] >= MAX_WRONG_TRIES:
                self._locked.add(key)
            return SealResult.WRONG

    def unlock(self, account: str, carton: str) -> None:
        """Custodian action."""
        with self._lock:
            self._locked.discard((account, carton))
            self._wrong.pop((account, carton), None)

    def is_locked(self, account: str, carton: str) -> bool:
        return (account, carton) in self._locked
