"""Carton seal codes: 10 digits, stored as a keyed hash, with an attempt limit
per account per carton."""

import secrets
import threading
from enum import Enum
from typing import Dict, Set, Tuple

from .hashing import KeyedHashService

SEAL_DIGITS = 10
MAX_WRONG_TRIES = 5


def generate_seal_code() -> str:
    return "".join(secrets.choice("0123456789") for _ in range(SEAL_DIGITS))


KeyedHasher = KeyedHashService  # the keyed hashing service (D3); old name kept


class SealResult(Enum):
    OK = "ok"
    WRONG = "wrong"
    LOCKED = "locked"


class SealGuard:
    """Five wrong tries lock the carton for that account only.

    In production the counters live in Redis; this is the in-memory version.
    """

    def __init__(self, hasher: KeyedHashService):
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
