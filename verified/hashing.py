"""Keyed hashing service (ticket D3).

One versioned key per data type, so a leak or a planned change of one kind of
data never touches another. A stored hash is `v<version>:<hex>`, so old hashes
stay checkable while a new key version is rolled out; `needs_rehash` says which
stored hashes are on an old version.

Each data type has its own domain tag in the hashed message, and the service
refuses to be built with the same key bytes under two data types, so a hash
made for one purpose can never be replayed as another.

Keys come from the vault (E1); the service never shows them.
"""

import hashlib
import hmac
from typing import Dict, Optional

from .interfaces import MIN_HASH_KEY_BYTES, SHORT_CODE_DOMAIN_TAG

SEAL_DOMAIN_TAG = b"VERIFIED-SEAL-CODE-V1"

# data type -> the tag mixed into every hash of that type. The short-code tag is
# the one the registry already stores hashes under, kept so they stay valid.
DATA_TYPES: Dict[str, bytes] = {
    "short_code": SHORT_CODE_DOMAIN_TAG,
    "seal": SEAL_DOMAIN_TAG,
}


class HashingError(Exception):
    pass


class KeyedHashService:
    def __init__(self, keys_by_type: Dict[str, Dict[int, bytes]], current: Dict[str, int]):
        seen: Dict[bytes, str] = {}
        for data_type, versions in keys_by_type.items():
            if data_type not in DATA_TYPES:
                raise HashingError(f"unknown data type: {data_type}")
            if not versions:
                raise HashingError(f"no keys for {data_type}")
            if current.get(data_type) not in versions:
                raise HashingError(f"the current version for {data_type} has no key")
            for version, key in versions.items():
                if len(key) < MIN_HASH_KEY_BYTES:
                    raise HashingError("hash keys must be at least 16 bytes")
                label = f"{data_type} v{version}"
                if key in seen:
                    raise HashingError(f"{label} reuses the key of {seen[key]}")
                seen[key] = label
        self._keys = {t: dict(v) for t, v in keys_by_type.items()}
        self._current = dict(current)

    def data_types(self):
        return sorted(self._keys)

    def current_version(self, data_type: str) -> int:
        self._require(data_type)
        return self._current[data_type]

    def hash(self, data_type: str, value: str) -> str:
        version = self.current_version(data_type)
        return f"v{version}:" + self._digest(data_type, version, value)

    def verify(self, data_type: str, value: str, stored: str) -> bool:
        """True only if `stored` is this value's hash under a key we still hold."""
        self._require(data_type)
        version = self._version_of(stored)
        if version is None or version not in self._keys[data_type]:
            return False
        digest = stored.partition(":")[2]
        return hmac.compare_digest(self._digest(data_type, version, value), digest)

    def needs_rehash(self, data_type: str, stored: str) -> bool:
        return self._version_of(stored) != self.current_version(data_type)

    def plain_hash(self, data_type: str, value: str) -> str:
        """The current-version hash as bare hex, for columns that already store
        hashes without a version prefix (short codes)."""
        return self.hash(data_type, value).partition(":")[2]

    def short_code_hasher(self) -> "ServiceShortCodeHasher":
        return ServiceShortCodeHasher(self)

    # --- inside ---------------------------------------------------------

    def _require(self, data_type: str) -> None:
        if data_type not in self._keys:
            raise HashingError(f"no key is held for {data_type}")

    @staticmethod
    def _version_of(stored: str) -> Optional[int]:
        head, sep, digest = stored.partition(":")
        if not sep or not head.startswith("v") or not head[1:].isdigit() or not digest:
            return None
        return int(head[1:])

    def _digest(self, data_type: str, version: int, value: str) -> str:
        message = DATA_TYPES[data_type] + b"|" + value.encode("utf-8")
        return hmac.new(self._keys[data_type][version], message, hashlib.sha256).hexdigest()

    def __repr__(self) -> str:
        return "KeyedHashService(%s)" % ", ".join(f"{t}: v{self._current[t]}" for t in sorted(self._keys))


class ServiceShortCodeHasher:
    """The registry's `Hasher`, backed by the service. Same output as
    `SoftwareHasher` under the same key, so existing stored hashes still match."""

    def __init__(self, service: KeyedHashService):
        self._service = service

    def hash_short_code(self, digits: str) -> str:
        return self._service.plain_hash("short_code", digits)
