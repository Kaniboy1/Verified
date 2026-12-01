"""Interfaces for the parts that may later move into an HSM or an enclave.

The HSM and FF1 placement decisions are open (spec section 18). Everything
else depends only on these two interfaces, so the decision is one swap.
"""

import hashlib
import hmac
from typing import Dict, Protocol

from . import crockford
from .ff1 import FF1

SERIAL_CHARS = 11
SERIAL_BITS = 55  # 11 characters of 5 bits
EPOCH_BITS = 2  # decision D-1 in docs/decisions.md
COUNTER_BITS = SERIAL_BITS - EPOCH_BITS
MAX_EPOCH = (1 << EPOCH_BITS) - 1
MAX_COUNTER = (1 << COUNTER_BITS) - 1

SIGNATURE_BYTES = 5  # 40 bits, 8 characters
UNIT_DOMAIN_TAG = b"VERIFIED-UNIT-V1"
PERMUTATION_TWEAK = b"verified-serial-v1"
SHORT_CODE_DOMAIN_TAG = b"VERIFIED-SHORT-CODE-V1"
MIN_HASH_KEY_BYTES = 16


class Signer(Protocol):
    def sign(self, key_id: str, message: bytes) -> bytes:
        """Return the full HMAC for this key ID, or raise KeyError."""

    def has_key(self, key_id: str) -> bool: ...


class Permuter(Protocol):
    def permute(self, value: int) -> int:
        """Map a 55-bit value to a scrambled 55-bit value (a bijection)."""

    def unpermute(self, value: int) -> int: ...


class SoftwareSigner:
    """HMAC-SHA256 with keys held in memory. For development and tests."""

    def __init__(self, keys: Dict[str, bytes]):
        for key_id in keys:
            if len(key_id) != 1 or key_id not in crockford.ALPHABET:
                raise ValueError("key ID must be one Crockford character")
        self._keys = dict(keys)

    def has_key(self, key_id: str) -> bool:
        return key_id in self._keys

    def sign(self, key_id: str, message: bytes) -> bytes:
        return hmac.new(self._keys[key_id], message, hashlib.sha256).digest()


class Hasher(Protocol):
    def hash_short_code(self, digits: str) -> str:
        """A keyed hash of a short code's 16 digits, as hex text."""


class SoftwareHasher:
    """HMAC-SHA256 under one key, held in memory. A vault replaces it later
    (ticket D3 and E1); the keyed-hash service gets one versioned key per data
    type."""

    def __init__(self, key: bytes):
        if len(key) < MIN_HASH_KEY_BYTES:
            raise ValueError("hash key must be at least 16 bytes")
        self._key = key

    def hash_short_code(self, digits: str) -> str:
        message = SHORT_CODE_DOMAIN_TAG + b"|" + digits.encode("ascii")
        return hmac.new(self._key, message, hashlib.sha256).hexdigest()


def _to_numerals(value: int):
    return [
        crockford.ALPHABET.index(c) for c in crockford.encode_int(value, SERIAL_CHARS)
    ]


def _from_numerals(numerals) -> int:
    value = 0
    for d in numerals:
        value = value * 32 + d
    return value


class SoftwarePermuter:
    """FF1 over 11 base-32 characters, under the permutation key."""

    def __init__(self, key: bytes):
        self._ff1 = FF1(key, radix=32)

    def permute(self, value: int) -> int:
        return _from_numerals(self._ff1.encrypt(PERMUTATION_TWEAK, _to_numerals(value)))

    def unpermute(self, value: int) -> int:
        return _from_numerals(self._ff1.decrypt(PERMUTATION_TWEAK, _to_numerals(value)))
