"""The 20-character unit code: serial (11) + key ID (1) + signature (8).

The signature is a truncated HMAC over a domain tag, the serial, the GTIN and
the batch ID, so a code moved to another batch or product fails verification.
"""

import hmac
import re
from dataclasses import dataclass

from . import crockford
from .interfaces import (
    SERIAL_CHARS,
    SIGNATURE_BYTES,
    UNIT_DOMAIN_TAG,
    Signer,
)

CODE_LENGTH = 20
_BATCH_RE = re.compile(r"^[A-Z0-9-]{1,20}$")
_GTIN_RE = re.compile(r"^[0-9]{14}$")


class InvalidCode(ValueError):
    pass


@dataclass(frozen=True)
class ParsedCode:
    serial: str
    key_id: str
    signature: str

    @property
    def text(self) -> str:
        return self.serial + self.key_id + self.signature


def normalize_batch(batch: str) -> str:
    """Batch IDs are stored and printed in upper case (decision D-2)."""
    value = batch.strip().upper()
    if not _BATCH_RE.match(value):
        raise InvalidCode("batch must be 1 to 20 characters from A-Z, 0-9 and hyphen")
    return value


def gtin_check_digit_ok(gtin: str) -> bool:
    if not _GTIN_RE.match(gtin):
        return False
    digits = [int(c) for c in gtin]
    total = sum(d * (3 if i % 2 == 0 else 1) for i, d in enumerate(digits[:-1]))
    return (10 - total % 10) % 10 == digits[-1]


def _message(serial: str, gtin: str, batch: str) -> bytes:
    message = UNIT_DOMAIN_TAG
    for field in (serial, gtin, batch):
        raw = field.encode("ascii")
        message += len(raw).to_bytes(2, "big") + raw
    return message


def parse_code(text: str) -> ParsedCode:
    try:
        code = crockford.normalize(text)
    except crockford.InvalidEncoding as exc:
        raise InvalidCode(str(exc)) from exc
    if len(code) != CODE_LENGTH:
        raise InvalidCode("a code has exactly 20 characters")
    return ParsedCode(
        serial=code[:SERIAL_CHARS],
        key_id=code[SERIAL_CHARS],
        signature=code[SERIAL_CHARS + 1 :],
    )


def _signature(signer: Signer, key_id: str, serial: str, gtin: str, batch: str) -> str:
    full = signer.sign(key_id, _message(serial, gtin, batch))
    return crockford.encode_bytes_40(full[:SIGNATURE_BYTES])


def build_code(serial: str, key_id: str, gtin: str, batch: str, signer: Signer) -> str:
    if not gtin_check_digit_ok(gtin):
        raise InvalidCode("GTIN must be 14 digits with a valid check digit")
    batch = normalize_batch(batch)
    return serial + key_id + _signature(signer, key_id, serial, gtin, batch)


def verify_signature(code: str, gtin: str, batch: str, signer: Signer) -> bool:
    """True only if the signature matches this serial, GTIN and batch."""
    try:
        parsed = parse_code(code)
        batch = normalize_batch(batch)
    except InvalidCode:
        return False
    if not _GTIN_RE.match(gtin) or not signer.has_key(parsed.key_id):
        return False
    expected = _signature(signer, parsed.key_id, parsed.serial, gtin, batch)
    return hmac.compare_digest(expected, parsed.signature)
