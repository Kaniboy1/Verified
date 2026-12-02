"""Offline pack v2 (ticket A6).

A till that may lose its connection is given a pack of up to 500 live codes
that is good for 12 hours. The pack holds serials and short fingerprints only,
never full codes, so a lost pack does not hand out usable codes.

How a till uses it, with no key and no network:
  1. Read the scanned code's serial; look it up in the pack.
  2. Hash the full scanned code with the pack's salt; the first 32 bits must
     match the stored fingerprint.
  3. Refuse if the pack has expired or the code's batch is on the recall list.
Back online, the till sends the codes it sold and the registry marks them sold
(`sync_offline_sales`), reporting any that were already sold elsewhere.

Limits, by design: offline, a till cannot see a sale made at another till or
online, so a copied code can pass at two tills inside the 12 hours. The sync
finds the second sale afterwards. The fingerprint is 32 bits of a salted hash,
so someone holding a pack could grind out about 256 candidate codes per
serial; a pack therefore only ever names codes that were live and sold to that
till's shop, and it expires.
"""

import hashlib
import json
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Iterable, List, Optional, Sequence, Set, Tuple

from . import crockford
from .codes import InvalidCode, normalize_batch, parse_code
from .interfaces import Signer
from .registry import Outcome, RegistryError

PACK_MAX_UNITS = 500
PACK_LIFETIME = timedelta(hours=12)
FINGERPRINT_HEX = 8  # 32 bits
PACK_DOMAIN_TAG = b"VERIFIED-OFFLINE-PACK-V2"


class PackError(Exception):
    pass


class OfflineOutcome(Enum):
    ACCEPT = "accept"            # in the pack, fingerprint matches, not recalled, not expired
    EXPIRED = "expired"          # pack is older than 12 hours: go online
    INVALID = "invalid"          # not a well-formed code
    RECALLED = "recalled"        # its batch is on the recall list
    NOT_IN_PACK = "not_in_pack"  # unknown here: go online to check
    MISMATCH = "mismatch"        # serial is in the pack but the rest of the code is wrong
    SOLD_HERE = "sold_here"      # this till already sold it


@dataclass(frozen=True)
class OfflinePack:
    pack_id: str
    till_id: str
    key_id: str
    serials: Tuple[int, ...]
    fingerprints: Tuple[str, ...]
    recalled_batches: Tuple[str, ...]  # "GTIN|BATCH"
    expires_at: datetime
    salt: str
    signature: str

    def to_json(self) -> str:
        return json.dumps({
            "pack_id": self.pack_id, "till_id": self.till_id, "key_id": self.key_id,
            "serials": list(self.serials), "fingerprints": list(self.fingerprints),
            "recalled_batches": list(self.recalled_batches),
            "expires_at": self.expires_at.isoformat(), "salt": self.salt,
            "signature": self.signature,
        }, sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> "OfflinePack":
        try:
            d = json.loads(text)
            return cls(
                d["pack_id"], d["till_id"], d["key_id"], tuple(int(s) for s in d["serials"]),
                tuple(d["fingerprints"]), tuple(d["recalled_batches"]),
                datetime.fromisoformat(d["expires_at"]), d["salt"], d["signature"],
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise PackError("not a valid offline pack") from exc


def recall_entry(gtin: str, batch: str) -> str:
    return f"{gtin}|{normalize_batch(batch)}"


def _salt(signer: Signer, key_id: str, pack_id: str) -> str:
    return signer.sign(key_id, PACK_DOMAIN_TAG + b"|salt|" + pack_id.encode())[:16].hex()


def _fingerprint(salt: str, full_code: str) -> str:
    digest = hashlib.sha256(bytes.fromhex(salt) + b"|" + full_code.encode("ascii")).hexdigest()
    return digest[:FINGERPRINT_HEX]


def _signed_bytes(p_id: str, till: str, key_id: str, serials: Sequence[int],
                  fingerprints: Sequence[str], recalled: Sequence[str], expires: datetime) -> bytes:
    fields = [p_id, till, key_id, expires.astimezone(timezone.utc).isoformat(),
              ",".join(str(s) for s in serials), ",".join(fingerprints), ",".join(recalled)]
    out = bytearray(PACK_DOMAIN_TAG)
    for f in fields:
        raw = f.encode()
        out += len(raw).to_bytes(4, "big") + raw
    return bytes(out)


def _sign(signer: Signer, key_id: str, *args) -> str:
    return signer.sign(key_id, _signed_bytes(*args)).hex()


def build_pack(registry, signer: Signer, key_id: str, till_id: str, codes: Sequence[str],
               recalled: Iterable[Tuple[str, str]] = (), now: Optional[datetime] = None,
               pack_id: Optional[str] = None) -> OfflinePack:
    """Make a pack from codes that are live right now. `recalled` is a list of
    (GTIN, batch) pairs the till must refuse."""
    now = now or datetime.now(timezone.utc)
    if not 1 <= len(codes) <= PACK_MAX_UNITS:
        raise PackError(f"a pack holds 1 to {PACK_MAX_UNITS} codes")
    if not signer.has_key(key_id):
        raise PackError("no such signing key")
    pack_id = pack_id or str(uuid.uuid4())
    salt = _salt(signer, key_id, pack_id)
    serials: List[int] = []
    prints: List[str] = []
    seen: Set[str] = set()
    for i, text in enumerate(codes):
        try:
            parsed = parse_code(text)
        except InvalidCode:
            raise PackError(f"code number {i + 1} is not well formed") from None
        if parsed.serial in seen:
            raise PackError(f"code number {i + 1} is listed twice")
        seen.add(parsed.serial)
        if registry.check_by_code(parsed.text).outcome is not Outcome.LIVE:
            raise PackError(f"code number {i + 1} is not live")
        serials.append(crockford.decode_int(parsed.serial))
        prints.append(_fingerprint(salt, parsed.text))
    recalled_list = tuple(sorted({recall_entry(g, b) for g, b in recalled}))
    expires = now + PACK_LIFETIME
    sig = _sign(signer, key_id, pack_id, till_id, key_id, serials, prints, recalled_list, expires)
    return OfflinePack(pack_id, till_id, key_id, tuple(serials), tuple(prints),
                       recalled_list, expires, salt, sig)


def verify_pack(pack: OfflinePack, signer: Signer) -> bool:
    """Server side: is this pack exactly what the registry issued?"""
    import hmac as _hmac

    if not signer.has_key(pack.key_id):
        return False
    if len(pack.serials) != len(pack.fingerprints) or len(pack.serials) > PACK_MAX_UNITS:
        return False
    if pack.salt != _salt(signer, pack.key_id, pack.pack_id):
        return False
    expected = _sign(signer, pack.key_id, pack.pack_id, pack.till_id, pack.key_id, pack.serials,
                     pack.fingerprints, pack.recalled_batches, pack.expires_at)
    return _hmac.compare_digest(expected, pack.signature)


def check_offline(pack: OfflinePack, code: str, gtin: str, batch: str,
                  now: Optional[datetime] = None, sold_here: Optional[Set[int]] = None) -> OfflineOutcome:
    """What the till does with no network and no key."""
    now = now or datetime.now(timezone.utc)
    if now >= pack.expires_at:
        return OfflineOutcome.EXPIRED
    try:
        parsed = parse_code(code)
        entry = recall_entry(gtin, batch)
    except (InvalidCode, ValueError):
        return OfflineOutcome.INVALID
    if entry in pack.recalled_batches:
        return OfflineOutcome.RECALLED
    serial = crockford.decode_int(parsed.serial)
    try:
        index = pack.serials.index(serial)
    except ValueError:
        return OfflineOutcome.NOT_IN_PACK
    if _fingerprint(pack.salt, parsed.text) != pack.fingerprints[index]:
        return OfflineOutcome.MISMATCH
    if sold_here and serial in sold_here:
        return OfflineOutcome.SOLD_HERE
    return OfflineOutcome.ACCEPT


@dataclass
class SyncResult:
    accepted: List[str]
    conflicts: List[str]   # already sold, voided or unknown: the second sale of a copied code shows up here


def sync_offline_sales(registry, signer: Signer, pack: OfflinePack, sold_codes: Iterable[str]) -> SyncResult:
    """Back online: mark what the till sold. Sales are accepted after the pack
    has expired, because the till was inside its 12 hours when it sold."""
    if not verify_pack(pack, signer):
        raise PackError("this pack was not issued by the registry, or was changed")
    accepted: List[str] = []
    conflicts: List[str] = []
    for text in sold_codes:
        try:
            parsed = parse_code(text)
            serial = crockford.decode_int(parsed.serial)
            index = pack.serials.index(serial)
        except (InvalidCode, ValueError):
            conflicts.append(text)
            continue
        if _fingerprint(pack.salt, parsed.text) != pack.fingerprints[index]:
            conflicts.append(text)
            continue
        try:
            registry.mark_sold(parsed.text)
            accepted.append(parsed.text)
        except RegistryError:
            conflicts.append(parsed.text)
    return SyncResult(accepted, conflicts)


class PgPackStore:
    """Keeps issued packs in the offline_packs table (serials and fingerprints
    only, never full codes)."""

    def __init__(self, dsn: str):
        self._dsn = dsn

    def save(self, pack: OfflinePack) -> None:
        import psycopg
        from psycopg.types.json import Jsonb

        with psycopg.connect(self._dsn) as conn:
            conn.execute(
                "INSERT INTO offline_packs (id, till_id, serials, fingerprints, recalled_batches,"
                " expires_at, signature) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                (pack.pack_id, pack.till_id, list(pack.serials), list(pack.fingerprints),
                 Jsonb(list(pack.recalled_batches)), pack.expires_at, pack.signature),
            )

    def load(self, pack_id: str, signer: Signer, key_id: str) -> OfflinePack:
        import psycopg

        with psycopg.connect(self._dsn) as conn:
            row = conn.execute(
                "SELECT till_id, serials, fingerprints, recalled_batches, expires_at, signature"
                " FROM offline_packs WHERE id=%s", (pack_id,)).fetchone()
        if row is None:
            raise PackError("no such pack")
        till, serials, prints, recalled, expires, sig = row
        return OfflinePack(pack_id, str(till), key_id, tuple(serials), tuple(prints), tuple(recalled),
                           expires, _salt(signer, key_id, pack_id), sig)
