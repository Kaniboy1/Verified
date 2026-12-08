"""Code states and the coding run (A5), with an in-memory registry.

issued -> applied -> live -> sold, or voided. A code goes live only when its
batch is released AND the line has reported it applied. Everything else in a
block is voided at release, so a leaked block file is useless.

The storage here is in memory. The PostgreSQL schema (ticket B1) replaces it
behind the same methods.
"""

import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Dict, Iterable, List, Optional, Set

from .codes import (
    InvalidCode,
    build_code,
    normalize_batch,
    parse_code,
    verify_signature,
)
from .interfaces import Hasher, Signer
from .serials import SerialIssuer
from .shortcode import (
    InvalidShortCode,
    format_short_code,
    new_short_code,
    parse_short_code,
)

BLOCK_LIFE_DAYS = 30  # a block not released within this long expires (J7, D-29)


class State(Enum):
    ISSUED = "issued"
    APPLIED = "applied"
    LIVE = "live"
    SOLD = "sold"
    VOIDED = "voided"


class Outcome(Enum):
    NOT_FOUND = "not_found"
    NOT_RELEASED = "not_released"  # issued or applied, batch not released
    NEVER_APPLIED = "never_applied"  # voided: spoiled, or never put on a product
    LIVE = "live"
    SOLD = "sold"
    UNDER_CHECK = "under_check"  # held for inspection (till check): neither confirmed nor accused
    COPIED = "copied"  # inspected and found to be a copy


class RegistryError(Exception):
    pass


class BatchHeld(RegistryError):
    """Applied, spoiled and unused codes do not add up to the block."""


@dataclass
class CodeRecord:
    serial: str
    key_id: str
    gtin: str
    batch: str
    block_id: str
    state: State = State.ISSUED
    full_code: str = ""


@dataclass
class Block:
    block_id: str
    gtin: str
    batch: str
    serials: List[str]
    reported: bool = False
    reconciled: bool = False
    unused: Set[str] = field(default_factory=set)  # serials the line reported as never printed
    expired: bool = False
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class Batch:
    gtin: str
    batch: str
    released: bool = False
    block_ids: List[str] = field(default_factory=list)


@dataclass(frozen=True)
class CheckResult:
    outcome: Outcome
    state: Optional[State] = None
    advisory: Optional[str] = None  # "amber" or "red": a regulator's instruction (J4)


def _balance(block_id, size, applied, spoiled, unused, expired) -> dict:
    unaccounted = size - applied - spoiled - unused
    return {
        "block_id": block_id, "block": size, "applied": applied, "spoiled": spoiled,
        "unused": unused, "unaccounted": unaccounted,
        "reconciled": unaccounted == 0 and not expired, "expired": expired,
    }


class Registry:
    def __init__(self, serials: SerialIssuer, signer: Signer, key_id: str,
                 hasher: Optional[Hasher] = None):
        if not signer.has_key(key_id):
            raise ValueError("signer has no key for the current key ID")
        self._hasher = hasher
        self._short: Dict[str, str] = {}  # keyed hash of a short code -> serial
        self._short_blocks: Set[str] = set()
        self._serials = serials
        self._signer = signer
        self._key_id = key_id
        self._codes: Dict[str, CodeRecord] = {}
        self._blocks: Dict[str, Block] = {}
        self._batches: Dict[tuple, Batch] = {}
        self._lock = threading.RLock()
        self.lookups = 0  # counts registry reads; used to test "signature first"

    # --- coding run -------------------------------------------------------

    def register_batch(self, gtin: str, batch: str) -> None:
        batch = normalize_batch(batch)
        with self._lock:
            self._batches.setdefault((gtin, batch), Batch(gtin=gtin, batch=batch))

    def issue_block(self, gtin: str, batch: str, quantity: int) -> Block:
        batch = normalize_batch(batch)
        with self._lock:
            record = self._batches.get((gtin, batch))
            if record is None:
                raise RegistryError("register the batch before ordering codes")
            if record.released:
                raise RegistryError("batch already released")
            block_id = f"B{len(self._blocks) + 1:06d}"
            serials = []
            for _ in range(quantity):
                serial = self._serials.next_serial()
                code = build_code(serial, self._key_id, gtin, batch, self._signer)
                self._codes[serial] = CodeRecord(
                    serial=serial,
                    key_id=self._key_id,
                    gtin=gtin,
                    batch=batch,
                    block_id=block_id,
                    full_code=code,
                )
                serials.append(serial)
            block = Block(block_id=block_id, gtin=gtin, batch=batch, serials=serials)
            self._blocks[block_id] = block
            record.block_ids.append(block_id)
            return block

    def block_codes(self, block_id: str) -> List[str]:
        """The full codes in a block: what is sent, encrypted, to the line."""
        with self._lock:
            return [self._codes[s].full_code for s in self._blocks[block_id].serials]

    def sealed_block(self, block_id: str, line_point: bytes) -> bytes:
        """The block's codes encrypted to one line's key (J6, D-30): the only form in
        which a block should leave the registry. Refused for an expired or released block."""
        from .block_wrap import seal_block

        with self._lock:
            block = self._blocks.get(block_id)
            if block is None:
                raise RegistryError("unknown block")
            if block.expired:
                raise RegistryError("block expired; order a new block")
            if self._batches[(block.gtin, block.batch)].released:
                raise RegistryError("batch already released")
            codes = [self._codes[s].full_code for s in block.serials]
            return seal_block(codes, line_point, block_id, block.gtin, block.batch)

    def issue_short_codes(self, block_id: str) -> List[str]:
        """One short code per unit in a block, in block order, as printed
        (four groups of four). Only the keyed hashes are kept, so this is the
        one time the plain codes exist: it can be called once per block, and
        only before the batch is released. Which products get short codes
        (medicines and baby formula) is the caller's decision."""
        if self._hasher is None:
            raise RegistryError("short codes are not enabled")
        with self._lock:
            block = self._blocks.get(block_id)
            if block is None:
                raise RegistryError("unknown block")
            if block.expired:
                raise RegistryError("block expired; order a new block")
            if self._batches[(block.gtin, block.batch)].released:
                raise RegistryError("batch already released")
            if block_id in self._short_blocks:
                raise RegistryError("short codes already issued for this block")
            out = []
            for serial in block.serials:
                while True:
                    digits = new_short_code()
                    key = self._hasher.hash_short_code(digits)
                    if key not in self._short:
                        break
                self._short[key] = serial
                out.append(format_short_code(digits))
            self._short_blocks.add(block_id)
            return out

    def check_by_short_code(self, text: str) -> CheckResult:
        """Consumer check by short code. Not signed: lookup by keyed hash. A
        bad check digit is refused before the registry is read."""
        if self._hasher is None:
            raise RegistryError("short codes are not enabled")
        try:
            digits = parse_short_code(text)
        except InvalidShortCode:
            return CheckResult(Outcome.NOT_FOUND)
        with self._lock:
            self.lookups += 1
            serial = self._short.get(self._hasher.hash_short_code(digits))
            rec = self._codes.get(serial) if serial else None
        if rec is None:
            return CheckResult(Outcome.NOT_FOUND)
        return self._result_for(rec, rec.full_code)

    def report_applied(
        self, block_id: str, applied: Iterable[str], spoiled: Iterable[str],
        unused: Iterable[str] = (),
    ) -> bool:
        """Record the line's report. Returns True if it reconciles to the block.

        Applied, spoiled (printed badly, destroyed) and unused (never printed)
        must together account for every code in the block, by serial. A gap
        leaves the batch held. Unused codes are voided at release (D-29).
        """
        with self._lock:
            block = self._blocks.get(block_id)
            if block is None:
                raise RegistryError("unknown block")
            if block.expired:
                raise RegistryError("block expired; order a new block")
            batch = self._batches[(block.gtin, block.batch)]
            if batch.released:
                raise RegistryError("batch already released; late reports are refused")
            applied_serials = self._serials_in_block(block, applied)
            spoiled_serials = self._serials_in_block(block, spoiled)
            unused_serials = self._serials_in_block(block, unused)
            if (applied_serials & spoiled_serials) or (applied_serials & unused_serials) \
                    or (spoiled_serials & unused_serials):
                raise RegistryError("a code can be in only one of applied, spoiled and unused")
            for serial in applied_serials:
                self._codes[serial].state = State.APPLIED
            for serial in spoiled_serials:
                self._codes[serial].state = State.VOIDED
            for serial in unused_serials:
                self._codes[serial].state = State.ISSUED
            block.unused = unused_serials
            block.reported = True
            block.reconciled = (applied_serials | spoiled_serials | unused_serials) == set(block.serials)
            return block.reconciled

    def reconciliation(self, block_id: str) -> dict:
        """Where a block stands: counts by serial, and whether it balances."""
        with self._lock:
            block = self._blocks.get(block_id)
            if block is None:
                raise RegistryError("unknown block")
            applied = spoiled = unused = 0
            for serial in block.serials:
                st = self._codes[serial].state
                if serial in block.unused:
                    unused += 1
                elif st in (State.APPLIED, State.LIVE, State.SOLD):
                    applied += 1
                elif st is State.VOIDED:
                    spoiled += 1
            return _balance(block_id, len(block.serials), applied, spoiled, unused, block.expired)

    def expire_blocks(self, now: Optional[datetime] = None, days: int = BLOCK_LIFE_DAYS) -> List[str]:
        """Void every block of a batch that is still a draft after `days`. Returns the block IDs."""
        now = now or datetime.now(timezone.utc)
        cutoff = now - timedelta(days=days)
        done = []
        with self._lock:
            for block in self._blocks.values():
                if block.expired or block.created_at >= cutoff:
                    continue
                if self._batches[(block.gtin, block.batch)].released:
                    continue
                block.expired = True
                for serial in block.serials:
                    self._codes[serial].state = State.VOIDED
                done.append(block.block_id)
        return done

    def release_batch(self, gtin: str, batch: str) -> None:
        batch = normalize_batch(batch)
        with self._lock:
            record = self._batches.get((gtin, batch))
            if record is None:
                raise RegistryError("unknown batch")
            if record.released:
                return
            for block_id in record.block_ids:
                blk = self._blocks[block_id]
                if not blk.reconciled and not blk.expired:
                    raise BatchHeld(f"block {block_id} does not reconcile; batch held")
            for block_id in record.block_ids:
                for serial in self._blocks[block_id].serials:
                    rec = self._codes[serial]
                    rec.state = State.LIVE if rec.state is State.APPLIED else State.VOIDED
            record.released = True

    def mark_sold(self, code: str) -> None:
        """Live to sold only. The full sale flow is Sprint 4."""
        parsed = parse_code(code)
        with self._lock:
            rec = self._codes.get(parsed.serial)
            if rec is None or rec.full_code != parsed.text or rec.state is not State.LIVE:
                raise RegistryError("only a live code can be sold")
            rec.state = State.SOLD

    def has_serial(self, serial: str) -> bool:
        with self._lock:
            return serial in self._codes

    # --- checks -----------------------------------------------------------

    def check(self, code: str, gtin: str, batch: str) -> CheckResult:
        """Digital Link check. The signature is checked before any lookup."""
        if not verify_signature(code, gtin, batch, self._signer):
            return CheckResult(Outcome.NOT_FOUND)
        return self._lookup(code, gtin, normalize_batch(batch))

    def check_by_code(self, code: str) -> CheckResult:
        """Fallback link: registry lookup first, then the signature using the
        GTIN and batch the registry holds for that serial."""
        try:
            parsed = parse_code(code)
        except InvalidCode:
            return CheckResult(Outcome.NOT_FOUND)
        with self._lock:
            self.lookups += 1
            rec = self._codes.get(parsed.serial)
        if rec is None:
            return CheckResult(Outcome.NOT_FOUND)
        if not verify_signature(code, rec.gtin, rec.batch, self._signer):
            return CheckResult(Outcome.NOT_FOUND)
        return self._result_for(rec, code)

    def _lookup(self, code: str, gtin: str, batch: str) -> CheckResult:
        parsed = parse_code(code)
        with self._lock:
            self.lookups += 1
            rec = self._codes.get(parsed.serial)
        if rec is None or rec.gtin != gtin or rec.batch != batch:
            return CheckResult(Outcome.NOT_FOUND)
        return self._result_for(rec, code)

    def _result_for(self, rec: CodeRecord, code: str) -> CheckResult:
        # A code is found only when all 20 characters match the record.
        if parse_code(code).text != rec.full_code:
            return CheckResult(Outcome.NOT_FOUND)
        if rec.state in (State.ISSUED, State.APPLIED):
            return CheckResult(Outcome.NOT_RELEASED, rec.state)
        if rec.state is State.VOIDED:
            return CheckResult(Outcome.NEVER_APPLIED, rec.state)
        if rec.state is State.SOLD:
            return CheckResult(Outcome.SOLD, rec.state)
        return CheckResult(Outcome.LIVE, rec.state)

    def _serials_in_block(self, block: Block, codes: Iterable[str]) -> Set[str]:
        in_block = set(block.serials)
        found: Set[str] = set()
        for code in codes:
            parsed = parse_code(code)
            rec = self._codes.get(parsed.serial)
            if parsed.serial not in in_block or rec is None or rec.full_code != parsed.text:
                raise RegistryError("report names a code that is not in this block")
            found.add(parsed.serial)
        return found
