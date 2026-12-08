"""PostgreSQL registry (ticket B2): the same methods as the in-memory Registry.

One short transaction per call. State changes that must not race, such as
selling a code, are conditional updates, so two sellers cannot both win.
"""

import threading
from datetime import datetime, timedelta, timezone
from typing import Iterable, List, Optional

import psycopg

from . import crockford
from .codes import InvalidCode, build_code, normalize_batch, parse_code, verify_signature
from .interfaces import Hasher, Signer
from .read_router import ReadRouter
from .registry import (
    _balance,
    BLOCK_LIFE_DAYS,
    BatchHeld,
    CheckResult,
    Outcome,
    RegistryError,
    State,
)
from .serials import SerialIssuer
from .shortcode import (
    InvalidShortCode,
    format_short_code,
    new_short_code,
    parse_short_code,
)


class PgBlock:
    """Mirror of registry.Block, with the fields callers use."""

    def __init__(self, block_id: str, gtin: str, batch: str, quantity: int):
        self.block_id = block_id
        self.gtin = gtin
        self.batch = batch
        self.quantity = quantity


def _serial_num(serial: str) -> int:
    return crockford.decode_int(serial)


def _full_code(serial_num: int, key_id: str, signature: str) -> str:
    return crockford.encode_int(serial_num, 11) + key_id + signature


class PgChecks:
    """Everything a check needs and nothing else: it reads `codes` and
    `short_codes` and never writes. The check service (ticket E3) runs on this
    class alone, under a database role that can only read those two tables,
    so a flaw in the public service cannot issue, release or sell a code."""

    def __init__(self, dsn: str, signer: Signer, hasher: Optional[Hasher] = None,
                 router: Optional[ReadRouter] = None):
        self._hasher = hasher
        self._dsn = dsn
        # reads go through the router (replicas first, primary as the fallback); with none
        # given, every read goes to the primary as before
        self._router = router or ReadRouter(dsn)
        self._signer = signer
        self._lookups = 0
        self._count_lock = threading.Lock()

    @property
    def lookups(self) -> int:
        return self._lookups

    def _connect(self):
        return psycopg.connect(self._dsn)

    def _count_lookup(self):
        with self._count_lock:
            self._lookups += 1

    # --- checks -----------------------------------------------------------

    def check_by_short_code(self, text: str) -> CheckResult:
        """Consumer check by short code: lookup by keyed hash, unsigned. A bad
        check digit is refused before the database is read."""
        if self._hasher is None:
            raise RegistryError("short codes are not enabled")
        try:
            digits = parse_short_code(text)
        except InvalidShortCode:
            return CheckResult(Outcome.NOT_FOUND)
        self._count_lookup()
        row = self._router.fetchone(
            "SELECT c.serial_num, c.key_id, c.signature, c.state, c.gtin, c.batch_id, c.hold"
            " FROM short_codes s JOIN codes c ON c.serial_num = s.serial_num"
            " WHERE s.code_hash=%s",
            (self._hasher.hash_short_code(digits),),
        )
        if row is None:
            return CheckResult(Outcome.NOT_FOUND)
        serial_num, key_id, signature, state, gtin, batch, hold = row
        full = _full_code(serial_num, key_id, signature)
        return self._result_for(full, state, full, gtin, batch, hold)

    def check(self, code: str, gtin: str, batch: str) -> CheckResult:
        """Signature first; the registry is read only if it passes."""
        if not verify_signature(code, gtin, batch, self._signer):
            return CheckResult(Outcome.NOT_FOUND)
        return self._lookup(code, gtin, normalize_batch(batch))

    def check_by_code(self, code: str) -> CheckResult:
        try:
            parsed = parse_code(code)
        except InvalidCode:
            return CheckResult(Outcome.NOT_FOUND)
        rec = self._fetch(parsed.serial)
        if rec is None:
            return CheckResult(Outcome.NOT_FOUND)
        gtin, batch, full, state, hold = rec
        if not verify_signature(code, gtin, batch, self._signer):
            return CheckResult(Outcome.NOT_FOUND)
        return self._result_for(full, state, parsed.text, gtin, batch, hold)

    def _fetch(self, serial: str):
        self._count_lookup()
        row = self._router.fetchone(
            "SELECT gtin, batch_id, key_id, signature, state, hold FROM codes WHERE serial_num=%s",
            (_serial_num(serial),),
        )
        if row is None:
            return None
        gtin, batch, key_id, signature, state, hold = row
        return gtin, batch, serial + key_id + signature, state, hold

    def _lookup(self, code: str, gtin: str, batch: str) -> CheckResult:
        parsed = parse_code(code)
        rec = self._fetch(parsed.serial)
        if rec is None or rec[0] != gtin or rec[1] != batch:
            return CheckResult(Outcome.NOT_FOUND)
        return self._result_for(rec[2], rec[3], parsed.text, rec[0], rec[1], rec[4])

    def _result_for(self, full: str, state: str, presented: str, gtin: str, batch: str,
                    hold: Optional[str] = None) -> CheckResult:
        if presented != full:
            return CheckResult(Outcome.NOT_FOUND)
        st = State(state)
        if st in (State.ISSUED, State.APPLIED):
            return CheckResult(Outcome.NOT_RELEASED, st)
        if st is State.VOIDED:
            return CheckResult(Outcome.NEVER_APPLIED, st)
        # a code on the market: a regulator's hold on its product or batch shows as a warning
        advisory = self._advisory(gtin, batch)
        # an inspection hold on this one code (till check): copied is stated, anything else
        # (under check, or restricted to another store) is shown as being checked
        if hold == "copied":
            return CheckResult(Outcome.COPIED, st, advisory)
        if hold is not None:
            return CheckResult(Outcome.UNDER_CHECK, st, advisory)
        if st is State.SOLD:
            return CheckResult(Outcome.SOLD, st, advisory)
        return CheckResult(Outcome.LIVE, st, advisory)

    def _advisory(self, gtin: str, batch: str) -> Optional[str]:
        """The strongest active hold on this product or batch. A lookup that fails
        raises, so a check never shows a plain Genuine when it could not look."""
        row = self._router.fetchone(
            "SELECT level FROM market_holds WHERE gtin=%s AND cleared_at IS NULL"
            " AND (batch_id IS NULL OR batch_id=%s) ORDER BY (level='red') DESC LIMIT 1",
            (gtin, batch),
        )
        return row[0] if row else None


class PgRegistry(PgChecks):
    def __init__(self, dsn: str, serials: SerialIssuer, signer: Signer, key_id: str,
                 hasher: Optional[Hasher] = None, gate=None):
        if not signer.has_key(key_id):
            raise ValueError("signer has no key for the current key ID")
        super().__init__(dsn, signer, hasher)
        self._serials = serials
        self._key_id = key_id
        self._gate = gate  # an ApprovalGate (J2); None leaves the gate off

    # --- coding run -------------------------------------------------------

    def register_batch(self, gtin: str, batch: str) -> None:
        batch = normalize_batch(batch)
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO batches (gtin, batch_id) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                (gtin, batch),
            )

    def issue_block(self, gtin: str, batch: str, quantity: int) -> PgBlock:
        batch = normalize_batch(batch)
        if self._gate is not None:
            self._gate.require(gtin, "order", batch)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT release_state FROM batches WHERE gtin=%s AND batch_id=%s FOR UPDATE",
                (gtin, batch),
            ).fetchone()
            if row is None:
                raise RegistryError("register the batch before ordering codes")
            if row[0] != "draft":
                raise RegistryError("batch already released")
            n = conn.execute("SELECT nextval('block_id_seq')").fetchone()[0]
            block_id = f"B{n:06d}"
            conn.execute(
                "INSERT INTO blocks (block_id, gtin, batch_id, quantity) VALUES (%s,%s,%s,%s)",
                (block_id, gtin, batch, quantity),
            )
            rows = []
            for seq in range(quantity):
                serial = self._serials.next_serial()
                code = build_code(serial, self._key_id, gtin, batch, self._signer)
                rows.append((_serial_num(serial), self._key_id, code[12:], gtin, batch, block_id, seq))
            with conn.cursor() as cur:
                cur.executemany(
                    "INSERT INTO codes (serial_num, key_id, signature, gtin, batch_id, block_id, seq)"
                    " VALUES (%s,%s,%s,%s,%s,%s,%s)",
                    rows,
                )
        return PgBlock(block_id, gtin, batch, quantity)

    def block_codes(self, block_id: str) -> List[str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT serial_num, key_id, signature FROM codes WHERE block_id=%s ORDER BY seq",
                (block_id,),
            ).fetchall()
        return [_full_code(*r) for r in rows]

    def sealed_block(self, block_id: str, line_point: bytes) -> bytes:
        """The block's codes encrypted to one line's key (J6, D-30): the only form in
        which a block should leave the registry. Refused for an expired or released block."""
        from .block_wrap import seal_block

        with self._connect() as conn:
            block = conn.execute(
                "SELECT b.gtin, b.batch_id, b.expired, ba.release_state FROM blocks b"
                " JOIN batches ba ON ba.gtin=b.gtin AND ba.batch_id=b.batch_id WHERE b.block_id=%s",
                (block_id,),
            ).fetchone()
        if block is None:
            raise RegistryError("unknown block")
        if block[2]:
            raise RegistryError("block expired; order a new block")
        if block[3] != "draft":
            raise RegistryError("batch already released")
        return seal_block(self.block_codes(block_id), line_point, block_id, block[0], block[1])

    def issue_short_codes(self, block_id: str) -> List[str]:
        """One short code per unit in a block, in block order, as printed.
        Only keyed hashes are stored, so this is the one time the plain codes
        exist: once per block, and only before the batch is released."""
        if self._hasher is None:
            raise RegistryError("short codes are not enabled")
        with self._connect() as conn:
            block = conn.execute(
                "SELECT gtin, batch_id, expired FROM blocks WHERE block_id=%s", (block_id,)
            ).fetchone()
            if block is None:
                raise RegistryError("unknown block")
            if block[2]:
                raise RegistryError("block expired; order a new block")
            block = block[:2]
            state = conn.execute(
                "SELECT release_state FROM batches WHERE gtin=%s AND batch_id=%s FOR UPDATE",
                block,
            ).fetchone()[0]
            if state != "draft":
                raise RegistryError("batch already released")
            serials = [
                r[0]
                for r in conn.execute(
                    "SELECT serial_num FROM codes WHERE block_id=%s ORDER BY seq", (block_id,)
                )
            ]
            already = conn.execute(
                "SELECT 1 FROM short_codes WHERE serial_num = ANY(%s) LIMIT 1", (serials,)
            ).fetchone()
            if already:
                raise RegistryError("short codes already issued for this block")
            out = []
            for serial in serials:
                while True:
                    digits = new_short_code()
                    inserted = conn.execute(
                        "INSERT INTO short_codes (code_hash, serial_num) VALUES (%s,%s)"
                        " ON CONFLICT DO NOTHING RETURNING 1",
                        (self._hasher.hash_short_code(digits), serial),
                    ).fetchone()
                    if inserted:
                        break
                out.append(format_short_code(digits))
            return out

    def report_applied(self, block_id: str, applied: Iterable[str], spoiled: Iterable[str],
                       unused: Iterable[str] = ()) -> bool:
        """True if applied, spoiled and unused together equal the block, by serial.
        A gap holds the batch. Unused codes stay issued until release, then are voided."""
        with self._connect() as conn:
            block = conn.execute(
                "SELECT gtin, batch_id, expired FROM blocks WHERE block_id=%s", (block_id,)
            ).fetchone()
            if block is None:
                raise RegistryError("unknown block")
            if block[2]:
                raise RegistryError("block expired; order a new block")
            state = conn.execute(
                "SELECT release_state FROM batches WHERE gtin=%s AND batch_id=%s FOR UPDATE",
                block[:2],
            ).fetchone()[0]
            if state != "draft":
                raise RegistryError("batch already released; late reports are refused")
            in_block = {
                r[0]: _full_code(*r)
                for r in conn.execute(
                    "SELECT serial_num, key_id, signature FROM codes WHERE block_id=%s", (block_id,)
                )
            }
            applied_set = self._members(in_block, applied)
            spoiled_set = self._members(in_block, spoiled)
            unused_set = self._members(in_block, unused)
            # Codes the print house already voided (failed read-back, destroyed, lost roll)
            # are accounted for; the maker need not list them, and cannot apply or return them.
            pre_voided = {
                r[0] for r in conn.execute(
                    "SELECT serial_num FROM codes WHERE block_id=%s AND void_reason IS NOT NULL", (block_id,)
                )
            }
            if pre_voided & (applied_set | unused_set):
                raise RegistryError("a code the print house voided cannot be applied or reported unused")
            if (applied_set & spoiled_set) or (applied_set & unused_set) or (spoiled_set & unused_set):
                raise RegistryError("a code can be in only one of applied, spoiled and unused")
            conn.execute("UPDATE codes SET reported_unused=false WHERE block_id=%s", (block_id,))
            if applied_set:
                conn.execute(
                    "UPDATE codes SET state='applied' WHERE serial_num = ANY(%s)", (sorted(applied_set),)
                )
            if spoiled_set:
                conn.execute(
                    "UPDATE codes SET state='voided' WHERE serial_num = ANY(%s)", (sorted(spoiled_set),)
                )
            if unused_set:
                conn.execute(
                    "UPDATE codes SET state='issued', reported_unused=true WHERE serial_num = ANY(%s)",
                    (sorted(unused_set),),
                )
            reconciled = (applied_set | spoiled_set | unused_set | pre_voided) == set(in_block)
            conn.execute(
                "UPDATE blocks SET reported=true, reconciled=%s WHERE block_id=%s",
                (reconciled, block_id),
            )
            conn.execute(
                "INSERT INTO line_reports (block_id, applied_count, spoiled_count, unused_count)"
                " VALUES (%s,%s,%s,%s)",
                (block_id, len(applied_set), len(spoiled_set), len(unused_set)),
            )
            return reconciled

    def reconciliation(self, block_id: str) -> dict:
        """Where a block stands: counts by serial, and whether it balances."""
        with self._connect() as conn:
            block = conn.execute(
                "SELECT quantity, expired FROM blocks WHERE block_id=%s", (block_id,)
            ).fetchone()
            if block is None:
                raise RegistryError("unknown block")
            row = conn.execute(
                "SELECT"
                " count(*) FILTER (WHERE reported_unused),"
                " count(*) FILTER (WHERE NOT reported_unused AND state IN ('applied','live','sold')),"
                " count(*) FILTER (WHERE NOT reported_unused AND state='voided')"
                " FROM codes WHERE block_id=%s",
                (block_id,),
            ).fetchone()
        return _balance(block_id, block[0], row[1], row[2], row[0], block[1])

    def expire_blocks(self, now: Optional[datetime] = None, days: int = BLOCK_LIFE_DAYS) -> List[str]:
        return expire_blocks(self._dsn, now, days)

    @staticmethod
    def _members(in_block, codes) -> set:
        found = set()
        for code in codes:
            parsed = parse_code(code)
            num = _serial_num(parsed.serial)
            if in_block.get(num) != parsed.text:
                raise RegistryError("report names a code that is not in this block")
            found.add(num)
        return found

    def release_batch(self, gtin: str, batch: str) -> None:
        batch = normalize_batch(batch)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT release_state FROM batches WHERE gtin=%s AND batch_id=%s FOR UPDATE",
                (gtin, batch),
            ).fetchone()
            if row is None:
                raise RegistryError("unknown batch")
            if row[0] == "released":
                return
            if self._gate is not None:
                self._gate.require(gtin, "release", batch)
            bad = conn.execute(
                "SELECT block_id FROM blocks WHERE gtin=%s AND batch_id=%s"
                " AND NOT reconciled AND NOT expired LIMIT 1",
                (gtin, batch),
            ).fetchone()
            if bad:
                raise BatchHeld(f"block {bad[0]} does not reconcile; batch held")
            conn.execute(
                "UPDATE codes SET state = CASE WHEN state='applied' THEN 'live' ELSE 'voided' END"
                " WHERE gtin=%s AND batch_id=%s",
                (gtin, batch),
            )
            conn.execute(
                "UPDATE batches SET release_state='released', released_at=now()"
                " WHERE gtin=%s AND batch_id=%s",
                (gtin, batch),
            )

    def mark_sold(self, code: str) -> None:
        """Live to sold, as one conditional update: two sellers cannot both win."""
        parsed = parse_code(code)
        with self._connect() as conn:
            updated = conn.execute(
                "UPDATE codes SET state='sold', sold_at=now()"
                " WHERE serial_num=%s AND key_id=%s AND signature=%s AND state='live' RETURNING 1",
                (_serial_num(parsed.serial), parsed.key_id, parsed.signature),
            ).fetchone()
        if updated is None:
            raise RegistryError("only a live code can be sold")

    # --- checks -----------------------------------------------------------

    def has_serial(self, serial: str) -> bool:
        with self._connect() as conn:
            return conn.execute(
                "SELECT 1 FROM codes WHERE serial_num=%s", (_serial_num(serial),)
            ).fetchone() is not None


def expire_blocks(dsn: str, now: Optional[datetime] = None, days: int = BLOCK_LIFE_DAYS) -> List[str]:
    """Void every block whose batch is still a draft `days` after the block was made.
    Returns the block IDs. Each block is its own transaction, under the batch lock,
    so a release in the same moment either wins (nothing expires) or loses (the
    block is voided and the release skips it)."""
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days)
    done = []
    with psycopg.connect(dsn) as conn:
        due = conn.execute(
            "SELECT block_id, gtin, batch_id FROM blocks"
            " WHERE NOT expired AND created_at < %s ORDER BY block_id",
            (cutoff,),
        ).fetchall()
    for block_id, gtin, batch in due:
        with psycopg.connect(dsn) as conn:
            state = conn.execute(
                "SELECT release_state FROM batches WHERE gtin=%s AND batch_id=%s FOR UPDATE",
                (gtin, batch),
            ).fetchone()
            if state is None or state[0] != "draft":
                continue
            conn.execute("UPDATE codes SET state='voided' WHERE block_id=%s", (block_id,))
            conn.execute("UPDATE blocks SET expired=true WHERE block_id=%s", (block_id,))
        done.append(block_id)
    return done
