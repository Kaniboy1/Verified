"""P1: the print-house flow.

Verified orders the labels, the print house prints and reads back each one, rolls are
numbered and delivered, spoiled labels are destroyed under witness and a lost roll's codes
are voided. Every code of the block ends up applied, spoiled, unused or voided, so the
maker's report still balances by serial.
"""
import math
from typing import Dict, Iterable, List

import psycopg

from .pg_registry import _full_code
from .registry import RegistryError

SPARE_PCT = 2          # playbook 8.4: about 2% extra codes
ROLL_SIZE = 1000       # rolls of 500 or 1000; 1000 by default


class PrintError(RegistryError):
    pass


class PrintHouse:
    def __init__(self, dsn: str, registry, audit=None):
        self._dsn = dsn
        self._registry = registry
        self._audit = audit

    def _log(self, actor: str, action: str, obj: str) -> None:
        if self._audit is not None:
            self._audit.append(actor, action, obj)

    def _run(self, conn, run_id: int):
        row = conn.execute(
            "SELECT block_id, status, units, spare, roll_size, printer FROM print_runs WHERE run_id=%s FOR UPDATE",
            (run_id,),
        ).fetchone()
        if row is None:
            raise PrintError("unknown print run")
        return row

    def _serials_of(self, conn, block_id: str, codes: Iterable[str]) -> List[int]:
        in_block = {
            _full_code(*r): r[0]
            for r in conn.execute(
                "SELECT serial_num, key_id, signature FROM codes WHERE block_id=%s", (block_id,)
            )
        }
        out = []
        for c in codes:
            if c not in in_block:
                raise PrintError("a code is not in this run's block")
            out.append(in_block[c])
        if len(set(out)) != len(out):
            raise PrintError("a code is listed twice")
        return out

    def order_labels(self, gtin: str, batch: str, units: int, printer: str, actor: str,
                     roll_size: int = ROLL_SIZE, spare_pct: int = SPARE_PCT) -> dict:
        """Order codes for `units` labels plus the spare. Goes through the approval gate."""
        if units <= 0:
            raise PrintError("order at least one label")
        if roll_size <= 0:
            raise PrintError("roll size must be positive")
        spare = math.ceil(units * spare_pct / 100)
        block = self._registry.issue_block(gtin, batch, units + spare)
        with psycopg.connect(self._dsn) as conn:
            run_id = conn.execute(
                "INSERT INTO print_runs (block_id, printer, units, spare, roll_size) VALUES (%s,%s,%s,%s,%s)"
                " RETURNING run_id",
                (block.block_id, printer, units, spare, roll_size),
            ).fetchone()[0]
        self._log(actor, "print.ordered", f"run {run_id} block {block.block_id} {units}+{spare} to {printer}")
        return {"run_id": run_id, "block_id": block.block_id, "quantity": units + spare, "spare": spare}

    def seal_for_printer(self, run_id: int, printer_point: bytes) -> bytes:
        """The run's codes, encrypted to the print house's key. The only form that leaves."""
        with psycopg.connect(self._dsn) as conn:
            block_id = self._run(conn, run_id)[0]
        return self._registry.sealed_block(block_id, printer_point)

    def report_print(self, run_id: int, rolls: Dict[str, List[str]], failed: Iterable[str],
                     actor: str) -> dict:
        """The print house's report: the codes on each numbered roll, and the labels that failed
        read-back. Failed labels are voided at once. A code cannot be on two rolls or on a roll
        and failed."""
        failed = list(failed)
        with psycopg.connect(self._dsn) as conn:
            block_id, status, units, spare, roll_size, _ = self._run(conn, run_id)
            if status != "ordered":
                raise PrintError("this run's print report is already in")
            placed: Dict[str, List[int]] = {}
            seen: set = set()
            for roll_id, codes in rolls.items():
                if not codes or len(codes) > roll_size:
                    raise PrintError(f"roll {roll_id} must hold between 1 and {roll_size} labels")
                serials = self._serials_of(conn, block_id, codes)
                if seen & set(serials):
                    raise PrintError("a code is on two rolls")
                seen |= set(serials)
                placed[roll_id] = serials
            failed_serials = self._serials_of(conn, block_id, failed)
            if seen & set(failed_serials):
                raise PrintError("a code cannot be on a roll and failed read-back")
            if conn.execute("SELECT 1 FROM label_rolls WHERE roll_id = ANY(%s)", (list(placed),)).fetchone():
                raise PrintError("a roll number is already in use")
            for roll_id, serials in placed.items():
                conn.execute(
                    "INSERT INTO label_rolls (roll_id, run_id, serials) VALUES (%s,%s,%s)",
                    (roll_id, run_id, serials),
                )
            if failed_serials:
                conn.execute(
                    "UPDATE codes SET state='voided', void_reason='failed_read_back' WHERE serial_num = ANY(%s)",
                    (failed_serials,),
                )
            conn.execute("UPDATE print_runs SET status='printed', printed_at=now() WHERE run_id=%s", (run_id,))
        self._log(actor, "print.reported", f"run {run_id} rolls {len(placed)} labels {len(seen)} failed {len(failed_serials)}")
        return {"rolls": len(placed), "labels": len(seen), "failed": len(failed_serials)}

    def _roll(self, conn, roll_id: str):
        row = conn.execute(
            "SELECT run_id, serials, status FROM label_rolls WHERE roll_id=%s FOR UPDATE", (roll_id,)
        ).fetchone()
        if row is None:
            raise PrintError("unknown roll")
        return row

    def deliver_roll(self, roll_id: str, actor: str) -> None:
        with psycopg.connect(self._dsn) as conn:
            _, _, status = self._roll(conn, roll_id)
            if status != "printed":
                raise PrintError(f"roll is {status}, not just printed")
            conn.execute("UPDATE label_rolls SET status='delivered', changed_at=now() WHERE roll_id=%s", (roll_id,))
        self._log(actor, "print.delivered", roll_id)

    def lost_roll(self, roll_id: str, actor: str) -> int:
        """A lost or stolen roll: its codes that are not already applied are voided, so a
        label found later will not verify. Returns how many codes were voided."""
        with psycopg.connect(self._dsn) as conn:
            _, serials, status = self._roll(conn, roll_id)
            if status == "lost":
                return 0
            n = conn.execute(
                "UPDATE codes SET state='voided', void_reason='lost_roll'"
                " WHERE serial_num = ANY(%s) AND state='issued' RETURNING 1",
                (list(serials),),
            ).fetchall()
            conn.execute("UPDATE label_rolls SET status='lost', changed_at=now() WHERE roll_id=%s", (roll_id,))
        self._log(actor, "print.roll_lost", f"{roll_id} voided {len(n)}")
        return len(n)

    def return_roll(self, roll_id: str, actor: str) -> None:
        """A roll sent back unused. Its codes stay issued and can be reported as unused."""
        with psycopg.connect(self._dsn) as conn:
            _, _, status = self._roll(conn, roll_id)
            if status in ("lost", "returned"):
                raise PrintError(f"roll is already {status}")
            conn.execute("UPDATE label_rolls SET status='returned', changed_at=now() WHERE roll_id=%s", (roll_id,))
        self._log(actor, "print.roll_returned", roll_id)

    def record_destruction(self, run_id: int, codes: Iterable[str], witness: str, actor: str) -> int:
        """Spoiled labels destroyed under witness. Their codes are voided and counted as
        accounted for. A code already applied cannot be destroyed."""
        codes = list(codes)
        if not witness.strip():
            raise PrintError("name the witness")
        with psycopg.connect(self._dsn) as conn:
            block_id = self._run(conn, run_id)[0]
            serials = self._serials_of(conn, block_id, codes)
            if not serials:
                raise PrintError("no labels listed")
            bad = conn.execute(
                "SELECT 1 FROM codes WHERE serial_num = ANY(%s) AND state NOT IN ('issued','voided') LIMIT 1",
                (serials,),
            ).fetchone()
            if bad:
                raise PrintError("a label that is already applied cannot be destroyed")
            conn.execute(
                "UPDATE codes SET state='voided', void_reason=COALESCE(void_reason,'destroyed')"
                " WHERE serial_num = ANY(%s)",
                (serials,),
            )
            conn.execute(
                "INSERT INTO label_destruction (run_id, serials, witness) VALUES (%s,%s,%s)",
                (run_id, serials, witness),
            )
        self._log(actor, "print.destroyed", f"run {run_id} {len(serials)} witness {witness}")
        return len(serials)

    def status(self, run_id: int) -> dict:
        with psycopg.connect(self._dsn) as conn:
            block_id, status, units, spare, roll_size, printer = conn.execute(
                "SELECT block_id, status, units, spare, roll_size, printer FROM print_runs WHERE run_id=%s",
                (run_id,),
            ).fetchone()
            rolls = dict(conn.execute(
                "SELECT status, count(*) FROM label_rolls WHERE run_id=%s GROUP BY status", (run_id,)
            ).fetchall())
            voided = dict(conn.execute(
                "SELECT void_reason, count(*) FROM codes WHERE block_id=%s AND void_reason IS NOT NULL"
                " GROUP BY void_reason", (block_id,)
            ).fetchall())
        return {"block_id": block_id, "status": status, "units": units, "spare": spare,
                "printer": printer, "rolls": rolls, "voided": voided}
