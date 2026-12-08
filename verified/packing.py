"""P2: the packing scan.

The manufacturer applies the labels, then scans each unit into its carton. A scanned unit
is an applied unit: the report is built from the scans, not typed in. Closing a carton makes
its seal code. Release stays the registry's `release_batch`, which holds the batch unless
every block balances.
"""
from typing import Iterable, List, Optional

import psycopg

from .pg_registry import _full_code
from .registry import RegistryError
from .seal import generate_seal_code


class PackingError(RegistryError):
    pass


class Packing:
    def __init__(self, dsn: str, registry, hasher, audit=None):
        self._dsn = dsn
        self._registry = registry
        self._hasher = hasher          # a KeyedHashService with a "seal" key
        self._audit = audit

    def _log(self, actor: str, action: str, obj: str) -> None:
        if self._audit is not None:
            self._audit.append(actor, action, obj)

    def open_carton(self, block_id: str, carton_id: str, actor: str) -> None:
        carton_id = carton_id.strip()
        if not carton_id:
            raise PackingError("name the carton")
        with psycopg.connect(self._dsn) as conn:
            blk = conn.execute("SELECT 1 FROM blocks WHERE block_id=%s", (block_id,)).fetchone()
            if blk is None:
                raise PackingError("unknown block")
            if conn.execute("SELECT 1 FROM cartons WHERE carton_id=%s", (carton_id,)).fetchone():
                raise PackingError("carton number already used")
            conn.execute(
                "INSERT INTO cartons (carton_id, block_id, opened_by) VALUES (%s,%s,%s)",
                (carton_id, block_id, actor),
            )
        self._log(actor, "carton.opened", f"{carton_id} block {block_id}")

    def scan_unit(self, carton_id: str, code: str, actor: str) -> str:
        """Put one unit in a carton. Returns "added" or "already_here" (scanning twice is safe).
        Refused: a code that is not in the carton's block, was voided, or sits in another carton;
        a sealed carton."""
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute(
                "SELECT block_id, status FROM cartons WHERE carton_id=%s FOR UPDATE", (carton_id,)
            ).fetchone()
            if row is None:
                raise PackingError("unknown carton")
            block_id, status = row
            if status != "open":
                raise PackingError("carton is sealed")
            state = conn.execute(
                "SELECT release_state FROM batches ba JOIN blocks b ON b.gtin=ba.gtin AND b.batch_id=ba.batch_id"
                " WHERE b.block_id=%s", (block_id,)
            ).fetchone()[0]
            if state != "draft":
                raise PackingError("batch already released")
            found = None
            for r in conn.execute(
                "SELECT serial_num, key_id, signature, state FROM codes WHERE block_id=%s", (block_id,)
            ):
                if _full_code(r[0], r[1], r[2]) == code:
                    found = r
                    break
            if found is None:
                raise PackingError("this code is not in the carton's block")
            if found[3] == "voided":
                raise PackingError("this code was voided and cannot be packed")
            here = conn.execute(
                "SELECT carton_id FROM carton_units WHERE serial_num=%s", (found[0],)
            ).fetchone()
            if here is not None:
                if here[0] == carton_id:
                    return "already_here"
                raise PackingError(f"this unit is already in carton {here[0]}")
            conn.execute(
                "INSERT INTO carton_units (serial_num, carton_id, scanned_by) VALUES (%s,%s,%s)",
                (found[0], carton_id, actor),
            )
        return "added"

    def close_carton(self, carton_id: str, actor: str) -> dict:
        """Seal the carton. The seal code is returned once and kept only as a keyed hash."""
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute(
                "SELECT status FROM cartons WHERE carton_id=%s FOR UPDATE", (carton_id,)
            ).fetchone()
            if row is None:
                raise PackingError("unknown carton")
            if row[0] != "open":
                raise PackingError("carton is already sealed")
            n = conn.execute("SELECT count(*) FROM carton_units WHERE carton_id=%s", (carton_id,)).fetchone()[0]
            if n == 0:
                raise PackingError("an empty carton cannot be sealed")
            seal = generate_seal_code()
            conn.execute(
                "UPDATE cartons SET status='sealed', seal_hash=%s, sealed_at=now() WHERE carton_id=%s",
                (self._hasher.hash("seal", seal), carton_id),
            )
        self._log(actor, "carton.sealed", f"{carton_id} units {n}")
        return {"carton_id": carton_id, "units": n, "seal_code": seal}

    def progress(self, block_id: str) -> dict:
        with psycopg.connect(self._dsn) as conn:
            total, voided = conn.execute(
                "SELECT count(*), count(*) FILTER (WHERE state='voided') FROM codes WHERE block_id=%s", (block_id,)
            ).fetchone()
            scanned = conn.execute(
                "SELECT count(*) FROM carton_units cu JOIN cartons c ON c.carton_id=cu.carton_id WHERE c.block_id=%s",
                (block_id,),
            ).fetchone()[0]
            cartons = dict(conn.execute(
                "SELECT status, count(*) FROM cartons WHERE block_id=%s GROUP BY status", (block_id,)
            ).fetchall())
        return {"block": total, "voided": voided, "scanned": scanned,
                "left": total - voided - scanned, "cartons": cartons}

    def report_from_scans(self, block_id: str, spoiled: Iterable[str] = (), unused: Iterable[str] = (),
                          actor: str = "maker") -> bool:
        """Report the block with the scanned units as applied. Every open carton must be
        sealed first. Returns whether the block balances; anything neither scanned, spoiled,
        unused nor voided holds the batch."""
        with psycopg.connect(self._dsn) as conn:
            if conn.execute(
                "SELECT 1 FROM cartons WHERE block_id=%s AND status='open' LIMIT 1", (block_id,)
            ).fetchone():
                raise PackingError("seal every open carton before reporting")
            applied = [
                _full_code(*r) for r in conn.execute(
                    "SELECT c.serial_num, c.key_id, c.signature FROM codes c"
                    " JOIN carton_units cu ON cu.serial_num=c.serial_num WHERE c.block_id=%s", (block_id,)
                )
            ]
        spoiled, unused = list(spoiled), list(unused)
        if set(spoiled) & set(applied) or set(unused) & set(applied):
            raise PackingError("a scanned unit cannot also be spoiled or unused")
        ok = self._registry.report_applied(block_id, applied, spoiled, unused)
        self._log(actor, "carton.reported", f"block {block_id} applied {len(applied)} reconciled {ok}")
        return ok
