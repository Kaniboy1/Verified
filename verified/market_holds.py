"""Market holds (ticket J4): amber or red on codes already on the market.

When an agency suspends or withdraws an approval, new orders and releases stop
by themselves (the approval gate). Codes already in shops are different: they
change on a scan only on the regulator's instruction, so an officer sets a
hold for the product or one batch, and clears it when the regulator says so.
Every change is written to the audit log. The check service reads active holds
and adds an `advisory` of amber or red to the check result.
"""

from typing import List, Optional, Tuple

import psycopg

from .registry import RegistryError

LEVELS = ("amber", "red")


class MarketHolds:
    def __init__(self, dsn: str):
        self._dsn = dsn

    def _connect(self):
        return psycopg.connect(self._dsn)

    def set_hold(self, gtin: str, level: str, reason: str, officer: str, audit,
                 batch: Optional[str] = None) -> int:
        if level not in LEVELS:
            raise ValueError("level must be amber or red")
        if not officer:
            raise ValueError("an officer account is required")
        if not reason.strip():
            raise ValueError("a reason is required: say which regulator instructed it")
        with self._connect() as conn:
            hold_id = conn.execute(
                "INSERT INTO market_holds (gtin, batch_id, level, reason, set_by)"
                " VALUES (%s,%s,%s,%s,%s) RETURNING id",
                (gtin, batch, level, reason.strip(), officer),
            ).fetchone()[0]
        audit.append(officer, f"hold.{level}", f"hold {hold_id} {gtin}" + (f" batch {batch}" if batch else "") + f": {reason.strip()}")
        return hold_id

    def clear_hold(self, hold_id: int, officer: str, audit) -> None:
        if not officer:
            raise ValueError("an officer account is required")
        with self._connect() as conn:
            done = conn.execute(
                "UPDATE market_holds SET cleared_by=%s, cleared_at=now()"
                " WHERE id=%s AND cleared_at IS NULL RETURNING 1",
                (officer, hold_id),
            ).fetchone()
        if done is None:
            raise RegistryError("no such active hold")
        audit.append(officer, "hold.cleared", f"hold {hold_id}")

    def active(self) -> List[Tuple[int, str, Optional[str], str, str]]:
        with self._connect() as conn:
            return conn.execute(
                "SELECT id, gtin, batch_id, level, reason FROM market_holds"
                " WHERE cleared_at IS NULL ORDER BY id"
            ).fetchall()
