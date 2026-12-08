"""Customer returns (VER-326), held for inspection.

An unopened unit this store sold within 7 days can be taken back with a manager's approval.
It does not go straight back on sale: it is held under check and an inspection case opens,
and Verified staff release it (TillOps.resolve_case with outcome 'live') once they have looked
at it. If the inspector finds a copy, the code stays dead. Opened units, other stores' codes
and medicines are never taken back.
"""
import json
from datetime import datetime, timedelta, timezone
from typing import Optional

import psycopg

from .till_check import UNDER_CHECK, TillError
from .till_ops import _serial

RETURN_DAYS = 7


def return_unit(till, store_id: str, code: str, manager: str, reason: str, unopened: bool,
                now: Optional[datetime] = None) -> dict:
    if not manager or not manager.strip() or not reason or not reason.strip():
        raise TillError("a manager's name and a reason are required")
    if unopened is not True:
        raise TillError("only an unopened unit can be taken back")
    t = now or datetime.now(timezone.utc)
    serial = _serial(code)
    with psycopg.connect(till._dsn) as conn:
        row = conn.execute(
            "SELECT c.state, c.hold, c.sold_at, c.sale, c.gtin, p.category FROM codes c"
            " LEFT JOIN products p ON p.gtin = c.gtin WHERE c.serial_num=%s FOR UPDATE OF c", (serial,)
        ).fetchone()
        if row is None:
            raise TillError("unknown code")
        state, hold, sold_at, sale, gtin, category = row
        if category == "medicines":
            raise TillError("medicines are never taken back")
        if state != "sold" or hold is not None:
            raise TillError("this unit was not sold, or is already under check")
        if not sale or str(sale.get("store")) != str(store_id):
            raise TillError("this unit was sold by another store")
        if sold_at is None or t - sold_at > timedelta(days=RETURN_DAYS):
            raise TillError(f"returns are taken within {RETURN_DAYS} days of the sale")
        conn.execute("DELETE FROM till_reservations WHERE serial_num=%s", (serial,))
        conn.execute(
            "UPDATE codes SET state='live', sold_at=NULL, sale=NULL, hold='under_check', restricted_store=NULL"
            " WHERE serial_num=%s", (serial,))
        case_id = conn.execute(
            "INSERT INTO till_cases (kind, serial_num, store_id, gtin, sale_id, detail, opened_at)"
            " VALUES ('return',%s,%s,%s,%s,%s,%s) RETURNING id",
            (serial, store_id, gtin, sale.get("sale"),
             json.dumps({"manager": manager.strip(), "reason": reason.strip(), "sold_at": sold_at.isoformat()}), t),
        ).fetchone()[0]
    till._log(f"store:{store_id}", "till.return", f"case {case_id} {serial} by {manager.strip()}: {reason.strip()}")
    return {"case_id": case_id, "result": UNDER_CHECK}
