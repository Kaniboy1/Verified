"""Till check core (VER-316, VER-318, VER-322; spec v1.2).

A till (or the Trade app standing in for it) scans a unit's code at the point of sale and
gets one result back. A sellable code is RESERVED for that sale for 30 minutes; confirming the
sale makes it SOLD, cancelling gives it back. Per store and product the mode is TRANSITION
(a counted allowance of older, uncoded stock may still be sold, until day 14) or STRICT (no
code, no sale). Only Verified staff raise an allowance or extend the date, with a reason.
"""
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterable, List, Optional, Set

import psycopg

from .codes import InvalidCode, parse_code
from .pg_registry import _serial_num
from .registry import Outcome, RegistryError

RESERVATION_MINUTES = 30
LIMIT_DAYS = 14

# results
SELL = "SELL"
SOLD = "SOLD"
REPEAT_IN_SALE = "REPEAT_IN_SALE"
IN_OTHER_SALE = "IN_OTHER_SALE"
NOT_FOUND = "NOT_FOUND"
NOT_RELEASED = "NOT_RELEASED"
RECALLED = "RECALLED"
UNDER_CHECK = "UNDER_CHECK"
COPIED = "COPIED"
WITHDRAWN = "WITHDRAWN"
RESTRICTED_ELSEWHERE = "RESTRICTED_ELSEWHERE"
SCAN_CODE = "SCAN_CODE"
OLDER_STOCK = "OLDER_STOCK"
NO_CODE = "NO_CODE"
NOT_RECEIVED = "NOT_RECEIVED"


class TillError(RegistryError):
    pass


@dataclass
class TillResult:
    result: str
    serial: Optional[int] = None
    detail: dict = field(default_factory=dict)

    @property
    def can_sell(self) -> bool:
        return self.result in (SELL, OLDER_STOCK)


def _now(now: Optional[datetime]) -> datetime:
    return now or datetime.now(timezone.utc)


class TillCheck:
    def __init__(self, dsn: str, registry, staff: Iterable[str] = (), audit=None, event_sink=None):
        self._dsn = dsn
        self._registry = registry
        self._staff: Set[str] = set(staff)
        self._audit = audit
        # where scan events go. None writes them straight to the database; a function (see
        # till_queue.queue_events) sends them through the write queue. If the sink fails the
        # event is written directly: the log is never dropped.
        self._event_sink = event_sink

    def _log(self, actor: str, action: str, obj: str) -> None:
        if self._audit is not None:
            self._audit.append(actor, action, obj)

    def _require_staff(self, actor: str, reason: str) -> None:
        if actor not in self._staff:
            raise TillError("only Verified staff can do this")
        if not reason or not reason.strip():
            raise TillError("give a reason")

    # ------------------------------------------------------------ enrolled list and modes

    def enrol(self, store_id: str, gtin: str, actor: str, allowance: int, now: Optional[datetime] = None,
              mode: str = "TRANSITION", reason: str = "go-live count", require_receipt: bool = False) -> None:
        """Put a product on a store's enrolled list. The allowance is the field count of older
        uncoded units at go-live; the limit is day 14."""
        self._require_staff(actor, reason)
        if mode not in ("TRANSITION", "STRICT") or allowance < 0:
            raise TillError("mode must be TRANSITION or STRICT and the allowance zero or more")
        t = _now(now)
        with psycopg.connect(self._dsn) as conn:
            conn.execute(
                "INSERT INTO till_enrolled (store_id, gtin, mode, allowance, go_live, limit_at, require_receipt)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s)"
                " ON CONFLICT (store_id, gtin) DO UPDATE SET mode=EXCLUDED.mode, allowance=EXCLUDED.allowance,"
                " require_receipt=EXCLUDED.require_receipt",
                (store_id, gtin, mode, allowance, t, t + timedelta(days=LIMIT_DAYS), require_receipt),
            )
        self._log(actor, "till.enrolled", f"store {store_id} {gtin} {mode} allowance {allowance}: {reason}")

    def raise_allowance(self, store_id: str, gtin: str, new_allowance: int, actor: str, reason: str) -> None:
        self._require_staff(actor, reason)
        with psycopg.connect(self._dsn) as conn:
            n = conn.execute(
                "UPDATE till_enrolled SET allowance=%s WHERE store_id=%s AND gtin=%s RETURNING 1",
                (new_allowance, store_id, gtin),
            ).fetchone()
        if n is None:
            raise TillError("this product is not enrolled for this store")
        self._log(actor, "till.allowance_raised", f"store {store_id} {gtin} to {new_allowance}: {reason}")

    def recount(self, store_id: str, gtin: str, counted: int, actor: str, reason: str = "recount") -> None:
        """The day-12/13 recount: the allowance can only come down to what was counted.
        A higher number needs raise_allowance."""
        self._require_staff(actor, reason)
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute(
                "SELECT allowance FROM till_enrolled WHERE store_id=%s AND gtin=%s FOR UPDATE", (store_id, gtin)
            ).fetchone()
            if row is None:
                raise TillError("this product is not enrolled for this store")
            if counted > row[0]:
                raise TillError("a recount cannot raise the allowance; use raise_allowance with a reason")
            conn.execute("UPDATE till_enrolled SET allowance=%s WHERE store_id=%s AND gtin=%s", (counted, store_id, gtin))
        self._log(actor, "till.recount", f"store {store_id} {gtin} counted {counted}: {reason}")

    def extend_limit(self, store_id: str, gtin: str, new_limit: datetime, actor: str, reason: str) -> None:
        self._require_staff(actor, reason)
        with psycopg.connect(self._dsn) as conn:
            n = conn.execute(
                "UPDATE till_enrolled SET limit_at=%s WHERE store_id=%s AND gtin=%s AND %s > limit_at RETURNING 1",
                (new_limit, store_id, gtin, new_limit),
            ).fetchone()
        if n is None:
            raise TillError("not enrolled, or the new date is not later than the current limit")
        self._log(actor, "till.limit_extended", f"store {store_id} {gtin} to {new_limit.isoformat()}: {reason}")

    def set_strict(self, store_id: str, gtin: str, actor: str, reason: str) -> None:
        self._require_staff(actor, reason)
        with psycopg.connect(self._dsn) as conn:
            n = conn.execute(
                "UPDATE till_enrolled SET mode='STRICT' WHERE store_id=%s AND gtin=%s RETURNING 1", (store_id, gtin)
            ).fetchone()
        if n is None:
            raise TillError("this product is not enrolled for this store")
        self._log(actor, "till.strict", f"store {store_id} {gtin}: {reason}")

    @staticmethod
    def _effective(mode: str, allowance: int, limit_at: datetime, t: datetime) -> str:
        if mode == "STRICT" or allowance <= 0 or t >= limit_at:
            return "STRICT"
        return "TRANSITION"

    def enrolled_list(self, store_id: str, now: Optional[datetime] = None) -> List[dict]:
        """What a till or the Trade app loads: each flagged product and the mode it is in now."""
        t = _now(now)
        with psycopg.connect(self._dsn) as conn:
            rows = conn.execute(
                "SELECT gtin, mode, allowance, limit_at FROM till_enrolled WHERE store_id=%s ORDER BY gtin",
                (store_id,),
            ).fetchall()
        return [{"gtin": g, "mode": self._effective(m, a, l, t), "allowance": a, "limit_at": l} for g, m, a, l in rows]

    # ------------------------------------------------------------ holds (inspection sets these)

    def set_hold(self, code: str, hold: str, actor: str, reason: str, restricted_store: Optional[str] = None) -> None:
        if hold not in ("under_check", "copied", "restricted", "withdrawn"):
            raise TillError("unknown hold")
        if hold == "restricted" and not restricted_store:
            raise TillError("a restricted code names the store it may be sold in")
        self._require_staff(actor, reason)
        serial = _serial_num(parse_code(code).serial)
        with psycopg.connect(self._dsn) as conn:
            n = conn.execute(
                "UPDATE codes SET hold=%s, restricted_store=%s WHERE serial_num=%s AND state IN ('live','sold') RETURNING 1",
                (hold, restricted_store if hold == "restricted" else None, serial),
            ).fetchone()
            if n is None:
                raise TillError("only a live or sold code can be put on hold")
            conn.execute("DELETE FROM till_reservations WHERE serial_num=%s", (serial,))
        self._log(actor, "till.hold", f"{serial} {hold}: {reason}")

    def clear_hold(self, code: str, actor: str, reason: str) -> None:
        self._require_staff(actor, reason)
        serial = _serial_num(parse_code(code).serial)
        with psycopg.connect(self._dsn) as conn:
            conn.execute("UPDATE codes SET hold=NULL, restricted_store=NULL WHERE serial_num=%s", (serial,))
        self._log(actor, "till.hold_cleared", f"{serial}: {reason}")

    # ------------------------------------------------------------ the scan

    def scan(self, store_id: str, sale_id: str, gtin: str, code: Optional[str] = None,
             no_code: bool = False, now: Optional[datetime] = None) -> TillResult:
        """One scan at the till. `code` is what was scanned or typed; `no_code=True` means the
        cashier says the unit carries no code (older stock)."""
        t = _now(now)
        with psycopg.connect(self._dsn) as conn:
            enrol = conn.execute(
                "SELECT mode, allowance, limit_at, require_receipt FROM till_enrolled WHERE store_id=%s AND gtin=%s",
                (store_id, gtin),
            ).fetchone()
        if enrol is None:
            return TillResult(SELL, detail={"enrolled": False})   # not on the list: no check, sell as normal
        mode = self._effective(enrol[0], enrol[1], enrol[2], t)
        if code is None:
            if not no_code:
                return self._event(store_id, sale_id, gtin, None, SCAN_CODE, t)
            return self._older_stock(store_id, sale_id, gtin, mode, t)
        return self._coded(store_id, sale_id, gtin, code, t, enrol[3])

    def _event(self, store_id, sale_id, gtin, serial, result, t, detail=None) -> TillResult:
        ev = {"store_id": str(store_id), "sale_id": sale_id, "gtin": gtin, "serial": serial,
              "result": result, "at": t.isoformat()}
        sent = False
        if self._event_sink is not None:
            try:
                self._event_sink(ev)
                sent = True
            except Exception:  # noqa: BLE001 - never lose the log: write it directly instead
                sent = False
        if not sent:
            self.record_event(ev)
        return TillResult(result, serial, detail or {})

    def record_event(self, ev: dict, event_key: Optional[str] = None) -> None:
        """Write one scan event. With an event_key (events that came through the queue) a
        repeat of the same key is ignored."""
        with psycopg.connect(self._dsn) as conn:
            conn.execute(
                "INSERT INTO till_events (store_id, sale_id, gtin, serial_num, result, at, event_key)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (event_key) WHERE event_key IS NOT NULL DO NOTHING",
                (ev["store_id"], ev["sale_id"], ev["gtin"], ev["serial"], ev["result"], ev["at"], event_key),
            )

    def _older_stock(self, store_id, sale_id, gtin, mode, t) -> TillResult:
        if mode == "STRICT":
            return self._event(store_id, sale_id, gtin, None, NO_CODE, t)
        with psycopg.connect(self._dsn) as conn:
            left = conn.execute(
                "UPDATE till_enrolled SET allowance=allowance-1 WHERE store_id=%s AND gtin=%s"
                " AND allowance>0 AND %s < limit_at RETURNING allowance",
                (store_id, gtin, t),
            ).fetchone()
            if left is None:
                return self._event(store_id, sale_id, gtin, None, NO_CODE, t)
            conn.execute(
                "INSERT INTO till_older_lines (store_id, sale_id, gtin, at) VALUES (%s,%s,%s,%s)",
                (store_id, sale_id, gtin, t),
            )
        return self._event(store_id, sale_id, gtin, None, OLDER_STOCK, t, {"allowance_left": left[0]})

    def _coded(self, store_id, sale_id, gtin, code, t, require_receipt=False) -> TillResult:
        try:
            serial = _serial_num(parse_code(code).serial)
        except (InvalidCode, ValueError):
            return self._event(store_id, sale_id, gtin, None, NOT_FOUND, t)
        res = self._registry.check_by_code(code)
        if res.outcome in (Outcome.NOT_FOUND, Outcome.NEVER_APPLIED):
            return self._event(store_id, sale_id, gtin, serial, NOT_FOUND, t)
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute(
                "SELECT gtin, hold, restricted_store, state FROM codes WHERE serial_num=%s", (serial,)
            ).fetchone()
        if row is None or row[0] != gtin:
            return self._event(store_id, sale_id, gtin, serial, NOT_FOUND, t)   # a real code on the wrong product
        _, hold, restricted_store, state = row
        if res.outcome is Outcome.NOT_RELEASED:
            return self._event(store_id, sale_id, gtin, serial, NOT_RELEASED, t)
        if res.advisory == "red":
            return self._event(store_id, sale_id, gtin, serial, RECALLED, t)
        if hold == "copied":
            return self._event(store_id, sale_id, gtin, serial, COPIED, t)
        if hold == "withdrawn":
            return self._event(store_id, sale_id, gtin, serial, WITHDRAWN, t)
        if hold == "under_check":
            return self._event(store_id, sale_id, gtin, serial, UNDER_CHECK, t)
        if hold == "restricted" and str(restricted_store) != str(store_id):
            return self._event(store_id, sale_id, gtin, serial, RESTRICTED_ELSEWHERE, t)
        if state == "sold":   # from the row, not the outcome: a held code's outcome is COPIED or UNDER_CHECK
            return self._event(store_id, sale_id, gtin, serial, SOLD, t)
        if require_receipt and not self._received(store_id, serial):
            return self._event(store_id, sale_id, gtin, serial, NOT_RECEIVED, t)
        return self._reserve(store_id, sale_id, gtin, serial, t)

    def _received(self, store_id, serial) -> bool:
        with psycopg.connect(self._dsn) as conn:
            return conn.execute(
                "SELECT 1 FROM till_transit WHERE store_id=%s AND serial_num=%s AND received_at IS NOT NULL",
                (store_id, serial),
            ).fetchone() is not None

    def _reserve(self, store_id, sale_id, gtin, serial, t) -> TillResult:
        expires = t + timedelta(minutes=RESERVATION_MINUTES)
        with psycopg.connect(self._dsn) as conn:
            won = conn.execute(
                "INSERT INTO till_reservations (serial_num, store_id, sale_id, reserved_at, expires_at)"
                " VALUES (%s,%s,%s,%s,%s)"
                " ON CONFLICT (serial_num) DO UPDATE SET store_id=EXCLUDED.store_id, sale_id=EXCLUDED.sale_id,"
                " reserved_at=EXCLUDED.reserved_at, expires_at=EXCLUDED.expires_at"
                " WHERE till_reservations.expires_at <= %s RETURNING 1",
                (serial, store_id, sale_id, t, expires, t),
            ).fetchone()
            if won is None:
                held = conn.execute(
                    "SELECT store_id, sale_id FROM till_reservations WHERE serial_num=%s", (serial,)
                ).fetchone()
        if won is not None:
            return self._event(store_id, sale_id, gtin, serial, SELL, t, {"expires_at": expires})
        if held and str(held[0]) == str(store_id) and held[1] == sale_id:
            return self._event(store_id, sale_id, gtin, serial, REPEAT_IN_SALE, t)
        return self._event(store_id, sale_id, gtin, serial, IN_OTHER_SALE, t)

    # ------------------------------------------------------------ closing a sale

    def confirm_sale(self, store_id: str, sale_id: str, now: Optional[datetime] = None) -> dict:
        """The sale goes through: its live reservations become sales. A reservation that has
        run out is not sold; the line must be scanned again. Returns counts and the serials
        that were not sold."""
        t = _now(now)
        sold: List[int] = []
        lapsed: List[int] = []
        with psycopg.connect(self._dsn) as conn:
            lines = conn.execute(
                "DELETE FROM till_reservations WHERE store_id=%s AND sale_id=%s RETURNING serial_num, expires_at",
                (store_id, sale_id),
            ).fetchall()
            for serial, expires in lines:
                ok = None
                if expires > t:
                    ok = conn.execute(
                        "UPDATE codes SET state='sold', sold_at=%s, sale=%s::jsonb"
                        " WHERE serial_num=%s AND state='live' AND hold IS NULL RETURNING 1",
                        (t, json.dumps({"store": str(store_id), "sale": sale_id}), serial),
                    ).fetchone()
                (sold if ok else lapsed).append(serial)
            older = conn.execute(
                "UPDATE till_older_lines SET status='sold' WHERE store_id=%s AND sale_id=%s AND status='held' RETURNING 1",
                (store_id, sale_id),
            ).fetchall()
        self._log(f"store:{store_id}", "till.sale_confirmed", f"{sale_id} sold {len(sold)} older {len(older)} lapsed {len(lapsed)}")
        return {"sold": len(sold), "older_stock": len(older), "not_sold": lapsed}

    def cancel_sale(self, store_id: str, sale_id: str) -> dict:
        """The sale is abandoned: reservations are given back and older-stock lines return to the allowance."""
        with psycopg.connect(self._dsn) as conn:
            freed = conn.execute(
                "DELETE FROM till_reservations WHERE store_id=%s AND sale_id=%s RETURNING 1", (store_id, sale_id)
            ).fetchall()
            held = conn.execute(
                "UPDATE till_older_lines SET status='released' WHERE store_id=%s AND sale_id=%s AND status='held'"
                " RETURNING gtin", (store_id, sale_id),
            ).fetchall()
            for (g,) in held:
                conn.execute(
                    "UPDATE till_enrolled SET allowance=allowance+1 WHERE store_id=%s AND gtin=%s", (store_id, g)
                )
        return {"released": len(freed), "older_returned": len(held)}

    def cancel_line(self, store_id: str, sale_id: str, code: str) -> bool:
        """One unit removed from the sale (deleted at the till)."""
        serial = _serial_num(parse_code(code).serial)
        with psycopg.connect(self._dsn) as conn:
            return conn.execute(
                "DELETE FROM till_reservations WHERE serial_num=%s AND store_id=%s AND sale_id=%s RETURNING 1",
                (serial, store_id, sale_id),
            ).fetchone() is not None
