"""Till check, the rest (VER-317, 319, 320, 321, 323, 324, 325; spec v1.2).

Two units with one code, inspection and what follows from it, overrides and sales
reconciliation, blocked stock, offline packs with sync conflicts, and the store's in-transit
list. Everything a person decides is staff-only, needs a reason and is audit-logged.
"""
import json
import secrets
from datetime import date, datetime, timedelta, timezone
from typing import Iterable, List, Optional, Tuple

import psycopg

from .codes import InvalidCode, parse_code
from .pg_registry import _serial_num
from .registry import Outcome
from .till_check import (
    NO_CODE, NOT_FOUND, NOT_RECEIVED, SCAN_CODE, SELL, SOLD, UNDER_CHECK, TillCheck, TillError, TillResult,
)

BATCH_WARNING_THRESHOLD = 3     # copied codes found in one batch before an amber warning
PACK_HOURS = 12
PACK_LIMIT = 50000
PACK_EXPIRED = "PACK_EXPIRED"


def _now(now: Optional[datetime]) -> datetime:
    return now or datetime.now(timezone.utc)


def _serial(code: str) -> int:
    try:
        return _serial_num(parse_code(code).serial)
    except (InvalidCode, ValueError) as exc:
        raise TillError("not a Verified code") from exc


class TillOps:
    def __init__(self, till: TillCheck):
        self._till = till
        self._dsn = till._dsn
        self._registry = till._registry

    def _log(self, actor, action, obj):
        self._till._log(actor, action, obj)

    def _staff(self, actor, reason):
        self._till._require_staff(actor, reason)

    # -------------------------------------------------- VER-317: two units, one code

    def two_units_one_code(self, store_id: str, sale_id: str, code: str, now: Optional[datetime] = None) -> dict:
        """The cashier finds two physical units carrying the same code. Both come out of the
        sale, the code goes UNDER_CHECK and an inspection case opens."""
        t = _now(now)
        serial = _serial(code)
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute("SELECT gtin FROM codes WHERE serial_num=%s AND state IN ('live','sold')", (serial,)).fetchone()
            if row is None:
                raise TillError("only a live or sold code can be put under check")
            conn.execute("DELETE FROM till_reservations WHERE serial_num=%s", (serial,))
            conn.execute("UPDATE codes SET hold='under_check', restricted_store=NULL WHERE serial_num=%s", (serial,))
            case_id = conn.execute(
                "INSERT INTO till_cases (kind, serial_num, store_id, gtin, sale_id, opened_at) VALUES"
                " ('two_units',%s,%s,%s,%s,%s) RETURNING id", (serial, store_id, row[0], sale_id, t),
            ).fetchone()[0]
        self._log(f"store:{store_id}", "till.two_units", f"case {case_id} {serial} sale {sale_id}")
        return {"case_id": case_id, "result": UNDER_CHECK}

    # -------------------------------------------------- VER-319 / 321: inspection and copied codes

    def open_cases(self, kind: Optional[str] = None) -> List[dict]:
        with psycopg.connect(self._dsn) as conn:
            rows = conn.execute(
                "SELECT id, kind, serial_num, store_id, gtin, sale_id, detail FROM till_cases"
                " WHERE status='open' AND (%s::text IS NULL OR kind=%s) ORDER BY id", (kind, kind),
            ).fetchall()
        return [dict(zip(("id", "kind", "serial", "store_id", "gtin", "sale_id", "detail"), r)) for r in rows]

    def resolve_case(self, case_id: int, outcome: str, inspector: str, reason: str,
                     restricted_store: Optional[str] = None, now: Optional[datetime] = None) -> dict:
        """The inspector's decision. `copied`: the code is dead and the stock is withdrawn and
        swapped; three copied codes in one batch raise an amber warning. `restricted`: the
        code may be sold only in the named store. `withdrawn`: a genuine unit that must not be sold (damaged, spoiled); it is taken off
        sale without being called a copy. `live`: false alarm, or a returned unit that passed inspection."""
        if outcome not in ("copied", "restricted", "live", "withdrawn"):
            raise TillError("outcome must be copied, restricted, withdrawn or live")
        if outcome == "restricted" and not restricted_store:
            raise TillError("a restricted code names the store it may be sold in")
        self._staff(inspector, reason)
        t = _now(now)
        warned = False
        with psycopg.connect(self._dsn) as conn:
            case = conn.execute(
                "SELECT serial_num, kind, status FROM till_cases WHERE id=%s FOR UPDATE", (case_id,)
            ).fetchone()
            if case is None:
                raise TillError("unknown case")
            serial, kind, status = case
            if status != "open":
                raise TillError("case is already resolved")
            if kind == "reconciliation" or serial is None:
                action = "reviewed"
            elif outcome == "live":
                conn.execute("UPDATE codes SET hold=NULL, restricted_store=NULL WHERE serial_num=%s", (serial,))
                action = "released"
            elif outcome == "withdrawn":
                conn.execute("UPDATE codes SET hold='withdrawn', restricted_store=NULL WHERE serial_num=%s", (serial,))
                action = "withdraw"
            elif outcome == "restricted":
                conn.execute("UPDATE codes SET hold='restricted', restricted_store=%s WHERE serial_num=%s", (restricted_store, serial))
                action = "restrict"
            else:
                conn.execute("UPDATE codes SET hold='copied', restricted_store=NULL WHERE serial_num=%s", (serial,))
                action = "withdraw_and_swap"
            conn.execute(
                "UPDATE till_cases SET status='resolved', resolution=%s, action=%s, resolved_by=%s, reason=%s,"
                " resolved_at=%s WHERE id=%s", (outcome, action, inspector, reason, t, case_id),
            )
            if outcome == "copied" and serial is not None:
                g, b = conn.execute("SELECT gtin, batch_id FROM codes WHERE serial_num=%s", (serial,)).fetchone()
                n = conn.execute(
                    "SELECT count(*) FROM codes WHERE gtin=%s AND batch_id=%s AND hold='copied'", (g, b)
                ).fetchone()[0]
                if n >= BATCH_WARNING_THRESHOLD and not conn.execute(
                    "SELECT 1 FROM market_holds WHERE gtin=%s AND batch_id=%s AND cleared_at IS NULL", (g, b)
                ).fetchone():
                    conn.execute(
                        "INSERT INTO market_holds (gtin, batch_id, level, reason, set_by) VALUES (%s,%s,'amber',%s,%s)",
                        (g, b, f"{n} copied codes found in this batch", f"till-check:{inspector}"),
                    )
                    warned = True
        self._log(inspector, "till.case_resolved", f"case {case_id} {outcome} ({action}): {reason}")
        return {"action": action, "batch_warning": warned}

    # -------------------------------------------------- VER-323: blocked stock

    def report_blocked(self, store_id: str, code: str, reporter: str, result: str, now: Optional[datetime] = None) -> dict:
        """A unit the till refused, reported in the app. The custody trail names the supplier
        it came through; the manufacturer is told by inform_manufacturer."""
        t = _now(now)
        serial = _serial(code)
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute("SELECT custody, holder_id FROM codes WHERE serial_num=%s", (serial,)).fetchone()
            custody, holder = (row if row else (None, None))
            bid = conn.execute(
                "INSERT INTO till_blocked (serial_num, store_id, reported_by, result, custody, holder_id, at)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING id",
                (serial if row else None, store_id, reporter, result, custody, holder, t),
            ).fetchone()[0]
        self._log(reporter, "till.blocked_reported", f"{bid} {result} store {store_id}")
        return {"id": bid, "custody": custody, "holder": str(holder) if holder else None}

    def inform_manufacturer(self, blocked_id: int, actor: str, now: Optional[datetime] = None) -> None:
        self._staff(actor, "inform")
        with psycopg.connect(self._dsn) as conn:
            n = conn.execute(
                "UPDATE till_blocked SET manufacturer_informed_at=%s, informed_by=%s WHERE id=%s RETURNING 1",
                (_now(now), actor, blocked_id),
            ).fetchone()
        if n is None:
            raise TillError("unknown report")
        self._log(actor, "till.manufacturer_informed", str(blocked_id))

    # -------------------------------------------------- VER-320: overrides and reconciliation

    def record_override(self, store_id: str, sale_id: str, gtin: str, manager: str, reason: str,
                        kind: str = "manager", units: int = 1, now: Optional[datetime] = None) -> int:
        """A logged manager override (kind 'manager') or a no-signal sale (both till and phone
        offline). Reviewed by Verified staff the next day."""
        if not manager or not manager.strip() or not reason or not reason.strip():
            raise TillError("a manager's name and a reason are required")
        if kind not in ("manager", "no_signal"):
            raise TillError("unknown override kind")
        with psycopg.connect(self._dsn) as conn:
            oid = conn.execute(
                "INSERT INTO till_overrides (store_id, sale_id, gtin, kind, manager, reason, units, at)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
                (store_id, sale_id, gtin, kind, manager, reason, units, _now(now)),
            ).fetchone()[0]
        self._log(f"store:{store_id}", "till.override", f"{oid} {kind} {gtin} x{units} by {manager}: {reason}")
        return oid

    def review_override(self, override_id: int, reviewer: str, now: Optional[datetime] = None) -> None:
        self._staff(reviewer, "review")
        with psycopg.connect(self._dsn) as conn:
            n = conn.execute(
                "UPDATE till_overrides SET reviewed_by=%s, reviewed_at=%s WHERE id=%s AND reviewed_at IS NULL RETURNING 1",
                (reviewer, _now(now), override_id),
            ).fetchone()
        if n is None:
            raise TillError("unknown or already reviewed")
        self._log(reviewer, "till.override_reviewed", str(override_id))

    def unreviewed_overrides(self) -> List[dict]:
        with psycopg.connect(self._dsn) as conn:
            rows = conn.execute(
                "SELECT id, store_id, gtin, kind, manager, reason, units FROM till_overrides WHERE reviewed_at IS NULL ORDER BY id"
            ).fetchall()
        return [dict(zip(("id", "store_id", "gtin", "kind", "manager", "reason", "units"), r)) for r in rows]

    def load_sales_file(self, store_id: str, day: date, rows: Iterable[Tuple[str, int]], actor: str) -> int:
        """The retailer's daily count of units sold per product (their sales file)."""
        n = 0
        with psycopg.connect(self._dsn) as conn:
            for gtin, units in rows:
                conn.execute(
                    "INSERT INTO till_sales_files (store_id, day, gtin, units_sold) VALUES (%s,%s,%s,%s)"
                    " ON CONFLICT (store_id, day, gtin) DO UPDATE SET units_sold=EXCLUDED.units_sold, loaded_at=now()",
                    (store_id, day, gtin, units),
                )
                n += 1
        self._log(actor, "till.sales_file", f"store {store_id} {day} {n} products")
        return n

    def reconcile(self, store_id: str, gtin: str, day_from: date, day_to: date, returns: int = 0) -> dict:
        """Units the till says it sold, against what Verified can account for: codes retired
        at this store, older stock sold under the allowance, overrides, net of approved
        returns. A shortfall of retired codes opens a case. Coded copies caught are counted
        apart from uncoded units."""
        start = datetime.combine(day_from, datetime.min.time(), tzinfo=timezone.utc)
        end = datetime.combine(day_to + timedelta(days=1), datetime.min.time(), tzinfo=timezone.utc)
        with psycopg.connect(self._dsn) as conn:
            till_units = conn.execute(
                "SELECT COALESCE(sum(units_sold),0) FROM till_sales_files WHERE store_id=%s AND gtin=%s AND day BETWEEN %s AND %s",
                (store_id, gtin, day_from, day_to),
            ).fetchone()[0]
            retired = conn.execute(
                "SELECT count(*) FROM codes WHERE gtin=%s AND state='sold' AND sale->>'store'=%s AND sold_at >= %s AND sold_at < %s",
                (gtin, str(store_id), start, end),
            ).fetchone()[0]
            older = conn.execute(
                "SELECT count(*) FROM till_older_lines WHERE store_id=%s AND gtin=%s AND status='sold' AND at >= %s AND at < %s",
                (store_id, gtin, start, end),
            ).fetchone()[0]
            overrides = conn.execute(
                "SELECT COALESCE(sum(units),0) FROM till_overrides WHERE store_id=%s AND gtin=%s AND at >= %s AND at < %s",
                (store_id, gtin, start, end),
            ).fetchone()[0]
            copied_caught = conn.execute(
                "SELECT count(*) FROM till_events WHERE store_id=%s AND gtin=%s AND result='COPIED' AND at >= %s AND at < %s",
                (store_id, gtin, start, end),
            ).fetchone()[0]
            uncoded_refused = conn.execute(
                "SELECT count(*) FROM till_events WHERE store_id=%s AND gtin=%s AND result='NO_CODE' AND at >= %s AND at < %s",
                (store_id, gtin, start, end),
            ).fetchone()[0]
            accounted = retired + older + overrides - returns
            gap = int(till_units) - accounted
            if gap > 0:
                conn.execute(
                    "INSERT INTO till_cases (kind, store_id, gtin, detail) VALUES ('reconciliation',%s,%s,%s)",
                    (store_id, gtin, json.dumps({"from": str(day_from), "to": str(day_to), "till": int(till_units),
                                                 "accounted": accounted, "gap": gap})),
                )
        return {"till_units": int(till_units), "retired_codes": retired, "older_stock": older,
                "overrides": int(overrides), "returns": returns, "gap": gap, "flagged": gap > 0,
                "coded_copies_caught": copied_caught, "uncoded_refused": uncoded_refused}

    # -------------------------------------------------- VER-325: in-transit list and scan-in

    def load_transit(self, store_id: str, codes: Iterable[str], actor: str, now: Optional[datetime] = None) -> int:
        """Codes dispatched to this store (the distributor's scan-out or the delivery note)."""
        t = _now(now)
        n = 0
        with psycopg.connect(self._dsn) as conn:
            for c in codes:
                conn.execute(
                    "INSERT INTO till_transit (store_id, serial_num, added_at) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
                    (store_id, _serial(c), t),
                )
                n += 1
        self._log(actor, "till.transit_loaded", f"store {store_id} {n} codes")
        return n

    def scan_in(self, store_id: str, code: str, actor: str = "store", now: Optional[datetime] = None) -> TillResult:
        """The store scans a delivered unit in. Only a code on this store's in-transit list is
        accepted; every attempt is logged."""
        t = _now(now)
        try:
            serial = _serial(code)
        except TillError:
            return self._till._event(store_id, "scan-in", "00000000000000", None, NOT_FOUND, t)
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute("SELECT gtin FROM codes WHERE serial_num=%s", (serial,)).fetchone()
            gtin = row[0] if row else "00000000000000"
            ok = conn.execute(
                "UPDATE till_transit SET received_at=COALESCE(received_at,%s) WHERE store_id=%s AND serial_num=%s RETURNING 1",
                (t, store_id, serial),
            ).fetchone()
        if ok is None:
            self._log(actor, "till.scan_in_refused", f"store {store_id} {serial}")
            return self._till._event(store_id, "scan-in", gtin, serial, NOT_RECEIVED, t)
        self._log(actor, "till.scan_in", f"store {store_id} {serial}")
        return self._till._event(store_id, "scan-in", gtin, serial, "RECEIVED", t)

    # -------------------------------------------------- VER-324: offline pack, expiry, sync

    def issue_pack(self, store_id: str, now: Optional[datetime] = None) -> dict:
        """What an offline till saves: the enrolled list and the sellable codes for it. Good for
        12 hours. With receipts required, only codes the store has scanned in."""
        t = _now(now)
        enrolled = self._till.enrolled_list(store_id, t)
        serials: List[int] = []
        with psycopg.connect(self._dsn) as conn:
            for e in enrolled:
                rr = conn.execute(
                    "SELECT require_receipt FROM till_enrolled WHERE store_id=%s AND gtin=%s", (store_id, e["gtin"])
                ).fetchone()[0]
                if rr:
                    rows = conn.execute(
                        "SELECT c.serial_num FROM codes c JOIN till_transit t ON t.serial_num=c.serial_num"
                        " WHERE t.store_id=%s AND t.received_at IS NOT NULL AND c.gtin=%s AND c.state='live' AND c.hold IS NULL",
                        (store_id, e["gtin"]),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT serial_num FROM codes WHERE gtin=%s AND state='live' AND hold IS NULL LIMIT %s",
                        (e["gtin"], PACK_LIMIT + 1),
                    ).fetchall()
                serials += [r[0] for r in rows]
            if len(serials) > PACK_LIMIT:
                raise TillError("pack too large; require receipts for this product")
            pack_id = secrets.token_hex(8)
            conn.execute(
                "INSERT INTO till_packs (pack_id, store_id, issued_at, expires_at) VALUES (%s,%s,%s,%s)",
                (pack_id, store_id, t, t + timedelta(hours=PACK_HOURS)),
            )
        return {"pack_id": pack_id, "store_id": str(store_id), "issued_at": t, "expires_at": t + timedelta(hours=PACK_HOURS),
                "enrolled": {e["gtin"]: e["mode"] for e in enrolled}, "serials": set(serials)}

    @staticmethod
    def offline_scan(pack: dict, gtin: str, code: Optional[str], sold_here: set, now: datetime) -> TillResult:
        """The saved-pack check an offline till runs. It cannot reserve: a unit sold twice across
        offline tills is caught at sync."""
        if gtin not in pack["enrolled"]:
            return TillResult(SELL, detail={"enrolled": False})
        if now >= pack["expires_at"]:
            return TillResult(PACK_EXPIRED)
        if code is None:
            return TillResult(SCAN_CODE)
        try:
            serial = _serial(code)
        except TillError:
            return TillResult(NOT_FOUND)
        if serial not in pack["serials"]:
            return TillResult(NOT_FOUND)
        if serial in sold_here:
            return TillResult(SOLD, serial)
        return TillResult(SELL, serial, {"offline": True})

    def sync_offline_sales(self, store_id: str, pack_id: str, sales: Iterable[Tuple[str, str, datetime]]) -> dict:
        """Sales an offline till made. Each unit is sold now unless it was sold or reserved
        elsewhere in the meantime: then the unit goes under check and a case opens for
        inspection. Returns counts."""
        sold, conflicts = 0, []
        with psycopg.connect(self._dsn) as conn:
            if conn.execute("SELECT 1 FROM till_packs WHERE pack_id=%s AND store_id=%s", (pack_id, store_id)).fetchone() is None:
                raise TillError("unknown pack for this store")
            for sale_id, code, at in sales:
                serial = _serial(code)
                row = conn.execute(
                    "SELECT gtin, state, hold FROM codes WHERE serial_num=%s FOR UPDATE", (serial,)
                ).fetchone()
                if row is None:
                    raise TillError("unknown code in offline sales")
                gtin, state, hold = row
                resv = conn.execute(
                    "SELECT store_id, sale_id FROM till_reservations WHERE serial_num=%s AND expires_at > %s", (serial, at)
                ).fetchone()
                clash = state != "live" or hold is not None or (
                    resv is not None and (str(resv[0]) != str(store_id) or resv[1] != sale_id))
                if not clash:
                    conn.execute("DELETE FROM till_reservations WHERE serial_num=%s", (serial,))
                    conn.execute(
                        "UPDATE codes SET state='sold', sold_at=%s, sale=%s::jsonb WHERE serial_num=%s",
                        (at, json.dumps({"store": str(store_id), "sale": sale_id, "offline": True}), serial),
                    )
                    sold += 1
                    continue
                conn.execute("DELETE FROM till_reservations WHERE serial_num=%s", (serial,))
                conn.execute("UPDATE codes SET hold='under_check' WHERE serial_num=%s AND state IN ('live','sold')", (serial,))
                cid = conn.execute(
                    "INSERT INTO till_cases (kind, serial_num, store_id, gtin, sale_id, detail, opened_at)"
                    " VALUES ('sync_conflict',%s,%s,%s,%s,%s,%s) RETURNING id",
                    (serial, store_id, gtin, sale_id, json.dumps({"state_at_sync": state, "pack": pack_id}), at),
                ).fetchone()[0]
                conflicts.append(cid)
        self._log(f"store:{store_id}", "till.offline_synced", f"pack {pack_id} sold {sold} conflicts {len(conflicts)}")
        return {"sold": sold, "conflicts": conflicts}
