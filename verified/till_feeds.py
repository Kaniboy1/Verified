"""Feeds into the till check: the expiry rule for offline sales, delivery-note (dispatch) files,
and retailer daily sales files. Pure parsing is kept apart from the database work so each rule
can be tested alone. Every line that is refused is reported back with the reason; nothing is
dropped silently."""
import csv
import io
import json
import re
from datetime import date, datetime, timezone
from typing import Iterable, List, Optional, Tuple

import psycopg
from flask import Blueprint, jsonify, request

from .access import Role
from .codes import InvalidCode, parse_code
from .pg_registry import _serial_num
from .till_check import TillError
from .till_ops import _serial

GTIN = re.compile(r"^\d{14}$")
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
MAX_CODES = 50000
MAX_SALES_ROWS = 5000
MAX_BYTES = 3_000_000


# ------------------------------------------------------------------ offline sales and pack expiry

def sync_offline(ops, store_id: str, pack_id: str, sales: Iterable[Tuple[str, str, datetime]]) -> dict:
    """TillOps.sync_offline_sales with the pack's time limit enforced here, on the server. A sale
    dated outside the pack's window (after its 12 hours, or before it was issued) is never
    sold quietly: the unit goes under check and a review case opens, as for a double sale."""
    sales = list(sales)
    with psycopg.connect(ops._dsn) as conn:
        pack = conn.execute("SELECT issued_at, expires_at FROM till_packs WHERE pack_id=%s AND store_id=%s",
                            (pack_id, store_id)).fetchone()
    if pack is None:
        raise TillError("unknown pack for this store")
    issued, expires = pack
    on_time = [s for s in sales if issued <= s[2] < expires]
    late = [s for s in sales if not (issued <= s[2] < expires)]
    out = ops.sync_offline_sales(store_id, pack_id, on_time)
    out["expired"] = []
    if late:
        with psycopg.connect(ops._dsn) as conn:
            for sale_id, code, at in late:
                serial = _serial(code)
                row = conn.execute("SELECT gtin FROM codes WHERE serial_num=%s FOR UPDATE", (serial,)).fetchone()
                if row is None:
                    raise TillError("unknown code in offline sales")
                conn.execute("DELETE FROM till_reservations WHERE serial_num=%s", (serial,))
                conn.execute("UPDATE codes SET hold='under_check' WHERE serial_num=%s AND state IN ('live','sold')", (serial,))
                cid = conn.execute(
                    "INSERT INTO till_cases (kind, serial_num, store_id, gtin, sale_id, detail, opened_at)"
                    " VALUES ('sync_conflict',%s,%s,%s,%s,%s,%s) RETURNING id",
                    (serial, store_id, row[0], sale_id,
                     json.dumps({"reason": "pack_expired", "pack": pack_id, "sale_at": at.isoformat(),
                                 "pack_expires_at": expires.isoformat()}), at),
                ).fetchone()[0]
                out["expired"].append(cid)
        ops._log(f"store:{store_id}", "till.offline_expired", f"pack {pack_id} {len(late)} sale(s) outside the pack window")
    return out


# ------------------------------------------------------------------ parsing

def parse_codes(text: str) -> Tuple[List[str], List[dict]]:
    """Codes separated by spaces, commas or new lines. A heading word 'code' is ignored.
    Returns (distinct valid codes, refused tokens with the reason)."""
    if len(text.encode()) > MAX_BYTES:
        raise TillError("the file is too large")
    good, seen, bad = [], set(), []
    for tok in re.split(r"[\s,;]+", text.strip()):
        if not tok or tok.lower() in ("code", "codes"):
            continue
        try:
            serial = _serial_num(parse_code(tok).serial)
        except (InvalidCode, ValueError):
            bad.append({"value": tok[:40], "reason": "not a Verified code"})
            continue
        if serial in seen:
            continue
        seen.add(serial)
        good.append(tok)
        if len(good) > MAX_CODES:
            raise TillError(f"at most {MAX_CODES} codes in one file")
    return good, bad


def parse_sales(text: str) -> Tuple[List[Tuple[str, int]], List[dict]]:
    """Rows of 'product number, units sold'. A heading row is ignored. A product listed twice is
    refused (it is unclear which number is right). Returns (rows, refused lines)."""
    if len(text.encode()) > MAX_BYTES:
        raise TillError("the file is too large")
    rows, bad, seen = [], [], set()
    for n, rec in enumerate(csv.reader(io.StringIO(text)), start=1):
        rec = [c.strip() for c in rec]
        if not any(rec):
            continue
        if n == 1 and rec and not rec[0].isdigit():
            continue
        if len(rec) < 2 or not GTIN.match(rec[0]) or not rec[1].isdigit() or int(rec[1]) > 1_000_000:
            bad.append({"line": n, "reason": "needs a 14-digit product number and a whole number of units"})
            continue
        if rec[0] in seen:
            bad.append({"line": n, "reason": "product listed twice"})
            continue
        seen.add(rec[0])
        rows.append((rec[0], int(rec[1])))
        if len(rows) > MAX_SALES_ROWS:
            raise TillError(f"at most {MAX_SALES_ROWS} products in one file")
    return rows, bad


# ------------------------------------------------------------------ staff routes

def feeds_blueprint(till, ops, sessions, audit=None) -> Blueprint:
    bp = Blueprint("feeds", __name__)

    def staff():
        h = request.headers.get("Authorization", "")
        acct = sessions.account_for(h[7:].strip() if h.startswith("Bearer ") else "")
        if acct is None:
            return None, (jsonify(error="unauthorised"), 401)
        if acct.role is not Role.ADMIN:
            return None, (jsonify(error="Verified staff only"), 403)
        till._staff.add(acct.login)
        return acct, None

    def body():
        b = request.get_json(silent=True)
        return b if isinstance(b, dict) else {}

    def store_of(b):
        sid = b.get("store_id")
        if not isinstance(sid, str) or not UUID.match(sid):
            raise TillError("store_id is not valid")
        with psycopg.connect(ops._dsn) as conn:
            if conn.execute("SELECT 1 FROM parties WHERE id=%s", (sid,)).fetchone() is None:
                raise TillError("no such store")
        return sid

    def content(b):
        c = b.get("content")
        if not isinstance(c, str) or not c.strip():
            raise TillError("paste the file's contents")
        return c

    @bp.post("/staff/v1/till/transit-file")
    def transit_file():
        acct, bad = staff()
        if bad:
            return bad
        try:
            b = body()
            sid = store_of(b)
            codes, refused = parse_codes(content(b))
            known = set()
            if codes:
                with psycopg.connect(ops._dsn) as conn:
                    known = {r[0] for r in conn.execute(
                        "SELECT serial_num FROM codes WHERE serial_num = ANY(%s)",
                        ([_serial_num(parse_code(c).serial) for c in codes],)).fetchall()}
            ok = []
            for c in codes:
                if _serial_num(parse_code(c).serial) in known:
                    ok.append(c)
                else:
                    refused.append({"value": c[:40], "reason": "not a code Verified has issued"})
            loaded = 0 if b.get("dry_run") is True else ops.load_transit(sid, ok, acct.login)
            return jsonify(loaded=loaded, would_load=len(ok), refused=refused[:200], refused_count=len(refused),
                           dry_run=b.get("dry_run") is True)
        except TillError as e:
            return jsonify(error=str(e)), 400

    @bp.post("/staff/v1/till/sales-file")
    def sales_file():
        acct, bad = staff()
        if bad:
            return bad
        try:
            b = body()
            sid = store_of(b)
            try:
                day = date.fromisoformat(str(b.get("day")))
            except ValueError:
                raise TillError("day must look like 2026-12-09")
            if day > datetime.now(timezone.utc).date():
                raise TillError("a sales file cannot be for a future day")
            rows, refused = parse_sales(content(b))
            out = {"loaded": 0, "refused": refused, "reconciled": []}
            if not rows:
                return jsonify(error="no usable rows in the file", refused=refused), 400
            if b.get("dry_run") is True:
                return jsonify(loaded=0, would_load=len(rows), refused=refused, dry_run=True)
            out["loaded"] = ops.load_sales_file(sid, day, rows, acct.login)
            if b.get("reconcile") is not False:
                for gtin, _ in rows:
                    r = ops.reconcile(sid, gtin, day, day)
                    out["reconciled"].append({"gtin": gtin, "till_units": r["till_units"], "gap": r["gap"], "flagged": r["flagged"]})
            out["flagged"] = sum(1 for r in out["reconciled"] if r["flagged"])
            return jsonify(out)
        except TillError as e:
            return jsonify(error=str(e)), 400

    return bp
