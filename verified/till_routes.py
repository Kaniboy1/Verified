"""Web routes for tills and the Trade app (spec v1.2). Mounted under /till/v1.

Each request carries `Authorization: Bearer <till token>`. The token names the store, so a till
can act only for its own store: no route takes a store id. Decisions that belong to Verified
staff (holds, inspection, raising an allowance) are not here.
"""
import re
from datetime import date, datetime, timezone
from typing import Optional

from flask import Blueprint, jsonify, request

from .till_check import TillError, TillResult
from .till_feeds import sync_offline
from .till_queue import confirm_sale as queued_confirm
from .till_returns import return_unit as take_back

GTIN = re.compile(r"^\d{14}$")


def _clean(v):
    if isinstance(v, (datetime, date)):
        return v.isoformat()
    if isinstance(v, (set, frozenset)):
        return sorted(v)
    if isinstance(v, dict):
        return {str(k): _clean(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_clean(x) for x in v]
    return v


def _result(r: TillResult):
    return jsonify(result=r.result, serial=r.serial, can_sell=r.can_sell, detail=_clean(r.detail))


def till_blueprint(till, ops, tokens, queue=None) -> Blueprint:
    bp = Blueprint("till", __name__, url_prefix="/till/v1")

    def store() -> Optional[str]:
        h = request.headers.get("Authorization", "")
        return tokens.store_for(h[7:].strip()) if h.startswith("Bearer ") else None

    def body():
        b = request.get_json(silent=True)
        return b if isinstance(b, dict) else {}

    def text(b, key, limit=64, required=True):
        v = b.get(key)
        if v is None and not required:
            return None
        if not isinstance(v, str) or not v.strip() or len(v) > limit:
            raise TillError(f"{key} is missing or not valid")
        return v.strip()

    def guarded(fn):
        def wrapper(*a, **k):
            sid = store()
            if sid is None:
                return jsonify(error="unauthorised"), 401
            try:
                return fn(sid, *a, **k)
            except TillError as e:
                return jsonify(error=str(e)), 400
        wrapper.__name__ = fn.__name__
        return wrapper

    @bp.get("/enrolled")
    @guarded
    def enrolled(sid):
        return jsonify(enrolled=_clean(till.enrolled_list(sid)))

    @bp.post("/scan")
    @guarded
    def scan(sid):
        b = body()
        gtin = text(b, "gtin", 14)
        if not GTIN.match(gtin):
            raise TillError("gtin must be 14 digits")
        code = text(b, "code", 64, required=False)
        return _result(till.scan(sid, text(b, "sale_id"), gtin, code=code, no_code=bool(b.get("no_code"))))

    @bp.post("/sale/<sale_id>/confirm")
    @guarded
    def confirm(sid, sale_id):
        if len(sale_id) > 64:
            raise TillError("sale_id is not valid")
        return jsonify(_clean(queued_confirm(till, queue, sid, sale_id)))

    @bp.post("/sale/<sale_id>/cancel")
    @guarded
    def cancel(sid, sale_id):
        return jsonify(_clean(till.cancel_sale(sid, sale_id)))

    @bp.post("/sale/<sale_id>/remove-line")
    @guarded
    def remove_line(sid, sale_id):
        return jsonify(removed=till.cancel_line(sid, sale_id, text(body(), "code")))

    @bp.post("/two-units")
    @guarded
    def two_units(sid):
        b = body()
        return jsonify(_clean(ops.two_units_one_code(sid, text(b, "sale_id"), text(b, "code"))))

    @bp.post("/scan-in")
    @guarded
    def scan_in(sid):
        return _result(ops.scan_in(sid, text(body(), "code"), actor=f"store:{sid}"))

    @bp.post("/blocked")
    @guarded
    def blocked(sid):
        b = body()
        return jsonify(_clean(ops.report_blocked(sid, text(b, "code"), text(b, "reporter", 80), text(b, "result", 40))))

    @bp.post("/override")
    @guarded
    def override(sid):
        b = body()
        units = b.get("units", 1)
        if not isinstance(units, int) or not 0 < units <= 1000:
            raise TillError("units must be a whole number from 1 to 1000")
        gtin = text(b, "gtin", 14)
        if not GTIN.match(gtin):
            raise TillError("gtin must be 14 digits")
        oid = ops.record_override(sid, text(b, "sale_id"), gtin, text(b, "manager", 80), text(b, "reason", 300),
                                  kind=text(b, "kind", 20, required=False) or "manager", units=units)
        return jsonify(override_id=oid)

    @bp.post("/return")
    @guarded
    def return_unit(sid):
        b = body()
        return jsonify(_clean(take_back(till, sid, text(b, "code"), text(b, "manager", 80), text(b, "reason", 300),
                                        unopened=b.get("unopened") is True)))

    @bp.get("/offline-pack")
    @guarded
    def offline_pack(sid):
        return jsonify(_clean(ops.issue_pack(sid)))

    @bp.post("/offline-sync")
    @guarded
    def offline_sync(sid):
        b = body()
        rows = b.get("sales")
        if not isinstance(rows, list) or len(rows) > 5000:
            raise TillError("sales must be a list of at most 5000 lines")
        sales = []
        try:
            for r in rows:
                at = datetime.fromisoformat(r["at"])
                sales.append((str(r["sale_id"])[:64], str(r["code"])[:64], at if at.tzinfo else at.replace(tzinfo=timezone.utc)))
        except (KeyError, TypeError, ValueError):
            raise TillError("each sale needs sale_id, code and at (ISO time)")
        return jsonify(_clean(sync_offline(ops, sid, text(b, "pack_id"), sales)))

    return bp
