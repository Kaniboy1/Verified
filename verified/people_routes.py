"""Routes for signed-in people: Verified staff (/staff/v1) and makers (/maker/v1), plus the
print house's own routes (/print/v1, token scope 'printer').

Staff are accounts with the admin role. Every staff action names the signed-in person as the
actor, needs a reason where the till check rules say so, and is audit-logged. A maker can
order labels, pack and report only with the right permission; the print house acts with its
own token and only on runs ordered to it.
"""
import base64
import binascii
import re
from datetime import datetime, timezone
from typing import Optional

import psycopg
from flask import Blueprint, jsonify, request

from .access import PermissionDenied, Role, can
from .accounts import AuthFailed, InvalidAccount
from .packing import PackingError
from .print_house import PrintError
from .registry import RegistryError
from .till_check import TillError

GTIN = re.compile(r"^\d{14}$")
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _clean(v):
    if isinstance(v, (datetime,)):
        return v.isoformat()
    if isinstance(v, (set, frozenset)):
        return sorted(v)
    if isinstance(v, dict):
        return {str(k): _clean(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_clean(x) for x in v]
    if hasattr(v, "hex") and not isinstance(v, (bytes, str)):   # UUID
        return str(v)
    return v


class _Helpers:
    def __init__(self, sessions):
        self.sessions = sessions

    @staticmethod
    def bearer():
        h = request.headers.get("Authorization", "")
        return h[7:].strip() if h.startswith("Bearer ") else ""

    @staticmethod
    def body():
        b = request.get_json(silent=True)
        return b if isinstance(b, dict) else {}

    @staticmethod
    def text(b, key, limit=300, required=True):
        v = b.get(key)
        if v is None and not required:
            return None
        if not isinstance(v, str) or not v.strip() or len(v) > limit:
            raise TillError(f"{key} is missing or not valid")
        return v.strip()

    @staticmethod
    def codes(b, key, limit=5000):
        v = b.get(key, [])
        if not isinstance(v, list) or len(v) > limit or not all(isinstance(c, str) and 0 < len(c) <= 64 for c in v):
            raise TillError(f"{key} must be a list of codes")
        return v


def _errors(fn):
    def wrapper(*a, **k):
        try:
            return fn(*a, **k)
        except AuthFailed:
            return jsonify(error="sign-in failed"), 401
        except PermissionDenied as e:
            return jsonify(error=str(e)), 403
        except (TillError, PrintError, PackingError, RegistryError, InvalidAccount, ValueError) as e:
            return jsonify(error=str(e)), 400
    wrapper.__name__ = fn.__name__
    return wrapper


def people_blueprint(till, ops, sessions, till_tokens, printer_tokens, print_house=None, packing=None,
                     audit=None) -> Blueprint:
    bp = Blueprint("people", __name__)
    h = _Helpers(sessions)

    def person(permission=None, admin=False):
        acct = sessions.account_for(h.bearer())
        if acct is None:
            return None, (jsonify(error="unauthorised"), 401)
        if admin and acct.role is not Role.ADMIN:
            return None, (jsonify(error="Verified staff only"), 403)
        if permission and not can(acct.role, permission):
            return None, (jsonify(error=f"{acct.role.value} may not {permission}"), 403)
        if acct.role is Role.ADMIN:
            till._staff.add(acct.login)      # an admin account is Verified staff for the till rules
        return acct, None

    def guarded(permission=None, admin=False):
        def deco(fn):
            @_errors
            def wrapper(*a, **k):
                acct, bad = person(permission, admin)
                if bad:
                    return bad
                return fn(acct, *a, **k)
            wrapper.__name__ = fn.__name__
            return wrapper
        return deco

    # ------------------------------------------------------------ sign-in (both groups)

    @bp.post("/staff/v1/login")
    @bp.post("/maker/v1/login")
    @_errors
    def login():
        b = h.body()
        token, acct, expires = sessions.login(str(b.get("login", ""))[:80], str(b.get("pin", ""))[:80])
        return jsonify(token=token, login=acct.login, role=acct.role.value, expires_at=expires.isoformat())

    @bp.post("/staff/v1/logout")
    @bp.post("/maker/v1/logout")
    def logout():
        sessions.logout(h.bearer())
        return jsonify(ok=True)

    @bp.get("/staff/v1/me")
    @bp.get("/maker/v1/me")
    @guarded()
    def me(acct):
        return jsonify(login=acct.login, role=acct.role.value)

    # ------------------------------------------------------------ staff: inspection and holds

    @bp.get("/staff/v1/cases")
    @guarded(admin=True)
    def cases(acct):
        kind = request.args.get("kind")
        return jsonify(cases=_clean(ops.open_cases(kind if kind in ("two_units", "sync_conflict", "reconciliation", "return") else None)))

    @bp.post("/staff/v1/cases/<int:case_id>/resolve")
    @guarded(admin=True)
    def resolve(acct, case_id):
        b = h.body()
        return jsonify(_clean(ops.resolve_case(case_id, h.text(b, "outcome", 20), acct.login, h.text(b, "reason"),
                                               restricted_store=h.text(b, "restricted_store", 40, required=False))))

    @bp.post("/staff/v1/holds")
    @guarded(admin=True)
    def set_hold(acct):
        b = h.body()
        till.set_hold(h.text(b, "code", 64), h.text(b, "hold", 20), acct.login, h.text(b, "reason"),
                      restricted_store=h.text(b, "restricted_store", 40, required=False))
        return jsonify(ok=True)

    @bp.post("/staff/v1/holds/clear")
    @guarded(admin=True)
    def clear_hold(acct):
        b = h.body()
        till.clear_hold(h.text(b, "code", 64), acct.login, h.text(b, "reason"))
        return jsonify(ok=True)

    @bp.get("/staff/v1/overrides")
    @guarded(admin=True)
    def overrides(acct):
        return jsonify(overrides=_clean(ops.unreviewed_overrides()))

    @bp.post("/staff/v1/overrides/<int:oid>/review")
    @guarded(admin=True)
    def review(acct, oid):
        ops.review_override(oid, acct.login)
        return jsonify(ok=True)

    @bp.post("/staff/v1/blocked/<int:bid>/inform")
    @guarded(admin=True)
    def inform(acct, bid):
        ops.inform_manufacturer(bid, acct.login)
        return jsonify(ok=True)

    # ------------------------------------------------------------ staff: stores and credentials

    def store_gtin(b):
        sid = h.text(b, "store_id", 40)
        gtin = h.text(b, "gtin", 14)
        if not UUID.match(sid) or not GTIN.match(gtin):
            raise TillError("store_id or gtin is not valid")
        return sid, gtin

    def whole(b, key):
        v = b.get(key)
        if not isinstance(v, int) or isinstance(v, bool) or v < 0 or v > 1_000_000:
            raise TillError(f"{key} must be a whole number")
        return v

    @bp.post("/staff/v1/till/enrol")
    @guarded(admin=True)
    def enrol(acct):
        b = h.body()
        sid, gtin = store_gtin(b)
        till.enrol(sid, gtin, acct.login, whole(b, "allowance"), mode=h.text(b, "mode", 12, required=False) or "TRANSITION",
                   reason=h.text(b, "reason"), require_receipt=b.get("require_receipt") is True)
        return jsonify(ok=True)

    @bp.post("/staff/v1/till/allowance")
    @guarded(admin=True)
    def allowance(acct):
        b = h.body()
        sid, gtin = store_gtin(b)
        till.raise_allowance(sid, gtin, whole(b, "allowance"), acct.login, h.text(b, "reason"))
        return jsonify(ok=True)

    @bp.post("/staff/v1/till/recount")
    @guarded(admin=True)
    def recount(acct):
        b = h.body()
        sid, gtin = store_gtin(b)
        till.recount(sid, gtin, whole(b, "counted"), acct.login, h.text(b, "reason"))
        return jsonify(ok=True)

    @bp.post("/staff/v1/till/extend")
    @guarded(admin=True)
    def extend(acct):
        b = h.body()
        sid, gtin = store_gtin(b)
        new = datetime.fromisoformat(h.text(b, "new_limit", 40))
        till.extend_limit(sid, gtin, new if new.tzinfo else new.replace(tzinfo=timezone.utc), acct.login, h.text(b, "reason"))
        return jsonify(ok=True)

    @bp.post("/staff/v1/till/strict")
    @guarded(admin=True)
    def strict(acct):
        b = h.body()
        sid, gtin = store_gtin(b)
        till.set_strict(sid, gtin, acct.login, h.text(b, "reason"))
        return jsonify(ok=True)

    @bp.post("/staff/v1/till/transit")
    @guarded(admin=True)
    def transit(acct):
        b = h.body()
        sid = h.text(b, "store_id", 40)
        if not UUID.match(sid):
            raise TillError("store_id is not valid")
        return jsonify(loaded=ops.load_transit(sid, h.codes(b, "codes", 50000), acct.login))

    def token_party(b):
        sid = h.text(b, "party_id", 40)
        if not UUID.match(sid):
            raise TillError("party_id is not valid")
        return sid

    @bp.post("/staff/v1/tokens/issue")
    @guarded(admin=True)
    def issue(acct):
        b = h.body()
        kind = h.text(b, "kind", 10, required=False) or "till"
        store = {"till": till_tokens, "printer": printer_tokens}.get(kind)
        if store is None:
            raise TillError("kind must be till or printer")
        sid = token_party(b)
        label = h.text(b, "label", 80)
        try:
            token = store.issue(sid, label)
        except psycopg.errors.ForeignKeyViolation:
            raise TillError("no such store or party")
        if audit is not None:
            audit.append(acct.login, "token.issued", f"{kind} {sid} {label}")
        return jsonify(token=token, note="shown once; copy it now")

    @bp.post("/staff/v1/tokens/revoke")
    @guarded(admin=True)
    def revoke(acct):
        b = h.body()
        kind = h.text(b, "kind", 10, required=False) or "till"
        store = {"till": till_tokens, "printer": printer_tokens}.get(kind)
        if store is None:
            raise TillError("kind must be till or printer")
        n = store.revoke(h.text(b, "label", 80), token_party(b))
        if audit is not None:
            audit.append(acct.login, "token.revoked", f"{kind} {b.get('party_id')} {b.get('label')}")
        return jsonify(revoked=n)

    # ------------------------------------------------------------ who owns what

    owner_dsn = (print_house or packing)._dsn if (print_house or packing) else None

    def _owner_query(sql, args):
        with psycopg.connect(owner_dsn) as conn:
            return conn.execute(sql, args).fetchone()

    def _check_owner(acct, row, what):
        """row is (owner_party_id,) or None when the thing does not exist."""
        if row is None:
            raise PrintError(f"unknown {what}")
        if acct.role is Role.ADMIN:                  # Verified staff may act for any company
            return
        if acct.party_id is None:
            raise PermissionDenied("this login is not linked to a company; ask Verified staff")
        if row[0] is None or str(row[0]) != str(acct.party_id):
            raise PermissionDenied(f"this {what} does not belong to your company")

    def own_gtin(acct, gtin):
        _check_owner(acct, _owner_query("SELECT owner_party_id FROM products WHERE gtin=%s", (gtin,)), "product")

    def own_block(acct, block_id):
        _check_owner(acct, _owner_query(
            "SELECT p.owner_party_id FROM blocks b LEFT JOIN products p ON p.gtin=b.gtin WHERE b.block_id=%s",
            (block_id,)), "block")

    def own_print_run(acct, run_id):
        _check_owner(acct, _owner_query(
            "SELECT p.owner_party_id FROM print_runs r JOIN blocks b ON b.block_id=r.block_id"
            " LEFT JOIN products p ON p.gtin=b.gtin WHERE r.run_id=%s", (run_id,)), "print run")

    def own_roll(acct, roll_id):
        _check_owner(acct, _owner_query(
            "SELECT p.owner_party_id FROM label_rolls l JOIN print_runs r ON r.run_id=l.run_id"
            " JOIN blocks b ON b.block_id=r.block_id LEFT JOIN products p ON p.gtin=b.gtin"
            " WHERE l.roll_id=%s", (roll_id,)), "roll")

    def own_carton(acct, carton_id):
        _check_owner(acct, _owner_query(
            "SELECT p.owner_party_id FROM cartons c JOIN blocks b ON b.block_id=c.block_id"
            " LEFT JOIN products p ON p.gtin=b.gtin WHERE c.carton_id=%s", (carton_id,)), "carton")

    @bp.post("/staff/v1/products/owner")
    @guarded(admin=True)
    def product_owner(acct):
        b = h.body()
        gtin, party = h.text(b, "gtin", 14), h.text(b, "party_id", 40)
        if not GTIN.match(gtin) or not UUID.match(party):
            raise TillError("gtin must be 14 digits and party_id a company id")
        try:
            with psycopg.connect(owner_dsn or till._dsn) as conn:
                n = conn.execute("UPDATE products SET owner_party_id=%s WHERE gtin=%s", (party, gtin)).rowcount
        except psycopg.errors.ForeignKeyViolation:
            raise TillError("no such company")
        if n == 0:
            raise TillError("no such product")
        if audit is not None:
            audit.append(acct.login, "product.owner_set", f"{gtin} -> {party}")
        return jsonify(ok=True)

    @bp.post("/staff/v1/accounts/maker")
    @guarded(admin=True)
    def make_maker(acct):
        b = h.body()
        party = h.text(b, "party_id", 40)
        if not UUID.match(party):
            raise TillError("party_id must be the company's id")
        accounts = sessions._accounts
        try:
            accounts.create_account(h.text(b, "login", 64), h.text(b, "pin", 80), Role.MAKER, acct.login, party_id=party)
        except psycopg.errors.ForeignKeyViolation:
            raise TillError("no such company")
        return jsonify(ok=True)

    # ------------------------------------------------------------ maker: labels and packing

    if print_house is not None:
        def printer_party(b):
            p = h.text(b, "printer", 40)
            if not UUID.match(p):
                raise TillError("printer must be the print house's party id")
            return p

        @bp.post("/maker/v1/print/order")
        @guarded("code.order")
        def order(acct):
            b = h.body()
            gtin = h.text(b, "gtin", 14)
            units = b.get("units")
            if not GTIN.match(gtin) or not isinstance(units, int) or isinstance(units, bool) or not 0 < units <= 1_000_000:
                raise TillError("gtin must be 14 digits and units a whole number")
            own_gtin(acct, gtin)
            return jsonify(_clean(print_house.order_labels(gtin, h.text(b, "batch", 40), units, printer_party(b), acct.login)))

        @bp.post("/maker/v1/print/runs/<int:run_id>/seal")
        @guarded("code.order")
        def seal(acct, run_id):
            own_print_run(acct, run_id)
            try:
                point = bytes.fromhex(h.text(h.body(), "printer_point", 200))
            except ValueError:
                raise TillError("printer_point must be hex")
            return jsonify(sealed=base64.b64encode(print_house.seal_for_printer(run_id, point)).decode())

        @bp.get("/maker/v1/print/runs/<int:run_id>")
        @guarded("code.order")
        def run_status(acct, run_id):
            own_print_run(acct, run_id)
            return jsonify(_clean(print_house.status(run_id)))

        for action in ("deliver", "return"):
            def make(action):
                @guarded("code.order")
                def roll(acct, roll_id):
                    own_roll(acct, roll_id)
                    (print_house.deliver_roll if action == "deliver" else print_house.return_roll)(roll_id, acct.login)
                    return jsonify(ok=True)
                roll.__name__ = f"roll_{action}"
                return roll
            bp.post(f"/maker/v1/print/rolls/<roll_id>/{action}")(make(action))

        @bp.post("/maker/v1/print/rolls/<roll_id>/lost")
        @guarded("code.order")
        def roll_lost(acct, roll_id):
            own_roll(acct, roll_id)
            return jsonify(voided=print_house.lost_roll(roll_id, acct.login))

        # the print house, with its own token: only runs ordered to it
        def printer_id():
            return printer_tokens.store_for(h.bearer())

        def own_run(pid, run_id):
            with psycopg.connect(print_house._dsn) as conn:
                row = conn.execute("SELECT printer FROM print_runs WHERE run_id=%s", (run_id,)).fetchone()
            if row is None or str(row[0]) != str(pid):
                raise PrintError("unknown run")

        def printer_guard(fn):
            @_errors
            def wrapper(*a, **k):
                pid = printer_id()
                if pid is None:
                    return jsonify(error="unauthorised"), 401
                return fn(pid, *a, **k)
            wrapper.__name__ = fn.__name__
            return wrapper

        @bp.get("/print/v1/runs/<int:run_id>")
        @printer_guard
        def p_status(pid, run_id):
            own_run(pid, run_id)
            return jsonify(_clean(print_house.status(run_id)))

        @bp.post("/print/v1/runs/<int:run_id>/report")
        @printer_guard
        def p_report(pid, run_id):
            own_run(pid, run_id)
            b = h.body()
            rolls = b.get("rolls")
            if not isinstance(rolls, dict) or len(rolls) > 2000:
                raise TillError("rolls must map each roll number to its codes")
            clean = {}
            for k, v in rolls.items():
                if not isinstance(k, str) or not 0 < len(k) <= 40 or not isinstance(v, list) or len(v) > 100000 \
                        or not all(isinstance(c, str) and 0 < len(c) <= 64 for c in v):
                    raise TillError("each roll needs a number and a list of codes")
                clean[k] = v
            return jsonify(_clean(print_house.report_print(run_id, clean, h.codes(b, "failed", 100000), f"printer:{pid}")))

        @bp.post("/print/v1/runs/<int:run_id>/destruction")
        @printer_guard
        def p_destroy(pid, run_id):
            own_run(pid, run_id)
            b = h.body()
            return jsonify(destroyed=print_house.record_destruction(run_id, h.codes(b, "codes", 100000),
                                                                    h.text(b, "witness", 120), f"printer:{pid}"))

    if packing is not None:
        @bp.post("/maker/v1/pack/cartons")
        @guarded("batch.release")
        def open_carton(acct):
            b = h.body()
            own_block(acct, h.text(b, "block_id", 64))
            packing.open_carton(h.text(b, "block_id", 64), h.text(b, "carton_id", 64), acct.login)
            return jsonify(ok=True)

        @bp.post("/maker/v1/pack/cartons/<carton_id>/scan")
        @guarded("batch.release")
        def pack_scan(acct, carton_id):
            own_carton(acct, carton_id)
            return jsonify(result=packing.scan_unit(carton_id, h.text(h.body(), "code", 64), acct.login))

        @bp.post("/maker/v1/pack/cartons/<carton_id>/close")
        @guarded("batch.release")
        def close(acct, carton_id):
            own_carton(acct, carton_id)
            return jsonify(_clean(packing.close_carton(carton_id, acct.login)))

        @bp.get("/maker/v1/pack/blocks/<block_id>")
        @guarded("batch.release")
        def progress(acct, block_id):
            own_block(acct, block_id)
            return jsonify(_clean(packing.progress(block_id)))

        @bp.post("/maker/v1/pack/blocks/<block_id>/report")
        @guarded("batch.release")
        def pack_report(acct, block_id):
            own_block(acct, block_id)
            b = h.body()
            ok = packing.report_from_scans(block_id, h.codes(b, "spoiled"), h.codes(b, "unused"), acct.login)
            return jsonify(balanced=bool(ok))

    return bp
