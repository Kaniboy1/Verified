"""Till check, the rest: two units, inspection, overrides, reconciliation, blocked stock,
offline packs and sync, in-transit scan-in."""
from datetime import date, datetime, timedelta, timezone

import psycopg
import pytest

from tests.conftest import GTIN
from tests.test_till_check import T0, audit, live, party, reg, store, store_b, tc  # noqa: F401
from verified.till_check import (
    COPIED, NO_CODE, NOT_FOUND, NOT_RECEIVED, SCAN_CODE, SELL, SOLD, UNDER_CHECK, OLDER_STOCK, TillError,
)
from verified.till_ops import PACK_EXPIRED, TillOps


@pytest.fixture
def ops(tc):
    return TillOps(tc)


def enrol(tc, store, allowance=3, **kw):
    tc.enrol(store, GTIN, "staff1", allowance, T0, **kw)


def test_two_units_one_code_removes_the_sale_and_opens_a_case(ops, tc, reg, store):
    codes = live(reg)
    enrol(tc, store)
    tc.scan(store, "s1", GTIN, codes[0], now=T0)
    out = ops.two_units_one_code(store, "s1", codes[0], T0)
    assert out["result"] == UNDER_CHECK
    assert tc.scan(store, "s2", GTIN, codes[0], now=T0).result == UNDER_CHECK
    assert tc.confirm_sale(store, "s1", T0)["sold"] == 0
    assert [c["kind"] for c in ops.open_cases()] == ["two_units"]


def test_inspection_false_alarm_releases_the_code(ops, tc, reg, store):
    codes = live(reg)
    enrol(tc, store)
    cid = ops.two_units_one_code(store, "s1", codes[0], T0)["case_id"]
    with pytest.raises(TillError):
        ops.resolve_case(cid, "live", "cashier", "x")
    assert ops.resolve_case(cid, "live", "staff1", "label peeled and re-applied by the maker")["action"] == "released"
    assert tc.scan(store, "s2", GTIN, codes[0], now=T0).result == SELL
    with pytest.raises(TillError):
        ops.resolve_case(cid, "live", "staff1", "again")


def test_copied_withdraws_and_three_in_a_batch_raise_an_amber_warning(ops, tc, reg, store):
    codes = live(reg, n=6)
    enrol(tc, store)
    outs = []
    for i in range(3):
        cid = ops.two_units_one_code(store, f"s{i}", codes[i], T0)["case_id"]
        outs.append(ops.resolve_case(cid, "copied", "staff1", "fake found"))
    assert [o["action"] for o in outs] == ["withdraw_and_swap"] * 3
    assert [o["batch_warning"] for o in outs] == [False, False, True]
    assert tc.scan(store, "x", GTIN, codes[0], now=T0).result == COPIED
    assert reg.check_by_code(codes[4]).advisory == "amber"


def test_restricted_resolution_needs_a_store(ops, tc, reg, store, store_b):
    codes = live(reg)
    enrol(tc, store)
    cid = ops.two_units_one_code(store, "s1", codes[0], T0)["case_id"]
    with pytest.raises(TillError):
        ops.resolve_case(cid, "restricted", "staff1", "r")
    ops.resolve_case(cid, "restricted", "staff1", "stock moved", restricted_store=store_b)
    assert tc.scan(store, "s2", GTIN, codes[0], now=T0).result == "RESTRICTED_ELSEWHERE"


def test_blocked_stock_traces_the_supplier_and_informs_the_manufacturer(ops, tc, reg, store, pg_clean):
    codes = live(reg)
    supplier = party(pg_clean, "Supplier")
    with psycopg.connect(pg_clean) as c:
        c.execute("UPDATE codes SET custody='distributor', holder_id=%s WHERE gtin=%s", (supplier, GTIN))
    out = ops.report_blocked(store, codes[0], "cashier1", "COPIED", T0)
    assert out["custody"] == "distributor" and out["holder"] == supplier
    with pytest.raises(TillError):
        ops.inform_manufacturer(out["id"], "cashier1")
    ops.inform_manufacturer(out["id"], "staff1", T0)
    with psycopg.connect(pg_clean) as c:
        assert c.execute("SELECT manufacturer_informed_at FROM till_blocked").fetchone()[0] == T0


def test_overrides_need_a_manager_and_reason_and_are_reviewed(ops, tc, store):
    with pytest.raises(TillError):
        ops.record_override(store, "s1", GTIN, " ", "x")
    with pytest.raises(TillError):
        ops.record_override(store, "s1", GTIN, "Ada", "")
    oid = ops.record_override(store, "s1", GTIN, "Ada", "both till and phone offline", kind="no_signal", now=T0)
    assert [o["id"] for o in ops.unreviewed_overrides()] == [oid]
    with pytest.raises(TillError):
        ops.review_override(oid, "Ada")
    ops.review_override(oid, "staff1", T0)
    assert ops.unreviewed_overrides() == []


def test_reconciliation_matches_and_flags_a_gap(ops, tc, reg, store):
    codes = live(reg, n=6)
    enrol(tc, store, allowance=2)
    for i in range(3):
        tc.scan(store, f"s{i}", GTIN, codes[i], now=T0)
        tc.confirm_sale(store, f"s{i}", T0)
    tc.scan(store, "o1", GTIN, None, no_code=True, now=T0)
    tc.confirm_sale(store, "o1", T0)
    ops.record_override(store, "m1", GTIN, "Ada", "scanner broke", now=T0)
    day = T0.date()
    ops.load_sales_file(store, day, [(GTIN, 5)], "staff1")
    ok = ops.reconcile(store, GTIN, day, day)
    assert (ok["retired_codes"], ok["older_stock"], ok["overrides"], ok["gap"], ok["flagged"]) == (3, 1, 1, 0, False)
    ops.load_sales_file(store, day, [(GTIN, 9)], "staff1")
    bad = ops.reconcile(store, GTIN, day, day)
    assert bad["gap"] == 4 and bad["flagged"]
    assert [c["kind"] for c in ops.open_cases("reconciliation")] == ["reconciliation"]
    net = ops.reconcile(store, GTIN, day, day, returns=1)   # a return lowers what must be accounted for
    assert net["gap"] == 5


def test_reconciliation_counts_copies_caught_apart_from_uncoded(ops, tc, reg, store):
    codes = live(reg)
    enrol(tc, store, allowance=0)
    tc.set_hold(codes[0], "copied", "staff1", "r")
    tc.scan(store, "s1", GTIN, codes[0], now=T0)
    tc.scan(store, "s1", GTIN, None, no_code=True, now=T0)
    ops.load_sales_file(store, T0.date(), [(GTIN, 0)], "staff1")
    r = ops.reconcile(store, GTIN, T0.date(), T0.date())
    assert r["coded_copies_caught"] == 1 and r["uncoded_refused"] == 1


def test_scan_in_only_for_codes_on_the_in_transit_list(ops, tc, reg, store, store_b):
    codes = live(reg, n=4)
    enrol(tc, store, require_receipt=True)
    ops.load_transit(store, codes[:2], "staff1", T0)
    assert tc.scan(store, "s1", GTIN, codes[0], now=T0).result == NOT_RECEIVED     # not scanned in yet
    assert ops.scan_in(store, codes[0], "clerk", T0).result == "RECEIVED"
    assert ops.scan_in(store, codes[3], "clerk", T0).result == NOT_RECEIVED          # never dispatched here
    assert ops.scan_in(store_b, codes[1], "clerk", T0).result == NOT_RECEIVED        # another store's delivery
    assert tc.scan(store, "s1", GTIN, codes[0], now=T0).result == SELL
    with psycopg.connect(tc._dsn) as c:
        n = c.execute("SELECT count(*) FROM till_events WHERE result='NOT_RECEIVED'").fetchone()[0]
    assert n == 3   # one refused sale scan, two refused scan-ins


def test_receipts_not_required_leaves_pilot_stores_unaffected(tc, reg, store):
    codes = live(reg)
    enrol(tc, store)
    assert tc.scan(store, "s1", GTIN, codes[0], now=T0).result == SELL


def test_offline_pack_checks_expires_and_cannot_reserve(ops, tc, reg, store):
    codes = live(reg, n=4)
    enrol(tc, store)
    pack = ops.issue_pack(store, T0)
    assert pack["expires_at"] == T0 + timedelta(hours=12)
    sold_here = set()
    r = ops.offline_scan(pack, GTIN, codes[0], sold_here, T0 + timedelta(hours=1))
    assert r.result == SELL and r.detail == {"offline": True}
    sold_here.add(r.serial)
    assert ops.offline_scan(pack, GTIN, codes[0], sold_here, T0 + timedelta(hours=2)).result == SOLD
    assert ops.offline_scan(pack, GTIN, "junk", set(), T0).result == NOT_FOUND
    assert ops.offline_scan(pack, GTIN, None, set(), T0).result == SCAN_CODE
    assert ops.offline_scan(pack, GTIN, codes[1], set(), T0 + timedelta(hours=12)).result == PACK_EXPIRED
    assert ops.offline_scan(pack, "99999999999999", None, set(), T0 + timedelta(hours=13)).detail == {"enrolled": False}


def test_sync_sells_clean_units_and_catches_a_double_sale_across_offline_tills(ops, tc, reg, store, store_b):
    codes = live(reg, n=4)
    enrol(tc, store)
    enrol(tc, store_b)
    pa, pb = ops.issue_pack(store, T0), ops.issue_pack(store_b, T0)
    at = T0 + timedelta(hours=2)
    a = ops.sync_offline_sales(store, pa["pack_id"], [("a1", codes[0], at), ("a2", codes[1], at)])
    assert a == {"sold": 2, "conflicts": []}
    b = ops.sync_offline_sales(store_b, pb["pack_id"], [("b1", codes[1], at), ("b2", codes[2], at)])
    assert b["sold"] == 1 and len(b["conflicts"]) == 1
    assert tc.scan(store, "n1", GTIN, codes[1], now=at).result == UNDER_CHECK     # the contested unit is held
    cases = ops.open_cases("sync_conflict")
    assert len(cases) == 1 and cases[0]["sale_id"] == "b1"
    ops.resolve_case(cases[0]["id"], "copied", "staff1", "one of the two is not genuine")


def test_sync_conflicts_with_an_online_reservation_and_rejects_a_foreign_pack(ops, tc, reg, store, store_b):
    codes = live(reg, n=3)
    enrol(tc, store)
    enrol(tc, store_b)
    pa = ops.issue_pack(store, T0)
    tc.scan(store_b, "online1", GTIN, codes[0], now=T0 + timedelta(hours=1))      # reserved online elsewhere
    out = ops.sync_offline_sales(store, pa["pack_id"], [("a1", codes[0], T0 + timedelta(hours=1, minutes=5))])
    assert out["sold"] == 0 and len(out["conflicts"]) == 1
    with pytest.raises(TillError):
        ops.sync_offline_sales(store_b, pa["pack_id"], [])


def test_the_pack_holds_only_received_codes_when_receipts_are_required(ops, tc, reg, store):
    codes = live(reg, n=4)
    enrol(tc, store, require_receipt=True)
    ops.load_transit(store, codes[:3], "staff1", T0)
    ops.scan_in(store, codes[0], "clerk", T0)
    assert len(ops.issue_pack(store, T0)["serials"]) == 1
