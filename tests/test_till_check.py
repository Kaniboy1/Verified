"""Till check core: results, reservations, modes, older-stock allowance."""
from datetime import datetime, timedelta, timezone

import psycopg
import pytest

from tests.conftest import GTIN, OTHER_GTIN
from verified.audit import AuditLog
from verified.db import PgCounter
from verified.pg_registry import PgRegistry
from verified.registry import SerialIssuer
from verified.till_check import (
    COPIED, IN_OTHER_SALE, NO_CODE, NOT_FOUND, NOT_RELEASED, OLDER_STOCK, RECALLED, REPEAT_IN_SALE,
    RESTRICTED_ELSEWHERE, SCAN_CODE, SELL, SOLD, UNDER_CHECK, TillCheck, TillError,
)

T0 = datetime(2026, 12, 20, 9, 0, tzinfo=timezone.utc)


@pytest.fixture
def reg(pg_clean, signer, permuter, hasher):
    return PgRegistry(pg_clean, SerialIssuer(permuter, PgCounter(pg_clean)), signer, key_id="0", hasher=hasher)


@pytest.fixture
def audit(pg_clean):
    with psycopg.connect(pg_clean, autocommit=True) as c:
        c.execute("ALTER TABLE audit_log DISABLE TRIGGER USER")
        c.execute("DELETE FROM audit_log")
        c.execute("ALTER SEQUENCE audit_log_id_seq RESTART WITH 1")
        c.execute("ALTER TABLE audit_log ENABLE TRIGGER USER")
    return AuditLog(pg_clean, b"a" * 32)


@pytest.fixture
def tc(pg_clean, reg, audit):
    return TillCheck(pg_clean, reg, staff={"staff1"}, audit=audit)


def party(dsn, name="Shop"):
    with psycopg.connect(dsn) as c:
        return str(c.execute("INSERT INTO parties (name, roles) VALUES (%s,'{retailer}') RETURNING id", (name,)).fetchone()[0])


@pytest.fixture
def store(pg_clean):
    return party(pg_clean, "Store A")


@pytest.fixture
def store_b(pg_clean):
    return party(pg_clean, "Store B")


def live(reg, n=5, gtin=GTIN, batch="LOT1"):
    reg.register_batch(gtin, batch)
    b = reg.issue_block(gtin, batch, n)
    codes = reg.block_codes(b.block_id)
    reg.report_applied(b.block_id, codes, [], [])
    reg.release_batch(gtin, batch)
    return codes


def enrol(tc, store, allowance=3, gtin=GTIN, mode="TRANSITION"):
    tc.enrol(store, gtin, "staff1", allowance, T0, mode=mode)


def test_unenrolled_product_is_not_checked(tc, store):
    r = tc.scan(store, "s1", GTIN, None, now=T0)
    assert r.result == SELL and r.detail == {"enrolled": False}


def test_enrolled_product_without_a_code_prompts_for_one(tc, store):
    enrol(tc, store)
    assert tc.scan(store, "s1", GTIN, None, now=T0).result == SCAN_CODE


def test_a_live_code_sells_and_confirming_the_sale_makes_it_sold(tc, reg, store):
    codes = live(reg)
    enrol(tc, store)
    r = tc.scan(store, "s1", GTIN, codes[0], now=T0)
    assert r.result == SELL and r.can_sell
    assert reg.check_by_code(codes[0]).outcome.value == "live"   # reserved, not yet sold
    assert tc.confirm_sale(store, "s1", T0 + timedelta(minutes=2)) == {"sold": 1, "older_stock": 0, "not_sold": []}
    assert tc.scan(store, "s2", GTIN, codes[0], now=T0 + timedelta(minutes=5)).result == SOLD


def test_same_code_twice_in_one_sale_is_repeat_in_sale(tc, reg, store):
    codes = live(reg)
    enrol(tc, store)
    assert tc.scan(store, "s1", GTIN, codes[0], now=T0).result == SELL
    assert tc.scan(store, "s1", GTIN, codes[0], now=T0).result == REPEAT_IN_SALE


def test_a_code_in_another_sale_or_till_is_in_other_sale(tc, reg, store, store_b):
    codes = live(reg)
    enrol(tc, store)
    enrol(tc, store_b)
    assert tc.scan(store, "s1", GTIN, codes[0], now=T0).result == SELL
    assert tc.scan(store, "s2", GTIN, codes[0], now=T0).result == IN_OTHER_SALE
    assert tc.scan(store_b, "s1", GTIN, codes[0], now=T0).result == IN_OTHER_SALE


def test_a_reservation_runs_out_after_30_minutes(tc, reg, store):
    codes = live(reg)
    enrol(tc, store)
    tc.scan(store, "s1", GTIN, codes[0], now=T0)
    assert tc.scan(store, "s2", GTIN, codes[0], now=T0 + timedelta(minutes=29)).result == IN_OTHER_SALE
    assert tc.scan(store, "s2", GTIN, codes[0], now=T0 + timedelta(minutes=31)).result == SELL
    out = tc.confirm_sale(store, "s1", T0 + timedelta(minutes=32))   # the first sale tries to finish late
    assert out["sold"] == 0
    assert tc.confirm_sale(store, "s2", T0 + timedelta(minutes=33))["sold"] == 1


def test_a_late_confirm_of_an_expired_line_is_not_sold(tc, reg, store):
    codes = live(reg)
    enrol(tc, store)
    tc.scan(store, "s1", GTIN, codes[0], now=T0)
    out = tc.confirm_sale(store, "s1", T0 + timedelta(minutes=40))
    assert out["sold"] == 0 and len(out["not_sold"]) == 1
    assert tc.scan(store, "s9", GTIN, codes[0], now=T0 + timedelta(minutes=41)).result == SELL


def test_cancelling_gives_the_code_back(tc, reg, store):
    codes = live(reg)
    enrol(tc, store)
    tc.scan(store, "s1", GTIN, codes[0], now=T0)
    tc.scan(store, "s1", GTIN, codes[1], now=T0)
    assert tc.cancel_line(store, "s1", codes[0]) is True
    assert tc.scan(store, "s2", GTIN, codes[0], now=T0).result == SELL
    assert tc.cancel_sale(store, "s1")["released"] == 1
    assert tc.scan(store, "s3", GTIN, codes[1], now=T0).result == SELL


def test_unknown_unreleased_wrong_product_and_junk_codes(tc, reg, store):
    codes = live(reg)
    reg.register_batch(GTIN, "LOT2")
    b = reg.issue_block(GTIN, "LOT2", 2)
    draft = reg.block_codes(b.block_id)
    enrol(tc, store)
    enrol(tc, store, gtin=OTHER_GTIN)
    assert tc.scan(store, "s1", GTIN, draft[0], now=T0).result == NOT_RELEASED
    assert tc.scan(store, "s1", GTIN, "garbage", now=T0).result == NOT_FOUND
    assert tc.scan(store, "s1", OTHER_GTIN, codes[0], now=T0).result == NOT_FOUND   # real code, wrong product


def test_a_recalled_product_is_refused(tc, reg, store):
    codes = live(reg)
    enrol(tc, store)
    with psycopg.connect(reg._dsn) as c:
        c.execute("INSERT INTO market_holds (gtin, batch_id, level, reason, set_by) VALUES (%s,NULL,'red','recall','reg')", (GTIN,))
    assert tc.scan(store, "s1", GTIN, codes[0], now=T0).result == RECALLED


def test_holds_under_check_copied_restricted(tc, reg, store, store_b):
    codes = live(reg)
    enrol(tc, store)
    enrol(tc, store_b)
    tc.set_hold(codes[0], "under_check", "staff1", "double scan")
    tc.set_hold(codes[1], "copied", "staff1", "inspected")
    tc.set_hold(codes[2], "restricted", "staff1", "stock moved", restricted_store=store_b)
    assert tc.scan(store, "s1", GTIN, codes[0], now=T0).result == UNDER_CHECK
    assert tc.scan(store, "s1", GTIN, codes[1], now=T0).result == COPIED
    assert tc.scan(store, "s1", GTIN, codes[2], now=T0).result == RESTRICTED_ELSEWHERE
    assert tc.scan(store_b, "s1", GTIN, codes[2], now=T0).result == SELL
    tc.clear_hold(codes[0], "staff1", "false alarm")
    assert tc.scan(store, "s2", GTIN, codes[0], now=T0).result == SELL


def test_a_hold_drops_an_existing_reservation_and_needs_staff(tc, reg, store):
    codes = live(reg)
    enrol(tc, store)
    tc.scan(store, "s1", GTIN, codes[0], now=T0)
    with pytest.raises(TillError):
        tc.set_hold(codes[0], "copied", "cashier", "x")
    tc.set_hold(codes[0], "copied", "staff1", "inspected")
    assert tc.confirm_sale(store, "s1", T0)["sold"] == 0


def test_transition_sells_older_stock_against_the_allowance(tc, store):
    enrol(tc, store, allowance=2)
    a = tc.scan(store, "s1", GTIN, None, no_code=True, now=T0)
    assert a.result == OLDER_STOCK and a.detail["allowance_left"] == 1
    assert tc.scan(store, "s1", GTIN, None, no_code=True, now=T0).result == OLDER_STOCK
    assert tc.scan(store, "s1", GTIN, None, no_code=True, now=T0).result == NO_CODE   # allowance used up
    assert tc.enrolled_list(store, T0)[0]["mode"] == "STRICT"


def test_strict_mode_refuses_uncoded_units(tc, store):
    enrol(tc, store, allowance=5, mode="STRICT")
    assert tc.scan(store, "s1", GTIN, None, no_code=True, now=T0).result == NO_CODE


def test_day_14_ends_the_allowance_unless_extended(tc, store):
    enrol(tc, store, allowance=5)
    day13 = T0 + timedelta(days=13)
    day14 = T0 + timedelta(days=14)
    assert tc.scan(store, "s1", GTIN, None, no_code=True, now=day13).result == OLDER_STOCK
    assert tc.scan(store, "s2", GTIN, None, no_code=True, now=day14).result == NO_CODE
    assert tc.enrolled_list(store, day14)[0]["mode"] == "STRICT"
    tc.extend_limit(store, GTIN, T0 + timedelta(days=21), "staff1", "supplier take-back not ready")
    assert tc.scan(store, "s3", GTIN, None, no_code=True, now=day14).result == OLDER_STOCK


def test_cancelled_sale_returns_older_stock_to_the_allowance_confirmed_does_not(tc, store):
    enrol(tc, store, allowance=2)
    tc.scan(store, "s1", GTIN, None, no_code=True, now=T0)
    tc.cancel_sale(store, "s1")
    assert tc.enrolled_list(store, T0)[0]["allowance"] == 2
    tc.scan(store, "s2", GTIN, None, no_code=True, now=T0)
    assert tc.confirm_sale(store, "s2", T0)["older_stock"] == 1
    assert tc.enrolled_list(store, T0)[0]["allowance"] == 1


def test_only_staff_with_a_reason_change_allowance_or_dates(tc, store):
    enrol(tc, store, allowance=3)
    with pytest.raises(TillError):
        tc.raise_allowance(store, GTIN, 10, "cashier", "more")
    with pytest.raises(TillError):
        tc.raise_allowance(store, GTIN, 10, "staff1", " ")
    with pytest.raises(TillError):
        tc.extend_limit(store, GTIN, T0 + timedelta(days=30), "manager", "x")
    with pytest.raises(TillError):
        tc.enrol(store, OTHER_GTIN, "cashier", 3, T0)
    tc.raise_allowance(store, GTIN, 10, "staff1", "second delivery of older stock found")
    assert tc.enrolled_list(store, T0)[0]["allowance"] == 10


def test_recount_only_lowers_and_the_new_date_must_be_later(tc, store):
    enrol(tc, store, allowance=5)
    tc.recount(store, GTIN, 2, "staff1")
    assert tc.enrolled_list(store, T0)[0]["allowance"] == 2
    with pytest.raises(TillError):
        tc.recount(store, GTIN, 4, "staff1")
    with pytest.raises(TillError):
        tc.extend_limit(store, GTIN, T0 + timedelta(days=3), "staff1", "earlier")


def test_each_store_has_its_own_list_and_allowance(tc, store, store_b):
    enrol(tc, store, allowance=1)
    assert tc.enrolled_list(store_b, T0) == []
    assert tc.scan(store_b, "s1", GTIN, None, now=T0).detail == {"enrolled": False}


def test_changes_are_audit_logged(tc, reg, store, audit):
    codes = live(reg)
    enrol(tc, store)
    tc.raise_allowance(store, GTIN, 9, "staff1", "r")
    tc.set_hold(codes[0], "copied", "staff1", "r")
    tc.scan(store, "s1", GTIN, codes[1], now=T0)
    tc.confirm_sale(store, "s1", T0)
    with psycopg.connect(tc._dsn) as c:
        acts = {r[0] for r in c.execute("SELECT action FROM audit_log")}
    assert {"till.enrolled", "till.allowance_raised", "till.hold", "till.sale_confirmed"} <= acts
    assert audit.verify().ok


def test_two_tills_racing_for_one_code_only_one_wins(tc, reg, store, store_b):
    import threading
    codes = live(reg)
    enrol(tc, store)
    enrol(tc, store_b)
    out = []
    def go(st):
        out.append(tc.scan(st, "s1", GTIN, codes[0], now=T0).result)
    th = [threading.Thread(target=go, args=(s,)) for s in (store, store_b)]
    [t.start() for t in th]
    [t.join() for t in th]
    assert sorted(out) == [IN_OTHER_SALE, SELL]


def test_a_sold_code_restricted_to_this_store_still_reads_sold(tc, reg, store):
    codes = live(reg)
    enrol(tc, store)
    tc.scan(store, "s1", GTIN, codes[0], now=T0)
    tc.confirm_sale(store, "s1", T0)
    tc.set_hold(codes[0], "restricted", "staff1", "r", restricted_store=store)
    assert tc.scan(store, "s2", GTIN, codes[0], now=T0).result == SOLD
