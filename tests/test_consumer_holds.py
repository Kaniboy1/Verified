"""What a consumer sees when a code is held for inspection (VER-319)."""
import pytest

from tests.conftest import GTIN
from tests.test_till_check import live, reg, tc, audit, store, store_b  # noqa: F401
from verified.pg_registry import PgChecks
from verified.registry import Outcome


def checks(pg_clean, signer, hasher):
    return PgChecks(pg_clean, signer, hasher)


def test_each_hold_shows_the_right_consumer_result(tc, reg, store, store_b, pg_clean, signer, hasher):
    codes = live(reg, n=5)
    tc.set_hold(codes[1], "under_check", "staff1", "double scan")
    tc.set_hold(codes[2], "copied", "staff1", "inspected")
    tc.set_hold(codes[3], "restricted", "staff1", "stock moved", restricted_store=store_b)
    c = checks(pg_clean, signer, hasher)
    assert c.check_by_code(codes[0]).outcome is Outcome.LIVE
    assert c.check_by_code(codes[1]).outcome is Outcome.UNDER_CHECK
    assert c.check_by_code(codes[2]).outcome is Outcome.COPIED
    assert c.check_by_code(codes[3]).outcome is Outcome.UNDER_CHECK
    # the Digital Link check goes the same way
    assert c.check(codes[2], GTIN, "LOT1").outcome is Outcome.COPIED


def test_a_sold_code_that_is_held_shows_the_hold_and_clearing_restores_it(tc, reg, store, pg_clean, signer, hasher):
    codes = live(reg)
    tc.enrol(store, GTIN, "staff1", 1)
    from tests.test_till_check import T0
    tc.scan(store, "s1", GTIN, codes[0], now=T0)
    tc.confirm_sale(store, "s1", T0)
    c = checks(pg_clean, signer, hasher)
    assert c.check_by_code(codes[0]).outcome is Outcome.SOLD
    tc.set_hold(codes[0], "under_check", "staff1", "two units")
    assert c.check_by_code(codes[0]).outcome is Outcome.UNDER_CHECK
    tc.clear_hold(codes[0], "staff1", "false alarm")
    assert c.check_by_code(codes[0]).outcome is Outcome.SOLD


def test_a_hold_does_not_hide_a_regulator_advisory(tc, reg, pg_clean, signer, hasher):
    import psycopg
    codes = live(reg)
    tc.set_hold(codes[0], "copied", "staff1", "r")
    with psycopg.connect(pg_clean) as cx:
        cx.execute("INSERT INTO market_holds (gtin, batch_id, level, reason, set_by) VALUES (%s,NULL,'amber','w','reg')", (GTIN,))
    r = checks(pg_clean, signer, hasher).check_by_code(codes[0])
    assert r.outcome is Outcome.COPIED and r.advisory == "amber"


def test_the_web_response_carries_the_new_outcomes(tc, reg, pg_clean, signer, hasher):
    from verified.app import create_app
    codes = live(reg)
    tc.set_hold(codes[0], "copied", "staff1", "r")
    app = create_app(checks(pg_clean, signer, hasher), "verified.example.ng", api_key="secret")
    body = app.test_client().get(f"/v/{codes[0]}").get_json()
    assert body["outcome"] == "copied"
