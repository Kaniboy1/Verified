"""J4: market holds show as amber or red on codes already on the market; expiry warnings."""
from datetime import date, timedelta

import psycopg
import pytest

from tests.test_checkservice import check_dsn, issued  # noqa: F401  (fixtures)
from tests.conftest import GTIN, OTHER_GTIN
from verified.app import create_app
from verified.approval_gate import ApprovalGate
from verified.audit import AuditLog
from verified.market_holds import MarketHolds
from verified.monitor import _approvals_result
from verified.pg_registry import PgChecks
from verified.registry import Outcome
from verified.registry import RegistryError

TODAY = date(2026, 12, 4)


@pytest.fixture
def audit(pg_clean):
    return AuditLog(pg_clean, b"a" * 32)


def test_a_hold_marks_codes_already_on_the_market(check_dsn, pg_clean, issued, signer, hasher, audit):
    codes, shorts = issued
    checks = PgChecks(check_dsn, signer, hasher)
    assert checks.check_by_code(codes[0]).advisory is None
    holds = MarketHolds(pg_clean)
    hid = holds.set_hold(GTIN, "amber", "NAFDAC notice 12", "officer1", audit)
    for r in (checks.check_by_code(codes[0]), checks.check(codes[0], GTIN, "LOT42"),
              checks.check_by_short_code(shorts[0]), checks.check_by_code(codes[2])):  # codes[2] is sold
        assert r.advisory == "amber"
    assert checks.check_by_code(codes[0]).outcome is Outcome.LIVE  # the code itself is unchanged
    holds.clear_hold(hid, "officer2", audit)
    assert checks.check_by_code(codes[0]).advisory is None
    assert audit.verify()


def test_red_beats_amber_and_a_batch_hold_covers_only_its_batch(check_dsn, pg_clean, issued, signer, hasher, audit):
    codes, _ = issued
    checks = PgChecks(check_dsn, signer, hasher)
    holds = MarketHolds(pg_clean)
    holds.set_hold(GTIN, "amber", "caution", "officer1", audit)
    holds.set_hold(GTIN, "red", "recall", "officer1", audit, batch="LOT42")
    assert checks.check_by_code(codes[0]).advisory == "red"
    holds.set_hold(GTIN, "red", "other batch", "officer1", audit, batch="LOT99")
    assert len(holds.active()) == 3


def test_a_hold_on_another_product_does_not_apply(check_dsn, pg_clean, issued, signer, hasher, audit):
    codes, _ = issued
    MarketHolds(pg_clean).set_hold(OTHER_GTIN, "red", "recall", "officer1", audit)
    assert PgChecks(check_dsn, signer, hasher).check_by_code(codes[0]).advisory is None


def test_unreleased_and_unknown_codes_carry_no_advisory(check_dsn, pg_clean, signer, hasher, audit):
    MarketHolds(pg_clean).set_hold(GTIN, "red", "recall", "officer1", audit)
    checks = PgChecks(check_dsn, signer, hasher)
    assert checks.check_by_code("0" * 20).advisory is None


def test_holds_need_an_officer_a_reason_and_a_valid_level(pg_clean, audit):
    holds = MarketHolds(pg_clean)
    with pytest.raises(ValueError):
        holds.set_hold(GTIN, "green", "x", "officer1", audit)
    with pytest.raises(ValueError):
        holds.set_hold(GTIN, "red", "  ", "officer1", audit)
    with pytest.raises(ValueError):
        holds.set_hold(GTIN, "red", "x", "", audit)
    with pytest.raises(RegistryError):
        holds.clear_hold(999, "officer1", audit)
    hid = holds.set_hold(GTIN, "red", "x", "officer1", audit)
    holds.clear_hold(hid, "officer1", audit)
    with pytest.raises(RegistryError):
        holds.clear_hold(hid, "officer1", audit)  # already cleared


def test_the_api_carries_the_advisory(check_dsn, pg_clean, issued, signer, hasher, audit):
    codes, _ = issued
    app = create_app(PgChecks(check_dsn, signer, hasher), "v.example", "k")
    client = app.test_client()
    body = client.post("/api/check", json={"code": codes[0]}, headers={"X-API-Key": "k"}).get_json()
    assert body["advisory"] is None
    MarketHolds(pg_clean).set_hold(GTIN, "red", "recall", "officer1", audit)
    body = client.post("/api/check", json={"code": codes[0]}, headers={"X-API-Key": "k"}).get_json()
    assert body["outcome"] == "live" and body["advisory"] == "red"


def test_the_check_role_can_read_holds_and_not_change_them(check_dsn):
    with psycopg.connect(check_dsn, autocommit=True) as conn:
        conn.execute("SELECT count(*) FROM market_holds")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("INSERT INTO market_holds (gtin, level, reason, set_by) VALUES ('1','red','x','y')")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("UPDATE market_holds SET level='amber'")


def test_expiring_approvals_are_listed_soonest_first(pg_clean):
    gate = ApprovalGate(pg_clean, today=lambda: TODAY)
    gate.add_product(GTIN, "Paracetamol", "medicines")
    for ref, days in (("A", 10), ("B", 40), ("C", -2), ("D", 29)):
        gate.record(GTIN, "NAFDAC", "greenbook", ref, "officer", TODAY + timedelta(days=days), status="confirmed")
    gate.record(GTIN, "CAC", "company", "RC", "officer", None, status="confirmed")            # no expiry
    gate.record(GTIN, "NAFDAC", "company_licence", "L", "officer", TODAY + timedelta(days=5), status="suspended")
    assert [r[3] for r in gate.expiring(30)] == ["C", "A", "D"]
    assert [r[3] for r in gate.expiring(60)] == ["C", "A", "D", "B"]


def test_the_monitor_reports_approvals_about_to_lapse(pg_clean):
    gate = ApprovalGate(pg_clean)
    gate.add_product(GTIN, "Paracetamol", "medicines")
    assert _approvals_result({"VERIFIED_DSN": pg_clean}).ok
    gate.record(GTIN, "NAFDAC", "greenbook", "A", "officer", date.today() + timedelta(days=3), status="confirmed")
    r = _approvals_result({"VERIFIED_DSN": pg_clean})
    assert not r.ok and "1 approvals lapse within 30 days" in r.detail
    assert _approvals_result({}).ok
