"""Feeds: offline pack expiry at sync, delivery-note files, retailer sales files."""
from datetime import date, datetime, timedelta, timezone

import psycopg
import pytest
from flask import Flask

from tests.conftest import GTIN
from tests.test_till_check import audit, live, reg, store, store_b  # noqa: F401
from verified.access import Role
from verified.accounts import AccountService
from verified.sessions import Sessions
from verified.till_check import TillCheck, TillError
from verified.till_feeds import feeds_blueprint, parse_codes, parse_sales, sync_offline
from verified.till_ops import TillOps

T0 = datetime(2026, 12, 20, 9, 0, tzinfo=timezone.utc)
CHEAP = {"n": 2**4, "r": 8, "p": 1}


@pytest.fixture
def tc(pg_clean, reg, audit):
    return TillCheck(pg_clean, reg, staff={"staff1"}, audit=audit)


@pytest.fixture
def ops(tc):
    return TillOps(tc)


def hdr(t):
    return {"Authorization": f"Bearer {t}"}


# ---------------------------------------------------------------- parsing

def test_parse_codes_ignores_a_heading_repeats_and_reports_junk(reg):
    codes = live(reg, n=3)
    good, bad = parse_codes("code\n" + codes[0] + "\n" + codes[1] + ", " + codes[0].lower() + "\nnonsense 123")
    assert good == [codes[0], codes[1]] and [b["value"] for b in bad] == ["nonsense", "123"]


def test_parse_sales_rules():
    rows, bad = parse_sales("gtin,units\n00000000000001,5\n00000000000002,0\n00000000000001,9\n123,4\n00000000000003,x\n\n")
    assert rows == [("00000000000001", 5), ("00000000000002", 0)]
    assert [b["line"] for b in bad] == [4, 5, 6] or [b["reason"] for b in bad][0] == "product listed twice"
    assert len(bad) == 3
    with pytest.raises(TillError):
        parse_sales("x" * 3_100_000)


# ---------------------------------------------------------------- pack expiry at sync

def test_a_sale_after_the_pack_expires_is_held_not_sold(ops, tc, reg, store):
    codes = live(reg, n=4)
    tc.enrol(store, GTIN, "staff1", 3, T0)
    pack = ops.issue_pack(store, T0)
    ok_at, late_at = T0 + timedelta(hours=2), T0 + timedelta(hours=13)
    out = sync_offline(ops, store, pack["pack_id"], [("a1", codes[0], ok_at), ("a2", codes[1], late_at)])
    assert out["sold"] == 1 and out["conflicts"] == [] and len(out["expired"]) == 1
    assert tc.scan(store, "n1", GTIN, codes[1], now=late_at).result == "UNDER_CHECK"
    case = ops.open_cases("sync_conflict")[0]
    assert case["detail"]["reason"] == "pack_expired" and case["sale_id"] == "a2"


def test_a_sale_dated_before_the_pack_was_issued_is_held_too(ops, tc, reg, store):
    codes = live(reg, n=2)
    tc.enrol(store, GTIN, "staff1", 3, T0)
    pack = ops.issue_pack(store, T0)
    out = sync_offline(ops, store, pack["pack_id"], [("a1", codes[0], T0 - timedelta(hours=1))])
    assert out["sold"] == 0 and len(out["expired"]) == 1


def test_sync_with_the_wrong_pack_is_refused(ops, tc, store, store_b):
    tc.enrol(store, GTIN, "staff1", 3, T0)
    pack = ops.issue_pack(store, T0)
    with pytest.raises(TillError):
        sync_offline(ops, store_b, pack["pack_id"], [])


# ---------------------------------------------------------------- staff routes

@pytest.fixture
def client(pg_clean, tc, ops, audit):
    accounts = AccountService(pg_clean, b"p" * 32, audit=audit, cost=CHEAP)
    sessions = Sessions(pg_clean, accounts)
    app = Flask(__name__)
    app.register_blueprint(feeds_blueprint(tc, ops, sessions, audit))
    c = app.test_client()
    accounts.create_account("ada.staff", "4826", Role.ADMIN, actor="test")
    accounts.create_account("mo.maker", "4826", Role.MAKER, actor="test")
    c.staff = sessions.login("ada.staff", "4826")[0]
    c.maker = sessions.login("mo.maker", "4826")[0]
    return c


def test_feed_routes_need_staff(client, store):
    body = {"store_id": store, "content": "x"}
    assert client.post("/staff/v1/till/transit-file", json=body).status_code == 401
    assert client.post("/staff/v1/till/transit-file", json=body, headers=hdr(client.maker)).status_code == 403
    assert client.post("/staff/v1/till/sales-file", json=body, headers=hdr(client.maker)).status_code == 403


def test_delivery_note_file_loads_known_codes_and_reports_the_rest(client, reg, store, pg_clean):
    codes = live(reg, n=3)
    unknown = "ABCDEFGHJKMNPQRSTVWX"
    text = "\n".join(["code", codes[0], codes[1], "junk", unknown])
    dry = client.post("/staff/v1/till/transit-file", json={"store_id": store, "content": text, "dry_run": True}, headers=hdr(client.staff))
    assert dry.status_code == 200 and dry.get_json()["would_load"] == 2 and dry.get_json()["loaded"] == 0
    with psycopg.connect(pg_clean) as c:
        assert c.execute("select count(*) from till_transit").fetchone()[0] == 0
    r = client.post("/staff/v1/till/transit-file", json={"store_id": store, "content": text}, headers=hdr(client.staff)).get_json()
    assert r["loaded"] == 2 and r["refused_count"] == 2
    assert {x["reason"] for x in r["refused"]} == {"not a Verified code", "not a code Verified has issued"}
    with psycopg.connect(pg_clean) as c:
        assert c.execute("select count(*) from till_transit").fetchone()[0] == 2
    assert client.post("/staff/v1/till/transit-file", json={"store_id": "nope", "content": text}, headers=hdr(client.staff)).status_code == 400
    assert client.post("/staff/v1/till/transit-file", json={"store_id": store, "content": "  "}, headers=hdr(client.staff)).status_code == 400


def test_sales_file_loads_and_flags_a_gap(client, tc, reg, store):
    codes = live(reg, n=3)
    tc.enrol(store, GTIN, "staff1", 3)
    tc.scan(store, "s1", GTIN, codes[0])
    tc.confirm_sale(store, "s1")
    today = datetime.now(timezone.utc).date().isoformat()
    text = f"gtin,units\n{GTIN},4\n00000000000001,x\n"
    dry = client.post("/staff/v1/till/sales-file", json={"store_id": store, "day": today, "content": text, "dry_run": True}, headers=hdr(client.staff))
    assert dry.get_json()["would_load"] == 1 and dry.get_json()["loaded"] == 0
    r = client.post("/staff/v1/till/sales-file", json={"store_id": store, "day": today, "content": text}, headers=hdr(client.staff)).get_json()
    assert r["loaded"] == 1 and len(r["refused"]) == 1
    assert r["reconciled"][0]["till_units"] == 4 and r["reconciled"][0]["gap"] == 3 and r["flagged"] == 1
    assert client.post("/staff/v1/till/sales-file", json={"store_id": store, "day": "2999-01-01", "content": text}, headers=hdr(client.staff)).status_code == 400
    assert client.post("/staff/v1/till/sales-file", json={"store_id": store, "day": "bad", "content": text}, headers=hdr(client.staff)).status_code == 400
    assert client.post("/staff/v1/till/sales-file", json={"store_id": store, "day": today, "content": "junk"}, headers=hdr(client.staff)).status_code == 400
