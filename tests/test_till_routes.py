"""Till web routes, till credentials, and customer returns held for inspection."""
from datetime import datetime, timedelta, timezone

import psycopg
import pytest
from flask import Flask

from tests.conftest import GTIN
from tests.test_till_check import audit, live, party, reg, store, store_b  # noqa: F401
from verified.till_check import TillCheck
from verified.till_ops import TillOps
from verified.till_queue import queue_events, till_handlers
from verified.till_returns import return_unit
from verified.till_routes import till_blueprint
from verified.till_tokens import TillTokens
from verified.write_queue import PgQueue, QueueWorker


@pytest.fixture
def q(pg_clean):
    return PgQueue(pg_clean)


@pytest.fixture
def tc(pg_clean, reg, audit, q):
    return TillCheck(pg_clean, reg, staff={"staff1"}, audit=audit, event_sink=queue_events(q))


@pytest.fixture
def tokens(pg_clean):
    return TillTokens(pg_clean)


@pytest.fixture
def client(tc, tokens, q):
    app = Flask(__name__)
    app.register_blueprint(till_blueprint(tc, TillOps(tc), tokens, q))
    return app.test_client()


def hdr(token):
    return {"Authorization": f"Bearer {token}"}


def run_queue(tc, q):
    QueueWorker(q, till_handlers(tc)).run_once()


def test_routes_need_a_valid_token(client, tokens, store):
    assert client.get("/till/v1/enrolled").status_code == 401
    assert client.get("/till/v1/enrolled", headers=hdr("vt_nope")).status_code == 401
    t = tokens.issue(store, "till 1")
    assert client.get("/till/v1/enrolled", headers=hdr(t)).status_code == 200
    tokens.revoke("till 1", store)
    assert client.get("/till/v1/enrolled", headers=hdr(t)).status_code == 401


def test_the_database_keeps_no_usable_token(tokens, store, pg_clean):
    t = tokens.issue(store, "till 1")
    with psycopg.connect(pg_clean) as c:
        stored = c.execute("select token_hash from till_tokens").fetchone()[0]
    assert t not in stored and len(stored) == 64


def test_a_till_acts_only_for_its_own_store(client, tokens, tc, reg, store, store_b):
    codes = live(reg)
    tc.enrol(store, GTIN, "staff1", 3)
    tb = tokens.issue(store_b, "b")
    r = client.post("/till/v1/scan", json={"sale_id": "s1", "gtin": GTIN, "code": codes[0]}, headers=hdr(tb))
    assert r.get_json()["result"] == "SELL"          # store B has not enrolled it: no check, as normal
    assert r.get_json()["detail"] == {"enrolled": False}


def test_a_sale_from_scan_to_confirm(client, tokens, tc, reg, store, q):
    codes = live(reg)
    tc.enrol(store, GTIN, "staff1", 3)
    t = tokens.issue(store, "till 1")
    r = client.post("/till/v1/scan", json={"sale_id": "s1", "gtin": GTIN, "code": codes[0]}, headers=hdr(t))
    j = r.get_json()
    assert j["result"] == "SELL" and j["can_sell"] is True and "expires_at" in j["detail"]
    again = client.post("/till/v1/scan", json={"sale_id": "s1", "gtin": GTIN, "code": codes[0]}, headers=hdr(t))
    assert again.get_json()["result"] == "REPEAT_IN_SALE"
    c = client.post("/till/v1/sale/s1/confirm", headers=hdr(t))
    assert c.get_json() == {"queued": True}
    run_queue(tc, q)
    assert reg.check_by_code(codes[0]).outcome.value == "sold"
    sold = client.post("/till/v1/scan", json={"sale_id": "s2", "gtin": GTIN, "code": codes[0]}, headers=hdr(t))
    assert sold.get_json()["result"] == "SOLD" and sold.get_json()["can_sell"] is False


def test_cancel_and_remove_line(client, tokens, tc, reg, store):
    codes = live(reg)
    tc.enrol(store, GTIN, "staff1", 3)
    t = tokens.issue(store, "till 1")
    for c in codes[:2]:
        client.post("/till/v1/scan", json={"sale_id": "s1", "gtin": GTIN, "code": c}, headers=hdr(t))
    r = client.post("/till/v1/sale/s1/remove-line", json={"code": codes[0]}, headers=hdr(t))
    assert r.get_json() == {"removed": True}
    assert client.post("/till/v1/sale/s1/cancel", headers=hdr(t)).get_json()["released"] == 1


@pytest.mark.parametrize("body", [{}, {"sale_id": "s1"}, {"sale_id": "s1", "gtin": "123"},
                                  {"sale_id": "x" * 80, "gtin": "00000000000000"}, {"sale_id": 5, "gtin": GTIN}])
def test_bad_input_is_refused_not_a_crash(client, tokens, store, body):
    t = tokens.issue(store, "till 1")
    assert client.post("/till/v1/scan", json=body, headers=hdr(t)).status_code == 400


def test_offline_pack_and_sync_over_the_routes(client, tokens, tc, reg, store):
    codes = live(reg)
    tc.enrol(store, GTIN, "staff1", 3)
    t = tokens.issue(store, "till 1")
    pack = client.get("/till/v1/offline-pack", headers=hdr(t)).get_json()
    assert len(pack["serials"]) == 5 and pack["pack_id"]
    at = datetime.now(timezone.utc).isoformat()
    out = client.post("/till/v1/offline-sync", headers=hdr(t),
                      json={"pack_id": pack["pack_id"], "sales": [{"sale_id": "o1", "code": codes[0], "at": at}]})
    assert out.get_json()["sold"] == 1
    bad = client.post("/till/v1/offline-sync", json={"pack_id": pack["pack_id"], "sales": [{"code": "x"}]}, headers=hdr(t))
    assert bad.status_code == 400


def test_override_and_blocked_routes(client, tokens, store, reg):
    codes = live(reg)
    t = tokens.issue(store, "till 1")
    o = client.post("/till/v1/override", headers=hdr(t),
                    json={"sale_id": "s1", "gtin": GTIN, "manager": "Ada", "reason": "scanner broken", "kind": "no_signal"})
    assert o.status_code == 200 and o.get_json()["override_id"]
    assert client.post("/till/v1/override", headers=hdr(t), json={"sale_id": "s1", "gtin": GTIN, "manager": "", "reason": "x"}).status_code == 400
    b = client.post("/till/v1/blocked", headers=hdr(t), json={"code": codes[0], "reporter": "Ada", "result": "COPIED"})
    assert b.status_code == 200


# ---------------------------------------------------------------- returns held for inspection

def sell(tc, reg, store, q, code, sale="s1", when=None):
    tc.enrol(store, GTIN, "staff1", 3)
    tc.scan(store, sale, GTIN, code, now=when)
    tc.confirm_sale(store, sale, now=when)


def product(dsn, category="food_drink_water"):
    with psycopg.connect(dsn) as c:
        c.execute("INSERT INTO products (gtin, name, category) VALUES (%s,'Item',%s) ON CONFLICT (gtin) DO UPDATE SET category=EXCLUDED.category",
                  (GTIN, category))


def test_a_returned_unit_waits_for_inspection_before_it_is_live(client, tokens, tc, reg, store, q, pg_clean):
    product(pg_clean)
    codes = live(reg)
    sell(tc, reg, store, q, codes[0])
    t = tokens.issue(store, "till 1")
    r = client.post("/till/v1/return", headers=hdr(t),
                    json={"code": codes[0], "manager": "Ada", "reason": "wrong size", "unopened": True})
    assert r.status_code == 200 and r.get_json()["result"] == "UNDER_CHECK"
    # not sellable and shown as being checked
    assert reg.check_by_code(codes[0]).outcome.value == "under_check"
    s = client.post("/till/v1/scan", headers=hdr(t), json={"sale_id": "s9", "gtin": GTIN, "code": codes[0]})
    assert s.get_json()["result"] == "UNDER_CHECK" and s.get_json()["can_sell"] is False
    # staff inspect and release it
    case = TillOps(tc).open_cases("return")[0]
    TillOps(tc).resolve_case(case["id"], "live", "staff1", "inspected, sealed and intact")
    assert reg.check_by_code(codes[0]).outcome.value == "live"
    ok = client.post("/till/v1/scan", headers=hdr(t), json={"sale_id": "s10", "gtin": GTIN, "code": codes[0]})
    assert ok.get_json()["result"] == "SELL"


def test_a_returned_unit_found_copied_stays_dead(tc, reg, store, q, pg_clean):
    product(pg_clean)
    codes = live(reg)
    sell(tc, reg, store, q, codes[0])
    ops = TillOps(tc)
    return_unit(tc, store, codes[0], "Ada", "refund", True)
    ops.resolve_case(ops.open_cases("return")[0]["id"], "copied", "staff1", "label is a copy")
    assert reg.check_by_code(codes[0]).outcome.value == "copied"


@pytest.mark.parametrize("what", ["opened", "medicine", "other_store", "too_late", "not_sold", "no_manager"])
def test_returns_that_are_never_taken_back(tc, reg, store, store_b, q, pg_clean, what):
    product(pg_clean, "medicines" if what == "medicine" else "food_drink_water")
    codes = live(reg)
    now = datetime.now(timezone.utc)
    if what != "not_sold":
        sell(tc, reg, store, q, codes[0], when=now - timedelta(days=8 if what == "too_late" else 1))
    from verified.till_check import TillError
    who = store_b if what == "other_store" else store
    with pytest.raises(TillError):
        return_unit(tc, who, codes[0], "" if what == "no_manager" else "Ada", "reason", unopened=(what != "opened"))


def test_a_return_just_inside_seven_days_is_taken(tc, reg, store, q, pg_clean):
    product(pg_clean)
    codes = live(reg)
    sell(tc, reg, store, q, codes[0], when=datetime.now(timezone.utc) - timedelta(days=6, hours=23))
    assert return_unit(tc, store, codes[0], "Ada", "refund", True)["result"] == "UNDER_CHECK"
