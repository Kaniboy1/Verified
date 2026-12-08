"""Staff, maker and print house routes, sessions, and the pages."""
import psycopg
import pytest
from flask import Flask

from tests.conftest import GTIN, OTHER_GTIN
from tests.test_till_check import audit, live, party, reg, store, store_b  # noqa: F401
from verified.access import Role
from verified.accounts import AccountService
from verified.hashing import KeyedHashService
from verified.packing import Packing
from verified.people_routes import people_blueprint
from verified.print_house import PrintHouse
from verified.sessions import Sessions
from verified.till_check import TillCheck
from verified.till_ops import TillOps
from verified.till_returns import return_unit
from verified.till_routes import till_blueprint
from verified.till_tokens import TillTokens
from verified.ui_routes import ui_blueprint

CHEAP = {"n": 2**4, "r": 8, "p": 1}
PIN = "4826"


@pytest.fixture
def accounts(pg_clean, audit):
    return AccountService(pg_clean, b"p" * 32, audit=audit, cost=CHEAP)


@pytest.fixture
def tc(pg_clean, reg, audit):
    return TillCheck(pg_clean, reg, audit=audit)


@pytest.fixture
def client(pg_clean, tc, reg, audit, accounts):
    hs = KeyedHashService({"seal": {1: b"s" * 32}, "short_code": {1: b"h" * 32}}, {"seal": 1, "short_code": 1})
    sessions = Sessions(pg_clean, accounts)
    app = Flask(__name__)
    tt, pt = TillTokens(pg_clean, "till"), TillTokens(pg_clean, "printer")
    app.register_blueprint(people_blueprint(tc, TillOps(tc), sessions, tt, pt, PrintHouse(pg_clean, reg, audit),
                                            Packing(pg_clean, reg, hs, audit), audit))
    app.register_blueprint(till_blueprint(tc, TillOps(tc), tt))
    app.register_blueprint(ui_blueprint())
    c = app.test_client()
    c.sessions = sessions
    return c


def hdr(t):
    return {"Authorization": f"Bearer {t}"}


def sign_in(client, accounts, login, role, path="staff", party_id=None):
    accounts.create_account(login, PIN, role, actor="test", party_id=party_id)
    r = client.post(f"/{path}/v1/login", json={"login": login, "pin": PIN})
    assert r.status_code == 200, r.get_json()
    return r.get_json()["token"]


@pytest.fixture
def staff(client, accounts):
    return sign_in(client, accounts, "ada.staff", Role.ADMIN)


@pytest.fixture
def maker_co(pg_clean):
    """The maker's company, which owns the test product."""
    co = party(pg_clean, "Maker Co")
    with psycopg.connect(pg_clean) as c:
        c.execute("INSERT INTO products (gtin, name, category, owner_party_id) VALUES (%s,'Item','food_drink_water',%s)"
                  " ON CONFLICT (gtin) DO UPDATE SET owner_party_id=EXCLUDED.owner_party_id", (GTIN, co))
    return co


@pytest.fixture
def maker(client, accounts, maker_co):
    return sign_in(client, accounts, "mo.maker", Role.MAKER, "maker", party_id=maker_co)


@pytest.fixture
def rival(client, accounts, pg_clean, maker_co):
    """A maker from a different company."""
    return sign_in(client, accounts, "ro.rival", Role.MAKER, "maker", party_id=party(pg_clean, "Rival Co"))


def test_sign_in_rules(client, accounts, staff):
    assert client.post("/staff/v1/login", json={"login": "ada.staff", "pin": "9999"}).status_code == 401
    assert client.post("/staff/v1/login", json={"login": "nobody", "pin": PIN}).status_code == 401
    assert client.get("/staff/v1/cases").status_code == 401
    assert client.get("/staff/v1/cases", headers=hdr("vs_nope")).status_code == 401
    assert client.get("/staff/v1/cases", headers=hdr(staff)).status_code == 200
    client.post("/staff/v1/logout", headers=hdr(staff))
    assert client.get("/staff/v1/cases", headers=hdr(staff)).status_code == 401


def test_a_maker_cannot_use_staff_routes_and_the_reverse(client, accounts, staff, maker):
    assert client.get("/staff/v1/cases", headers=hdr(maker)).status_code == 403
    assert client.post("/maker/v1/pack/cartons", headers=hdr(staff), json={"block_id": "b", "carton_id": "c"}).status_code == 403


def test_expired_and_suspended_sessions_stop_working(client, accounts, staff, pg_clean):
    with psycopg.connect(pg_clean) as c:
        c.execute("update sessions set expires_at = now() - interval '1 minute'")
    assert client.get("/staff/v1/cases", headers=hdr(staff)).status_code == 401
    t2 = client.post("/staff/v1/login", json={"login": "ada.staff", "pin": PIN}).get_json()["token"]
    assert client.get("/staff/v1/cases", headers=hdr(t2)).status_code == 200
    accounts.suspend("ada.staff", "test")
    assert client.get("/staff/v1/cases", headers=hdr(t2)).status_code == 401


def test_the_database_keeps_no_usable_session_token(client, staff, pg_clean):
    with psycopg.connect(pg_clean) as c:
        stored = c.execute("select token_hash from sessions").fetchone()[0]
    assert staff not in stored and len(stored) == 64


def test_inspection_through_the_routes(client, staff, tc, reg, store, pg_clean):
    codes = live(reg)
    with psycopg.connect(pg_clean) as c:
        c.execute("INSERT INTO products (gtin, name, category) VALUES (%s,'Item','food_drink_water')", (GTIN,))
    tc._staff.add("seed")
    tc.enrol(store, GTIN, "seed", 3)
    tc.scan(store, "s1", GTIN, codes[0])
    tc.confirm_sale(store, "s1")
    return_unit(tc, store, codes[0], "Ada", "refund", True)
    cases = client.get("/staff/v1/cases?kind=return", headers=hdr(staff)).get_json()["cases"]
    assert len(cases) == 1 and cases[0]["kind"] == "return"
    bad = client.post(f"/staff/v1/cases/{cases[0]['id']}/resolve", headers=hdr(staff), json={"outcome": "live", "reason": ""})
    assert bad.status_code == 400
    ok = client.post(f"/staff/v1/cases/{cases[0]['id']}/resolve", headers=hdr(staff),
                     json={"outcome": "withdrawn", "reason": "box crushed, genuine"})
    assert ok.status_code == 200 and ok.get_json()["action"] == "withdraw"
    assert reg.check_by_code(codes[0]).outcome.value == "under_check"       # consumers see "being checked"
    r = tc.scan(store, "s2", GTIN, codes[0])
    assert r.result == "WITHDRAWN" and not r.can_sell


def test_holds_and_clearing_them(client, staff, tc, reg, store):
    codes = live(reg)
    tc._staff.add("seed"); tc.enrol(store, GTIN, "seed", 3)
    r = client.post("/staff/v1/holds", headers=hdr(staff), json={"code": codes[0], "hold": "under_check", "reason": "spot check"})
    assert r.status_code == 200
    assert tc.scan(store, "s1", GTIN, codes[0]).result == "UNDER_CHECK"
    assert client.post("/staff/v1/holds/clear", headers=hdr(staff), json={"code": codes[0], "reason": "ok"}).status_code == 200
    assert tc.scan(store, "s2", GTIN, codes[0]).result == "SELL"
    assert client.post("/staff/v1/holds", headers=hdr(staff), json={"code": codes[0], "hold": "bogus", "reason": "x"}).status_code == 400


def test_store_setup_routes(client, staff, store):
    base = {"store_id": store, "gtin": GTIN}
    assert client.post("/staff/v1/till/enrol", headers=hdr(staff), json=dict(base, allowance=5, reason="go-live count")).status_code == 200
    assert client.post("/staff/v1/till/allowance", headers=hdr(staff), json=dict(base, allowance=8, reason="found more")).status_code == 200
    assert client.post("/staff/v1/till/recount", headers=hdr(staff), json=dict(base, counted=9, reason="x")).status_code == 400   # cannot raise
    assert client.post("/staff/v1/till/recount", headers=hdr(staff), json=dict(base, counted=2, reason="counted")).status_code == 200
    assert client.post("/staff/v1/till/strict", headers=hdr(staff), json=dict(base, reason="done")).status_code == 200
    assert client.post("/staff/v1/till/enrol", headers=hdr(staff), json=dict(base, allowance=-1, reason="x")).status_code == 400
    assert client.post("/staff/v1/till/enrol", headers=hdr(staff), json={"store_id": "nope", "gtin": GTIN, "allowance": 1, "reason": "x"}).status_code == 400


def test_overrides_are_listed_and_reviewed(client, staff, tc, store):
    oid = TillOps(tc).record_override(store, "s1", GTIN, "Ada", "scanner broken", kind="no_signal")
    listed = client.get("/staff/v1/overrides", headers=hdr(staff)).get_json()["overrides"]
    assert [o["id"] for o in listed] == [oid]
    assert client.post(f"/staff/v1/overrides/{oid}/review", headers=hdr(staff)).status_code == 200
    assert client.get("/staff/v1/overrides", headers=hdr(staff)).get_json()["overrides"] == []


def test_staff_issue_credentials_that_open_only_their_own_routes(client, staff, store):
    t = client.post("/staff/v1/tokens/issue", headers=hdr(staff), json={"kind": "till", "party_id": store, "label": "till 1"}).get_json()["token"]
    p = client.post("/staff/v1/tokens/issue", headers=hdr(staff), json={"kind": "printer", "party_id": store, "label": "press"}).get_json()["token"]
    assert client.get("/till/v1/enrolled", headers=hdr(t)).status_code == 200
    assert client.get("/till/v1/enrolled", headers=hdr(p)).status_code == 401       # a print house token is no till token
    assert client.get("/print/v1/runs/1", headers=hdr(t)).status_code == 401        # and the reverse
    assert client.post("/staff/v1/tokens/revoke", headers=hdr(staff), json={"kind": "till", "party_id": store, "label": "till 1"}).get_json()["revoked"] == 1
    assert client.get("/till/v1/enrolled", headers=hdr(t)).status_code == 401
    assert client.post("/staff/v1/tokens/issue", headers=hdr(staff), json={"kind": "till", "party_id": "00000000-0000-0000-0000-000000000000", "label": "x"}).status_code == 400
    assert client.post("/staff/v1/tokens/issue", headers=hdr(staff), json={"kind": "till", "party_id": "zz", "label": "x"}).status_code == 400


def test_labels_from_order_to_print_report_and_roll_delivery(client, staff, maker, reg, store, store_b, pg_clean):
    reg.register_batch(GTIN, "LOT1")
    order = client.post("/maker/v1/print/order", headers=hdr(maker),
                        json={"gtin": GTIN, "batch": "LOT1", "units": 10, "printer": store}).get_json()
    assert order["quantity"] == 11
    run = order["run_id"]
    pt = client.post("/staff/v1/tokens/issue", headers=hdr(staff), json={"kind": "printer", "party_id": store, "label": "press"}).get_json()["token"]
    other = client.post("/staff/v1/tokens/issue", headers=hdr(staff), json={"kind": "printer", "party_id": store_b, "label": "press"}).get_json()["token"]
    codes = reg.block_codes(order["block_id"])
    assert client.get(f"/print/v1/runs/{run}", headers=hdr(other)).status_code == 400          # not their run
    assert client.get(f"/print/v1/runs/{run}", headers=hdr(pt)).status_code == 200
    bad = client.post(f"/print/v1/runs/{run}/report", headers=hdr(pt), json={"rolls": {"R1": ["junk"]}, "failed": []})
    assert bad.status_code == 400
    ok = client.post(f"/print/v1/runs/{run}/report", headers=hdr(pt), json={"rolls": {"R1": codes[:10]}, "failed": codes[10:]})
    assert ok.status_code == 200 and ok.get_json()["labels"] == 10 and ok.get_json()["failed"] == 1
    assert client.post("/maker/v1/print/rolls/R1/deliver", headers=hdr(maker)).status_code == 200
    assert client.post("/maker/v1/print/rolls/R1/deliver", headers=hdr(maker)).status_code == 400   # already delivered
    assert client.post("/maker/v1/print/order", headers=hdr(maker), json={"gtin": GTIN, "batch": "LOT1", "units": 0, "printer": store}).status_code == 400
    assert client.post("/maker/v1/print/order", headers=hdr(maker), json={"gtin": GTIN, "batch": "LOT1", "units": 5, "printer": "x"}).status_code == 400


def test_packing_through_the_routes(client, maker, reg):
    reg.register_batch(GTIN, "LOT1")
    b = reg.issue_block(GTIN, "LOT1", 5)
    codes = reg.block_codes(b.block_id)
    assert client.post("/maker/v1/pack/cartons", headers=hdr(maker), json={"block_id": b.block_id, "carton_id": "C1"}).status_code == 200
    for c in codes[:3]:
        assert client.post("/maker/v1/pack/cartons/C1/scan", headers=hdr(maker), json={"code": c}).get_json()["result"] == "added"
    assert client.post("/maker/v1/pack/cartons/C1/scan", headers=hdr(maker), json={"code": codes[0]}).get_json()["result"] == "already_here"
    sealed = client.post("/maker/v1/pack/cartons/C1/close", headers=hdr(maker)).get_json()
    assert sealed["units"] == 3 and sealed["seal_code"]
    prog = client.get(f"/maker/v1/pack/blocks/{b.block_id}", headers=hdr(maker)).get_json()
    assert prog["scanned"] == 3 and prog["left"] == 2
    rep = client.post(f"/maker/v1/pack/blocks/{b.block_id}/report", headers=hdr(maker), json={"spoiled": [codes[3]], "unused": [codes[4]]})
    assert rep.status_code == 200 and rep.get_json()["balanced"] is True
    assert client.post("/maker/v1/pack/cartons/NOPE/close", headers=hdr(maker)).status_code == 400


def test_pages_are_served_with_a_locked_down_policy(client):
    for path in ("/staff", "/trade", "/maker"):
        r = client.get(path)
        assert r.status_code == 200 and b"<script>" in r.data
        csp = r.headers["Content-Security-Policy"]
        assert "connect-src 'self'" in csp and "frame-ancestors 'none'" in csp and "default-src 'none'" in csp
        assert r.headers["Cache-Control"] == "no-store"


# ---------------------------------------------------------------- block ownership

def test_a_maker_cannot_touch_another_companys_labels_or_packing(client, staff, maker, rival, reg, store):
    reg.register_batch(GTIN, "LOT1")
    order = client.post("/maker/v1/print/order", headers=hdr(maker),
                        json={"gtin": GTIN, "batch": "LOT1", "units": 10, "printer": store}).get_json()
    run, block = order["run_id"], order["block_id"]
    pt = client.post("/staff/v1/tokens/issue", headers=hdr(staff), json={"kind": "printer", "party_id": store, "label": "press"}).get_json()["token"]
    codes = reg.block_codes(block)
    client.post(f"/print/v1/runs/{run}/report", headers=hdr(pt), json={"rolls": {"R1": codes[:10]}, "failed": codes[10:]})
    assert client.post("/maker/v1/pack/cartons", headers=hdr(maker), json={"block_id": block, "carton_id": "C1"}).status_code == 200

    # the rival is refused on every route that takes an id
    r = lambda method, path, **kw: getattr(client, method)(path, headers=hdr(rival), **kw).status_code
    assert r("post", "/maker/v1/print/order", json={"gtin": GTIN, "batch": "LOT1", "units": 5, "printer": store}) == 403
    assert r("get", f"/maker/v1/print/runs/{run}") == 403
    assert r("post", f"/maker/v1/print/runs/{run}/seal", json={"printer_point": "00"}) == 403
    for action in ("deliver", "return", "lost"):
        assert r("post", f"/maker/v1/print/rolls/R1/{action}") == 403
    assert r("post", "/maker/v1/pack/cartons", json={"block_id": block, "carton_id": "C2"}) == 403
    assert r("post", "/maker/v1/pack/cartons/C1/scan", json={"code": codes[0]}) == 403
    assert r("post", "/maker/v1/pack/cartons/C1/close") == 403
    assert r("get", f"/maker/v1/pack/blocks/{block}") == 403
    assert r("post", f"/maker/v1/pack/blocks/{block}/report", json={"spoiled": [], "unused": []}) == 403

    # nothing changed, and the owner can still carry on
    assert client.post("/maker/v1/print/rolls/R1/deliver", headers=hdr(maker)).status_code == 200
    assert client.get(f"/maker/v1/pack/blocks/{block}", headers=hdr(maker)).status_code == 200


def test_unknown_ids_are_still_a_plain_refusal(client, maker):
    assert client.get("/maker/v1/pack/blocks/B999999", headers=hdr(maker)).status_code == 400
    assert client.post("/maker/v1/print/rolls/NOPE/deliver", headers=hdr(maker)).status_code == 400


def test_a_product_with_no_owner_cannot_be_used_by_a_maker(client, maker, reg, pg_clean):
    with psycopg.connect(pg_clean) as c:
        c.execute("UPDATE products SET owner_party_id=NULL WHERE gtin=%s", (GTIN,))
    reg.register_batch(GTIN, "LOT1")
    assert client.post("/maker/v1/print/order", headers=hdr(maker),
                       json={"gtin": GTIN, "batch": "LOT1", "units": 5, "printer": "x"}).status_code in (400, 403)
    b = reg.issue_block(GTIN, "LOT1", 3)
    assert client.get(f"/maker/v1/pack/blocks/{b.block_id}", headers=hdr(maker)).status_code == 403


def test_a_maker_login_without_a_company_is_refused(client, accounts, reg, maker_co):
    t = sign_in(client, accounts, "no.company", Role.MAKER, "maker")
    reg.register_batch(GTIN, "LOT1")
    b = reg.issue_block(GTIN, "LOT1", 3)
    r = client.get(f"/maker/v1/pack/blocks/{b.block_id}", headers=hdr(t))
    assert r.status_code == 403 and "company" in r.get_json()["error"]


def test_staff_assign_owners_and_make_maker_logins(client, staff, maker, store, pg_clean):
    co = party(pg_clean, "New Co")
    body = {"gtin": OTHER_GTIN, "party_id": co}
    assert client.post("/staff/v1/products/owner", headers=hdr(maker), json=body).status_code == 403
    assert client.post("/staff/v1/products/owner", headers=hdr(staff), json=body).status_code == 400      # no such product
    with psycopg.connect(pg_clean) as c:
        c.execute("INSERT INTO products (gtin, name, category) VALUES (%s,'Other','food_drink_water')", (OTHER_GTIN,))
    assert client.post("/staff/v1/products/owner", headers=hdr(staff), json=body).status_code == 200
    with psycopg.connect(pg_clean) as c:
        assert str(c.execute("select owner_party_id from products where gtin=%s", (OTHER_GTIN,)).fetchone()[0]) == co
    assert client.post("/staff/v1/products/owner", headers=hdr(staff),
                       json={"gtin": OTHER_GTIN, "party_id": "00000000-0000-0000-0000-000000000000"}).status_code == 400
    assert client.post("/staff/v1/products/owner", headers=hdr(staff), json={"gtin": "12", "party_id": co}).status_code == 400

    mk = {"login": "new.maker", "pin": PIN, "party_id": co}
    assert client.post("/staff/v1/accounts/maker", headers=hdr(maker), json=mk).status_code == 403
    assert client.post("/staff/v1/accounts/maker", headers=hdr(staff), json=mk).status_code == 200
    assert client.post("/staff/v1/accounts/maker", headers=hdr(staff), json=mk).status_code == 400         # login taken
    assert client.post("/maker/v1/login", json={"login": "new.maker", "pin": PIN}).status_code == 200
    assert client.post("/staff/v1/accounts/maker", headers=hdr(staff),
                       json={"login": "x.maker", "pin": PIN, "party_id": "00000000-0000-0000-0000-000000000000"}).status_code == 400
