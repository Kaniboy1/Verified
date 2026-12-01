import pytest

from verified.app import create_app
from verified.digital_link import build_link
from tests.conftest import GTIN


@pytest.fixture
def client_and_code(registry):
    registry.register_batch(GTIN, "LOT42")
    block = registry.issue_block(GTIN, "LOT42", 2)
    codes = registry.block_codes(block.block_id)
    registry.report_applied(block.block_id, codes, [])
    registry.release_batch(GTIN, "LOT42")
    app = create_app(registry, "verified.example.ng")
    return app.test_client(), codes[0]


def test_digital_link_route(client_and_code):
    client, code = client_and_code
    link = build_link("verified.example.ng", GTIN, "LOT42", code)
    path = link.split("VERIFIED.EXAMPLE.NG", 1)[1]  # printed upper case; the route accepts it
    assert client.get(path).get_json()["outcome"] == "live"


def test_moved_batch_via_the_link_is_not_found(client_and_code):
    client, code = client_and_code
    response = client.get(f"/01/{GTIN}/10/lot43/21/{code}")
    assert response.get_json()["outcome"] == "not_found"


def test_old_link_without_batch_is_not_found(client_and_code):
    client, code = client_and_code
    response = client.get(f"/01/{GTIN}/21/{code}")
    assert response.status_code == 404


def test_fallback_route(client_and_code):
    client, code = client_and_code
    assert client.get(f"/v/{code}").get_json()["outcome"] == "live"
    assert client.get("/v/not-a-code").get_json()["outcome"] == "not_found"


def _api_client(registry):
    registry.register_batch(GTIN, "LOT42")
    block = registry.issue_block(GTIN, "LOT42", 1)
    codes = registry.block_codes(block.block_id)
    registry.report_applied(block.block_id, codes, [])
    registry.release_batch(GTIN, "LOT42")
    return create_app(registry, "verified.example.ng", api_key="secret").test_client(), codes[0]


def test_api_check_needs_the_key(registry):
    client, code = _api_client(registry)
    assert client.post("/api/check", json={"code": code}).status_code == 401
    bad = client.post("/api/check", json={"code": code}, headers={"X-API-Key": "nope"})
    assert bad.status_code == 401


def test_api_check_returns_outcome(registry):
    client, code = _api_client(registry)
    h = {"X-API-Key": "secret"}
    assert client.post("/api/check", json={"code": code}, headers=h).get_json()["outcome"] == "live"
    assert client.post("/api/check", json={"code": "garbage"}, headers=h).get_json()["outcome"] == "not_found"
    assert client.post("/api/check", json={"code": 5}, headers=h).status_code == 400
    assert client.post("/api/check", data="x", headers=h).status_code == 400


def test_api_check_disabled_without_a_key(registry):
    app = create_app(registry, "verified.example.ng")
    assert app.test_client().post("/api/check", json={"code": "x"}).status_code == 503
