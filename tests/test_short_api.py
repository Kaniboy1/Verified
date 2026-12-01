from verified.app import create_app
from verified.ratelimit import AttemptLimiter
from verified.shortcode import new_short_code
from tests.conftest import GTIN

H = {"X-API-Key": "secret"}


def _short_client(registry, limiter=None):
    registry.register_batch(GTIN, "LOT42")
    block = registry.issue_block(GTIN, "LOT42", 2)
    codes = registry.block_codes(block.block_id)
    shorts = registry.issue_short_codes(block.block_id)
    registry.report_applied(block.block_id, codes, [])
    registry.release_batch(GTIN, "LOT42")
    app = create_app(registry, "verified.example.ng", api_key="secret", limiter=limiter)
    return app.test_client(), shorts


def test_api_short_code_check(registry):
    client, shorts = _short_client(registry)
    got = client.post("/api/check", json={"short_code": shorts[0]}, headers=H)
    assert got.status_code == 200 and got.get_json()["outcome"] == "live"
    miss = client.post("/api/check", json={"short_code": new_short_code()}, headers=H)
    assert miss.get_json()["outcome"] == "not_found"


def test_api_short_code_needs_the_key(registry):
    client, shorts = _short_client(registry)
    assert client.post("/api/check", json={"short_code": shorts[0]}).status_code == 401


def test_api_short_code_bad_body(registry):
    client, _ = _short_client(registry)
    assert client.post("/api/check", json={"short_code": 5}, headers=H).status_code == 400
    assert client.post("/api/check", json={"short_code": "x" * 65}, headers=H).status_code == 400


def test_wrong_short_codes_are_limited_per_client(registry):
    client, shorts = _short_client(registry, AttemptLimiter(max_failures=3, window_seconds=600))
    for _ in range(3):
        body = {"short_code": new_short_code(), "client": "phone-1"}
        assert client.post("/api/check", json=body, headers=H).get_json()["outcome"] == "not_found"
    blocked = client.post("/api/check", json={"short_code": shorts[0], "client": "phone-1"}, headers=H)
    assert blocked.status_code == 429
    other = client.post("/api/check", json={"short_code": shorts[0], "client": "phone-2"}, headers=H)
    assert other.get_json()["outcome"] == "live"


def test_right_short_codes_do_not_count_against_the_limit(registry):
    client, shorts = _short_client(registry, AttemptLimiter(max_failures=2, window_seconds=600))
    for _ in range(5):
        body = {"short_code": shorts[0], "client": "pharmacy"}
        assert client.post("/api/check", json=body, headers=H).get_json()["outcome"] == "live"
