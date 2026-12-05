import json

import pytest

from verified.block_wrap import (
    WrapError,
    generate_line_key,
    key_fingerprint,
    open_block,
    public_point,
    seal_block,
)
from verified.registry import RegistryError
from tests.conftest import GTIN

CODES = [f"ABCDEFGHJKMNPQRST{i:03d}" for i in range(5)]


def make():
    key = generate_line_key()
    return key, public_point(key)


def test_the_line_opens_what_was_sealed_to_it():
    key, point = make()
    env = seal_block(CODES, point, "B000001", GTIN, "LOT1")
    assert open_block(env, key, expect_block_id="B000001") == CODES


def test_another_line_cannot_open_it():
    _, point = make()
    other, _ = make()
    env = seal_block(CODES, point, "B000001", GTIN, "LOT1")
    with pytest.raises(WrapError):
        open_block(env, other)


def test_the_codes_are_not_readable_in_the_envelope():
    _, point = make()
    env = seal_block(CODES, point, "B000001", GTIN, "LOT1")
    for code in CODES:
        assert code.encode() not in env


def test_every_block_gets_its_own_encryption_key():
    key, point = make()
    a = json.loads(seal_block(CODES, point, "B000001", GTIN, "LOT1"))
    b = json.loads(seal_block(CODES, point, "B000001", GTIN, "LOT1"))
    assert a["epk"] != b["epk"] and a["ct"] != b["ct"] and a["nonce"] != b["nonce"]


@pytest.mark.parametrize("field,value", [
    ("block_id", "B000002"), ("gtin", "00000000000000"), ("batch", "LOT2"), ("ct", "AAAA"),
])
def test_changing_the_envelope_breaks_it(field, value):
    key, point = make()
    env = json.loads(seal_block(CODES, point, "B000001", GTIN, "LOT1"))
    env[field] = value
    with pytest.raises(WrapError):
        open_block(json.dumps(env).encode(), key)


def test_an_envelope_for_the_wrong_block_is_refused():
    key, point = make()
    env = seal_block(CODES, point, "B000001", GTIN, "LOT1")
    with pytest.raises(WrapError):
        open_block(env, key, expect_block_id="B000009")


def test_a_bad_line_key_is_refused():
    with pytest.raises(WrapError):
        seal_block(CODES, b"\x04" + b"\x01" * 64, "B000001", GTIN, "LOT1")  # off the curve
    with pytest.raises(WrapError):
        seal_block(CODES, b"short", "B000001", GTIN, "LOT1")
    with pytest.raises(WrapError):
        seal_block([], make()[1], "B000001", GTIN, "LOT1")


def test_garbage_is_refused_not_crashed():
    key, _ = make()
    for junk in (b"", b"not json", b"{}", b'{"v":2}'):
        with pytest.raises(WrapError):
            open_block(junk, key)


def test_the_envelope_names_the_line_key():
    key, point = make()
    env = json.loads(seal_block(CODES, point, "B000001", GTIN, "LOT1"))
    assert env["line_key"] == key_fingerprint(point)


def coded(registry, quantity=4):
    registry.register_batch(GTIN, "LOTW")
    block = registry.issue_block(GTIN, "LOTW", quantity)
    return block, registry.block_codes(block.block_id)


def test_a_registry_block_is_sealed_to_the_line(registry):
    block, codes = coded(registry)
    key, point = make()
    env = registry.sealed_block(block.block_id, point)
    assert open_block(env, key, expect_block_id=block.block_id) == codes


def test_an_expired_or_released_block_is_not_sealed(registry):
    from datetime import datetime, timedelta, timezone

    block, codes = coded(registry)
    _, point = make()
    registry.report_applied(block.block_id, codes, [], [])
    registry.release_batch(GTIN, "LOTW")
    with pytest.raises(RegistryError):
        registry.sealed_block(block.block_id, point)
    registry.register_batch(GTIN, "LOTX")
    old = registry.issue_block(GTIN, "LOTX", 2)
    registry.expire_blocks(now=datetime.now(timezone.utc) + timedelta(days=31))
    with pytest.raises(RegistryError):
        registry.sealed_block(old.block_id, point)
    with pytest.raises(RegistryError):
        registry.sealed_block("B999999", point)
