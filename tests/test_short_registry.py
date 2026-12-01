import pytest

from verified.registry import Outcome, Registry, RegistryError
from verified.serials import SerialIssuer
from verified.shortcode import new_short_code
from tests.conftest import GTIN
from tests.test_registry import coded_batch


def short_batch(registry, quantity=4):
    block, codes = coded_batch(registry, quantity)
    shorts = registry.issue_short_codes(block.block_id)
    return block, codes, shorts


def test_short_codes_follow_the_code_lifecycle(registry):
    block, codes, shorts = short_batch(registry)
    assert len(shorts) == 4 and len(set(shorts)) == 4
    assert registry.check_by_short_code(shorts[0]).outcome is Outcome.NOT_RELEASED
    registry.report_applied(block.block_id, codes[:3], codes[3:])
    registry.release_batch(GTIN, "LOT42")
    assert registry.check_by_short_code(shorts[0]).outcome is Outcome.LIVE
    assert registry.check_by_short_code(shorts[3]).outcome is Outcome.NEVER_APPLIED
    registry.mark_sold(codes[1])
    assert registry.check_by_short_code(shorts[1]).outcome is Outcome.SOLD
    assert registry.check_by_short_code(shorts[2]).outcome is Outcome.LIVE


def test_short_code_is_found_however_it_is_typed(registry):
    block, codes, shorts = short_batch(registry)
    registry.report_applied(block.block_id, codes, [])
    registry.release_batch(GTIN, "LOT42")
    assert registry.check_by_short_code(shorts[0].replace(" ", "")).outcome is Outcome.LIVE
    assert registry.check_by_short_code(shorts[0].replace(" ", "-")).outcome is Outcome.LIVE


def test_unknown_or_mistyped_short_codes_are_not_found(registry):
    block, codes, shorts = short_batch(registry)
    registry.report_applied(block.block_id, codes, [])
    registry.release_batch(GTIN, "LOT42")
    assert registry.check_by_short_code(new_short_code()).outcome is Outcome.NOT_FOUND
    digits = shorts[0].replace(" ", "")
    typo = digits[:5] + str((int(digits[5]) + 1) % 10) + digits[6:]
    assert registry.check_by_short_code(typo).outcome is Outcome.NOT_FOUND
    assert registry.check_by_short_code("garbage").outcome is Outcome.NOT_FOUND


def test_a_bad_check_digit_never_reads_the_registry(registry):
    block, codes, shorts = short_batch(registry)
    before = registry.lookups
    digits = shorts[0].replace(" ", "")
    wrong = digits[:-1] + str((int(digits[-1]) + 1) % 10)
    registry.check_by_short_code(wrong)
    registry.check_by_short_code("12")
    assert registry.lookups == before


def test_short_codes_issue_once_and_only_before_release(registry):
    block, codes, shorts = short_batch(registry)
    with pytest.raises(RegistryError):
        registry.issue_short_codes(block.block_id)
    registry.report_applied(block.block_id, codes, [])
    registry.release_batch(GTIN, "LOT42")
    with pytest.raises(RegistryError):
        registry.issue_short_codes(block.block_id)
    with pytest.raises(RegistryError):
        registry.issue_short_codes("B999999")


def test_short_codes_are_distinct_across_blocks(registry):
    registry.register_batch(GTIN, "LOT42")
    a = registry.issue_block(GTIN, "LOT42", 30)
    b = registry.issue_block(GTIN, "LOT42", 30)
    shorts = registry.issue_short_codes(a.block_id) + registry.issue_short_codes(b.block_id)
    assert len(set(shorts)) == 60


def test_short_codes_are_off_without_a_hasher(signer, permuter):
    reg = Registry(SerialIssuer(permuter), signer, key_id="0")
    reg.register_batch(GTIN, "LOT42")
    block = reg.issue_block(GTIN, "LOT42", 1)
    with pytest.raises(RegistryError):
        reg.issue_short_codes(block.block_id)
    with pytest.raises(RegistryError):
        reg.check_by_short_code("0000 0000 0000 0000")
