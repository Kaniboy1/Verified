import pytest

from verified.codes import build_code
from verified.interfaces import SoftwareSigner
from verified.registry import BatchHeld, Outcome, Registry, RegistryError, State
from verified.serials import SerialIssuer
from tests.conftest import GTIN


def coded_batch(registry, quantity=6):
    registry.register_batch(GTIN, "LOT42")
    block = registry.issue_block(GTIN, "LOT42", quantity)
    return block, registry.block_codes(block.block_id)


def test_new_codes_are_not_live(registry):
    block, codes = coded_batch(registry)
    assert registry.check(codes[0], GTIN, "LOT42").outcome is Outcome.NOT_RELEASED


def test_applied_but_unreleased_is_still_not_live(registry):
    block, codes = coded_batch(registry)
    registry.report_applied(block.block_id, codes[:4], codes[4:])
    assert registry.check(codes[0], GTIN, "LOT42").outcome is Outcome.NOT_RELEASED


def test_release_makes_only_applied_codes_live(registry):
    block, codes = coded_batch(registry)
    assert registry.report_applied(block.block_id, codes[:4], codes[4:])
    registry.release_batch(GTIN, "LOT42")
    for code in codes[:4]:
        assert registry.check(code, GTIN, "LOT42").outcome is Outcome.LIVE
    for code in codes[4:]:
        assert registry.check(code, GTIN, "LOT42").outcome is Outcome.NEVER_APPLIED


def test_released_but_never_reported_is_voided(registry):
    """Released batch, no applied report: the code stays dead and is voided."""
    block, codes = coded_batch(registry)
    registry.report_applied(block.block_id, codes[:3], codes[3:])
    registry.release_batch(GTIN, "LOT42")
    assert registry.check(codes[5], GTIN, "LOT42").state is State.VOIDED


def test_a_gap_holds_the_batch(registry):
    block, codes = coded_batch(registry)
    assert not registry.report_applied(block.block_id, codes[:3], codes[3:5])
    with pytest.raises(BatchHeld):
        registry.release_batch(GTIN, "LOT42")


def test_no_report_at_all_holds_the_batch(registry):
    coded_batch(registry)
    with pytest.raises(BatchHeld):
        registry.release_batch(GTIN, "LOT42")


def test_late_reports_after_release_are_refused(registry):
    block, codes = coded_batch(registry)
    registry.report_applied(block.block_id, codes[:4], codes[4:])
    registry.release_batch(GTIN, "LOT42")
    with pytest.raises(RegistryError):
        registry.report_applied(block.block_id, codes, [])


def test_report_naming_a_foreign_code_is_refused(registry):
    block, codes = coded_batch(registry, 2)
    registry.register_batch(GTIN, "OTHER")
    other = registry.issue_block(GTIN, "OTHER", 1)
    foreign = registry.block_codes(other.block_id)[0]
    with pytest.raises(RegistryError):
        registry.report_applied(block.block_id, [codes[0], foreign], [codes[1]])


def test_forged_code_with_a_valid_signature_is_not_found(registry, signer, permuter):
    """A stolen verification key can sign, but the registry has no such record."""
    registry.register_batch(GTIN, "LOT42")
    other = SerialIssuer(permuter, counter=None)
    forged = build_code(other.next_serial(), "0", GTIN, "LOT42", signer)
    assert not registry.has_serial(forged[:11])  # a serial never issued here
    assert registry.check(forged, GTIN, "LOT42").outcome is Outcome.NOT_FOUND
    assert registry.check_by_code(forged).outcome is Outcome.NOT_FOUND


def test_fallback_check_uses_registry_then_signature(registry):
    block, codes = coded_batch(registry)
    registry.report_applied(block.block_id, codes, [])
    registry.release_batch(GTIN, "LOT42")
    assert registry.check_by_code(codes[0]).outcome is Outcome.LIVE
    tampered = codes[0][:19] + ("1" if codes[0][19] != "1" else "2")
    assert registry.check_by_code(tampered).outcome is Outcome.NOT_FOUND


def test_only_a_live_code_can_be_sold(registry):
    block, codes = coded_batch(registry, 2)
    with pytest.raises(RegistryError):
        registry.mark_sold(codes[0])
    registry.report_applied(block.block_id, codes, [])
    registry.release_batch(GTIN, "LOT42")
    registry.mark_sold(codes[0])
    assert registry.check(codes[0], GTIN, "LOT42").outcome is Outcome.SOLD
    with pytest.raises(RegistryError):
        registry.mark_sold(codes[0])


def test_batch_must_be_registered_first(registry):
    with pytest.raises(RegistryError):
        registry.issue_block(GTIN, "NOPE", 1)


def test_current_key_must_exist(permuter):
    with pytest.raises(ValueError):
        Registry(SerialIssuer(permuter), SoftwareSigner({"0": b"k" * 32}), key_id="5")
