from datetime import datetime, timedelta, timezone

import pytest

from verified.registry import BatchHeld, Outcome, RegistryError, State
from tests.conftest import GTIN


def coded(registry, quantity=6, batch="LOT7"):
    registry.register_batch(GTIN, batch)
    block = registry.issue_block(GTIN, batch, quantity)
    return block, registry.block_codes(block.block_id)


def later(days):
    return datetime.now(timezone.utc) + timedelta(days=days)


def test_applied_spoiled_and_unused_together_balance_the_block(registry):
    block, codes = coded(registry)
    assert registry.report_applied(block.block_id, codes[:3], codes[3:4], codes[4:])
    rec = registry.reconciliation(block.block_id)
    assert (rec["block"], rec["applied"], rec["spoiled"], rec["unused"], rec["unaccounted"]) == (6, 3, 1, 2, 0)
    assert rec["reconciled"]


def test_a_code_missing_from_all_three_holds_the_batch(registry):
    block, codes = coded(registry)
    assert not registry.report_applied(block.block_id, codes[:3], codes[3:4], codes[4:5])
    assert registry.reconciliation(block.block_id)["unaccounted"] == 1
    with pytest.raises(BatchHeld):
        registry.release_batch(GTIN, "LOT7")


def test_release_voids_unused_and_a_scan_shows_do_not_use(registry):
    block, codes = coded(registry)
    registry.report_applied(block.block_id, codes[:3], codes[3:4], codes[4:])
    registry.release_batch(GTIN, "LOT7")
    for code in codes[:3]:
        assert registry.check(code, GTIN, "LOT7").outcome is Outcome.LIVE
    for code in codes[3:]:
        res = registry.check(code, GTIN, "LOT7")
        assert res.outcome is Outcome.NEVER_APPLIED and res.state is State.VOIDED


def test_unused_codes_are_not_live_before_release(registry):
    block, codes = coded(registry)
    registry.report_applied(block.block_id, codes[:3], codes[3:4], codes[4:])
    assert registry.check(codes[5], GTIN, "LOT7").outcome is Outcome.NOT_RELEASED


def test_the_counts_stay_the_same_after_release(registry):
    block, codes = coded(registry)
    registry.report_applied(block.block_id, codes[:3], codes[3:4], codes[4:])
    registry.release_batch(GTIN, "LOT7")
    rec = registry.reconciliation(block.block_id)
    assert (rec["applied"], rec["spoiled"], rec["unused"], rec["unaccounted"]) == (3, 1, 2, 0)


def test_a_code_cannot_be_in_two_lists(registry):
    block, codes = coded(registry)
    with pytest.raises(RegistryError):
        registry.report_applied(block.block_id, codes[:2], codes[2:3], codes[1:2] + codes[3:])
    with pytest.raises(RegistryError):
        registry.report_applied(block.block_id, codes[:2], [], codes[:1])


def test_a_foreign_code_in_unused_is_refused(registry):
    block, codes = coded(registry, 2)
    other, other_codes = coded(registry, 1, "OTHER")
    with pytest.raises(RegistryError):
        registry.report_applied(block.block_id, [codes[0]], [], [other_codes[0], codes[1]])


def test_a_corrected_report_replaces_the_old_one(registry):
    block, codes = coded(registry)
    registry.report_applied(block.block_id, codes[:3], [], codes[3:])
    assert registry.report_applied(block.block_id, codes[:4], [], codes[4:])
    rec = registry.reconciliation(block.block_id)
    assert (rec["applied"], rec["unused"]) == (4, 2)


def test_a_block_not_released_in_30_days_expires(registry):
    block, codes = coded(registry)
    registry.report_applied(block.block_id, codes[:3], [], codes[3:])
    assert registry.expire_blocks(now=later(29)) == []
    assert registry.expire_blocks(now=later(31)) == [block.block_id]
    for code in codes:
        assert registry.check(code, GTIN, "LOT7").outcome is Outcome.NEVER_APPLIED
    assert registry.reconciliation(block.block_id)["expired"]


def test_expiry_runs_once_per_block(registry):
    block, _ = coded(registry)
    assert registry.expire_blocks(now=later(31)) == [block.block_id]
    assert registry.expire_blocks(now=later(40)) == []


def test_an_expired_block_cannot_be_reported_or_given_short_codes(registry):
    block, codes = coded(registry)
    registry.expire_blocks(now=later(31))
    with pytest.raises(RegistryError):
        registry.report_applied(block.block_id, codes, [], [])
    with pytest.raises(RegistryError):
        registry.issue_short_codes(block.block_id)


def test_a_released_batch_never_expires(registry):
    block, codes = coded(registry)
    registry.report_applied(block.block_id, codes, [], [])
    registry.release_batch(GTIN, "LOT7")
    assert registry.expire_blocks(now=later(60)) == []
    assert registry.check(codes[0], GTIN, "LOT7").outcome is Outcome.LIVE


def test_a_batch_can_release_when_an_old_block_expired_and_a_new_one_balances(registry):
    old, old_codes = coded(registry, 3)
    registry.expire_blocks(now=later(31))
    new = registry.issue_block(GTIN, "LOT7", 3)
    new_codes = registry.block_codes(new.block_id)
    registry.report_applied(new.block_id, new_codes, [], [])
    registry.release_batch(GTIN, "LOT7")
    assert registry.check(new_codes[0], GTIN, "LOT7").outcome is Outcome.LIVE
    assert registry.check(old_codes[0], GTIN, "LOT7").outcome is Outcome.NEVER_APPLIED


def test_the_expiry_job_writes_to_the_audit_log(pg_clean, signer, permuter):
    from verified.block_expiry import run
    from verified.db import PgCounter
    from verified.pg_registry import PgRegistry
    from verified.serials import SerialIssuer

    class Audit:
        def __init__(self):
            self.rows = []

        def append(self, actor, action, obj):
            self.rows.append((actor, action, obj))

    reg = PgRegistry(pg_clean, SerialIssuer(permuter, PgCounter(pg_clean)), signer, key_id="0")
    reg.register_batch(GTIN, "LOT7")
    block = reg.issue_block(GTIN, "LOT7", 2)
    audit = Audit()
    assert run(pg_clean, audit, now=later(31)) == [block.block_id]
    assert audit.rows[0][:2] == ("system", "block.expired")
    assert block.block_id in audit.rows[0][2]
    assert run(pg_clean, audit, now=later(32)) == []
    assert len(audit.rows) == 1
