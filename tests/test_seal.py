import pytest

from verified.seal import (
    MAX_WRONG_TRIES,
    SEAL_DIGITS,
    KeyedHasher,
    SealGuard,
    SealResult,
    generate_seal_code,
)


@pytest.fixture
def hasher():
    return KeyedHasher({"seal": {1: b"s" * 32, 2: b"t" * 32}}, {"seal": 1})


def test_seal_code_has_10_digits():
    code = generate_seal_code()
    assert len(code) == SEAL_DIGITS == 10
    assert code.isdigit()


def test_hash_is_versioned_and_verifies(hasher):
    stored = hasher.hash("seal", "1234567890")
    assert stored.startswith("v1:")
    assert "1234567890" not in stored
    assert hasher.verify("seal", "1234567890", stored)
    assert not hasher.verify("seal", "1234567891", stored)


def test_old_hashes_still_verify_after_a_new_key_version():
    keys = {"seal": {1: b"s" * 32, 2: b"t" * 32}}
    old = KeyedHasher(keys, {"seal": 1}).hash("seal", "5555555555")
    new = KeyedHasher(keys, {"seal": 2})
    assert new.verify("seal", "5555555555", old)
    assert new.hash("seal", "5555555555").startswith("v2:")


def test_sixth_attempt_is_refused_for_that_account_only(hasher):
    guard = SealGuard(hasher)
    stored = hasher.hash("seal", "1234567890")
    for _ in range(MAX_WRONG_TRIES):
        assert guard.enter("acc-a", "C1", "0000000000", stored) is SealResult.WRONG
    # even the right code is refused now
    assert guard.enter("acc-a", "C1", "1234567890", stored) is SealResult.LOCKED
    # another account is not locked out, so a rival cannot lock a competitor
    assert guard.enter("acc-b", "C1", "1234567890", stored) is SealResult.OK


def test_lock_is_per_carton(hasher):
    guard = SealGuard(hasher)
    stored = hasher.hash("seal", "1234567890")
    for _ in range(MAX_WRONG_TRIES):
        guard.enter("acc-a", "C1", "0", stored)
    assert guard.enter("acc-a", "C2", "1234567890", stored) is SealResult.OK


def test_custodian_can_unlock(hasher):
    guard = SealGuard(hasher)
    stored = hasher.hash("seal", "1234567890")
    for _ in range(MAX_WRONG_TRIES):
        guard.enter("acc-a", "C1", "0", stored)
    guard.unlock("acc-a", "C1")
    assert guard.enter("acc-a", "C1", "1234567890", stored) is SealResult.OK


def test_success_resets_the_wrong_count(hasher):
    guard = SealGuard(hasher)
    stored = hasher.hash("seal", "1234567890")
    for _ in range(MAX_WRONG_TRIES - 1):
        guard.enter("acc-a", "C1", "0", stored)
    assert guard.enter("acc-a", "C1", "1234567890", stored) is SealResult.OK
    for _ in range(MAX_WRONG_TRIES - 1):
        assert guard.enter("acc-a", "C1", "0", stored) is SealResult.WRONG
