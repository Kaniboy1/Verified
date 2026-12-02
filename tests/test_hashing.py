"""D3: the keyed hashing service."""

import pytest

from verified.hashing import DATA_TYPES, HashingError, KeyedHashService
from verified.interfaces import SoftwareHasher
from verified.seal import KeyedHasher, SealGuard, SealResult
from verified.vault import SoftwareVault, new_master_key
from tests.conftest import PERM_KEY

K = {"short_code": {1: b"a" * 32, 2: b"b" * 32}, "seal": {1: b"c" * 32}}


@pytest.fixture
def svc():
    return KeyedHashService(K, {"short_code": 1, "seal": 1})


def test_hash_is_versioned_and_checks(svc):
    h = svc.hash("seal", "1234567890")
    assert h.startswith("v1:") and len(h) == 3 + 64
    assert svc.verify("seal", "1234567890", h)
    assert not svc.verify("seal", "1234567891", h)


def test_each_data_type_is_separate(svc):
    value = "1234567890"
    assert svc.hash("seal", value) != svc.hash("short_code", value)
    assert not svc.verify("short_code", value, svc.hash("seal", value))


def test_a_new_version_leaves_old_hashes_checkable(svc):
    old = svc.hash("short_code", "0000111122223333")
    rolled = KeyedHashService(K, {"short_code": 2, "seal": 1})
    assert rolled.verify("short_code", "0000111122223333", old)
    assert rolled.needs_rehash("short_code", old)
    new = rolled.hash("short_code", "0000111122223333")
    assert new.startswith("v2:") and not rolled.needs_rehash("short_code", new)


def test_a_version_without_a_key_does_not_verify(svc):
    assert not svc.verify("seal", "x", "v9:" + "0" * 64)


def test_garbage_stored_values_do_not_verify_or_raise(svc):
    for bad in ("", "nonsense", "v:abc", "vx:abc", "v1:", ":abc"):
        assert not svc.verify("seal", "x", bad)


def test_unknown_or_unkeyed_types_are_refused(svc):
    with pytest.raises(HashingError):
        svc.hash("pin", "1234")
    only_seal = KeyedHashService({"seal": {1: b"c" * 32}}, {"seal": 1})
    with pytest.raises(HashingError):
        only_seal.hash("short_code", "x")
    with pytest.raises(HashingError):
        KeyedHashService({"pin": {1: b"c" * 32}}, {"pin": 1})


def test_keys_are_checked_when_the_service_is_built():
    with pytest.raises(HashingError, match="16 bytes"):
        KeyedHashService({"seal": {1: b"short"}}, {"seal": 1})
    with pytest.raises(HashingError, match="current"):
        KeyedHashService({"seal": {1: b"c" * 32}}, {"seal": 2})
    with pytest.raises(HashingError, match="reuses"):
        KeyedHashService({"seal": {1: b"c" * 32}, "short_code": {1: b"c" * 32}},
                         {"seal": 1, "short_code": 1})
    with pytest.raises(HashingError, match="reuses"):
        KeyedHashService({"seal": {1: b"c" * 32, 2: b"c" * 32}}, {"seal": 1})


def test_service_does_not_show_keys(svc):
    assert "aaaa" not in repr(svc) and repr(svc).count("v") >= 2


def test_short_code_hashes_match_the_ones_already_stored(svc):
    """Moving to the service must not change a single stored short-code hash."""
    old = SoftwareHasher(b"a" * 32)
    assert svc.short_code_hasher().hash_short_code("8572437603995598") == old.hash_short_code("8572437603995598")


def test_data_types_have_distinct_tags():
    assert len(set(DATA_TYPES.values())) == len(DATA_TYPES)


def test_the_seal_guard_runs_on_the_service(svc):
    assert KeyedHasher is KeyedHashService
    guard = SealGuard(svc)
    stored = svc.hash("seal", "1234567890")
    assert guard.enter("acct", "carton", "1234567890", stored) is SealResult.OK
    for _ in range(5):
        result = guard.enter("acct", "carton", "0000000000", stored)
    assert result is SealResult.WRONG and guard.is_locked("acct", "carton")


def test_the_vault_builds_the_service(tmp_path):
    master = new_master_key()
    vault = SoftwareVault.create(
        str(tmp_path / "v"), master, signing={"0": b"k" * 32}, current_signing="0", permutation=PERM_KEY,
        short_code={"1": b"s" * 32}, current_short_code="1", seal={"1": b"l" * 32}, current_seal="1",
    )
    svc = vault.hash_service()
    assert svc.data_types() == ["seal", "short_code"]
    assert svc.short_code_hasher().hash_short_code("1" * 16) == vault.hasher().hash_short_code("1" * 16)
    again = SoftwareVault.open(str(tmp_path / "v"), master).hash_service()
    assert again.verify("seal", "1234567890", svc.hash("seal", "1234567890"))


def test_an_older_vault_without_a_seal_key_still_opens(tmp_path):
    vault = SoftwareVault.create(
        str(tmp_path / "v"), new_master_key(), signing={"0": b"k" * 32}, current_signing="0",
        permutation=PERM_KEY, short_code={"1": b"s" * 32}, current_short_code="1",
    )
    svc = vault.hash_service()
    assert svc.data_types() == ["short_code"]
    with pytest.raises(HashingError):
        svc.hash("seal", "1234567890")


def test_vault_checks_the_seal_key_input(tmp_path):
    from verified.vault import VaultError

    with pytest.raises(VaultError):
        SoftwareVault.create(str(tmp_path / "v"), new_master_key(), signing={"0": b"k" * 32},
                             current_signing="0", permutation=PERM_KEY, seal={"1": b"l" * 32},
                             current_seal="2")
