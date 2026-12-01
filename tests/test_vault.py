"""E1: the software key vault."""

import os
import stat

import pytest

from verified.codes import build_code
from verified.interfaces import SoftwarePermuter, SoftwareSigner
from verified.vault import MASTER_BYTES, SoftwareVault, VaultError, WrongMasterKey, new_master_key
from tests.conftest import GTIN, PERM_KEY

SIGN0 = b"k" * 32
SIGN1 = b"j" * 32
SHORT = b"s" * 32


@pytest.fixture
def master():
    return new_master_key()


@pytest.fixture
def vault_path(tmp_path):
    return str(tmp_path / "vault.bin")


@pytest.fixture
def vault(vault_path, master):
    return SoftwareVault.create(
        vault_path, master, signing={"0": SIGN0, "1": SIGN1}, current_signing="0",
        permutation=PERM_KEY, short_code={"1": SHORT}, current_short_code="1",
        audit=b"a" * 32, pepper=b"p" * 32,
    )


def test_master_key_is_32_random_bytes():
    a, b = new_master_key(), new_master_key()
    assert len(a) == MASTER_BYTES and a != b


def test_vault_signs_exactly_like_the_plain_signer(vault):
    """Keys moved into the vault change nothing: codes already issued still verify."""
    plain = SoftwareSigner({"0": SIGN0, "1": SIGN1})
    vs = vault.signer()
    assert vs.sign("0", b"message") == plain.sign("0", b"message")
    assert build_code("0" * 11, "0", GTIN, "LOT1", vs) == build_code("0" * 11, "0", GTIN, "LOT1", plain)
    assert vs.has_key("1") and not vs.has_key("2")


def test_vault_permuter_and_hasher_match_the_plain_ones(vault):
    assert vault.permuter().permute(12345) == SoftwarePermuter(PERM_KEY).permute(12345)
    from verified.interfaces import SoftwareHasher

    assert vault.hasher().hash_short_code("1" * 16) == SoftwareHasher(SHORT).hash_short_code("1" * 16)
    assert vault.audit_key() == b"a" * 32 and vault.pepper() == b"p" * 32


def test_file_holds_no_plain_key_and_is_private(vault, vault_path):
    blob = open(vault_path, "rb").read()
    for secret in (SIGN0, SIGN1, SHORT, PERM_KEY):
        assert secret not in blob and secret.hex().encode() not in blob
    assert stat.S_IMODE(os.stat(vault_path).st_mode) == 0o600


def test_reopens_with_the_master_key(vault, vault_path, master):
    again = SoftwareVault.open(vault_path, master)
    assert again.signing_key_ids() == ["0", "1"] and again.current_signing_id == "0"


def test_wrong_master_key_does_not_open(vault, vault_path):
    with pytest.raises(WrongMasterKey):
        SoftwareVault.open(vault_path, new_master_key())


def test_a_changed_file_does_not_open(vault, vault_path, master):
    blob = bytearray(open(vault_path, "rb").read())
    blob[-5] ^= 0x01
    open(vault_path, "wb").write(bytes(blob))
    with pytest.raises(WrongMasterKey):
        SoftwareVault.open(vault_path, master)


def test_a_file_that_is_not_a_vault_is_refused(tmp_path, master):
    path = tmp_path / "x"
    path.write_bytes(b"hello" * 20)
    with pytest.raises(VaultError):
        SoftwareVault.open(str(path), master)


def test_create_never_overwrites(vault, vault_path, master):
    with pytest.raises(VaultError):
        SoftwareVault.create(vault_path, master, signing={"0": SIGN0}, current_signing="0", permutation=PERM_KEY)


def test_create_checks_its_inputs(tmp_path, master):
    p = str(tmp_path / "v")
    with pytest.raises(VaultError):
        SoftwareVault.create(p, b"short", signing={"0": SIGN0}, current_signing="0", permutation=PERM_KEY)
    with pytest.raises(VaultError):
        SoftwareVault.create(p, master, signing={"0": SIGN0}, current_signing="9", permutation=PERM_KEY)
    with pytest.raises(VaultError):
        SoftwareVault.create(p, master, signing={"I": SIGN0}, current_signing="I", permutation=PERM_KEY)


def test_signer_does_not_show_keys(vault):
    text = repr(vault.signer())
    assert SIGN0.hex() not in text and "k" * 8 not in text


def test_key_lifecycle(vault, vault_path, master):
    vault.add_signing_key("2")
    assert "2" in vault.signing_key_ids() and vault.key_state("2") == "active"
    with pytest.raises(VaultError):
        vault.add_signing_key("2")
    with pytest.raises(VaultError):
        vault.retire_signing_key("0")  # still the current key
    vault.set_current_signing("2")
    vault.retire_signing_key("0")
    assert vault.key_state("0") == "retired" and vault.signer().has_key("0")  # still verifies
    with pytest.raises(VaultError):
        vault.set_current_signing("0")
    with pytest.raises(VaultError):
        vault.destroy_signing_key("1")  # not retired
    vault.destroy_signing_key("0")
    assert not vault.signer().has_key("0") and vault.key_state("0") == "destroyed"
    with pytest.raises(VaultError):
        vault.add_signing_key("0")  # an ID is never reused
    # and every change was written to the file
    again = SoftwareVault.open(vault_path, master)
    assert again.current_signing_id == "2" and again.signing_key_ids() == ["1", "2"]


def test_new_keys_are_random_and_unseen(vault):
    vault.add_signing_key("2")
    vault.add_signing_key("3")
    s = vault.signer()
    assert s.sign("2", b"m") != s.sign("3", b"m")


def test_a_failed_write_leaves_the_old_vault(vault, vault_path, master, monkeypatch):
    before = open(vault_path, "rb").read()
    monkeypatch.setattr(os, "replace", lambda *a, **k: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(OSError):
        vault.add_signing_key("2")
    assert open(vault_path, "rb").read() == before
    assert not [f for f in os.listdir(os.path.dirname(vault_path)) if f.startswith(".vault-")]


def test_no_hasher_without_short_code_keys(tmp_path, master):
    v = SoftwareVault.create(str(tmp_path / "v"), master, signing={"0": SIGN0}, current_signing="0", permutation=PERM_KEY)
    assert v.hasher() is None and v.audit_key() is None
