"""E1: the vault command line."""

import os

from verified import vaultctl
from verified.vault import SoftwareVault


def test_init_list_and_import_never_print_keys(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("VERIFIED_VAULT_FILE", str(tmp_path / "v.bin"))
    monkeypatch.setenv("VERIFIED_VAULT_MASTER_FILE", str(tmp_path / "master"))
    assert vaultctl.main(["init"]) == 0
    assert vaultctl.main(["list"]) == 0
    out = capsys.readouterr().out
    assert "signing key 0: active  (current)" in out
    master_hex = open(tmp_path / "master").read().strip()
    assert master_hex not in out
    assert oct(os.stat(tmp_path / "master").st_mode & 0o777) == "0o400"
    # it will not run twice over the same files
    assert vaultctl.main(["init"]) == 1


def test_import_env_keeps_the_keys_unchanged(tmp_path, monkeypatch):
    monkeypatch.setenv("VERIFIED_VAULT_FILE", str(tmp_path / "v.bin"))
    monkeypatch.setenv("VERIFIED_VAULT_MASTER_FILE", str(tmp_path / "master"))
    monkeypatch.setenv("VERIFIED_SIGNING_KEYS", "0:" + "ab" * 32 + ",1:" + "cd" * 32)
    monkeypatch.setenv("VERIFIED_CURRENT_KEY", "1")
    monkeypatch.setenv("VERIFIED_FF1_KEY", "2b7e151628aed2a6abf7158809cf4f3c")
    monkeypatch.setenv("VERIFIED_SHORT_CODE_KEY", "ef" * 32)
    assert vaultctl.main(["import-env"]) == 0
    v = SoftwareVault.open(str(tmp_path / "v.bin"), bytes.fromhex(open(tmp_path / "master").read().strip()))
    from verified.interfaces import SoftwareHasher, SoftwarePermuter, SoftwareSigner

    assert v.current_signing_id == "1"
    assert v.signer().sign("0", b"m") == SoftwareSigner({"0": bytes.fromhex("ab" * 32)}).sign("0", b"m")
    assert v.permuter().permute(99) == SoftwarePermuter(bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")).permute(99)
    assert v.hasher().hash_short_code("1" * 16) == SoftwareHasher(bytes.fromhex("ef" * 32)).hash_short_code("1" * 16)
