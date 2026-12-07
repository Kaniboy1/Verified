"""J5: the line-key command line and its settings, end to end with a software YubiKey."""
import base64
import hashlib
import json

import psycopg
import pytest

from tests.conftest import GTIN, PERM_KEY
from tests.test_piv_attest import World, der
from verified import linectl
from verified.block_wrap import open_block
from verified.db import PgCounter
from verified.interfaces import SoftwareHasher, SoftwarePermuter, SoftwareSigner
from verified.line_service import LineConfigError, build_line_keys
from verified.pg_registry import PgRegistry
from verified.registry import SerialIssuer


@pytest.fixture
def env(pg_clean, tmp_path, monkeypatch):
    w = World()
    roots = tmp_path / "piv"
    roots.mkdir()
    (roots / "root.cer").write_bytes(der(w.root))
    fp = hashlib.sha256(der(w.root)).hexdigest()
    approvals = tmp_path / "piv.json"
    approvals.write_text(json.dumps({"approved": [{"sha256": fp, "name": "Yubico", "approved_by": "Auditor", "date": "2026-12-07"}]}))
    vals = {
        "VERIFIED_DSN": pg_clean,
        "VERIFIED_LINE_CA_FILE": str(tmp_path / "ca.pem"),
        "VERIFIED_LINE_SECRET_FILE": str(tmp_path / "secret"),
        "VERIFIED_LINE_ATTESTORS": "piv",
        "VERIFIED_PIV_ROOTS_DIR": str(roots),
        "VERIFIED_PIV_APPROVALS": str(approvals),
        "VERIFIED_AUDIT_KEY": "aa" * 32,
        "VERIFIED_SIGNING_KEYS": "0:" + (b"k" * 32).hex(),
        "VERIFIED_CURRENT_KEY": "0",
        "VERIFIED_FF1_KEY": PERM_KEY.hex(),
        "VERIFIED_SHORT_CODE_KEY": (b"h" * 32).hex(),
    }
    for k, v in vals.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("VERIFIED_VAULT_FILE", raising=False)
    return w, vals


def run(*argv):
    return linectl.main(list(argv))


def test_full_flow_register_certify_check_seal_revoke(env, pg_clean, tmp_path, capsys):
    w, _ = env
    with psycopg.connect(pg_clean) as c:
        party = str(c.execute("INSERT INTO parties (name, roles) VALUES ('Maker','{maker}') RETURNING id").fetchone()[0])
    assert run("init") == 0
    assert run("--actor", "admin1", "add-line", party, "Line 1") == 0
    line = capsys.readouterr().out.strip().splitlines()[-1]
    assert run("challenge", line) == 0
    challenge = capsys.readouterr().out.strip()
    ev = tmp_path / "ev.json"
    ev.write_bytes(w.evidence(challenge=base64.b64decode(challenge)))
    assert run("--actor", "admin1", "register", line, "piv", w.point.hex(), str(ev), challenge) == 0
    key_id = capsys.readouterr().out.strip().splitlines()[-1]
    assert run("check", key_id, GTIN) == 1                                  # not certified yet
    assert run("--actor", "admin1", "certify", key_id, "auditor1", GTIN) == 0
    assert run("check", key_id, GTIN) == 0
    # seal a block to the key and open it with the key's private half
    reg = PgRegistry(pg_clean, SerialIssuer(SoftwarePermuter(PERM_KEY), PgCounter(pg_clean)),
                     SoftwareSigner({"0": b"k" * 32}), key_id="0", hasher=SoftwareHasher(b"h" * 32))
    reg.register_batch(GTIN, "LOT7")
    block_id = reg.issue_block(GTIN, "LOT7", 3).block_id
    out = tmp_path / "block.env"
    assert run("seal", block_id, key_id, str(out)) == 0
    assert len(open_block(out.read_bytes(), w.key)) == 3
    assert run("seal", block_id, key_id, str(out)) == 1                     # will not overwrite a file
    assert run("--actor", "admin1", "revoke", key_id, "lost", "--compromised-at", "2026-12-01T00:00:00+00:00") == 0
    assert run("check", key_id, GTIN) == 1
    capsys.readouterr()
    assert run("list") == 0
    assert "revoked" in capsys.readouterr().out
    with psycopg.connect(pg_clean) as c:
        actions = [r[0] for r in c.execute("SELECT action FROM audit_log ORDER BY id").fetchall()]
    assert "line_key.registered" in actions and "line_key.revoked" in actions and "block.sealed" in actions


def test_wrong_challenge_or_forged_proof_refused_by_cli(env, pg_clean, tmp_path, capsys):
    w, _ = env
    with psycopg.connect(pg_clean) as c:
        party = str(c.execute("INSERT INTO parties (name, roles) VALUES ('Maker','{maker}') RETURNING id").fetchone()[0])
    run("init")
    run("add-line", party, "L")
    line = capsys.readouterr().out.strip().splitlines()[-1]
    run("challenge", line)
    challenge = capsys.readouterr().out.strip()
    other = World()
    ev = tmp_path / "ev.json"
    ev.write_bytes(other.evidence(challenge=base64.b64decode(challenge)))
    assert run("register", line, "piv", other.point.hex(), str(ev), challenge) == 1


def test_kinds_not_switched_on_are_refused(env, pg_clean, tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("VERIFIED_LINE_ATTESTORS")
    run("init")
    lk = build_line_keys()
    from verified.line_keys import AttestationError
    with pytest.raises(AttestationError, match="no verifier"):
        lk.register_key("00000000-0000-0000-0000-000000000000", "test", b"\x04" + b"\0" * 64, b"{}", b"c" * 40, "x")


def test_config_mistakes_are_named(env, monkeypatch, tmp_path):
    run("init")
    monkeypatch.setenv("VERIFIED_LINE_ATTESTORS", "test")
    with pytest.raises(LineConfigError, match="unknown proof kind"):
        build_line_keys()
    monkeypatch.setenv("VERIFIED_LINE_ATTESTORS", "tpm")
    with pytest.raises(LineConfigError, match="VERIFIED_TPM_ROOTS_DIR"):
        build_line_keys()
    empty = tmp_path / "empty"
    empty.mkdir()
    ap = tmp_path / "none.json"
    ap.write_text('{"approved": []}')
    monkeypatch.setenv("VERIFIED_LINE_ATTESTORS", "piv")
    monkeypatch.setenv("VERIFIED_PIV_ROOTS_DIR", str(empty))
    monkeypatch.setenv("VERIFIED_PIV_APPROVALS", str(ap))
    with pytest.raises(LineConfigError, match="no approved roots"):
        build_line_keys()
    monkeypatch.delenv("VERIFIED_LINE_CA_FILE")
    with pytest.raises(LineConfigError, match="VERIFIED_LINE_CA_FILE"):
        build_line_keys()


def test_init_never_overwrites_keys(env, capsys):
    assert run("init") == 0
    assert run("init") == 1
    assert run("ca-public") == 0
    assert "BEGIN PUBLIC KEY" in capsys.readouterr().out
