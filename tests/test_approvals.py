"""E1: two-person approval for key changes."""

import pytest

from verified.access import PermissionDenied, Role
from verified.accounts import AccountService, AuthFailed
from verified.approvals import APPROVALS_NEEDED, ApprovalError, KeyApprovals
from verified.audit import AuditLog
from verified.vault import SoftwareVault, new_master_key
from tests.conftest import GTIN, PERM_KEY

CHEAP = {"n": 2**4, "r": 8, "p": 1}
PINS = {"ada@admin.ng": "4826", "bola@admin.ng": "5937", "chi@admin.ng": "7149"}


@pytest.fixture
def setup(pg_clean, tmp_path):
    audit = AuditLog(pg_clean, b"a" * 32)
    accounts = AccountService(pg_clean, b"p" * 32, audit=audit, cost=CHEAP)
    for login, pin in PINS.items():
        accounts.create_account(login, pin, Role.ADMIN, actor="test")
    accounts.create_account("dayo@maker.ng", "2583", Role.MAKER, actor="test")
    vault = SoftwareVault.create(
        str(tmp_path / "vault.bin"), new_master_key(), signing={"0": b"k" * 32}, current_signing="0",
        permutation=PERM_KEY,
    )
    return KeyApprovals(pg_clean, accounts, audit, vault), vault, audit, pg_clean


def ask(approvals, who="ada@admin.ng", action="add_signing_key", key_id="1"):
    return approvals.request(who, PINS[who], action, key_id, "yearly rotation")


def test_two_different_people_approve_and_the_key_is_made(setup):
    approvals, vault, audit, _ = setup
    rid = ask(approvals)
    assert approvals.approve(rid, "ada@admin.ng", PINS["ada@admin.ng"]) == 1
    assert approvals.approve(rid, "bola@admin.ng", PINS["bola@admin.ng"]) == 2
    approvals.execute(rid, "chi@admin.ng", PINS["chi@admin.ng"])
    assert "1" in vault.signing_key_ids()
    assert audit.verify().ok


def test_one_approval_is_not_enough(setup):
    approvals, vault, _, _ = setup
    rid = ask(approvals)
    approvals.approve(rid, "ada@admin.ng", PINS["ada@admin.ng"])
    with pytest.raises(ApprovalError, match="needs 2"):
        approvals.execute(rid, "ada@admin.ng", PINS["ada@admin.ng"])
    assert "1" not in vault.signing_key_ids()


def test_the_same_person_cannot_approve_twice(setup):
    approvals, _, _, _ = setup
    rid = ask(approvals)
    approvals.approve(rid, "ada@admin.ng", PINS["ada@admin.ng"])
    with pytest.raises(ApprovalError, match="already approved"):
        approvals.approve(rid, "ada@admin.ng", PINS["ada@admin.ng"])


def test_a_wrong_pin_counts_for_nothing(setup):
    approvals, _, _, _ = setup
    rid = ask(approvals)
    with pytest.raises(AuthFailed):
        approvals.approve(rid, "bola@admin.ng", "0000")


def test_only_the_right_role_may_ask_or_approve(setup):
    approvals, _, audit, _ = setup
    with pytest.raises(PermissionDenied):
        approvals.request("dayo@maker.ng", "2583", "add_signing_key", "1", "yearly rotation")
    rid = ask(approvals)
    with pytest.raises(PermissionDenied):
        approvals.approve(rid, "dayo@maker.ng", "2583")
    assert audit.verify().ok


def test_a_request_that_could_never_work_is_refused(setup):
    approvals, _, _, _ = setup
    with pytest.raises(ApprovalError):
        ask(approvals, key_id="0")  # already exists
    with pytest.raises(ApprovalError):
        ask(approvals, action="retire_signing_key", key_id="0")  # current key
    with pytest.raises(ApprovalError):
        ask(approvals, action="destroy_signing_key", key_id="0")  # not retired
    with pytest.raises(ApprovalError):
        ask(approvals, action="set_current_signing", key_id="7")  # unknown
    with pytest.raises(ApprovalError):
        ask(approvals, action="export_key", key_id="0")


def test_an_old_request_expires(setup):
    import psycopg

    approvals, vault, _, dsn = setup
    rid = ask(approvals)
    approvals.approve(rid, "ada@admin.ng", PINS["ada@admin.ng"])
    approvals.approve(rid, "bola@admin.ng", PINS["bola@admin.ng"])
    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute("UPDATE key_requests SET expires_at = now() - interval '1 minute'")
    with pytest.raises(ApprovalError, match="expired"):
        approvals.execute(rid, "chi@admin.ng", PINS["chi@admin.ng"])
    assert "1" not in vault.signing_key_ids()


def test_a_request_runs_once(setup):
    approvals, _, _, _ = setup
    rid = ask(approvals)
    approvals.approve(rid, "ada@admin.ng", PINS["ada@admin.ng"])
    approvals.approve(rid, "bola@admin.ng", PINS["bola@admin.ng"])
    approvals.execute(rid, "ada@admin.ng", PINS["ada@admin.ng"])
    with pytest.raises(ApprovalError, match="closed"):
        approvals.execute(rid, "ada@admin.ng", PINS["ada@admin.ng"])


def run(approvals, action, key_id):
    rid = ask(approvals, action=action, key_id=key_id)
    approvals.approve(rid, "ada@admin.ng", PINS["ada@admin.ng"])
    approvals.approve(rid, "bola@admin.ng", PINS["bola@admin.ng"])
    approvals.execute(rid, "chi@admin.ng", PINS["chi@admin.ng"])


def test_yearly_rotation_and_a_key_with_live_codes_is_not_destroyed(setup):
    from verified.db import PgCounter
    from verified.pg_registry import PgRegistry
    from verified.serials import SerialIssuer

    approvals, vault, audit, dsn = setup
    reg = PgRegistry(dsn, SerialIssuer(vault.permuter(), PgCounter(dsn)), vault.signer(), "0")
    reg.register_batch(GTIN, "LOT42")
    block = reg.issue_block(GTIN, "LOT42", 2)
    codes = reg.block_codes(block.block_id)
    reg.report_applied(block.block_id, codes, [])
    reg.release_batch(GTIN, "LOT42")

    run(approvals, "add_signing_key", "1")
    run(approvals, "set_current_signing", "1")
    run(approvals, "retire_signing_key", "0")
    assert vault.current_signing_id == "1" and vault.key_state("0") == "retired"
    # the retired key still checks the codes issued under it
    from verified.codes import verify_signature

    assert verify_signature(codes[0], GTIN, "LOT42", vault.signer())

    rid = ask(approvals, action="destroy_signing_key", key_id="0")
    approvals.approve(rid, "ada@admin.ng", PINS["ada@admin.ng"])
    approvals.approve(rid, "bola@admin.ng", PINS["bola@admin.ng"])
    with pytest.raises(ApprovalError, match="still live"):
        approvals.execute(rid, "chi@admin.ng", PINS["chi@admin.ng"])
    assert vault.signer().has_key("0")
    assert audit.verify().ok


def test_every_step_is_in_the_audit_log(setup):
    import psycopg

    approvals, _, _, dsn = setup
    run(approvals, "add_signing_key", "1")
    with psycopg.connect(dsn) as c:
        actions = [r[0] for r in c.execute("SELECT action FROM audit_log ORDER BY id")]
    assert actions[-4:] == ["key.request", "key.approve", "key.approve", "key.execute"]


def test_approvals_needed_is_two():
    assert APPROVALS_NEEDED == 2
