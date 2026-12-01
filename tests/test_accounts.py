"""D1: roles, accounts and sign-in."""

import psycopg
import pytest

from verified.access import PERMISSIONS, PermissionDenied, Role, can, require
from verified.accounts import (
    LOCK_MINUTES,
    MAX_WRONG_TRIES,
    AccountService,
    AuthFailed,
    InvalidAccount,
    check_pin_policy,
)
from verified.audit import AuditLog

PEPPER = b"p" * 32
CHEAP = {"n": 2**4, "r": 8, "p": 1}  # fast scrypt for tests; production uses the default


@pytest.fixture
def service(pg_clean):
    return AccountService(pg_clean, PEPPER, cost=CHEAP)


@pytest.fixture
def conn(pg_clean):
    with psycopg.connect(pg_clean, autocommit=True) as c:
        yield c


def make(service, login="ada@maker.ng", pin="4826", role=Role.MAKER):
    return service.create_account(login, pin, role, actor="admin")


def test_create_then_sign_in(service):
    created = make(service)
    account = service.authenticate("ada@maker.ng", "4826")
    assert account.id == created.id and account.role is Role.MAKER


def test_the_pin_is_never_stored(service, conn):
    make(service, pin="4826")
    stored = conn.execute("SELECT pin_hash FROM accounts").fetchone()[0]
    assert stored.startswith("scrypt$")
    assert "4826" not in stored


def test_same_pin_gives_different_hashes(service, conn):
    make(service, "one@x.ng", "4826")
    make(service, "two@x.ng", "4826")
    hashes = [r[0] for r in conn.execute("SELECT pin_hash FROM accounts")]
    assert hashes[0] != hashes[1]


def test_login_is_not_case_sensitive(service):
    make(service, "Ada@Maker.NG")
    assert service.authenticate("ADA@maker.ng", "4826").login == "ada@maker.ng"


def test_wrong_pin_and_unknown_login_fail_the_same_way(service):
    make(service)
    with pytest.raises(AuthFailed) as wrong:
        service.authenticate("ada@maker.ng", "0000")
    with pytest.raises(AuthFailed) as unknown:
        service.authenticate("nobody@x.ng", "4826")
    assert str(wrong.value) == str(unknown.value) == "sign-in failed"


def test_five_wrong_tries_lock_the_account_even_for_the_right_pin(service):
    make(service)
    for _ in range(MAX_WRONG_TRIES):
        with pytest.raises(AuthFailed):
            service.authenticate("ada@maker.ng", "0000")
    with pytest.raises(AuthFailed) as locked:
        service.authenticate("ada@maker.ng", "4826")
    assert locked.value.reason == "locked"


def test_lock_ends_and_the_count_starts_again(service, conn):
    make(service)
    for _ in range(MAX_WRONG_TRIES):
        with pytest.raises(AuthFailed):
            service.authenticate("ada@maker.ng", "0000")
    conn.execute("UPDATE accounts SET locked_until = now() - interval '1 minute'")
    assert service.authenticate("ada@maker.ng", "4826")
    assert conn.execute("SELECT failed_tries FROM accounts").fetchone()[0] == 0


def test_lock_lasts_the_set_time(service, conn):
    make(service)
    for _ in range(MAX_WRONG_TRIES):
        with pytest.raises(AuthFailed):
            service.authenticate("ada@maker.ng", "0000")
    minutes = conn.execute(
        "SELECT extract(epoch FROM locked_until - now()) / 60 FROM accounts"
    ).fetchone()[0]
    assert LOCK_MINUTES - 1 < float(minutes) <= LOCK_MINUTES


def test_a_right_pin_resets_the_wrong_count(service):
    make(service)
    for _ in range(MAX_WRONG_TRIES - 1):
        with pytest.raises(AuthFailed):
            service.authenticate("ada@maker.ng", "0000")
    service.authenticate("ada@maker.ng", "4826")
    for _ in range(MAX_WRONG_TRIES - 1):
        with pytest.raises(AuthFailed):
            service.authenticate("ada@maker.ng", "0000")
    assert service.authenticate("ada@maker.ng", "4826")


def test_one_account_locking_does_not_lock_another(service):
    make(service, "a@x.ng")
    make(service, "b@x.ng")
    for _ in range(MAX_WRONG_TRIES):
        with pytest.raises(AuthFailed):
            service.authenticate("a@x.ng", "0000")
    assert service.authenticate("b@x.ng", "4826")


def test_a_suspended_account_cannot_sign_in(service):
    make(service)
    service.suspend("ada@maker.ng", actor="admin")
    with pytest.raises(AuthFailed) as err:
        service.authenticate("ada@maker.ng", "4826")
    assert err.value.reason == "suspended"


def test_a_stolen_database_is_no_use_without_the_pepper(service, pg_clean):
    make(service)
    other = AccountService(pg_clean, b"q" * 32, cost=CHEAP)
    with pytest.raises(AuthFailed):
        other.authenticate("ada@maker.ng", "4826")


@pytest.mark.parametrize("bad", ["", "123", "123456789", "12ab", "1111", "1234", "9876", "12 34"])
def test_weak_or_malformed_pins_are_refused(bad):
    with pytest.raises(InvalidAccount):
        check_pin_policy(bad)


@pytest.mark.parametrize("good", ["4826", "135790", "70315"])
def test_ordinary_pins_pass_the_policy(good):
    check_pin_policy(good)


@pytest.mark.parametrize("bad", ["ab", "has space", "x" * 65, ""])
def test_bad_logins_are_refused(service, bad):
    with pytest.raises(InvalidAccount):
        make(service, bad)


def test_a_login_cannot_be_used_twice(service):
    make(service)
    with pytest.raises(InvalidAccount):
        make(service, "ADA@maker.ng")


def test_change_pin_needs_the_old_pin_and_a_different_new_one(service):
    account = make(service)
    with pytest.raises(AuthFailed):
        service.change_pin(account, "0000", "7351")
    with pytest.raises(InvalidAccount):
        service.change_pin(account, "4826", "4826")
    service.change_pin(account, "4826", "7351")
    assert service.authenticate("ada@maker.ng", "7351")
    with pytest.raises(AuthFailed):
        service.authenticate("ada@maker.ng", "4826")


def test_an_account_can_belong_to_a_party(service, conn):
    party = conn.execute("INSERT INTO parties (name) VALUES ('Ada Foods') RETURNING id").fetchone()[0]
    created = service.create_account("ada@foods.ng", "4826", Role.MAKER, "admin", party_id=party)
    assert service.authenticate("ada@foods.ng", "4826").party_id == created.party_id == party


def test_sign_in_events_reach_the_audit_log_without_the_pin(pg_clean):
    with psycopg.connect(pg_clean, autocommit=True) as c:
        c.execute("ALTER TABLE audit_log DISABLE TRIGGER USER")
        c.execute("DELETE FROM audit_log")
        c.execute("ALTER SEQUENCE audit_log_id_seq RESTART WITH 1")
        c.execute("ALTER TABLE audit_log ENABLE TRIGGER USER")
    audit = AuditLog(pg_clean, b"a" * 32)
    service = AccountService(pg_clean, PEPPER, audit=audit, cost=CHEAP)
    make(service)
    for _ in range(MAX_WRONG_TRIES):
        with pytest.raises(AuthFailed):
            service.authenticate("ada@maker.ng", "0000")
    with psycopg.connect(pg_clean) as c:
        rows = c.execute("SELECT actor, action, object FROM audit_log ORDER BY id").fetchall()
    assert rows[0][1] == "account.create"
    assert [r[1] for r in rows[1:]] == ["signin.failed"] * MAX_WRONG_TRIES
    assert "locked" in rows[-1][2]
    assert not any("0000" in "".join(r) or "4826" in "".join(r) for r in rows)
    assert audit.verify().ok


# --- roles ---------------------------------------------------------------


def test_only_admins_create_and_suspend_accounts():
    for role in Role:
        assert can(role, "account.create") == (role is Role.ADMIN)
        assert can(role, "account.suspend") == (role is Role.ADMIN)


def test_everyone_can_change_their_own_pin():
    assert all(can(role, "account.change_own_pin") for role in Role)


def test_makers_release_batches_but_cannot_approve_parties_or_sell():
    assert can(Role.MAKER, "batch.release")
    assert not can(Role.MAKER, "party.approve")
    assert not can(Role.MAKER, "sale.record")


def test_only_regulators_approve_parties_and_handle_cases():
    for permission in ("party.approve", "case.view", "case.update"):
        assert [r for r in Role if can(r, permission)] == [Role.REGULATOR]


def test_sellers_record_sales_and_makers_do_not():
    assert {r for r in Role if can(r, "sale.record")} == {Role.RETAILER, Role.VENDOR, Role.VENUE}


def test_audit_is_for_admins_and_regulators_only():
    assert {r for r in Role if can(r, "audit.read")} == {Role.ADMIN, Role.REGULATOR}


def test_require_raises_and_unknown_permissions_are_errors():
    require(Role.REGULATOR, "case.view")
    with pytest.raises(PermissionDenied):
        require(Role.VENDOR, "batch.release")
    with pytest.raises(KeyError):
        can(Role.ADMIN, "launch.rockets")


def test_every_permission_names_real_roles_and_no_role_is_empty_handed():
    assert all(roles <= set(Role) and roles for roles in PERMISSIONS.values())
    for role in Role:
        assert any(role in roles for roles in PERMISSIONS.values())
