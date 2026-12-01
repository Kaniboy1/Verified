"""Accounts and sign-in (ticket D1).

PINs are short, so a slow hash alone is not enough. Three things carry the
weight: a keyed digest first (the pepper, held with the other keys, so a
stolen database cannot be attacked without it), scrypt after that, and a lock
after five wrong tries.
"""

import base64
import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from typing import Optional
from uuid import UUID

import psycopg

from .access import Role
from .audit import AuditLog

MAX_WRONG_TRIES = 5
LOCK_MINUTES = 15
_LOGIN_RE = re.compile(r"^[a-z0-9._@+-]{3,64}$")
_DEFAULT_COST = {"n": 2**14, "r": 8, "p": 1}


class InvalidAccount(ValueError):
    """Bad login or PIN supplied when creating or changing an account."""


class AuthFailed(Exception):
    """Wrong login, wrong PIN, locked or suspended. Callers show one message for
    all of them; `reason` is for the audit log only."""

    def __init__(self, reason: str):
        super().__init__("sign-in failed")
        self.reason = reason


@dataclass(frozen=True)
class Account:
    id: UUID
    login: str
    role: Role
    party_id: Optional[UUID]


def check_pin_policy(pin: str) -> None:
    if not re.fullmatch(r"[0-9]{4,8}", pin):
        raise InvalidAccount("PIN must be 4 to 8 digits")
    if len(set(pin)) == 1:
        raise InvalidAccount("PIN cannot be one repeated digit")
    steps = {int(b) - int(a) for a, b in zip(pin, pin[1:])}
    if steps in ({1}, {-1}):
        raise InvalidAccount("PIN cannot be a run of consecutive digits")


def normalize_login(login: str) -> str:
    value = login.strip().lower()
    if not _LOGIN_RE.match(value):
        raise InvalidAccount("login must be 3 to 64 characters: letters, digits and . _ @ + -")
    return value


class AccountService:
    def __init__(self, dsn: str, pepper: bytes, audit: Optional[AuditLog] = None, cost: Optional[dict] = None):
        if len(pepper) < 16:
            raise ValueError("pepper must be at least 16 bytes")
        self._dsn = dsn
        self._pepper = pepper
        self._audit = audit
        self._cost = cost or _DEFAULT_COST
        # Used to spend the same time on a login that does not exist.
        self._dummy = self._hash("0000")

    # --- hashing ----------------------------------------------------------

    def _digest(self, pin: str) -> bytes:
        return hmac.new(self._pepper, pin.encode(), hashlib.sha256).digest()

    def _hash(self, pin: str) -> str:
        salt = os.urandom(16)
        c = self._cost
        raw = hashlib.scrypt(self._digest(pin), salt=salt, n=c["n"], r=c["r"], p=c["p"], dklen=32)
        enc = lambda b: base64.b64encode(b).decode()  # noqa: E731
        return f"scrypt${c['n']}${c['r']}${c['p']}${enc(salt)}${enc(raw)}"

    def _matches(self, pin: str, stored: str) -> bool:
        try:
            _, n, r, p, salt, expected = stored.split("$")
            raw = hashlib.scrypt(
                self._digest(pin), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p), dklen=32
            )
            return hmac.compare_digest(raw, base64.b64decode(expected))
        except (ValueError, TypeError):
            return False

    def _log(self, actor: str, action: str, obj: str) -> None:
        if self._audit is not None:
            self._audit.append(actor, action, obj)

    # --- accounts ---------------------------------------------------------

    def create_account(
        self, login: str, pin: str, role: Role, actor: str, party_id: Optional[UUID] = None
    ) -> Account:
        login = normalize_login(login)
        check_pin_policy(pin)
        try:
            with psycopg.connect(self._dsn) as conn:
                account_id = conn.execute(
                    "INSERT INTO accounts (login, party_id, role, pin_hash) VALUES (%s,%s,%s,%s) RETURNING id",
                    (login, party_id, role.value, self._hash(pin)),
                ).fetchone()[0]
        except psycopg.errors.UniqueViolation:
            raise InvalidAccount("that login is taken") from None
        self._log(actor, "account.create", f"{login} as {role.value}")
        return Account(account_id, login, role, party_id)

    def authenticate(self, login: str, pin: str) -> Account:
        """Return the account or raise AuthFailed, the same way for every failure."""
        try:
            login = normalize_login(login)
        except InvalidAccount:
            self._matches(pin, self._dummy)
            raise AuthFailed("bad login") from None
        reason = None
        account = None
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute(
                "SELECT id, party_id, role, pin_hash, state, failed_tries,"
                " locked_until IS NOT NULL AND locked_until > now()"
                " FROM accounts WHERE login=%s FOR UPDATE",
                (login,),
            ).fetchone()
            if row is None:
                self._matches(pin, self._dummy)
                reason = "unknown login"
            else:
                id_, party_id, role, pin_hash, state, failed, locked = row
                if locked:
                    reason = "locked"
                elif state != "active":
                    reason = "suspended"
                elif self._matches(pin, pin_hash):
                    conn.execute(
                        "UPDATE accounts SET failed_tries=0, locked_until=NULL WHERE id=%s", (id_,)
                    )
                    account = Account(id_, login, Role(role), party_id)
                else:
                    failed += 1
                    if failed >= MAX_WRONG_TRIES:
                        conn.execute(
                            "UPDATE accounts SET failed_tries=0,"
                            " locked_until = now() + make_interval(mins => %s) WHERE id=%s",
                            (LOCK_MINUTES, id_),
                        )
                        reason = "wrong PIN, account now locked"
                    else:
                        conn.execute("UPDATE accounts SET failed_tries=%s WHERE id=%s", (failed, id_))
                        reason = "wrong PIN"
        if account is not None:
            return account
        self._log(login, "signin.failed", reason)
        raise AuthFailed(reason)

    def change_pin(self, account: Account, old_pin: str, new_pin: str) -> None:
        check_pin_policy(new_pin)
        if new_pin == old_pin:
            raise InvalidAccount("new PIN must differ from the old one")
        self.authenticate(account.login, old_pin)  # counts wrong tries like any sign-in
        with psycopg.connect(self._dsn) as conn:
            conn.execute(
                "UPDATE accounts SET pin_hash=%s, pin_changed_at=now() WHERE id=%s",
                (self._hash(new_pin), account.id),
            )
        self._log(account.login, "account.change_pin", account.login)

    def suspend(self, login: str, actor: str) -> None:
        login = normalize_login(login)
        with psycopg.connect(self._dsn) as conn:
            changed = conn.execute(
                "UPDATE accounts SET state='suspended' WHERE login=%s RETURNING 1", (login,)
            ).fetchone()
        if changed is None:
            raise InvalidAccount("no such account")
        self._log(actor, "account.suspend", login)
