"""Two-person approval for key changes (ticket E1).

Adding, switching, retiring or destroying a signing key needs two different
people to approve it, each signing in with their own PIN, and every step goes
into the hash-chained audit log. Neither the request nor the approvals carry
key material: the vault makes new keys itself and never shows them.

Who may hold the `key.request` and `key.approve` permissions is tied to the
open decision on the root key holder (NAFDAC, or Verified under licence).
"""

from typing import Optional

import psycopg

from .access import PermissionDenied, require
from .accounts import Account, AccountService
from .audit import AuditLog
from .vault import SoftwareVault, VaultError

APPROVALS_NEEDED = 2
REQUEST_LIFETIME_HOURS = 24
ACTIONS = ("add_signing_key", "set_current_signing", "retire_signing_key", "destroy_signing_key")
# Codes in these states still need their signing key to be checked.
_STATES_THAT_NEED_THE_KEY = ("issued", "applied", "live", "sold")


class ApprovalError(Exception):
    pass


class KeyApprovals:
    def __init__(self, dsn: str, accounts: AccountService, audit: AuditLog, vault: SoftwareVault):
        self._dsn = dsn
        self._accounts = accounts
        self._audit = audit
        self._vault = vault

    def _sign_in(self, login: str, pin: str, permission: str) -> Account:
        account = self._accounts.authenticate(login, pin)
        try:
            require(account.role, permission)
        except PermissionDenied:
            self._audit.append(account.login, "key.denied", permission)
            raise
        return account

    def _check_possible(self, action: str, key_id: str) -> None:
        """Refuse a request that could never work, so nobody approves it for nothing."""
        v = self._vault
        known = key_id in v.signing_key_ids()
        if action == "add_signing_key":
            try:
                v.assert_id_unused(key_id)
            except VaultError as exc:
                raise ApprovalError(str(exc)) from None
        elif not known:
            raise ApprovalError("no such signing key")
        elif action == "set_current_signing" and v.key_state(key_id) != "active":
            raise ApprovalError("a retired key cannot be made current")
        elif action == "retire_signing_key" and key_id == v.current_signing_id:
            raise ApprovalError("the current key cannot be retired; make another key current first")
        elif action == "destroy_signing_key" and v.key_state(key_id) != "retired":
            raise ApprovalError("only a retired key can be destroyed")

    def _codes_still_need(self, key_id: str) -> bool:
        with psycopg.connect(self._dsn) as conn:
            return conn.execute(
                "SELECT 1 FROM codes WHERE key_id=%s AND state = ANY(%s) LIMIT 1",
                (key_id, list(_STATES_THAT_NEED_THE_KEY)),
            ).fetchone() is not None

    # --- the three steps ----------------------------------------------------

    def request(self, login: str, pin: str, action: str, key_id: str, reason: str) -> int:
        account = self._sign_in(login, pin, "key.request")
        if action not in ACTIONS:
            raise ApprovalError("unknown key action")
        self._check_possible(action, key_id)
        with psycopg.connect(self._dsn) as conn:
            request_id = conn.execute(
                "INSERT INTO key_requests (action, key_id, reason, requested_by, expires_at)"
                " VALUES (%s,%s,%s,%s, now() + make_interval(hours => %s)) RETURNING id",
                (action, key_id, reason.strip(), account.id, REQUEST_LIFETIME_HOURS),
            ).fetchone()[0]
        self._audit.append(account.login, "key.request", f"{action} {key_id} (request {request_id})")
        return request_id

    def approve(self, request_id: int, login: str, pin: str) -> int:
        """Record one person's approval. Returns how many people have approved so far."""
        account = self._sign_in(login, pin, "key.approve")
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute(
                "SELECT action, key_id, status, expires_at > now() FROM key_requests WHERE id=%s FOR UPDATE",
                (request_id,),
            ).fetchone()
            if row is None:
                raise ApprovalError("no such request")
            action, key_id, status, live = row
            if status != "pending" or not live:
                raise ApprovalError("that request is closed or has expired")
            try:
                conn.execute(
                    "INSERT INTO key_approvals (request_id, approver_id) VALUES (%s,%s)",
                    (request_id, account.id),
                )
            except psycopg.errors.UniqueViolation:
                raise ApprovalError("you have already approved this request") from None
            count = conn.execute(
                "SELECT count(*) FROM key_approvals WHERE request_id=%s", (request_id,)
            ).fetchone()[0]
        self._audit.append(account.login, "key.approve", f"{action} {key_id} (request {request_id})")
        return count

    def execute(self, request_id: int, login: str, pin: str) -> None:
        """Carry out an approved request. Anyone who may approve can run it."""
        account = self._sign_in(login, pin, "key.approve")
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute(
                "SELECT action, key_id, status, expires_at > now() FROM key_requests WHERE id=%s FOR UPDATE",
                (request_id,),
            ).fetchone()
            if row is None:
                raise ApprovalError("no such request")
            action, key_id, status, live = row
            if status != "pending" or not live:
                raise ApprovalError("that request is closed or has expired")
            approvals = conn.execute(
                "SELECT count(*) FROM key_approvals WHERE request_id=%s", (request_id,)
            ).fetchone()[0]
            if approvals < APPROVALS_NEEDED:
                raise ApprovalError(f"needs {APPROVALS_NEEDED} approvals; has {approvals}")
            self._check_possible(action, key_id)
            if action == "destroy_signing_key" and self._codes_still_need(key_id):
                raise ApprovalError("codes signed with this key are still live; it cannot be destroyed yet")
            try:
                if action == "add_signing_key":
                    self._vault.add_signing_key(key_id)
                elif action == "set_current_signing":
                    self._vault.set_current_signing(key_id)
                elif action == "retire_signing_key":
                    self._vault.retire_signing_key(key_id)
                else:
                    self._vault.destroy_signing_key(key_id)
            except VaultError as exc:
                raise ApprovalError(str(exc)) from None
            conn.execute(
                "UPDATE key_requests SET status='executed', executed_at=now(), executed_by=%s WHERE id=%s",
                (account.id, request_id),
            )
        self._audit.append(account.login, "key.execute", f"{action} {key_id} (request {request_id})")
