"""Sign-in sessions for people (staff, makers). The PIN is checked by AccountService, which
locks an account after repeated wrong tries; a session then carries a random token whose
SHA-256 is all the database keeps."""
import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

import psycopg

from .access import Role
from .accounts import Account, AccountService, AuthFailed

SESSION_HOURS = 8


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Sessions:
    def __init__(self, dsn: str, accounts: AccountService, hours: int = SESSION_HOURS):
        self._dsn, self._accounts, self._hours = dsn, accounts, hours

    def login(self, login: str, pin: str) -> Tuple[str, Account, datetime]:
        account = self._accounts.authenticate(login, pin)     # raises AuthFailed
        token = "vs_" + secrets.token_urlsafe(32)
        expires = datetime.now(timezone.utc) + timedelta(hours=self._hours)
        with psycopg.connect(self._dsn) as conn:
            conn.execute("INSERT INTO sessions (token_hash, account_id, expires_at) VALUES (%s,%s,%s)",
                         (_hash(token), account.id, expires))
        return token, account, expires

    def account_for(self, token: str) -> Optional[Account]:
        if not token or len(token) > 200:
            return None
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute(
                "SELECT a.id, a.login, a.role, a.party_id FROM sessions s JOIN accounts a ON a.id=s.account_id"
                " WHERE s.token_hash=%s AND NOT s.revoked AND s.expires_at > now() AND a.state='active'",
                (_hash(token),),
            ).fetchone()
        return Account(row[0], row[1], Role(row[2]), row[3]) if row else None

    def logout(self, token: str) -> None:
        with psycopg.connect(self._dsn) as conn:
            conn.execute("UPDATE sessions SET revoked=true WHERE token_hash=%s", (_hash(token),))
