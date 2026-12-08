"""Credentials for tills (scope 'till') and print houses (scope 'printer'). A token is random
and long, so a plain SHA-256 of it is enough to store: the database never holds a token that
can be used. The token is shown once, when issued."""
import hashlib
import secrets
from typing import Optional

import psycopg


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class TillTokens:
    def __init__(self, dsn: str, scope: str = "till"):
        self._dsn = dsn
        self._scope = scope

    def issue(self, store_id: str, label: str) -> str:
        if not label or not label.strip():
            raise ValueError("give the credential a label, such as 'Ikeja till 2'")
        token = "vt_" + secrets.token_urlsafe(32)
        with psycopg.connect(self._dsn) as conn:
            conn.execute("INSERT INTO till_tokens (store_id, label, token_hash, scope) VALUES (%s,%s,%s,%s)",
                         (store_id, label.strip(), _hash(token), self._scope))
        return token

    def store_for(self, token: str) -> Optional[str]:
        """The party this token acts for, or None if it is unknown, revoked or of another scope."""
        if not token or len(token) > 200:
            return None
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute(
                "UPDATE till_tokens SET last_used_at=now() WHERE token_hash=%s AND active AND scope=%s RETURNING store_id",
                (_hash(token), self._scope),
            ).fetchone()
        return str(row[0]) if row else None

    def revoke(self, label: str, store_id: str) -> int:
        with psycopg.connect(self._dsn) as conn:
            return len(conn.execute(
                "UPDATE till_tokens SET active=false WHERE store_id=%s AND label=%s AND scope=%s AND active RETURNING 1",
                (store_id, label, self._scope)).fetchall())

    def list(self, store_id: str):
        with psycopg.connect(self._dsn) as conn:
            return conn.execute(
                "SELECT label, active, created_at, last_used_at FROM till_tokens WHERE store_id=%s AND scope=%s ORDER BY id",
                (store_id, self._scope)).fetchall()
