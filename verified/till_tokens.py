"""Till credentials. A token is random and long, so a plain SHA-256 of it is enough to store:
the database never holds a token that can be used. The token is shown once, when issued."""
import hashlib
import secrets
from typing import Optional

import psycopg


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class TillTokens:
    def __init__(self, dsn: str):
        self._dsn = dsn

    def issue(self, store_id: str, label: str) -> str:
        if not label or not label.strip():
            raise ValueError("give the till a label, such as 'Ikeja till 2'")
        token = "vt_" + secrets.token_urlsafe(32)
        with psycopg.connect(self._dsn) as conn:
            conn.execute("INSERT INTO till_tokens (store_id, label, token_hash) VALUES (%s,%s,%s)",
                         (store_id, label.strip(), _hash(token)))
        return token

    def store_for(self, token: str) -> Optional[str]:
        """The store this token acts for, or None if it is unknown or revoked."""
        if not token or len(token) > 200:
            return None
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute(
                "UPDATE till_tokens SET last_used_at=now() WHERE token_hash=%s AND active RETURNING store_id",
                (_hash(token),),
            ).fetchone()
        return str(row[0]) if row else None

    def revoke(self, label: str, store_id: str) -> int:
        with psycopg.connect(self._dsn) as conn:
            return len(conn.execute(
                "UPDATE till_tokens SET active=false WHERE store_id=%s AND label=%s AND active RETURNING 1",
                (store_id, label)).fetchall())

    def list(self, store_id: str):
        with psycopg.connect(self._dsn) as conn:
            return conn.execute(
                "SELECT label, active, created_at, last_used_at FROM till_tokens WHERE store_id=%s ORDER BY id",
                (store_id,)).fetchall()
