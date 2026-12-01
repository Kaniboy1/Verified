"""Migrations and the sequence-backed counter."""

from pathlib import Path

import psycopg

SQL_DIR = Path(__file__).parent / "sql"


def apply_migrations(dsn: str) -> list:
    """Apply every SQL file not yet recorded, in name order. Returns what ran."""
    applied = []
    with psycopg.connect(dsn, autocommit=True) as conn:
        have_table = conn.execute("SELECT to_regclass('schema_migrations')").fetchone()[0]
        done = set()
        if have_table:
            done = {r[0] for r in conn.execute("SELECT version FROM schema_migrations")}
        for path in sorted(SQL_DIR.glob("*.sql")):
            if path.stem in done:
                continue
            with conn.transaction():
                conn.execute(path.read_text())
                conn.execute("INSERT INTO schema_migrations (version) VALUES (%s)", (path.stem,))
            applied.append(path.stem)
    return applied


class PgCounter:
    """The global serial counter: a PostgreSQL sequence. Atomic across processes."""

    def __init__(self, dsn: str):
        self._dsn = dsn

    def next(self) -> int:
        with psycopg.connect(self._dsn, autocommit=True) as conn:
            return conn.execute("SELECT nextval('serial_counter')").fetchone()[0]
