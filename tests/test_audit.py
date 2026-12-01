"""D2: the hash-chained audit log and its verifier."""

import threading

import psycopg
import pytest

from verified.audit import AuditLog

KEY = b"a" * 32


@pytest.fixture
def conn(pg_clean):
    # The append-only triggers also stop test cleanup, so switch them off here only.
    with psycopg.connect(pg_clean, autocommit=True) as c:
        c.execute("ALTER TABLE audit_log DISABLE TRIGGER USER")
        c.execute("DELETE FROM audit_log")
        c.execute("ALTER SEQUENCE audit_log_id_seq RESTART WITH 1")
        c.execute("ALTER TABLE audit_log ENABLE TRIGGER USER")
        yield c


@pytest.fixture
def log(conn, pg_clean):
    return AuditLog(pg_clean, KEY)


def tamper(conn, sql, params=()):
    """Do what the triggers forbid, as a database administrator could."""
    conn.execute("ALTER TABLE audit_log DISABLE TRIGGER USER")
    try:
        conn.execute(sql, params)
    finally:
        conn.execute("ALTER TABLE audit_log ENABLE TRIGGER USER")


def fill(log, n=5):
    return [log.append("admin", "approve", f"party-{i}") for i in range(n)]


def test_an_empty_log_verifies(log):
    result = log.verify()
    assert result.ok and result.checked == 0
    assert log.head() is None


def test_entries_chain_and_verify(log, conn):
    entries = fill(log, 5)
    assert log.verify().checked == 5
    rows = conn.execute("SELECT prev_hash, hash FROM audit_log ORDER BY id").fetchall()
    assert rows[0][0] is None
    assert [bytes(r[0]) for r in rows[1:]] == [e.hash for e in entries[:-1]]
    assert log.head() == (entries[-1].id, entries[-1].hash)


def test_a_changed_field_is_found(log, conn):
    fill(log, 5)
    tamper(conn, "UPDATE audit_log SET actor='mallory' WHERE id=3")
    result = log.verify()
    assert not result.ok and result.first_bad_id == 3 and result.reason == "entry was changed"


def test_a_changed_hash_breaks_the_next_link(log, conn):
    fill(log, 5)
    tamper(conn, "UPDATE audit_log SET hash='\\x00' WHERE id=2")
    result = log.verify()
    assert not result.ok and result.first_bad_id == 2


def test_a_deleted_entry_is_found(log, conn):
    fill(log, 5)
    tamper(conn, "DELETE FROM audit_log WHERE id=3")
    result = log.verify()
    assert not result.ok and result.first_bad_id == 4


def test_deleting_the_first_entry_is_found(log, conn):
    fill(log, 3)
    tamper(conn, "DELETE FROM audit_log WHERE id=1")
    result = log.verify()
    assert not result.ok and result.first_bad_id == 2


def test_a_truncated_tail_needs_the_saved_head(log, conn):
    fill(log, 5)
    saved = log.head()
    tamper(conn, "DELETE FROM audit_log WHERE id > 3")
    assert log.verify().ok  # a valid shorter chain, on its own
    result = log.verify(expected_head=saved)
    assert not result.ok and "saved head" in result.reason


def test_a_saved_head_passes_on_an_intact_log(log):
    fill(log, 4)
    assert log.verify(expected_head=log.head()).ok


def test_the_wrong_key_does_not_verify(log, pg_clean):
    fill(log, 3)
    assert not AuditLog(pg_clean, b"b" * 32).verify().ok


def test_a_forger_without_the_key_cannot_rebuild_the_chain(log, conn, pg_clean):
    fill(log, 3)
    # An attacker rewrites the log with a chain of their own key.
    tamper(conn, "DELETE FROM audit_log")
    forged = AuditLog(pg_clean, b"z" * 32)
    fill(forged, 3)
    assert not log.verify().ok


def test_concurrent_writers_keep_one_linear_chain(log):
    def worker(n):
        for i in range(10):
            log.append(f"actor-{n}", "act", f"obj-{i}")

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    result = log.verify()
    assert result.ok and result.checked == 60


def test_the_triggers_still_refuse_ordinary_changes(log, conn):
    fill(log, 2)
    with pytest.raises(psycopg.errors.RaiseException):
        conn.execute("DELETE FROM audit_log")
    with pytest.raises(psycopg.errors.RaiseException):
        conn.execute("UPDATE audit_log SET actor='x'")


def test_short_keys_are_refused(pg_clean):
    with pytest.raises(ValueError):
        AuditLog(pg_clean, b"short")
