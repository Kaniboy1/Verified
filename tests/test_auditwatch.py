"""The audit-chain watch: tampering, truncation, and the saved head."""

import psycopg
import pytest

from verified.audit import AuditLog
from verified.auditwatch import check_audit
from verified.monitor import Alerter

KEY = b"a" * 32


@pytest.fixture
def conn(pg_clean):
    with psycopg.connect(pg_clean, autocommit=True) as c:
        c.execute("ALTER TABLE audit_log DISABLE TRIGGER USER")
        c.execute("DELETE FROM audit_log")
        c.execute("ALTER SEQUENCE audit_log_id_seq RESTART WITH 1")
        c.execute("ALTER TABLE audit_log ENABLE TRIGGER USER")
        yield c


def tamper(conn, sql, params=()):
    conn.execute("ALTER TABLE audit_log DISABLE TRIGGER USER")
    try:
        conn.execute(sql, params)
    finally:
        conn.execute("ALTER TABLE audit_log ENABLE TRIGGER USER")


def fill(dsn, n):
    log = AuditLog(dsn, KEY)
    for i in range(n):
        log.append("admin", "approve", f"party-{i}")


def test_empty_log_is_fine(pg_clean, conn, tmp_path):
    assert check_audit(pg_clean, KEY, str(tmp_path / "h.json")).ok


def test_good_chain_saves_head_and_grows(pg_clean, conn, tmp_path):
    head = str(tmp_path / "h.json")
    fill(pg_clean, 3)
    r = check_audit(pg_clean, KEY, head)
    assert r.ok and "3 entries" in r.detail
    fill(pg_clean, 2)
    r = check_audit(pg_clean, KEY, head)
    assert r.ok and "head is entry 5" in r.detail


def test_edited_entry_fails_and_keeps_saved_head(pg_clean, conn, tmp_path):
    head = tmp_path / "h.json"
    fill(pg_clean, 3)
    assert check_audit(pg_clean, KEY, str(head)).ok
    before = head.read_text()
    tamper(conn, "UPDATE audit_log SET actor='mallory' WHERE id=2")
    r = check_audit(pg_clean, KEY, str(head))
    assert not r.ok and "entry 2" in r.detail
    assert head.read_text() == before


def test_cut_tail_is_caught_by_the_saved_head(pg_clean, conn, tmp_path):
    head = str(tmp_path / "h.json")
    fill(pg_clean, 4)
    assert check_audit(pg_clean, KEY, head).ok
    tamper(conn, "DELETE FROM audit_log WHERE id IN (3, 4)")
    r = check_audit(pg_clean, KEY, head)
    assert not r.ok and "shorter" in r.detail


def test_emptied_log_is_caught(pg_clean, conn, tmp_path):
    head = str(tmp_path / "h.json")
    fill(pg_clean, 2)
    assert check_audit(pg_clean, KEY, head).ok
    tamper(conn, "DELETE FROM audit_log")
    r = check_audit(pg_clean, KEY, head)
    assert not r.ok and "empty" in r.detail


def test_wrong_key_fails(pg_clean, conn, tmp_path):
    fill(pg_clean, 2)
    assert not check_audit(pg_clean, b"b" * 32, str(tmp_path / "h.json")).ok


def test_head_is_emailed_once_a_day(pg_clean, conn, tmp_path):
    sent = []
    a = Alerter(str(tmp_path / "a.log"), to="x@y.ng", sender="v@y.ng", host="smtp",
                send=lambda s, b: sent.append(s))
    head = str(tmp_path / "h.json")
    fill(pg_clean, 2)
    day1 = 1_800_000_000.0
    assert check_audit(pg_clean, KEY, head, a, now=day1).ok
    assert check_audit(pg_clean, KEY, head, a, now=day1 + 600).ok
    assert len(sent) == 1 and "audit head" in sent[0]
    assert check_audit(pg_clean, KEY, head, a, now=day1 + 86400 + 60).ok
    assert len(sent) == 2


def test_failed_email_is_retried_next_run(pg_clean, conn, tmp_path):
    calls = []

    def flaky(s, b):
        calls.append(s)
        if len(calls) == 1:
            raise OSError("down")

    a = Alerter(str(tmp_path / "a.log"), to="x@y.ng", sender="v@y.ng", host="smtp", send=flaky)
    head = str(tmp_path / "h.json")
    fill(pg_clean, 1)
    assert check_audit(pg_clean, KEY, head, a, now=1_800_000_000.0).ok
    assert check_audit(pg_clean, KEY, head, a, now=1_800_000_300.0).ok
    assert len(calls) == 2
