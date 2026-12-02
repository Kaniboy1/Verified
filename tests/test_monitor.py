"""E4: baseline checks and the alert rules."""

import os
import time
from collections import namedtuple

from verified.monitor import (
    Alerter, Result, check_backup, check_disk, check_errors, check_health,
    count_errors, run_checks,
)

Usage = namedtuple("Usage", "total used free")


def test_health_ok_and_down():
    assert check_health(["a", "b"], fetch=lambda u: 200).ok
    r = check_health(["a", "b"], fetch=lambda u: 503 if u == "b" else 200)
    assert not r.ok and "b: HTTP 503" in r.detail

    def boom(u):
        raise ConnectionRefusedError()

    r = check_health(["a"], fetch=boom)
    assert not r.ok and "ConnectionRefusedError" in r.detail


def test_disk_threshold():
    assert check_disk("/", 85, usage=lambda p: Usage(100, 50, 50)).ok
    assert not check_disk("/", 85, usage=lambda p: Usage(100, 90, 10)).ok


def test_backup_age(tmp_path):
    assert not check_backup(str(tmp_path / "missing")).ok
    assert not check_backup(str(tmp_path)).ok  # empty folder
    f = tmp_path / "db.sql.gz"
    f.write_text("x")
    now = time.time()
    os.utime(f, (now - 3600, now - 3600))
    assert check_backup(str(tmp_path), now=now).ok
    os.utime(f, (now - 30 * 3600, now - 30 * 3600))
    assert not check_backup(str(tmp_path), now=now).ok


def test_error_counting_and_limit():
    lines = ["ok", "Traceback (most recent call last):", "x ERROR y", "ValueError: bad", "fine"]
    assert count_errors(lines) == 3
    assert check_errors(["u"], limit=5, run=lambda u, m: lines).ok
    assert not check_errors(["u"], limit=2, run=lambda u, m: lines).ok

    def broken(u, m):
        raise RuntimeError()

    assert not check_errors(["u"], run=broken).ok


class Capture:
    def __init__(self, tmp_path, **kw):
        self.sent = []
        self.log = str(tmp_path / "alerts.log")
        self.alerter = Alerter(self.log, send=lambda s, b: self.sent.append(s), **kw)


def test_one_alert_then_quiet_then_repeat_then_recovery(tmp_path):
    c = Capture(tmp_path, to="a@x.ng", sender="v@x.ng", host="smtp")
    state = str(tmp_path / "state.json")
    bad = [Result("disk", False, "90%")]
    good = [Result("disk", True, "40%")]
    t = 1_000_000.0
    run_checks(bad, c.alerter, state, now=t)
    run_checks(bad, c.alerter, state, now=t + 600)          # still failing: quiet
    assert c.sent == ["[verified] PROBLEM: disk"]
    run_checks(bad, c.alerter, state, now=t + 7 * 3600)     # repeat after 6h
    assert len(c.sent) == 2
    run_checks(good, c.alerter, state, now=t + 7 * 3600 + 60)
    assert c.sent[-1] == "[verified] recovered: disk"
    run_checks(good, c.alerter, state, now=t + 8 * 3600)    # healthy: nothing
    assert len(c.sent) == 3


def test_log_always_written_and_email_only_when_configured(tmp_path):
    c = Capture(tmp_path)  # no address or SMTP host
    assert not c.alerter.email_ready
    run_checks([Result("backup", False, "old")], c.alerter, str(tmp_path / "s.json"))
    assert c.sent == []
    assert "PROBLEM: backup" in open(c.log).read()


def test_email_failure_is_logged_not_raised(tmp_path):
    log = str(tmp_path / "a.log")

    def fail(s, b):
        raise OSError("down")

    a = Alerter(log, to="a@x.ng", sender="v@x.ng", host="smtp", send=fail)
    a.alert("subject", "body")
    assert "email failed" in open(log).read()


def test_from_env_reads_settings(tmp_path):
    a = Alerter.from_env({"VERIFIED_ALERT_EMAIL": "me@x.ng", "VERIFIED_ALERT_FROM": "v@x.ng",
                          "VERIFIED_SMTP_HOST": "smtp.x.ng", "VERIFIED_SMTP_PORT": "465"})
    assert a.email_ready and a.port == 465
    assert not Alerter.from_env({}).email_ready


def test_corrupt_state_file_does_not_stop_checks(tmp_path):
    c = Capture(tmp_path)
    state = tmp_path / "s.json"
    state.write_text("{not json")
    run_checks([Result("disk", False, "x")], c.alerter, str(state))
    assert "PROBLEM: disk" in open(c.log).read()


def test_audit_check_is_skipped_without_configuration():
    from verified.monitor import _audit_result

    r = _audit_result({}, None)
    assert r.ok and "skipped" in r.detail


def test_unreadable_backup_folder_is_reported(tmp_path, monkeypatch):
    from pathlib import Path

    def deny(self, pattern):
        raise PermissionError()

    monkeypatch.setattr(Path, "glob", deny)
    (tmp_path / "x").write_text("1")
    r = check_backup(str(tmp_path))
    assert not r.ok and "cannot read" in r.detail
