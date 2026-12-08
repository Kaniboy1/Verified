"""Baseline monitoring (ticket E4): run from a timer every few minutes.

Four checks: the service answers its health check, the disk is not nearly
full, the nightly backup is recent, and the service log is not full of errors.
A failing check sends one alert, repeats at most every REPEAT_HOURS while it
keeps failing, and sends one "recovered" note when it clears. Alerts go to
email when VERIFIED_ALERT_EMAIL and the SMTP settings are set, and are always
appended to a log file so nothing is lost when mail is not set up yet.
"""

import json
import os
import shutil
import smtplib
import subprocess
import sys
import time
import urllib.request
from dataclasses import dataclass
from email.message import EmailMessage
from pathlib import Path
from typing import Callable, List, Optional

REPEAT_HOURS = 6
DISK_MAX_PERCENT = 85
BACKUP_MAX_HOURS = 26
ERROR_WINDOW_MINUTES = 10
ERROR_MAX = 20


@dataclass
class Result:
    name: str
    ok: bool
    detail: str


def check_health(urls, fetch: Optional[Callable[[str], int]] = None) -> Result:
    fetch = fetch or _http_status
    bad = []
    for url in urls:
        try:
            status = fetch(url)
        except Exception as exc:  # any failure to answer counts as down
            bad.append(f"{url}: {type(exc).__name__}")
            continue
        if status != 200:
            bad.append(f"{url}: HTTP {status}")
    return Result("health", not bad, "; ".join(bad) or "all services answer")


def _http_status(url: str) -> int:
    with urllib.request.urlopen(url, timeout=5) as r:
        return r.status


def check_disk(path: str = "/", max_percent: int = DISK_MAX_PERCENT, usage=shutil.disk_usage) -> Result:
    u = usage(path)
    pct = round(100 * u.used / u.total)
    return Result("disk", pct < max_percent, f"{pct}% used on {path} (limit {max_percent}%)")


def check_backup(directory: str, max_hours: int = BACKUP_MAX_HOURS, now: Optional[float] = None) -> Result:
    now = time.time() if now is None else now
    try:
        # os.scandir raises on an unreadable folder; Path.glob quietly returns nothing
        files = [Path(e.path) for e in os.scandir(directory) if e.is_file()] if Path(directory).is_dir() else []
    except PermissionError:
        return Result("backup", False, f"cannot read {directory}: give the service user read access")
    if not files:
        return Result("backup", False, f"no backup files in {directory}")
    newest = max(p.stat().st_mtime for p in files)
    age = (now - newest) / 3600
    return Result("backup", age <= max_hours, f"newest backup is {age:.1f} hours old (limit {max_hours})")


def count_errors(lines) -> int:
    return sum(1 for l in lines if "Traceback" in l or " ERROR" in l or "Error:" in l)


def check_errors(units, minutes: int = ERROR_WINDOW_MINUTES, limit: int = ERROR_MAX, run=None) -> Result:
    run = run or _journal
    total = 0
    for unit in units:
        try:
            total += count_errors(run(unit, minutes))
        except Exception as exc:
            return Result("errors", False, f"could not read the log for {unit}: {type(exc).__name__}")
    return Result("errors", total <= limit, f"{total} error lines in the last {minutes} minutes (limit {limit})")


def _journal(unit: str, minutes: int):
    out = subprocess.run(
        ["journalctl", "-u", unit, "--since", f"{minutes} minutes ago", "--no-pager", "-o", "cat"],
        capture_output=True, text=True, timeout=20, check=True,
    ).stdout
    return out.splitlines()


class Alerter:
    """Email when configured, plus a log file always."""

    def __init__(self, logfile: str, to: str = "", sender: str = "", host: str = "",
                 port: int = 587, user: str = "", password: str = "", send=None):
        self.logfile, self.to, self.sender = logfile, to, sender
        self.host, self.port, self.user, self.password = host, port, user, password
        self._send = send or self._smtp_send

    @classmethod
    def from_env(cls, env=os.environ):
        return cls(
            env.get("VERIFIED_ALERT_LOG", "/var/log/verified-alerts.log"),
            env.get("VERIFIED_ALERT_EMAIL", ""), env.get("VERIFIED_ALERT_FROM", ""),
            env.get("VERIFIED_SMTP_HOST", ""), int(env.get("VERIFIED_SMTP_PORT", "587")),
            env.get("VERIFIED_SMTP_USER", ""), env.get("VERIFIED_SMTP_PASSWORD", ""),
        )

    @property
    def email_ready(self) -> bool:
        return bool(self.to and self.sender and self.host)

    def alert(self, subject: str, body: str) -> None:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
        with open(self.logfile, "a") as f:
            f.write(f"{stamp} UTC  {subject}  {body}\n")
        if self.email_ready:
            try:
                self._send(subject, body)
            except Exception as exc:
                with open(self.logfile, "a") as f:
                    f.write(f"{stamp} UTC  email failed: {type(exc).__name__}\n")

    def _smtp_send(self, subject: str, body: str) -> None:
        msg = EmailMessage()
        msg["Subject"], msg["From"], msg["To"] = subject, self.sender, self.to
        msg.set_content(body)
        with smtplib.SMTP(self.host, self.port, timeout=20) as s:
            s.starttls()
            if self.user:
                s.login(self.user, self.password)
            s.send_message(msg)


def run_checks(results: List[Result], alerter: Alerter, state_file: str,
               now: Optional[float] = None, hostname: str = "verified") -> List[Result]:
    """Alert on new failures, repeat slowly, and say when a check recovers."""
    now = time.time() if now is None else now
    try:
        state = json.loads(Path(state_file).read_text())
    except (OSError, ValueError):
        state = {}
    for r in results:
        last = state.get(r.name)
        if not r.ok:
            if last is None or now - last >= REPEAT_HOURS * 3600:
                alerter.alert(f"[{hostname}] PROBLEM: {r.name}", r.detail)
                state[r.name] = now
        elif last is not None:
            alerter.alert(f"[{hostname}] recovered: {r.name}", r.detail)
            del state[r.name]
    tmp = state_file + ".tmp"
    Path(tmp).write_text(json.dumps(state))
    os.replace(tmp, state_file)
    return results


def _audit_result(env, alerter) -> Result:
    """The audit chain check, when the database and audit key are configured."""
    if not env.get("VERIFIED_DSN"):
        return Result("audit", True, "skipped: VERIFIED_DSN not set")
    try:
        from .auditwatch import check_audit
        from .keyloading import load_audit_key

        key = load_audit_key()
        if key is None:
            return Result("audit", True, "skipped: no audit key configured")
        return check_audit(env["VERIFIED_DSN"], key,
                           env.get("VERIFIED_AUDIT_HEAD_FILE", "/var/lib/verified-audit-head.json"),
                           alerter, hostname=env.get("VERIFIED_HOSTNAME", "staging"))
    except Exception as exc:
        return Result("audit", False, f"audit check could not run: {type(exc).__name__}")


QUEUE_MAX_WAIT_S = 300
QUEUE_DEAD_DAYS = 7


def check_queue(dsn: str, max_wait_s: int = QUEUE_MAX_WAIT_S, dead_days: int = QUEUE_DEAD_DAYS, query=None) -> Result:
    """The write queue (C1): the oldest job still waiting, and jobs set aside as dead in the
    last few days. A stopped worker shows up as a growing wait."""
    try:
        if query is not None:
            waiting, oldest_s, dead = query()
        else:
            import psycopg

            with psycopg.connect(dsn, connect_timeout=5) as conn:
                waiting, oldest_s, dead = conn.execute(
                    "SELECT count(*) FILTER (WHERE status IN ('pending','running')),"
                    " COALESCE(EXTRACT(EPOCH FROM now() - min(enqueued_at) FILTER (WHERE status IN ('pending','running'))), 0),"
                    " count(*) FILTER (WHERE status='dead' AND enqueued_at > now() - make_interval(days => %s))"
                    " FROM write_queue", (dead_days,),
                ).fetchone()
    except Exception as exc:
        return Result("queue", False, f"queue check could not run: {type(exc).__name__}")
    problems = []
    if oldest_s > max_wait_s:
        problems.append(f"oldest of {waiting} waiting jobs is {int(oldest_s // 60)} min old (limit {max_wait_s // 60})")
    if dead:
        problems.append(f"{dead} jobs set aside as dead in the last {dead_days} days")
    if problems:
        return Result("queue", False, "; ".join(problems))
    return Result("queue", True, f"{waiting} waiting, none overdue, no dead jobs")


def _queue_result(env) -> Result:
    if not env.get("VERIFIED_DSN"):
        return Result("queue", True, "skipped: VERIFIED_DSN not set")
    return check_queue(env["VERIFIED_DSN"], int(env.get("VERIFIED_QUEUE_MAX_WAIT", QUEUE_MAX_WAIT_S)))


def _approvals_result(env, days: int = 30) -> Result:
    """Approvals that lapse soon (J4). Only when the database is configured."""
    if not env.get("VERIFIED_DSN"):
        return Result("approvals", True, "skipped: VERIFIED_DSN not set")
    try:
        from .approval_gate import ApprovalGate

        rows = ApprovalGate(env["VERIFIED_DSN"]).expiring(days)
    except Exception as exc:
        return Result("approvals", False, f"approval expiry check could not run: {type(exc).__name__}")
    if not rows:
        return Result("approvals", True, f"no approvals lapse within {days} days")
    shown = "; ".join(f"{g} {a} {t} {e}" for g, a, t, _r, e in rows[:5])
    more = f" (and {len(rows) - 5} more)" if len(rows) > 5 else ""
    return Result("approvals", False, f"{len(rows)} approvals lapse within {days} days: {shown}{more}")


def main(env=os.environ) -> int:
    urls = [u for u in env.get("VERIFIED_MONITOR_URLS", "http://127.0.0.1:8000/health,http://127.0.0.1:8001/health").split(",") if u]
    units = [u for u in env.get("VERIFIED_MONITOR_UNITS", "verified-core,verified-check,verified-queue").split(",") if u]
    results = [
        check_health(urls),
        check_disk(env.get("VERIFIED_MONITOR_DISK_PATH", "/")),
        check_backup(env.get("VERIFIED_BACKUP_DIR", "/var/backups/verified")),
        check_errors(units),
    ]
    alerter = Alerter.from_env(env)
    results.append(_audit_result(env, alerter))
    results.append(_approvals_result(env))
    results.append(_queue_result(env))
    run_checks(results, alerter, env.get("VERIFIED_MONITOR_STATE", "/var/lib/verified-monitor.json"),
               hostname=env.get("VERIFIED_HOSTNAME", "staging"))
    for r in results:
        print(("OK   " if r.ok else "FAIL ") + f"{r.name}: {r.detail}")
    return 0 if all(r.ok for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
