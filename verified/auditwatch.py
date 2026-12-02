"""Audit-chain watch (ticket E4 follow-up, decision D-12).

Walks the whole audit chain and compares it with the last head saved outside
the database. A chain that is edited, reordered, or cut short at the end fails.
The head is saved to a file after each good run, and once a day it is emailed
(when email is set up), so a copy exists away from the server. A bad run never
overwrites the saved head.
"""

import json
import os
import time
from pathlib import Path
from typing import Optional

import psycopg

from .audit import AuditLog
from .monitor import Alerter, Result


def _load(path: str) -> Optional[dict]:
    try:
        data = json.loads(Path(path).read_text())
        return {"id": int(data["id"]), "hash": data["hash"], "emailed_day": data.get("emailed_day", "")}
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _save(path: str, entry: dict) -> None:
    tmp = path + ".tmp"
    Path(tmp).write_text(json.dumps(entry))
    os.replace(tmp, path)


def _hash_at(dsn: str, entry_id: int) -> Optional[str]:
    with psycopg.connect(dsn) as conn:
        row = conn.execute("SELECT hash FROM audit_log WHERE id=%s", (entry_id,)).fetchone()
    return bytes(row[0]).hex() if row else None


def check_audit(dsn: str, key: bytes, head_file: str, alerter: Optional[Alerter] = None,
                now: Optional[float] = None, hostname: str = "staging") -> Result:
    log = AuditLog(dsn, key)
    result = log.verify()
    if not result.ok:
        return Result("audit", False, f"audit chain broken at entry {result.first_bad_id}: {result.reason}")
    head = log.head()
    saved = _load(head_file)
    if head is None:
        if saved is not None:
            return Result("audit", False, f"the audit log is empty but a head was saved at entry {saved['id']}")
        return Result("audit", True, "audit log is empty")
    head_id, head_hash = head[0], head[1].hex()
    if saved is not None:
        if head_id < saved["id"]:
            return Result("audit", False, f"audit log is shorter than the saved head (entry {head_id} against {saved['id']})")
        if _hash_at(dsn, saved["id"]) != saved["hash"]:
            return Result("audit", False, f"entry {saved['id']} no longer matches the saved head")
    day = time.strftime("%Y-%m-%d", time.gmtime(time.time() if now is None else now))
    emailed = saved["emailed_day"] if saved else ""
    if alerter is not None and alerter.email_ready and emailed != day:
        try:
            alerter._send(f"[{hostname}] audit head {day}",
                          f"Entry {head_id}, hash {head_hash}. Keep this email: it is a copy of the audit chain's head kept away from the server.")
            emailed = day
        except Exception:
            pass  # try again on the next run
    _save(head_file, {"id": head_id, "hash": head_hash, "emailed_day": emailed})
    return Result("audit", True, f"{result.checked} entries verified; head is entry {head_id}")
