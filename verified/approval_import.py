"""Getting approvals into the registry (ticket J3).

Two inputs feed the approval gate: an agency's daily file, and an officer
confirming by hand. Each agency's file layout is an adapter that turns the
file into plain rows; the importer is the same for all of them.

A daily file can confirm, suspend or withdraw an approval. It can never
bring back an approval an officer has withdrawn or rejected: that needs an
officer. Rows it cannot use are skipped and reported with the line number,
never guessed at.
"""

import csv
import io
from dataclasses import dataclass, field
from datetime import date
from typing import Dict, Iterable, List, Optional

import psycopg

from .approval_gate import SOURCES, STATUSES, ApprovalGate

# Words agencies use, mapped to the gate's five statuses.
STATUS_WORDS = {
    "active": "confirmed", "valid": "confirmed", "approved": "confirmed", "confirmed": "confirmed",
    "pending": "pending", "under review": "pending",
    "suspended": "suspended", "withdrawn": "withdrawn", "cancelled": "withdrawn",
    "revoked": "withdrawn", "rejected": "rejected", "expired": "confirmed",  # expiry is judged by its date
}


@dataclass
class Row:
    line: int
    gtin: str
    agency: str
    approval_type: str
    reference: str
    status: str
    expires_on: Optional[date] = None
    batch_id: Optional[str] = None
    holder_name: Optional[str] = None


@dataclass
class ImportSummary:
    applied: int = 0
    skipped: List[str] = field(default_factory=list)

    def text(self) -> str:
        return f"{self.applied} applied, {len(self.skipped)} skipped" + "".join(f"\n  {s}" for s in self.skipped)


class CsvAdapter:
    """Reads a file with the columns gtin, approval_type, reference, status,
    expires_on (YYYY-MM-DD, may be empty) and optionally batch_id and holder_name (the company named on the approval). One adapter
    per agency; an agency whose file differs subclasses this and renames its
    columns in `columns`."""

    columns: Dict[str, str] = {}

    def __init__(self, agency: str):
        self.agency = agency

    def parse(self, text: str):
        """Yield Row objects, or (line, reason) pairs for rows that cannot be read."""
        for n, rec in enumerate(csv.DictReader(io.StringIO(text)), start=2):
            get = lambda k: (rec.get(self.columns.get(k, k)) or "").strip()  # noqa: E731
            gtin, atype, ref = get("gtin"), get("approval_type"), get("reference")
            if not (gtin and atype and ref):
                yield (n, "gtin, approval_type and reference are required")
                continue
            word = get("status").lower()
            if word not in STATUS_WORDS:
                yield (n, f"unknown status '{get('status')}'")
                continue
            expires = None
            if get("expires_on"):
                try:
                    expires = date.fromisoformat(get("expires_on"))
                except ValueError:
                    yield (n, f"bad date '{get('expires_on')}'")
                    continue
            yield Row(n, gtin, self.agency, atype, ref, STATUS_WORDS[word], expires, get("batch_id") or None,
                      get("holder_name") or None)


def import_daily_file(gate: ApprovalGate, adapter, text: str, audit=None, actor: str = "daily-import") -> ImportSummary:
    summary = ImportSummary()
    for item in adapter.parse(text):
        if isinstance(item, tuple):
            summary.skipped.append(f"line {item[0]}: {item[1]}")
            continue
        try:
            held = _existing(gate, item)
            if held is not None and held[1] in ("withdrawn", "rejected") and held[2] == "officer" \
                    and item.status == "confirmed":
                summary.skipped.append(f"line {item.line}: an officer {held[1]} this; only an officer can restore it")
                continue
            gate.record(item.gtin, item.agency, item.approval_type, item.reference, "daily_file",
                        item.expires_on, item.batch_id, item.status, item.holder_name)
            summary.applied += 1
        except psycopg.errors.ForeignKeyViolation:
            summary.skipped.append(f"line {item.line}: product {item.gtin} is not registered")
    if audit is not None:
        audit.append(actor, "approvals.import", f"{adapter.agency}: {summary.applied} applied, {len(summary.skipped)} skipped")
    return summary


def _existing(gate: ApprovalGate, row: Row):
    with gate._connect() as conn:
        return conn.execute(
            "SELECT id, status, source FROM approvals WHERE gtin=%s AND coalesce(batch_id,'')=%s"
            " AND agency=%s AND approval_type=%s AND reference=%s",
            (row.gtin, row.batch_id or "", row.agency, row.approval_type, row.reference),
        ).fetchone()


def officer_set(gate: ApprovalGate, approval_id: int, status: str, officer: str, audit, note: str = "") -> None:
    """An officer confirms, suspends, withdraws or rejects an approval by hand.
    Always logged: the officer's account and the reason."""
    if not officer:
        raise ValueError("an officer account is required")
    gate.set_status(approval_id, status, "officer")
    audit.append(officer, f"approval.{status}", f"approval {approval_id}" + (f": {note}" if note else ""))


def officer_record(gate: ApprovalGate, officer: str, audit, gtin: str, agency: str, approval_type: str,
                   reference: str, status: str = "confirmed", expires_on: Optional[date] = None,
                   batch_id: Optional[str] = None, note: str = "",
                   holder_name: Optional[str] = None) -> int:
    """An officer enters an approval the agency's file does not carry."""
    if not officer:
        raise ValueError("an officer account is required")
    aid = gate.record(gtin, agency, approval_type, reference, "officer", expires_on, batch_id, status, holder_name)
    audit.append(officer, f"approval.{status}", f"approval {aid} {gtin} {agency} {approval_type}" + (f": {note}" if note else ""))
    return aid
