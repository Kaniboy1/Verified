"""The approval gate (tickets J1, J2).

Verified issues no codes for a product until every approval the product's
category needs has been confirmed with the agency that granted it, and checks
again at order and at release. A missing, pending, expired, suspended,
withdrawn or rejected approval fails, and the failure names which one.

The gate reads two tables: `approvals` (one record per approval a product
holds, with its source: a data link, a daily file or an officer's
confirmation) and `category_requirements` (which approvals each category
needs). A category with no rules fails closed. Rows that share an alt_group
are alternatives: any one passes the group.

For an imported product, every approval must also be held by the product's
registered importer (the holder name on the approval matches `importer_name`).
"""

import re
from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Callable, List, Optional

import psycopg

from .registry import RegistryError

STAGES = ("register", "order", "release")
STATUSES = ("pending", "confirmed", "rejected", "suspended", "withdrawn")
SOURCES = ("data_link", "daily_file", "officer")


@dataclass(frozen=True)
class GateFailure:
    agency: str
    approval_type: str
    reason: str  # missing, pending, expired, suspended, withdrawn, rejected, not_registered, no_rules,
    #              importer_not_registered, importer_unconfirmed, importer_mismatch

    def text(self) -> str:
        return f"{self.agency} {self.approval_type}: {self.reason}"


@dataclass
class GateResult:
    ok: bool
    failures: List[GateFailure] = field(default_factory=list)

    def message(self) -> str:
        return "; ".join(f.text() for f in self.failures)


class ApprovalFailed(RegistryError):
    """No codes: the message names each approval that failed."""

    def __init__(self, result: GateResult):
        super().__init__("approval check failed: " + result.message())
        self.failures = result.failures


_SUFFIX = {"ltd", "limited"}


def normal_name(name: str) -> str:
    """A company name for comparison: case, punctuation and spacing do not matter, and
    'Ltd' and 'Limited' are the same word. Nothing else is treated as equal."""
    words = re.sub(r"[^a-z0-9 ]", " ", name.lower().replace("&", " and ")).split()
    return " ".join("ltd" if w in _SUFFIX else w for w in words)


def _applies(condition: str, imported: bool, standard: bool) -> bool:
    return {
        "always": True,
        "imported": imported,
        "local": not imported,
        "standard": standard,
        "local_standard": (not imported) and standard,
        "imported_standard": imported and standard,
    }[condition]


class ApprovalGate:
    def __init__(self, dsn: str, today: Optional[Callable[[], date]] = None):
        self._dsn = dsn
        self._today = today or date.today

    def _connect(self):
        return psycopg.connect(self._dsn)

    # --- records ----------------------------------------------------------
    def add_product(self, gtin: str, name: str, category: str, nafdac_number: Optional[str] = None,
                    imported: bool = False, standard_applies: bool = False,
                    importer_name: Optional[str] = None) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO products (gtin, name, category, nafdac_number, imported, standard_applies,"
                " importer_name) VALUES (%s,%s,%s,%s,%s,%s,%s)"
                " ON CONFLICT (gtin) DO UPDATE SET name=EXCLUDED.name, category=EXCLUDED.category,"
                " nafdac_number=EXCLUDED.nafdac_number, imported=EXCLUDED.imported,"
                " standard_applies=EXCLUDED.standard_applies, importer_name=EXCLUDED.importer_name",
                (gtin, name, category, nafdac_number, imported, standard_applies, importer_name),
            )

    def record(self, gtin: str, agency: str, approval_type: str, reference: str, source: str,
               expires_on: Optional[date] = None, batch_id: Optional[str] = None,
               status: str = "pending", holder_name: Optional[str] = None) -> int:
        """Add or update the record for this approval. Returns its id."""
        if source not in SOURCES:
            raise ValueError("unknown source")
        if status not in STATUSES:
            raise ValueError("unknown status")
        confirmed = "now()" if status == "confirmed" else "NULL"
        with self._connect() as conn:
            return conn.execute(
                "INSERT INTO approvals (gtin, batch_id, agency, approval_type, reference, expires_on,"
                " status, source, holder_name, confirmed_at, last_checked_at)"
                f" VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,{confirmed},now())"
                " ON CONFLICT (gtin, coalesce(batch_id, ''), agency, approval_type, reference)"
                " DO UPDATE SET expires_on=EXCLUDED.expires_on, status=EXCLUDED.status,"
                " source=EXCLUDED.source, last_checked_at=now(),"
                " holder_name=coalesce(EXCLUDED.holder_name, approvals.holder_name),"
                " confirmed_at=CASE WHEN EXCLUDED.status='confirmed' THEN now() ELSE approvals.confirmed_at END"
                " RETURNING id",
                (gtin, batch_id, agency, approval_type, reference, expires_on, status, source, holder_name),
            ).fetchone()[0]

    def set_status(self, approval_id: int, status: str, source: Optional[str] = None) -> None:
        """An agency confirms, suspends or withdraws an approval."""
        if status not in STATUSES:
            raise ValueError("unknown status")
        if source is not None and source not in SOURCES:
            raise ValueError("unknown source")
        with self._connect() as conn:
            done = conn.execute(
                "UPDATE approvals SET status=%s, source=coalesce(%s, source), last_checked_at=now(),"
                " confirmed_at=CASE WHEN %s='confirmed' THEN now() ELSE confirmed_at END"
                " WHERE id=%s RETURNING 1",
                (status, source, status, approval_id),
            ).fetchone()
        if done is None:
            raise RegistryError("unknown approval")

    def expiring(self, within_days: int = 30):
        """Confirmed approvals that lapse within the next days (or already have),
        soonest first, so a maker can renew before orders stop (J4)."""
        limit = self._today() + timedelta(days=within_days)
        with self._connect() as conn:
            return conn.execute(
                "SELECT a.gtin, a.agency, a.approval_type, a.reference, a.expires_on"
                " FROM approvals a WHERE a.status='confirmed' AND a.expires_on IS NOT NULL"
                " AND a.expires_on <= %s ORDER BY a.expires_on, a.gtin",
                (limit,),
            ).fetchall()

    # --- the gate ---------------------------------------------------------
    def check(self, gtin: str, stage: str, batch: Optional[str] = None) -> GateResult:
        if stage not in STAGES:
            raise ValueError("unknown stage")
        today = self._today()
        with self._connect() as conn:
            product = conn.execute(
                "SELECT category, imported, standard_applies, importer_name FROM products WHERE gtin=%s", (gtin,)
            ).fetchone()
            if product is None:
                return GateResult(False, [GateFailure("VERIFIED", "product", "not_registered")])
            category, imported, standard, importer = product
            rules = conn.execute(
                "SELECT category, agency, approval_type, alt_group, condition, per_batch"
                " FROM category_requirements WHERE category IN (%s, '*')"
                " ORDER BY agency, approval_type",
                (category,),
            ).fetchall()
            if not any(r[0] == category for r in rules):
                return GateResult(False, [GateFailure("VERIFIED", category, "no_rules")])
            held = conn.execute(
                "SELECT agency, approval_type, batch_id, status, expires_on, holder_name FROM approvals WHERE gtin=%s",
                (gtin,),
            ).fetchall()

        groups = {}
        for _cat, agency, atype, alt, cond, per_batch in rules:
            if not _applies(cond, imported, standard):
                continue
            if per_batch and stage != "release":
                continue
            key = (alt, "") if alt else (agency, atype)
            member = (agency, atype, per_batch)
            if member not in groups.setdefault(key, []):
                groups[key].append(member)

        failures: List[GateFailure] = []
        for members in groups.values():
            reasons = []
            passed = False
            for agency, atype, per_batch in members:
                reason = self._member_reason(held, agency, atype, per_batch, batch, today, importer if imported else None, imported)
                if reason is None:
                    passed = True
                    break
                reasons.append(reason)
            if not passed:
                agency = members[0][0]
                atype = " or ".join(m[1] for m in members)
                # for alternatives, report the closest reason (anything but missing wins)
                reason = next((r for r in reasons if r != "missing"), "missing")
                failures.append(GateFailure(agency, atype, reason))
        return GateResult(not failures, failures)

    @staticmethod
    def _member_reason(held, agency, atype, per_batch, batch, today, importer=None, imported=False) -> Optional[str]:
        """None if the approval passes, otherwise why not."""
        mine = [h for h in held if h[0] == agency and h[1] == atype
                and ((h[2] == batch) if per_batch else (h[2] is None))]
        if per_batch and batch is None:
            return "missing"
        reason = "missing"
        for _a, _t, _b, status, expires, holder in mine:
            if status == "confirmed":
                if expires is not None and expires < today:
                    reason = "expired"
                    continue
                if imported:  # an imported product's approvals must be held by its registered importer
                    if not importer:
                        reason = "importer_not_registered"
                        continue
                    if not holder:
                        reason = "importer_unconfirmed"
                        continue
                    if normal_name(holder) != normal_name(importer):
                        reason = "importer_mismatch"
                        continue
                return None
            reason = status
        return reason

    def require(self, gtin: str, stage: str, batch: Optional[str] = None) -> None:
        result = self.check(gtin, stage, batch)
        if not result.ok:
            raise ApprovalFailed(result)
