"""Flags matched on seller ID (ticket B4).

A rule raises a flag about a subject (a code, a batch, a shop) over a time
window, and names the seller it concerns. A flag is unique on rule, subject
and window, so the same rule firing again for the same thing in the same
window raises nothing new, however many times or from however many workers.
The seller is what regulators and the rules engine match flags on: "all open
flags for this seller".

Windows are aligned to fixed boundaries (`align_window`), so two workers that
see the same event a few seconds apart still land on the same window.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import List, Optional, Tuple

import psycopg

MAX_RULE_CHARS = 64
MAX_SUBJECT_CHARS = 200


class FlagError(ValueError):
    pass


@dataclass(frozen=True)
class Flag:
    id: int
    rule: str
    subject: str
    seller_id: Optional[str]
    window_start: datetime
    window_end: datetime
    raised_at: datetime


def align_window(moment: datetime, size: timedelta) -> Tuple[datetime, datetime]:
    """The fixed window of this size that contains `moment` (UTC, from the Unix epoch)."""
    if size <= timedelta(0):
        raise FlagError("a window must have a positive size")
    moment = moment.astimezone(timezone.utc)
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    start = epoch + ((moment - epoch) // size) * size
    return start, start + size


class FlagService:
    def __init__(self, dsn: str):
        self._dsn = dsn

    def raise_flag(self, rule: str, subject: str, window: Tuple[datetime, datetime],
                   seller_id: Optional[str] = None) -> Tuple[Flag, bool]:
        """Returns the flag and whether this call created it. A second call for
        the same rule, subject and window creates nothing and returns the
        first flag. If the first call had no seller and this one has, the
        seller is filled in; a seller once recorded is never overwritten."""
        rule, subject = rule.strip(), subject.strip()
        start, end = window
        if not rule or len(rule) > MAX_RULE_CHARS:
            raise FlagError(f"a rule name is 1 to {MAX_RULE_CHARS} characters")
        if not subject or len(subject) > MAX_SUBJECT_CHARS:
            raise FlagError(f"a subject is 1 to {MAX_SUBJECT_CHARS} characters")
        if start.tzinfo is None or end.tzinfo is None:
            raise FlagError("window times must carry a time zone")
        if end <= start:
            raise FlagError("the window must end after it starts")
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute(
                "INSERT INTO flags (rule, subject, seller_id, window_start, window_end)"
                " VALUES (%s,%s,%s,%s,%s) ON CONFLICT (rule, subject, window_start, window_end)"
                " DO NOTHING RETURNING id, raised_at",
                (rule, subject, seller_id, start, end),
            ).fetchone()
            created = row is not None
            if not created and seller_id is not None:
                conn.execute(
                    "UPDATE flags SET seller_id=%s WHERE seller_id IS NULL AND rule=%s AND subject=%s"
                    " AND window_start=%s AND window_end=%s",
                    (seller_id, rule, subject, start, end),
                )
            flag = self._select(conn, "rule=%s AND subject=%s AND window_start=%s AND window_end=%s",
                                (rule, subject, start, end))[0]
        return flag, created

    def for_seller(self, seller_id: str, since: Optional[datetime] = None) -> List[Flag]:
        """Every flag about this seller, newest window first."""
        with psycopg.connect(self._dsn) as conn:
            if since is None:
                return self._select(conn, "seller_id=%s", (seller_id,))
            return self._select(conn, "seller_id=%s AND window_end > %s", (seller_id, since))

    def count_for_seller(self, seller_id: str, rule: Optional[str] = None,
                         since: Optional[datetime] = None) -> int:
        clauses, args = ["seller_id=%s"], [seller_id]
        if rule is not None:
            clauses.append("rule=%s")
            args.append(rule)
        if since is not None:
            clauses.append("window_end > %s")
            args.append(since)
        with psycopg.connect(self._dsn) as conn:
            return conn.execute(
                "SELECT count(*) FROM flags WHERE " + " AND ".join(clauses), args).fetchone()[0]

    @staticmethod
    def _select(conn, where: str, args) -> List[Flag]:
        rows = conn.execute(
            "SELECT id, rule, subject, seller_id, window_start, window_end, raised_at FROM flags"
            f" WHERE {where} ORDER BY window_start DESC, id DESC", args).fetchall()
        return [Flag(r[0], r[1], r[2], str(r[3]) if r[3] else None, r[4], r[5], r[6]) for r in rows]
