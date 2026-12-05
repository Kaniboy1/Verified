"""Daily job: expire blocks that were never released (ticket J7, D-29).

A block of codes that sits unreleased for 30 days is voided, so a block that
leaked or was forgotten stops being useful. The maker orders a new block. Each
expiry is written to the audit log. Run by verified-expiry.timer:

    python -m verified.block_expiry
"""

import os
import sys
from datetime import datetime
from typing import List, Optional

from .pg_registry import expire_blocks
from .registry import BLOCK_LIFE_DAYS


def run(dsn: str, audit=None, now: Optional[datetime] = None, days: int = BLOCK_LIFE_DAYS) -> List[str]:
    expired = expire_blocks(dsn, now, days)
    if audit is not None:
        for block_id in expired:
            audit.append("system", "block.expired", f"{block_id}: not released within {days} days")
    return expired


def main() -> int:
    dsn = os.environ.get("VERIFIED_DSN")
    if not dsn:
        print("VERIFIED_DSN is not set", file=sys.stderr)
        return 2
    from .audit import AuditLog
    from .keyloading import load_audit_key

    key = load_audit_key()
    audit = AuditLog(dsn, key) if key is not None else None
    days = int(os.environ.get("VERIFIED_BLOCK_LIFE_DAYS", BLOCK_LIFE_DAYS))
    expired = run(dsn, audit, days=days)
    print(f"expired {len(expired)} block(s)" + (": " + ", ".join(expired) if expired else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
