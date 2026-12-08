"""Staff command line for till credentials (run on the server).

  python -m verified.tillctl issue <store_id> "<label>"    prints the token once
  python -m verified.tillctl revoke <store_id> "<label>"
  python -m verified.tillctl list <store_id>
"""
import os
import sys

from .till_tokens import TillTokens


def main(argv=None) -> int:
    a = sys.argv[1:] if argv is None else argv
    t = TillTokens(os.environ["VERIFIED_DSN"])
    if len(a) == 3 and a[0] == "issue":
        print(t.issue(a[1], a[2]))
        print("Copy it now: it cannot be shown again.", file=sys.stderr)
    elif len(a) == 3 and a[0] == "revoke":
        print(f"revoked {t.revoke(a[2], a[1])}")
    elif len(a) == 2 and a[0] == "list":
        for label, active, created, used in t.list(a[1]):
            print(f"{label}\t{'active' if active else 'revoked'}\tcreated {created:%Y-%m-%d}\tlast used {used or 'never'}")
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
