"""Runs the write queue (C1): applies queued till confirmations and scan-log lines.

  python -m verified.queue_worker          loop forever (the service)
  python -m verified.queue_worker --once   one pass, print the result

Needs VERIFIED_DSN. Prints a line when it finds dead jobs, so the journal shows them.
"""
import os
import sys
import time

from .till_check import TillCheck
from .till_queue import till_handlers
from .write_queue import PgQueue, QueueWorker, registry_handlers  # noqa: F401


def build(dsn):
    q = PgQueue(dsn)
    till = TillCheck(dsn, registry=None)   # confirm-sale and the log never look a code up
    return q, QueueWorker(q, till_handlers(till))


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    dsn = os.environ["VERIFIED_DSN"]
    q, worker = build(dsn)
    if "--once" in argv:
        print(worker.run_once(), q.counts())
        return 0
    idle = 0
    while True:
        try:
            out = worker.run_once()
            if out["dead"]:
                print("dead jobs this pass:", out, q.counts(), flush=True)
            busy = out["done"] or out["retried"] or out["dead"]
        except Exception as e:  # noqa: BLE001 - database briefly away: wait and try again
            print("queue worker error:", type(e).__name__, e, flush=True)
            busy = False
        idle = 0 if busy else idle + 1
        time.sleep(0.2 if busy else min(2.0, 0.5 + idle * 0.1))


if __name__ == "__main__":
    sys.exit(main())
