"""Till writes that can wait go through the write queue (C1).

A scan that reserves a code, and a hold set by staff, still write straight to the main
database: the cashier is waiting, and the reservation is what stops two tills selling one
code. Two things can wait a second or two and go through the queue instead:

  * confirming a sale. The code stays reserved for 30 minutes after the scan, so no other
    till can sell it while the job waits. The job carries the time the cashier confirmed,
    and that time, not the time the worker runs, decides whether the reservation had lapsed.
  * the log of every scan.

If the queue cannot take a job, the write is done directly instead, so a queue outage never
stops a sale or loses a log line.
"""
import uuid
from datetime import datetime, timezone
from typing import Callable, Dict, Optional

from .write_queue import WriteQueue

CONFIRM_SALE = "till.confirm_sale"
SCAN_EVENT = "till.event"


def queue_events(queue: WriteQueue) -> Callable[[dict], None]:
    """An event_sink for TillCheck: scan events go to the queue."""
    def sink(ev: dict) -> None:
        key = f"event:{uuid.uuid4().hex}"
        queue.enqueue(SCAN_EVENT, dict(ev, _key=key), key)
    return sink


def confirm_sale(till, queue: Optional[WriteQueue], store_id: str, sale_id: str,
                 now: Optional[datetime] = None) -> dict:
    """The sale goes through. Queued when a queue is given and takes the job (the answer is
    {"queued": True}); otherwise done at once, as TillCheck.confirm_sale does."""
    t = now or datetime.now(timezone.utc)
    if queue is not None:
        try:
            queue.enqueue(CONFIRM_SALE, {"store_id": str(store_id), "sale_id": sale_id, "at": t.isoformat()},
                          f"confirm:{store_id}:{sale_id}")
            return {"queued": True}
        except Exception:  # noqa: BLE001 - the queue is down: sell now, do not hold the till
            pass
    return till.confirm_sale(store_id, sale_id, now=t)


def till_handlers(till) -> Dict[str, Callable[[dict], None]]:
    def do_confirm(p):
        till.confirm_sale(p["store_id"], p["sale_id"], now=datetime.fromisoformat(p["at"]))

    def do_event(p):
        till.record_event(p, event_key=p.get("_key"))

    return {CONFIRM_SALE: do_confirm, SCAN_EVENT: do_event}
