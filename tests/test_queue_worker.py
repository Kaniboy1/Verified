import psycopg
import pytest
from datetime import datetime, timezone
from verified.write_queue import PgQueue
from verified.queue_worker import build
from verified.till_queue import SCAN_EVENT


@pytest.fixture
def q(pg_clean):
    return PgQueue(pg_clean)


def test_worker_module_applies_queued_events(pg_clean, q):
    q.enqueue(SCAN_EVENT, {"store_id": "11111111-1111-1111-1111-111111111111", "sale_id": "a", "gtin": "06150123456786", "serial": None,
                           "result": "SELL", "at": datetime.now(timezone.utc).isoformat(), "_key": "k1"}, "k1")
    _, w = build(pg_clean)
    assert w.run_once()["done"] == 1
    with psycopg.connect(pg_clean) as c:
        assert c.execute("select count(*) from till_events").fetchone()[0] == 1
