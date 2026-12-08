"""C1: confirm-sale and the scan log go through the write queue."""
from datetime import timedelta

import psycopg
import pytest

from tests.conftest import GTIN
from tests.test_till_check import (
    T0, SELL, SOLD, audit, enrol, live, party, reg, store, store_b,  # noqa: F401
)
from verified.till_check import TillCheck
from verified.till_queue import confirm_sale, queue_events, till_handlers
from verified.write_queue import PgQueue, MemoryQueue, QueueWorker


@pytest.fixture
def q(pg_clean):
    return PgQueue(pg_clean)


@pytest.fixture
def tc(pg_clean, reg, audit, q):
    return TillCheck(pg_clean, reg, staff={"staff1"}, audit=audit, event_sink=queue_events(q))


def events(dsn):
    with psycopg.connect(dsn) as c:
        return c.execute("SELECT result FROM till_events ORDER BY id").fetchall()


def test_scan_events_reach_the_log_through_the_queue(tc, reg, store, q, pg_clean):
    codes = live(reg)
    enrol(tc, store)
    assert tc.scan(store, "s1", GTIN, codes[0], now=T0).result == SELL
    assert events(pg_clean) == []                      # waiting in the queue
    assert q.counts()["pending"] == 1
    QueueWorker(q, till_handlers(tc)).run_once(now=T0)
    assert events(pg_clean) == [("SELL",)]


def test_an_event_job_offered_twice_writes_one_row(tc, reg, store, q, pg_clean):
    codes = live(reg)
    enrol(tc, store)
    tc.scan(store, "s1", GTIN, codes[0], now=T0)
    job = q.claim(now=T0)[0]
    h = till_handlers(tc)["till.event"]
    h(job.payload)
    h(job.payload)                                     # the worker stopped before finishing, job came back
    assert events(pg_clean) == [("SELL",)]


def test_a_broken_queue_never_loses_the_log(pg_clean, reg, store):
    class Broken:
        def enqueue(self, *a):
            raise psycopg.OperationalError("queue down")
    tc = TillCheck(pg_clean, reg, staff={"staff1"}, event_sink=queue_events(Broken()))
    codes = live(reg)
    enrol(tc, store)
    tc.scan(store, "s1", GTIN, codes[0], now=T0)
    assert events(pg_clean) == [("SELL",)]


def test_confirming_a_sale_through_the_queue(tc, reg, store, q):
    codes = live(reg)
    enrol(tc, store)
    tc.scan(store, "s1", GTIN, codes[0], now=T0)
    out = confirm_sale(tc, q, store, "s1", now=T0 + timedelta(minutes=2))
    assert out == {"queued": True}
    assert reg.check_by_code(codes[0]).outcome.value == "live"      # not applied yet
    assert tc.scan(store, "s2", GTIN, codes[0], now=T0 + timedelta(minutes=3)).result == "IN_OTHER_SALE"
    QueueWorker(q, till_handlers(tc)).run_once(now=T0 + timedelta(minutes=45))   # the worker is late
    assert reg.check_by_code(codes[0]).outcome.value == "sold"       # still sold: confirmed at minute 2


def test_a_sale_confirmed_after_the_reservation_lapsed_is_not_sold(tc, reg, store, q):
    codes = live(reg)
    enrol(tc, store)
    tc.scan(store, "s1", GTIN, codes[0], now=T0)
    confirm_sale(tc, q, store, "s1", now=T0 + timedelta(minutes=40))
    QueueWorker(q, till_handlers(tc)).run_once(now=T0 + timedelta(minutes=41))
    assert reg.check_by_code(codes[0]).outcome.value == "live"


def test_confirming_twice_queues_one_job_and_sells_once(tc, reg, store, q):
    codes = live(reg)
    enrol(tc, store)
    tc.scan(store, "s1", GTIN, codes[0], now=T0)
    confirm_sale(tc, q, store, "s1", now=T0)
    confirm_sale(tc, q, store, "s1", now=T0)
    out = QueueWorker(q, till_handlers(tc)).run_once(now=T0)
    assert out["done"] >= 1 and q.counts()["pending"] == 0
    assert reg.check_by_code(codes[0]).outcome.value == "sold"


def test_confirming_without_a_queue_or_with_a_broken_one_sells_at_once(tc, reg, store, pg_clean):
    class Broken:
        def enqueue(self, *a):
            raise psycopg.OperationalError("queue down")
    codes = live(reg)
    enrol(tc, store)
    tc.scan(store, "s1", GTIN, codes[0], now=T0)
    assert confirm_sale(tc, Broken(), store, "s1", now=T0)["sold"] == 1
    tc.scan(store, "s2", GTIN, codes[1], now=T0)
    assert confirm_sale(tc, None, store, "s2", now=T0)["sold"] == 1
