"""C1: the write queue behind an interface."""
from datetime import datetime, timedelta, timezone

import psycopg
import pytest

from tests.conftest import GTIN
from tests.test_till_check import live, reg, tc, audit, store, store_b  # noqa: F401
from verified.registry import RegistryError
from verified.write_queue import (
    MemoryQueue, MirroredQueue, PermanentError, PgQueue, QueueWorker, registry_handlers,
)

T0 = datetime(2026, 12, 20, 9, 0, tzinfo=timezone.utc)


@pytest.fixture(params=["memory", "postgres"])
def q(request):
    if request.param == "memory":
        return MemoryQueue()
    return PgQueue(request.getfixturevalue("pg_clean"))


def test_a_job_with_the_same_key_is_added_once(q):
    assert q.enqueue("x", {"a": 1}, "k1") is True
    assert q.enqueue("x", {"a": 1}, "k1") is False
    assert q.counts()["pending"] == 1


def test_jobs_are_applied_in_order_and_marked_done(q):
    seen = []
    for i in range(3):
        q.enqueue("note", {"i": i}, f"k{i}")
    out = QueueWorker(q, {"note": lambda p: seen.append(p["i"])}).run_once(now=T0)
    assert out == {"done": 3, "retried": 0, "dead": 0} and seen == [0, 1, 2]
    assert q.counts()["done"] == 3 and q.claim(now=T0) == []


def test_a_failing_job_is_retried_later_then_set_aside(q):
    q.enqueue("bad", {}, "k")
    calls = []
    def boom(p):
        calls.append(1)
        raise RuntimeError("down")
    w = QueueWorker(q, {"bad": boom}, max_attempts=3)
    t = T0
    for _ in range(3):
        w.run_once(now=t)
        assert w.run_once(now=t)["done"] == 0      # not offered again straight away
        t += timedelta(minutes=10)
    assert len(calls) == 3 and q.counts()["dead"] == 1


def test_a_permanent_failure_is_set_aside_at_once(q):
    q.enqueue("bad", {}, "k")
    def never(p):
        raise PermanentError("cannot work")
    assert QueueWorker(q, {"bad": never}).run_once(now=T0)["dead"] == 1
    assert q.counts()["dead"] == 1


def test_an_unknown_kind_is_set_aside(q):
    q.enqueue("mystery", {}, "k")
    assert QueueWorker(q, {}).run_once(now=T0)["dead"] == 1


def test_a_job_a_worker_dropped_is_offered_again(q):
    q.enqueue("note", {}, "k")
    assert len(q.claim(now=T0)) == 1          # claimed, then the worker dies
    assert q.claim(now=T0 + timedelta(seconds=30)) == []
    assert len(q.claim(now=T0 + timedelta(seconds=61))) == 1


def test_two_workers_never_take_the_same_job(pg_clean):
    q = PgQueue(pg_clean)
    for i in range(6):
        q.enqueue("note", {}, f"k{i}")
    a, b = q.claim(3, T0), q.claim(3, T0)
    assert {j.id for j in a}.isdisjoint({j.id for j in b}) and len(a) == len(b) == 3


def test_a_sale_goes_through_the_queue_once(reg, pg_clean):
    codes = live(reg)
    q = PgQueue(pg_clean)
    q.enqueue("mark_sold", {"code": codes[0]}, "sale-1")
    q.enqueue("mark_sold", {"code": codes[0]}, "sale-1")   # sent twice
    out = QueueWorker(q, registry_handlers(reg)).run_once(now=T0)
    assert out["done"] == 1 and reg.check_by_code(codes[0]).outcome.value == "sold"


def test_selling_a_code_that_cannot_be_sold_is_set_aside_not_retried(reg, pg_clean):
    codes = live(reg)
    reg.mark_sold(codes[0])
    q = PgQueue(pg_clean)
    q.enqueue("mark_sold", {"code": codes[0]}, "sale-2")
    assert QueueWorker(q, registry_handlers(reg)).run_once(now=T0)["dead"] == 1


class Down(MemoryQueue):
    def enqueue(self, *a):
        raise psycopg.OperationalError("site unreachable")


def test_mirrored_queue_survives_one_site_down_and_catches_up():
    local, remote = MemoryQueue(), Down()
    m = MirroredQueue(local, remote)
    assert m.enqueue("note", {}, "k") is True
    assert local.counts()["pending"] == 1
    assert m.catch_up() == 1                  # the other site is still down
    healthy = MemoryQueue()
    m._remote = healthy
    assert m.catch_up() == 0 and healthy.counts()["pending"] == 1


def test_mirrored_queue_refuses_when_both_sites_are_down():
    m = MirroredQueue(Down(), Down())
    with pytest.raises(RegistryError):
        m.enqueue("note", {}, "k")


def test_both_sites_apply_a_mirrored_job_once(reg, pg_clean):
    codes = live(reg)
    a, b = MemoryQueue(), MemoryQueue()
    m = MirroredQueue(a, b)
    m.enqueue("mark_sold", {"code": codes[0]}, "sale-9")
    h = registry_handlers(reg)
    QueueWorker(a, h).run_once(now=T0)
    assert QueueWorker(b, h).run_once(now=T0)["dead"] == 1   # already sold: set aside, not a second sale
    assert reg.check_by_code(codes[0]).outcome.value == "sold"
