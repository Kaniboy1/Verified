"""B3: reads go to a replica, with the primary as the fallback."""
import psycopg
import pytest

from tests.conftest import GTIN
from tests.test_till_check import live, reg, tc, audit, store, store_b  # noqa: F401
from verified.pg_registry import PgChecks
from verified.read_router import ReadRouter
from verified.registry import Outcome

DEAD = "postgresql://nobody@127.0.0.1:1/none"


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def test_no_replicas_reads_the_primary(pg_clean):
    r = ReadRouter(pg_clean)
    assert r.fetchone("SELECT 1") == (1,)
    assert r.stats["primary"] == 1 and r.stats["replica"] == 0


def test_reads_go_to_a_replica_when_one_is_up(pg_clean):
    r = ReadRouter(pg_clean + "", [pg_clean])
    assert r.fetchone("SELECT 2") == (2,)
    assert r.stats["replica"] == 1 and r.stats["primary"] == 0


def test_a_dead_replica_falls_back_and_is_left_alone_for_the_cooldown(pg_clean):
    clock = Clock()
    r = ReadRouter(pg_clean, [DEAD], cooldown_s=10, clock=clock, connect_timeout=1)
    assert r.fetchone("SELECT 3") == (3,)
    assert r.stats["skipped_down"] == 1 and r.stats["primary"] == 1
    r.fetchone("SELECT 3")   # inside the cooldown: not tried again
    assert r.stats["skipped_down"] == 1 and r.stats["primary"] == 2
    clock.t = 11
    r.fetchone("SELECT 3")   # tried again after the cooldown
    assert r.stats["skipped_down"] == 2


def test_a_replica_too_far_behind_is_skipped(pg_clean):
    r = ReadRouter(pg_clean, [pg_clean], max_lag_s=5)
    r._lag = lambda conn: 30.0
    assert r.fetchone("SELECT 4") == (4,)
    assert r.stats["skipped_lag"] == 1 and r.stats["primary"] == 1
    r2 = ReadRouter(pg_clean, [pg_clean], max_lag_s=5)
    r2._lag = lambda conn: 2.0
    r2.fetchone("SELECT 4")
    assert r2.stats["replica"] == 1


def test_replicas_take_turns(pg_clean):
    r = ReadRouter(pg_clean, [pg_clean, pg_clean + " application_name=second"])
    for _ in range(4):
        r.fetchone("SELECT 5")
    assert r.stats["replica"] == 4


def test_the_real_lag_query_runs_and_reads_zero_on_a_primary(pg_clean):
    with psycopg.connect(pg_clean) as c:
        assert ReadRouter(pg_clean)._lag(c) == 0.0


def test_the_check_service_reads_through_the_router(tc, reg, pg_clean, signer, hasher):
    codes = live(reg)
    router = ReadRouter(pg_clean, [DEAD, pg_clean], connect_timeout=1)
    checks = PgChecks(pg_clean, signer, hasher, router=router)
    assert checks.check_by_code(codes[0]).outcome is Outcome.LIVE
    tc.set_hold(codes[0], "copied", "staff1", "r")
    assert checks.check_by_code(codes[0]).outcome is Outcome.COPIED
    assert router.stats["replica"] >= 2 and router.stats["skipped_down"] >= 1


def test_a_stale_replica_never_shows_a_held_code_as_genuine(tc, reg, pg_clean, signer, hasher):
    codes = live(reg)
    tc.set_hold(codes[0], "copied", "staff1", "r")
    router = ReadRouter(pg_clean, [pg_clean], max_lag_s=5)
    router._lag = lambda conn: 60.0   # the replica has not caught up: read the primary instead
    checks = PgChecks(pg_clean, signer, hasher, router=router)
    assert checks.check_by_code(codes[0]).outcome is Outcome.COPIED
