"""C2: shared rate limits per IP, per /24 and per /56."""

import pytest

from verified.ratelimit import (
    IP_LIMIT, KEY_LIMIT, NET_LIMIT, LayeredLimiter, MemoryWindowStore, RedisWindowStore,
    ResilientStore, build_limiter, network_keys,
)

fakeredis = pytest.importorskip("fakeredis")


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture(params=["memory", "redis"])
def store(request, clock):
    if request.param == "memory":
        return MemoryWindowStore(clock=clock)
    return RedisWindowStore(fakeredis.FakeRedis(), clock=clock)


def fail(limiter, client, n):
    for _ in range(n):
        limiter.record_failure(client)


def test_keys_for_ipv4_ipv6_and_other_clients():
    assert network_keys("203.0.113.77") == [("ip", "ip:203.0.113.77", IP_LIMIT), ("net", "net:203.0.113.0/24", NET_LIMIT)]
    v6 = network_keys("2001:db8:1234:5678:9abc:def0:1234:5678")
    assert v6[0][1] == "ip:2001:db8:1234:5678:9abc:def0:1234:5678" and v6[1][1] == "net:2001:db8:1234:5600::/56"
    assert network_keys("::ffff:203.0.113.5")[1][1] == "net:203.0.113.0/24"  # mapped IPv4 counts as IPv4
    assert network_keys("abc123") == [("key", "key:abc123", KEY_LIMIT)]
    assert network_keys("anon")[0][0] == "key"


def test_one_ip_is_blocked_after_its_limit(store):
    lim = LayeredLimiter(store)
    fail(lim, "203.0.113.5", IP_LIMIT - 1)
    assert not lim.blocked("203.0.113.5")
    lim.record_failure("203.0.113.5")
    assert lim.blocked("203.0.113.5")
    assert not lim.blocked("203.0.113.6")  # a neighbour is not blocked by one address


def test_a_whole_network_is_blocked_when_its_addresses_together_go_over(store):
    lim = LayeredLimiter(store)
    for host in range(1, 11):  # 10 addresses, 20 wrong tries each: 200 in one /24
        fail(lim, f"203.0.113.{host}", IP_LIMIT)
    assert lim.blocked("203.0.113.200")  # a host that has done nothing yet
    assert not lim.blocked("203.0.114.1")  # the next /24 is fine


def test_ipv6_is_limited_per_56(store):
    lim = LayeredLimiter(store)
    for i in range(10):
        fail(lim, f"2001:db8:aaaa:bb00:{i}::1", IP_LIMIT)
    assert lim.blocked("2001:db8:aaaa:bbff::99")  # same /56
    assert not lim.blocked("2001:db8:aaaa:bc00::1")  # next /56


def test_opaque_client_keys_have_their_own_limit(store):
    lim = LayeredLimiter(store)
    fail(lim, "site-visitor-1", KEY_LIMIT)
    assert lim.blocked("site-visitor-1") and not lim.blocked("site-visitor-2")


def test_failures_age_out_of_the_window(store, clock):
    lim = LayeredLimiter(store, window_seconds=600)
    fail(lim, "203.0.113.5", IP_LIMIT)
    assert lim.blocked("203.0.113.5")
    clock.now += 599
    assert lim.blocked("203.0.113.5")
    clock.now += 2
    assert not lim.blocked("203.0.113.5")


def test_two_workers_share_one_count_through_redis(clock):
    server = fakeredis.FakeServer()
    a = LayeredLimiter(RedisWindowStore(fakeredis.FakeRedis(server=server), clock=clock))
    b = LayeredLimiter(RedisWindowStore(fakeredis.FakeRedis(server=server), clock=clock))
    fail(a, "203.0.113.5", 10)
    fail(b, "203.0.113.5", 10)
    assert a.blocked("203.0.113.5") and b.blocked("203.0.113.5")


class DeadRedis:
    def pipeline(self):
        raise ConnectionError("redis is down")


def test_when_redis_is_down_counting_carries_on_in_memory(clock):
    store = ResilientStore(RedisWindowStore(DeadRedis(), clock=clock),
                           MemoryWindowStore(clock=clock), clock=clock)
    lim = LayeredLimiter(store)
    fail(lim, "203.0.113.5", IP_LIMIT)  # no exception reaches the caller
    assert store.degraded and lim.blocked("203.0.113.5")
    assert not lim.blocked("198.51.100.1")


def test_redis_coming_back_is_noticed(clock):
    good = fakeredis.FakeRedis()

    class Flaky:
        down = True

        def pipeline(self):
            if self.down:
                raise ConnectionError("down")
            return good.pipeline()

    flaky = Flaky()
    mono = Clock()
    store = ResilientStore(RedisWindowStore(flaky, clock=clock), MemoryWindowStore(clock=clock),
                           retry_after=30, clock=mono)
    lim = LayeredLimiter(store)
    lim.record_failure("203.0.113.5")
    assert store.degraded
    flaky.down = False
    mono.now += 31
    lim.record_failure("203.0.113.5")
    assert not store.degraded
    assert store.count("ip:203.0.113.5", 600) >= 2


def test_the_factory_gives_a_memory_limiter_without_a_url():
    lim = build_limiter(None)
    fail(lim, "203.0.113.5", IP_LIMIT)
    assert lim.blocked("203.0.113.5")


def test_the_api_blocks_an_ip_and_not_its_neighbour(registry):
    from tests.test_short_api import H, _short_client
    from verified.shortcode import new_short_code

    client, shorts = _short_client(registry, LayeredLimiter(MemoryWindowStore()))
    for _ in range(IP_LIMIT):
        body = {"short_code": new_short_code(), "client": "203.0.113.5"}
        assert client.post("/api/check", json=body, headers=H).get_json()["outcome"] == "not_found"
    blocked = client.post("/api/check", json={"short_code": shorts[0], "client": "203.0.113.5"}, headers=H)
    assert blocked.status_code == 429
    neighbour = client.post("/api/check", json={"short_code": shorts[0], "client": "203.0.113.6"}, headers=H)
    assert neighbour.get_json()["outcome"] == "live"
