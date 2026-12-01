import threading

import pytest

from verified.interfaces import COUNTER_BITS, MAX_COUNTER, SoftwarePermuter
from verified.serials import CounterExhausted, InMemoryCounter, SerialIssuer
from tests.conftest import PERM_KEY


def test_serial_is_11_characters(permuter):
    assert len(SerialIssuer(permuter).next_serial()) == 11


def test_serials_are_unique_and_decode_back(permuter):
    issuer = SerialIssuer(permuter)
    serials = [issuer.next_serial() for _ in range(3000)]
    assert len(set(serials)) == 3000
    assert [issuer.decode(s)[1] for s in serials[:5]] == [0, 1, 2, 3, 4]


def test_serials_do_not_reveal_counter_order(permuter):
    issuer = SerialIssuer(permuter)
    serials = [issuer.next_serial() for _ in range(200)]
    assert serials != sorted(serials)
    assert len({s[0] for s in serials}) > 8  # leading character spreads out


def test_concurrent_issue_across_key_ids_has_no_duplicates(permuter):
    """One global counter: threads standing in for two key IDs never collide."""
    issuer = SerialIssuer(permuter, InMemoryCounter())
    results, lock = [], threading.Lock()

    def worker():
        local = [issuer.next_serial() for _ in range(500)]
        with lock:
            results.extend(local)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(results) == 4000
    assert len(set(results)) == 4000


def test_epochs_never_collide_under_the_same_key(permuter):
    a = SerialIssuer(permuter, InMemoryCounter(), epoch=0)
    b = SerialIssuer(permuter, InMemoryCounter(), epoch=1)
    first = {a.next_serial() for _ in range(500)}
    second = {b.next_serial() for _ in range(500)}
    assert not first & second


def test_counter_exhaustion_is_refused(permuter):
    issuer = SerialIssuer(permuter, InMemoryCounter(start=MAX_COUNTER + 1))
    with pytest.raises(CounterExhausted):
        issuer.next_serial()


def test_epoch_uses_two_bits():
    assert COUNTER_BITS == 53
