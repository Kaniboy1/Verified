"""One global counter, scrambled into a serial. Replaces per-key-ID counters."""

import threading

from . import crockford
from .interfaces import (
    COUNTER_BITS,
    MAX_COUNTER,
    MAX_EPOCH,
    SERIAL_CHARS,
    Permuter,
)


class CounterExhausted(Exception):
    pass


class InMemoryCounter:
    """Atomic counter. In production this is a PostgreSQL sequence."""

    def __init__(self, start: int = 0):
        self._next = start
        self._lock = threading.Lock()

    def next(self) -> int:
        with self._lock:
            value = self._next
            self._next += 1
            return value


class SerialIssuer:
    """serial = FF1(epoch || counter). The epoch is shared by all key IDs."""

    def __init__(self, permuter: Permuter, counter=None, epoch: int = 0):
        if not 0 <= epoch <= MAX_EPOCH:
            raise ValueError("epoch out of range")
        self._permuter = permuter
        self._counter = counter or InMemoryCounter()
        self._epoch = epoch

    def next_serial(self) -> str:
        counter = self._counter.next()
        if counter > MAX_COUNTER:
            raise CounterExhausted("counter space for this epoch is used up")
        value = (self._epoch << COUNTER_BITS) | counter
        return crockford.encode_int(self._permuter.permute(value), SERIAL_CHARS)

    def decode(self, serial: str):
        """Return (epoch, counter). Needs the permutation key: issuing side only."""
        value = self._permuter.unpermute(crockford.decode_int(serial))
        return value >> COUNTER_BITS, value & MAX_COUNTER
