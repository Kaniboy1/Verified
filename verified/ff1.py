"""FF1 format-preserving encryption, NIST SP 800-38G, built on AES.

Software implementation for development and for the isolated scrambling
service. Tested against the NIST sample vectors (see tests/test_ff1.py).
"""

import math

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def _num(digits, radix):
    value = 0
    for d in digits:
        value = value * radix + d
    return value


def _str(value, radix, m):
    digits = [0] * m
    for i in range(m - 1, -1, -1):
        digits[i] = value % radix
        value //= radix
    return digits


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


class FF1:
    MAX_TWEAK = 1 << 16

    def __init__(self, key: bytes, radix: int):
        if len(key) not in (16, 24, 32):
            raise ValueError("AES key must be 16, 24 or 32 bytes")
        if not 2 <= radix <= 1 << 16:
            raise ValueError("radix out of range")
        self._key = bytes(key)
        self.radix = radix

    def _ciph(self):
        enc = Cipher(algorithms.AES(self._key), modes.ECB()).encryptor()
        return lambda block: enc.update(block)

    @staticmethod
    def _prf(ciph, data: bytes) -> bytes:
        y = bytes(16)
        for i in range(0, len(data), 16):
            y = ciph(_xor(y, data[i : i + 16]))
        return y

    def _setup(self, n, tweak):
        if n < 2 or self.radix**n < 1_000_000:
            raise ValueError("input too short for FF1")
        if len(tweak) >= self.MAX_TWEAK:
            raise ValueError("tweak too long")
        u = n // 2
        v = n - u
        b = ((self.radix**v - 1).bit_length() + 7) // 8
        d = 4 * math.ceil(b / 4) + 4
        t = len(tweak)
        p = (
            bytes([1, 2, 1])
            + self.radix.to_bytes(3, "big")
            + bytes([10, u % 256])
            + n.to_bytes(4, "big")
            + t.to_bytes(4, "big")
        )
        return u, v, b, d, t, p

    def _round_y(self, ciph, p, tweak, t, b, d, i, num_of_other):
        pad = (-t - b - 1) % 16
        q = tweak + bytes(pad) + bytes([i]) + num_of_other.to_bytes(b, "big")
        r = self._prf(ciph, p + q)
        s = r
        for j in range(1, math.ceil(d / 16)):
            s += ciph(_xor(r, j.to_bytes(16, "big")))
        return int.from_bytes(s[:d], "big")

    def encrypt(self, tweak: bytes, numerals):
        x = list(numerals)
        n = len(x)
        u, v, b, d, t, p = self._setup(n, tweak)
        ciph = self._ciph()
        a, bb = x[:u], x[u:]
        for i in range(10):
            y = self._round_y(ciph, p, tweak, t, b, d, i, _num(bb, self.radix))
            m = u if i % 2 == 0 else v
            c = (_num(a, self.radix) + y) % (self.radix**m)
            a, bb = bb, _str(c, self.radix, m)
        return a + bb

    def decrypt(self, tweak: bytes, numerals):
        x = list(numerals)
        n = len(x)
        u, v, b, d, t, p = self._setup(n, tweak)
        ciph = self._ciph()
        a, bb = x[:u], x[u:]
        for i in range(9, -1, -1):
            y = self._round_y(ciph, p, tweak, t, b, d, i, _num(a, self.radix))
            m = u if i % 2 == 0 else v
            c = (_num(bb, self.radix) - y) % (self.radix**m)
            a, bb = _str(c, self.radix, m), a
        return a + bb
