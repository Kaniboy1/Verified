import random

from verified.ff1 import FF1

KEY = bytes.fromhex("2B7E151628AED2A6ABF7158809CF4F3C")


def digits(s):
    return [int(c) for c in s]


def test_nist_sample_1():
    ff1 = FF1(KEY, 10)
    assert ff1.encrypt(b"", digits("0123456789")) == digits("2433477484")


def test_nist_sample_2():
    ff1 = FF1(KEY, 10)
    tweak = bytes.fromhex("39383736353433323130")
    assert ff1.encrypt(tweak, digits("0123456789")) == digits("6124200773")


def test_nist_sample_3_radix_36():
    ff1 = FF1(KEY, 36)
    tweak = bytes.fromhex("3737373770717273373737")
    plain = [int(c, 36) for c in "0123456789abcdefghi"]
    expected = [int(c, 36) for c in "a9tv40mll9kdu509eum"]
    assert ff1.encrypt(tweak, plain) == expected


def test_decrypt_inverts_encrypt_radix_32():
    ff1 = FF1(KEY, 32)
    rng = random.Random(1)
    for _ in range(50):
        x = [rng.randrange(32) for _ in range(11)]
        assert ff1.decrypt(b"t", ff1.encrypt(b"t", x)) == x


def test_is_a_bijection_on_a_small_domain():
    ff1 = FF1(KEY, 10)
    seen = set()
    for n in range(2000):
        x = digits(f"{n:06d}")
        y = tuple(ff1.encrypt(b"", x))
        assert len(y) == 6
        seen.add(y)
    assert len(seen) == 2000
