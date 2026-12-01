import pytest

from verified.interfaces import SoftwareHasher
from verified.ratelimit import AttemptLimiter
from verified.shortcode import (
    InvalidShortCode,
    damm_check_digit,
    damm_valid,
    format_short_code,
    new_short_code,
    parse_short_code,
)


def test_damm_known_vector():
    # The standard worked example: 572 takes check digit 4.
    assert damm_check_digit("572") == "4"
    assert damm_valid("5724")
    assert not damm_valid("5723")


def test_new_codes_are_sixteen_valid_digits():
    for _ in range(200):
        code = new_short_code()
        assert len(code) == 16 and code.isdigit() and damm_valid(code)


def test_every_single_digit_slip_is_caught():
    code = new_short_code()
    for i in range(16):
        for d in "0123456789":
            if d != code[i]:
                bad = code[:i] + d + code[i + 1:]
                assert not damm_valid(bad)


def test_every_neighbour_swap_is_caught():
    for _ in range(50):
        code = new_short_code()
        for i in range(15):
            if code[i] != code[i + 1]:
                swapped = code[:i] + code[i + 1] + code[i] + code[i + 2:]
                assert not damm_valid(swapped)


def test_parse_accepts_printed_forms():
    code = new_short_code()
    printed = format_short_code(code)
    assert printed.count(" ") == 3 and all(len(g) == 4 for g in printed.split(" "))
    assert parse_short_code(printed) == code
    assert parse_short_code(printed.replace(" ", "-")) == code
    assert parse_short_code("  " + code + " ") == code


@pytest.mark.parametrize("text", ["", "123", "x" * 16, "1234 5678 9012 345", "1234 5678 9012 34567", "١٢٣٤٥٦٧٨٩٠١٢٣٤٥٦"])
def test_parse_refuses_malformed(text):
    with pytest.raises(InvalidShortCode):
        parse_short_code(text)


def test_parse_refuses_a_bad_check_digit():
    code = new_short_code()
    wrong = code[:-1] + str((int(code[-1]) + 1) % 10)
    with pytest.raises(InvalidShortCode):
        parse_short_code(wrong)


def test_hasher_is_keyed_and_stable():
    a, b = SoftwareHasher(b"a" * 32), SoftwareHasher(b"b" * 32)
    code = new_short_code()
    assert a.hash_short_code(code) == a.hash_short_code(code)
    assert a.hash_short_code(code) != b.hash_short_code(code)
    assert len(a.hash_short_code(code)) == 64
    with pytest.raises(ValueError):
        SoftwareHasher(b"short")


def test_limiter_blocks_then_forgets():
    now = [0.0]
    limiter = AttemptLimiter(max_failures=3, window_seconds=60, clock=lambda: now[0])
    for _ in range(3):
        assert not limiter.blocked("a")
        limiter.record_failure("a")
    assert limiter.blocked("a")
    assert not limiter.blocked("b")
    now[0] = 61
    assert not limiter.blocked("a")
