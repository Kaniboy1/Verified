"""Short codes: 16 digits, 15 random plus a Damm check digit, printed in four
groups of four (spec section on codes). Printed only on medicines and baby
formula, and typed by a consumer on the check page or into USSD.

A short code is unsigned. The registry finds it by a keyed hash, so a database
leak does not reveal the codes. Because it is unsigned, lookups are rate
limited (see ratelimit.py) and it never counts toward the copy rules.
"""

import secrets

# The Damm quasigroup table: a check digit that catches every single-digit
# error and every swap of two neighbouring digits.
_DAMM = (
    (0, 3, 1, 7, 5, 9, 8, 6, 4, 2),
    (7, 0, 9, 2, 1, 5, 4, 8, 6, 3),
    (4, 2, 0, 6, 8, 7, 1, 3, 5, 9),
    (1, 7, 5, 0, 9, 8, 3, 4, 2, 6),
    (6, 1, 2, 3, 0, 4, 5, 9, 7, 8),
    (3, 6, 7, 4, 2, 0, 9, 5, 8, 1),
    (5, 8, 6, 9, 7, 2, 0, 1, 3, 4),
    (8, 9, 4, 5, 3, 6, 2, 0, 1, 7),
    (9, 4, 3, 8, 6, 1, 7, 2, 0, 5),
    (2, 5, 8, 1, 4, 3, 6, 7, 9, 0),
)

SHORT_CODE_DIGITS = 16
BODY_DIGITS = 15


class InvalidShortCode(ValueError):
    pass


def damm_check_digit(body: str) -> str:
    """The check digit for a string of digits."""
    interim = 0
    for ch in body:
        interim = _DAMM[interim][int(ch)]
    return str(interim)


def damm_valid(digits: str) -> bool:
    """True if the last digit is the correct check digit for the rest."""
    interim = 0
    for ch in digits:
        interim = _DAMM[interim][int(ch)]
    return interim == 0


def new_short_code() -> str:
    """A fresh random short code, as 16 plain digits."""
    body = "".join(str(secrets.randbelow(10)) for _ in range(BODY_DIGITS))
    return body + damm_check_digit(body)


def parse_short_code(text: str) -> str:
    """Plain 16 digits from what a person typed. Spaces and dashes are fine.

    Raises InvalidShortCode for the wrong length, non-digits or a bad check
    digit, so a typing slip is caught before any lookup.
    """
    cleaned = "".join(ch for ch in text if ch not in " -")
    if len(cleaned) != SHORT_CODE_DIGITS or not (cleaned.isascii() and cleaned.isdigit()):
        raise InvalidShortCode("a short code is 16 digits")
    if not damm_valid(cleaned):
        raise InvalidShortCode("the check digit does not match")
    return cleaned


def format_short_code(digits: str) -> str:
    """The printed form: four groups of four."""
    return " ".join(digits[i : i + 4] for i in range(0, len(digits), 4))
