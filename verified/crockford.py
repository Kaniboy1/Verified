"""Crockford base32: digits and letters without I, L, O, U."""

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_INDEX = {c: i for i, c in enumerate(ALPHABET)}
_ALIASES = {"I": "1", "L": "1", "O": "0"}


class InvalidEncoding(ValueError):
    pass


def normalize(text: str) -> str:
    """Upper-case, drop spaces and hyphens, map the look-alike letters I, L, O."""
    out = []
    for ch in text.upper():
        if ch in " -":
            continue
        out.append(_ALIASES.get(ch, ch))
    result = "".join(out)
    for ch in result:
        if ch not in _INDEX:
            raise InvalidEncoding(f"not a Crockford base32 character: {ch!r}")
    return result


def encode_int(value: int, width: int) -> str:
    if value < 0 or value >= 32**width:
        raise InvalidEncoding("value does not fit the width")
    chars = []
    for _ in range(width):
        chars.append(ALPHABET[value % 32])
        value //= 32
    return "".join(reversed(chars))


def decode_int(text: str) -> int:
    value = 0
    for ch in text:
        if ch not in _INDEX:
            raise InvalidEncoding(f"not a Crockford base32 character: {ch!r}")
        value = value * 32 + _INDEX[ch]
    return value


def encode_bytes_40(raw: bytes) -> str:
    """Encode exactly 5 bytes (40 bits) as 8 characters."""
    if len(raw) != 5:
        raise InvalidEncoding("expected 5 bytes")
    return encode_int(int.from_bytes(raw, "big"), 8)
