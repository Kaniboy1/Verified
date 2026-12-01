"""GS1 Digital Link v2 (with the batch segment), the fallback link, and the
GS1 element string read from a medicine's DataMatrix."""

import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse

from .codes import InvalidCode, normalize_batch, parse_code

GS = "\x1d"  # group separator, FNC1 in a DataMatrix


@dataclass(frozen=True)
class LinkParts:
    gtin: str
    batch: str
    code: str


def build_link(domain: str, gtin: str, batch: str, code: str) -> str:
    """Printed in upper case so the QR can use its compact alphanumeric mode."""
    batch = normalize_batch(batch)
    return f"HTTPS://{domain}/01/{gtin}/10/{batch}/21/{code}".upper()


def parse_link(url: str) -> LinkParts:
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() != "https":
        raise InvalidCode("link must use HTTPS")
    segments = [s for s in parsed.path.split("/") if s]
    if len(segments) != 6 or segments[0] != "01" or segments[2] != "10" or segments[4] != "21":
        raise InvalidCode("link must follow /01/{gtin}/10/{batch}/21/{code}")
    gtin, batch, code = segments[1], segments[3], segments[5]
    if not re.fullmatch(r"[0-9]{14}", gtin):
        raise InvalidCode("GTIN must be 14 digits")
    return LinkParts(gtin=gtin, batch=normalize_batch(batch), code=parse_code(code).text)


def parse_fallback_path(path: str) -> str:
    """Return the code from /v/{code}. No batch is available on this route."""
    segments = [s for s in path.split("/") if s]
    if len(segments) != 2 or segments[0].lower() != "v":
        raise InvalidCode("fallback link must be /v/{code}")
    return parse_code(segments[1]).text


@dataclass(frozen=True)
class ElementString:
    gtin: str
    batch: str
    expiry: Optional[str]  # YYMMDD
    code: str


_FIXED = {"01": 14, "17": 6}
_VARIABLE = {"10": 20, "21": 20}


def parse_element_string(text: str) -> ElementString:
    """Parse AIs 01, 10, 17 and 21 from either the bracketed form,
    (01)...(10)...(21)..., or the raw form with group separators."""
    fields = {}
    if text.startswith("("):
        for ai, value in re.findall(r"\((\d{2})\)([^(]*)", text):
            fields[ai] = value
    else:
        pos = 0
        while pos < len(text):
            ai = text[pos : pos + 2]
            pos += 2
            if ai in _FIXED:
                fields[ai] = text[pos : pos + _FIXED[ai]]
                pos += _FIXED[ai]
            elif ai in _VARIABLE:
                end = text.find(GS, pos)
                end = len(text) if end == -1 else end
                fields[ai] = text[pos:end]
                pos = end + 1
            else:
                raise InvalidCode(f"unsupported application identifier {ai}")
    for needed in ("01", "10", "21"):
        if needed not in fields:
            raise InvalidCode(f"missing application identifier {needed}")
    if not re.fullmatch(r"[0-9]{14}", fields["01"]):
        raise InvalidCode("GTIN must be 14 digits")
    expiry = fields.get("17")
    if expiry is not None and not re.fullmatch(r"[0-9]{6}", expiry):
        raise InvalidCode("expiry must be YYMMDD")
    return ElementString(
        gtin=fields["01"],
        batch=normalize_batch(fields["10"]),
        expiry=expiry,
        code=parse_code(fields["21"]).text,
    )
