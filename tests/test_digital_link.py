import pytest

from verified.codes import InvalidCode, build_code
from verified.digital_link import (
    GS,
    build_link,
    parse_element_string,
    parse_fallback_path,
    parse_link,
)
from verified.registry import Outcome
from verified.serials import SerialIssuer
from tests.conftest import GTIN

CODE = "ABCDEFGHJKMNPQRSTVWX"[:20]


def test_link_has_the_batch_segment_and_is_upper_case():
    link = build_link("verified.example.ng", GTIN, "lot42", CODE)
    assert link == f"HTTPS://VERIFIED.EXAMPLE.NG/01/{GTIN}/10/LOT42/21/{CODE}"
    assert link == link.upper()


def test_link_fits_the_90_character_budget():
    link = build_link("verified.ng", GTIN, "LOT123456", CODE)
    assert len(link) <= 90


def test_link_round_trips():
    parts = parse_link(build_link("v.ng", GTIN, "LOT42", CODE))
    assert (parts.gtin, parts.batch, parts.code) == (GTIN, "LOT42", CODE)


@pytest.mark.parametrize(
    "bad",
    [
        f"http://v.ng/01/{GTIN}/10/LOT42/21/{CODE}",  # not https
        f"https://v.ng/01/{GTIN}/21/{CODE}",  # no batch segment (the old form)
        f"https://v.ng/01/123/10/LOT42/21/{CODE}",  # short GTIN
        f"https://v.ng/01/{GTIN}/10/LOT42/21/SHORT",  # short code
    ],
)
def test_bad_links_are_rejected(bad):
    with pytest.raises(InvalidCode):
        parse_link(bad)


def test_fallback_link_carries_only_the_code():
    assert parse_fallback_path(f"/v/{CODE.lower()}") == CODE
    with pytest.raises(InvalidCode):
        parse_fallback_path(f"/x/{CODE}")


def test_element_string_bracketed_form():
    parsed = parse_element_string(f"(01){GTIN}(17)271231(10)lot42(21){CODE}")
    assert (parsed.gtin, parsed.batch, parsed.expiry, parsed.code) == (
        GTIN,
        "LOT42",
        "271231",
        CODE,
    )


def test_element_string_raw_form_with_group_separators():
    raw = f"01{GTIN}17271231" + "10LOT42" + GS + f"21{CODE}"
    parsed = parse_element_string(raw)
    assert (parsed.gtin, parsed.batch, parsed.code) == (GTIN, "LOT42", CODE)


def test_element_string_needs_gtin_batch_and_serial():
    with pytest.raises(InvalidCode):
        parse_element_string(f"(01){GTIN}(21){CODE}")


def test_signature_is_checked_before_any_registry_lookup(registry):
    registry.register_batch(GTIN, "LOT42")
    block = registry.issue_block(GTIN, "LOT42", 1)
    code = registry.block_codes(block.block_id)[0]
    before = registry.lookups
    result = registry.check(code, GTIN, "LOT43")  # moved to another batch
    assert result.outcome is Outcome.NOT_FOUND
    assert registry.lookups == before  # rejected without touching the registry
