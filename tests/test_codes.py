import pytest

from verified.codes import (
    InvalidCode,
    build_code,
    gtin_check_digit_ok,
    normalize_batch,
    parse_code,
    verify_signature,
)
from verified.interfaces import SoftwareSigner
from verified.serials import SerialIssuer
from tests.conftest import GTIN, OTHER_GTIN


@pytest.fixture
def code(signer, permuter):
    serial = SerialIssuer(permuter).next_serial()
    return build_code(serial, "0", GTIN, "LOT42", signer)


def test_code_is_20_characters_with_its_parts(code):
    assert len(code) == 20
    parsed = parse_code(code)
    assert (len(parsed.serial), parsed.key_id, len(parsed.signature)) == (11, "0", 8)


def test_valid_signature_verifies(code, signer):
    assert verify_signature(code, GTIN, "LOT42", signer)


def test_code_moved_to_another_batch_fails(code, signer):
    assert not verify_signature(code, GTIN, "LOT43", signer)


def test_code_moved_to_another_product_fails(code, signer):
    assert not verify_signature(code, OTHER_GTIN, "LOT42", signer)


def test_any_changed_character_fails(code, signer):
    for i in range(20):
        swapped = "1" if code[i] != "1" else "2"
        assert not verify_signature(code[:i] + swapped + code[i + 1 :], GTIN, "LOT42", signer)


def test_unknown_key_id_fails(code, signer):
    assert not verify_signature(code[:11] + "Z" + code[12:], GTIN, "LOT42", signer)


def test_typed_codes_accept_lower_case_and_lookalikes(code, signer):
    typed = code.lower().replace("0", "o").replace("1", "l")
    assert verify_signature(typed, GTIN, "LOT42", signer)


def test_signature_depends_on_the_key(code):
    other = SoftwareSigner({"0": b"x" * 32})
    assert not verify_signature(code, GTIN, "LOT42", other)


def test_batch_is_normalised_to_upper_case(code, signer):
    assert verify_signature(code, GTIN, "lot42", signer)
    assert normalize_batch(" lot-7 ") == "LOT-7"


@pytest.mark.parametrize("bad", ["", "A" * 21, "LOT 1", "LOT/1", "LÖT"])
def test_bad_batch_ids_are_rejected(bad):
    with pytest.raises(InvalidCode):
        normalize_batch(bad)


def test_gtin_check_digit():
    assert gtin_check_digit_ok(GTIN)
    assert not gtin_check_digit_ok(GTIN[:-1] + str((int(GTIN[-1]) + 1) % 10))
    assert not gtin_check_digit_ok("123")


def test_wrong_length_codes_are_rejected():
    with pytest.raises(InvalidCode):
        parse_code("ABC")
