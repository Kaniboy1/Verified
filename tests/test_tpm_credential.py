"""J5: credential activation, with a software TPM doing the unwrap."""
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from tests.test_tpm_attest import CH, World, tpm_name
from verified.line_keys import AttestationError
from verified.tpm_attest import TpmAttestor
from verified.tpm_credential import CredentialBinder, activate_credential, kdfa, kdfe

SECRET = b"s" * 32


def spki(pub):
    return pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def keys():
    return [ec.generate_private_key(ec.SECP256R1()), rsa.generate_private_key(65537, 2048)]


@pytest.mark.parametrize("ek", keys(), ids=["ecc", "rsa"])
def test_the_tpm_that_holds_both_keys_releases_the_secret(ek):
    cb = CredentialBinder(SECRET)
    ak_name = b"\x00\x0b" + b"a" * 32
    blob, seed = cb.challenge(spki(ek.public_key()), ak_name)
    proof = activate_credential(ek, ak_name, blob, seed)
    assert cb.binder(spki(ek.public_key()), ak_name, proof)


@pytest.mark.parametrize("ek", keys(), ids=["ecc", "rsa"])
def test_another_tpm_or_another_ak_cannot_release_it(ek):
    cb = CredentialBinder(SECRET)
    ak_name = b"\x00\x0b" + b"a" * 32
    blob, seed = cb.challenge(spki(ek.public_key()), ak_name)
    other_ek = ec.generate_private_key(ec.SECP256R1()) if isinstance(ek, ec.EllipticCurvePrivateKey) else rsa.generate_private_key(65537, 2048)
    with pytest.raises(Exception):
        activate_credential(other_ek, ak_name, blob, seed)
    with pytest.raises(AttestationError):
        activate_credential(ek, b"\x00\x0b" + b"b" * 32, blob, seed)  # a different attestation key


def test_a_proof_for_one_pair_is_refused_for_another_and_when_guessed():
    cb = CredentialBinder(SECRET)
    ek = ec.generate_private_key(ec.SECP256R1())
    ek2 = ec.generate_private_key(ec.SECP256R1())
    name_a, name_b = b"\x00\x0b" + b"a" * 32, b"\x00\x0b" + b"b" * 32
    blob, seed = cb.challenge(spki(ek.public_key()), name_a)
    proof = activate_credential(ek, name_a, blob, seed)
    assert not cb.binder(spki(ek.public_key()), name_b, proof)
    assert not cb.binder(spki(ek2.public_key()), name_a, proof)
    assert not cb.binder(spki(ek.public_key()), name_a, b"\0" * 32)
    assert not CredentialBinder(b"t" * 32).binder(spki(ek.public_key()), name_a, proof)


def test_the_kdfs_give_the_requested_lengths_and_depend_on_every_input():
    assert len(kdfa(b"k", b"L", b"u", b"v", 128)) == 16 and len(kdfa(b"k", b"L", b"u", b"v", 256)) == 32
    assert kdfa(b"k", b"L", b"u", b"v", 256) != kdfa(b"k", b"L", b"u2", b"v", 256)
    assert len(kdfe(b"z", b"IDENTITY", b"u", b"v", 256)) == 32
    assert kdfe(b"z", b"IDENTITY", b"u", b"v", 256) != kdfe(b"z2", b"IDENTITY", b"u", b"v", 256)


def test_the_whole_tpm_proof_works_with_the_real_binder_and_fails_for_a_swapped_ak():
    w = World()
    cb = CredentialBinder(SECRET)
    ak_name = tpm_name(__import__("tests.test_tpm_attest", fromlist=["ecc_public"]).ecc_public(w.ak, 1 << 18, 0x0018))
    ek_der = spki(w.ek.public_key())
    blob, seed = cb.challenge(ek_der, ak_name)
    proof = activate_credential(w.ek, ak_name, blob, seed)
    import base64, json
    ev = json.loads(w.evidence())
    ev["ak_proof"] = base64.b64encode(proof).decode()
    att = TpmAttestor([w.root], cb.binder).verify(json.dumps(ev).encode(), w.point, CH)
    assert att.kind == "tpm"
    ev["ak_proof"] = base64.b64encode(b"\0" * 32).decode()  # an attacker without the TPM guesses
    with pytest.raises(AttestationError, match="endorsed TPM"):
        TpmAttestor([w.root], cb.binder).verify(json.dumps(ev).encode(), w.point, CH)
