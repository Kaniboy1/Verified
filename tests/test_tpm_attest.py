"""J5: the TPM proof. A software stand-in builds the same structures a TPM would."""
import base64
import hashlib
import json
import struct
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID

from verified.block_wrap import generate_line_key, public_point
from verified.line_keys import AttestationError
from verified.tpm_attest import (
    DECRYPT, FIXED_PARENT, FIXED_TPM, RESTRICTED, SENSITIVE_DATA_ORIGIN, TpmAttestor, tpm_name,
)

CH = b"c" * 40
GOOD = FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | DECRYPT
b64 = lambda b: base64.b64encode(b).decode()


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_cert(subject, key, issuer_name, issuer_key):
    now = datetime.now(timezone.utc)
    return (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer_name))
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=3650))
            .sign(issuer_key, hashes.SHA256()))


def der(c):
    return c.public_bytes(serialization.Encoding.DER)


def ecc_public(point_or_key, attrs, sign_scheme=0x0019):
    pub = point_or_key.public_key() if hasattr(point_or_key, "public_key") else point_or_key
    n = pub.public_numbers()
    return (struct.pack(">HHI", 0x0023, 0x000B, attrs) + struct.pack(">H", 0)
            + struct.pack(">HH", 0x0010, sign_scheme) + struct.pack(">H", 0x000B)  # scheme hash
            + struct.pack(">HH", 0x0003, 0x0010)
            + struct.pack(">H", 32) + n.x.to_bytes(32, "big") + struct.pack(">H", 32) + n.y.to_bytes(32, "big"))


def certify(extra, key_name, magic=0xFF544347):
    return (struct.pack(">IH", magic, 0x8017) + struct.pack(">H", 34) + b"q" * 34
            + struct.pack(">H", len(extra)) + extra + b"\0" * 25
            + struct.pack(">H", len(key_name)) + key_name + struct.pack(">H", len(key_name)) + key_name)


class World:
    def __init__(self):
        self.root_key = ec.generate_private_key(ec.SECP256R1())
        self.root = make_cert("TPM Maker Root", self.root_key, "TPM Maker Root", self.root_key)
        self.inter_key = ec.generate_private_key(ec.SECP256R1())
        self.inter = make_cert("TPM Maker CA", self.inter_key, "TPM Maker Root", self.root_key)
        self.ek = ec.generate_private_key(ec.SECP256R1())
        self.ek_cert = make_cert("EK", self.ek, "TPM Maker CA", self.inter_key)
        self.ak = ec.generate_private_key(ec.SECP256R1())
        self.line = generate_line_key()
        self.point = public_point(self.line)

    def evidence(self, attrs=GOOD, extra=CH, chain=None, point_key=None, sign_with=None, magic=0xFF544347):
        key_pub = ecc_public(point_key or self.line, attrs)
        info = certify(extra, tpm_name(key_pub), magic)
        der_sig = (sign_with or self.ak).sign(info, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der_sig)
        return json.dumps({
            "ek_chain": [b64(der(c)) for c in (chain or [self.ek_cert, self.inter])],
            "ak_public": b64(ecc_public(self.ak, 1 << 18, 0x0018)), "key_public": b64(key_pub),
            "certify_info": b64(info), "signature": b64(r.to_bytes(32, "big") + s.to_bytes(32, "big")),
            "ak_proof": b64(b"proof"),
        }).encode()

    def attestor(self, binder=lambda ek, name, proof: True, roots=None):
        return TpmAttestor(roots if roots is not None else [self.root], binder)


def test_a_good_proof_is_accepted():
    w = World()
    att = w.attestor().verify(w.evidence(), w.point, CH)
    assert att.kind == "tpm" and att.facts["proven"] is True and len(att.device_id) == 64


def test_refuses_everything_until_the_binder_exists():
    w = World()
    with pytest.raises(AttestationError, match="not switched on"):
        TpmAttestor([w.root]).verify(w.evidence(), w.point, CH)


def test_a_chain_to_an_unknown_maker_is_refused():
    w = World()
    other = World()
    with pytest.raises(AttestationError, match="trusted TPM maker|bad signature"):
        w.attestor(roots=[other.root]).verify(w.evidence(), w.point, CH)
    with pytest.raises(AttestationError):
        w.attestor(roots=[]).verify(w.evidence(), w.point, CH)


def test_a_forged_endorsement_certificate_is_refused():
    w = World()
    fake_key = ec.generate_private_key(ec.SECP256R1())
    fake = make_cert("EK", w.ek, "TPM Maker CA", fake_key)  # signed by a key that is not the maker's
    with pytest.raises(AttestationError, match="bad signature"):
        w.attestor().verify(w.evidence(chain=[fake, w.inter]), w.point, CH)


def test_binder_refusal_stops_it():
    w = World()
    with pytest.raises(AttestationError, match="not shown to be in the endorsed TPM"):
        w.attestor(binder=lambda *a: False).verify(w.evidence(), w.point, CH)


def test_wrong_challenge_wrong_signer_and_wrong_magic():
    w = World()
    with pytest.raises(AttestationError, match="challenge"):
        w.attestor().verify(w.evidence(extra=b"d" * 40), w.point, CH)
    with pytest.raises(AttestationError, match="signature"):
        w.attestor().verify(w.evidence(sign_with=ec.generate_private_key(ec.SECP256R1())), w.point, CH)
    with pytest.raises(AttestationError, match="not made by a TPM"):
        w.attestor().verify(w.evidence(magic=0x12345678), w.point, CH)


def test_key_must_be_locked_inside_the_tpm():
    w = World()
    for attrs in (GOOD & ~FIXED_TPM, GOOD & ~FIXED_PARENT, GOOD & ~SENSITIVE_DATA_ORIGIN, GOOD & ~DECRYPT):
        with pytest.raises(AttestationError, match="inside the TPM"):
            w.attestor().verify(w.evidence(attrs=attrs), w.point, CH)
    with pytest.raises(AttestationError, match="restricted"):
        w.attestor().verify(w.evidence(attrs=GOOD | RESTRICTED), w.point, CH)


def test_proof_must_be_for_the_key_being_registered():
    w = World()
    other = public_point(generate_line_key())
    with pytest.raises(AttestationError, match="different key"):
        w.attestor().verify(w.evidence(), other, CH)


def test_damaged_evidence_is_refused():
    w = World()
    for bad in (b"junk", b"{}", json.dumps({"ek_chain": []}).encode()):
        with pytest.raises(AttestationError):
            w.attestor().verify(bad, w.point, CH)
