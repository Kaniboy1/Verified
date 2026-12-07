"""J5: the YubiKey proof. A software stand-in builds the certificates a YubiKey would."""
import base64
import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from verified.block_wrap import generate_line_key, public_point
from verified.line_keys import AttestationError
from verified.piv_attest import (
    OID_FIPS, OID_FIRMWARE, OID_FORM, OID_POLICY, OID_SERIAL, PivAttestor, proof_message,
)

CH = b"c" * 40
b64 = lambda b: base64.b64encode(b).decode()
der = lambda c: c.public_bytes(serialization.Encoding.DER)
name = lambda cn: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def cert(subject, key, issuer, issuer_key, exts=(), days=3650, start=-1):
    now = datetime.now(timezone.utc)
    b = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer))
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now + timedelta(days=start)).not_valid_after(now + timedelta(days=days)))
    for oid, val in exts:
        b = b.add_extension(x509.UnrecognizedExtension(oid, val), critical=False)
    return b.sign(issuer_key, hashes.SHA256())


def serial_der(n):
    raw = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\0" + raw
    return bytes([0x02, len(raw)]) + raw


class World:
    def __init__(self, fips=True, pin=3, serial=12345678):
        self.root_key = ec.generate_private_key(ec.SECP256R1())
        self.root = cert("Yubico PIV Root CA", self.root_key, "Yubico PIV Root CA", self.root_key)
        self.f9_key = ec.generate_private_key(ec.SECP256R1())
        self.f9 = cert("YubiKey PIV Attestation", self.f9_key, "Yubico PIV Root CA", self.root_key)
        self.key = generate_line_key()
        self.point = public_point(self.key)
        exts = [(OID_FIRMWARE, bytes([5, 7, 4])), (OID_SERIAL, serial_der(serial)),
                (OID_POLICY, bytes([pin, 2])), (OID_FORM, bytes([1]))]
        if fips:
            exts.append((OID_FIPS, b"\x05\x00"))
        self.slot = cert("YubiKey PIV Attestation 9A", self.key, "YubiKey PIV Attestation",
                         self.f9_key, exts)

    def evidence(self, challenge=CH, point=None, sign=None, slot=None, inter=None):
        point = point or self.point
        sig = (sign or self.key).sign(proof_message(challenge, point), ec.ECDSA(hashes.SHA256()))
        return json.dumps({"attestation": b64(der(slot or self.slot)),
                           "intermediates": [b64(der(c)) for c in (inter if inter is not None else [self.f9])],
                           "signature": b64(sig)}).encode()


def test_good_proof_is_accepted():
    w = World()
    att = PivAttestor([w.root]).verify(w.evidence(), w.point, CH)
    assert att.kind == "piv" and att.device_id == "12345678"
    assert att.facts["fips"] and att.facts["firmware"] == "5.7.4" and att.facts["pin_policy"] == 3


def test_large_serial_with_high_bit():
    w = World(serial=0x9ABCDEF0)
    assert PivAttestor([w.root]).verify(w.evidence(), w.point, CH).device_id == str(0x9ABCDEF0)


def test_no_roots_refuses_everything():
    w = World()
    with pytest.raises(AttestationError, match="no Yubico roots"):
        PivAttestor([]).verify(w.evidence(), w.point, CH)


def test_unknown_root_refused():
    w = World()
    k = ec.generate_private_key(ec.SECP256R1())
    stranger = cert("Some Other Root", k, "Some Other Root", k)
    with pytest.raises(AttestationError, match="does not reach a Yubico root"):
        PivAttestor([stranger]).verify(w.evidence(), w.point, CH)


def test_forged_chain_with_same_names_refused():
    w, fake = World(), World()
    with pytest.raises(AttestationError, match="bad signature"):
        PivAttestor([w.root]).verify(fake.evidence(), fake.point, CH)


def test_missing_intermediate_refused():
    w = World()
    with pytest.raises(AttestationError, match="missing or too long"):
        PivAttestor([w.root]).verify(w.evidence(inter=[]), w.point, CH)


def test_other_point_refused():
    w = World()
    other = public_point(generate_line_key())
    with pytest.raises(AttestationError, match="different key"):
        PivAttestor([w.root]).verify(w.evidence(point=other), other, CH)


def test_replay_with_other_challenge_refused():
    w = World()
    with pytest.raises(AttestationError, match="did not sign this challenge"):
        PivAttestor([w.root]).verify(w.evidence(challenge=b"d" * 40), w.point, CH)


def test_signature_by_another_key_refused():
    w = World()
    with pytest.raises(AttestationError, match="did not sign"):
        PivAttestor([w.root]).verify(w.evidence(sign=generate_line_key()), w.point, CH)


def test_not_fips_refused_when_required_and_allowed_when_not():
    w = World(fips=False)
    with pytest.raises(AttestationError, match="not FIPS"):
        PivAttestor([w.root]).verify(w.evidence(), w.point, CH)
    assert PivAttestor([w.root], require_fips=False).verify(w.evidence(), w.point, CH).facts["fips"] is False


def test_pin_never_refused():
    w = World(pin=1)
    with pytest.raises(AttestationError, match="PIN"):
        PivAttestor([w.root]).verify(w.evidence(), w.point, CH)
    assert PivAttestor([w.root], require_pin=False).verify(w.evidence(), w.point, CH)


def test_expired_certificate_refused():
    w = World()
    late = datetime.now(timezone.utc) + timedelta(days=4000)
    with pytest.raises(AttestationError, match="outside its dates"):
        PivAttestor([w.root], now=late).verify(w.evidence(), w.point, CH)


def test_non_p256_attested_key_refused():
    w = World()
    p384 = ec.generate_private_key(ec.SECP384R1())
    slot = cert("slot", p384, "YubiKey PIV Attestation", w.f9_key,
                [(OID_SERIAL, serial_der(1)), (OID_POLICY, bytes([3, 2])), (OID_FIPS, b"\x05\x00")])
    with pytest.raises(AttestationError, match="not a P-256"):
        PivAttestor([w.root]).verify(w.evidence(slot=slot), w.point, CH)


def test_no_serial_refused():
    w = World()
    slot = cert("slot", w.key, "YubiKey PIV Attestation", w.f9_key,
                [(OID_POLICY, bytes([3, 2])), (OID_FIPS, b"\x05\x00")])
    with pytest.raises(AttestationError, match="serial"):
        PivAttestor([w.root]).verify(w.evidence(slot=slot), w.point, CH)


def test_damaged_evidence_refused():
    w = World()
    for bad in (b"not json", json.dumps({"attestation": "!!"}).encode(), b"{}"):
        with pytest.raises(AttestationError, match="damaged"):
            PivAttestor([w.root]).verify(bad, w.point, CH)
