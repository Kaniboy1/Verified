"""YubiKey (PIV) proof that a line key was made inside the key (ticket J5, D-31).

A YubiKey can attest a key made on the device: it issues a certificate for that key,
signed by a Yubico attestation key whose certificate chains to a Yubico root. The
line sends, as JSON (all base64 DER):
  attestation   the slot attestation certificate (carries the line key's public key)
  intermediates the certificates between it and the Yubico root (the F9 attestation
                certificate and any Yubico intermediate), nearest first
  signature     ECDSA-SHA256 by the line key over "verified-line-key|" + challenge + point

The checker accepts only when all of these hold:
1. the attestation certificate chains, through the intermediates, to a configured Yubico root;
2. the certificate's public key is the P-256 point being registered (so the key was made
   on the device: YubiKeys attest only keys they generated);
3. the line key signed this challenge, so the proof cannot be replayed and the line holds the key now;
4. the certificate shows a serial number, and (when asked) FIPS certification and a PIN policy.

The Yubico roots are configuration, not code: fetch them from Yubico and review them with
the auditor before they are switched on. With no roots configured this checker refuses everything.
"""

import base64
import json
from datetime import datetime, timezone
from typing import List, Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .line_keys import Attestation, AttestationError
from .tpm_attest import _check_cert_signature as _tpm_check_signature

OID_FIRMWARE = x509.ObjectIdentifier("1.3.6.1.4.1.41482.3.3")
OID_SERIAL = x509.ObjectIdentifier("1.3.6.1.4.1.41482.3.7")
OID_POLICY = x509.ObjectIdentifier("1.3.6.1.4.1.41482.3.8")
OID_FORM = x509.ObjectIdentifier("1.3.6.1.4.1.41482.3.9")
OID_FIPS = x509.ObjectIdentifier("1.3.6.1.4.1.41482.3.10")
PIN_NEVER = 1
PROOF_PREFIX = b"verified-line-key|"


def proof_message(challenge: bytes, point: bytes) -> bytes:
    return PROOF_PREFIX + challenge + point


def _ext(cert: x509.Certificate, oid) -> Optional[bytes]:
    try:
        return cert.extensions.get_extension_for_oid(oid).value.value
    except x509.ExtensionNotFound:
        return None


def _der_integer(raw: bytes) -> int:
    if len(raw) < 3 or raw[0] != 0x02 or raw[1] != len(raw) - 2 or raw[1] > 8:
        raise AttestationError("the YubiKey serial number is damaged")
    return int.from_bytes(raw[2:], "big")


def _b64d(s) -> bytes:
    return base64.b64decode(s, validate=True)


def _check_cert_signature(cert, issuer):
    try:
        _tpm_check_signature(cert, issuer)
    except AttestationError as exc:
        raise AttestationError("the YubiKey chain has a bad signature") from exc


class PivAttestor:
    kind = "piv"

    def __init__(self, roots: List[x509.Certificate], require_fips: bool = True,
                 require_pin: bool = True, now=None):
        self._roots = list(roots)
        self._fips = require_fips
        self._pin = require_pin
        self._now = now

    def verify(self, evidence: bytes, point: bytes, challenge: bytes) -> Attestation:
        if not self._roots:
            raise AttestationError("no Yubico roots are configured")
        try:
            doc = json.loads(evidence)
            leaf = x509.load_der_x509_certificate(_b64d(doc["attestation"]))
            inter = [x509.load_der_x509_certificate(_b64d(c)) for c in doc["intermediates"]]
            sig = _b64d(doc["signature"])
        except AttestationError:
            raise
        except Exception as exc:
            raise AttestationError("evidence is damaged") from exc
        if not 1 <= len(inter) <= 3:
            raise AttestationError("the YubiKey chain is missing or too long")
        t = (self._now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        for c in [leaf] + inter:
            if not c.not_valid_before_utc <= t <= c.not_valid_after_utc:
                raise AttestationError("a certificate in the YubiKey chain is outside its dates")
        self._check_chain(leaf, inter)
        key = leaf.public_key()
        if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
            raise AttestationError("the attested key is not a P-256 key")
        n = key.public_numbers()
        if b"\x04" + n.x.to_bytes(32, "big") + n.y.to_bytes(32, "big") != point:
            raise AttestationError("the proof is for a different key")
        try:
            key.verify(sig, proof_message(challenge, point), ec.ECDSA(hashes.SHA256()))
        except InvalidSignature as exc:
            raise AttestationError("the key did not sign this challenge") from exc
        serial_raw = _ext(leaf, OID_SERIAL)
        if serial_raw is None:
            raise AttestationError("the certificate does not show a YubiKey serial number")
        serial = _der_integer(serial_raw)
        policy = _ext(leaf, OID_POLICY)
        fw = _ext(leaf, OID_FIRMWARE)
        form = _ext(leaf, OID_FORM)
        fips = _ext(leaf, OID_FIPS) is not None
        if self._fips and not fips:
            raise AttestationError("the YubiKey is not FIPS certified")
        pin_policy = policy[0] if policy and len(policy) == 2 else None
        if self._pin and (pin_policy is None or pin_policy == PIN_NEVER):
            raise AttestationError("the key does not require a PIN")
        return Attestation("piv", str(serial), {
            "proven": True, "fips": fips,
            "firmware": ".".join(str(b) for b in fw) if fw and len(fw) == 3 else None,
            "pin_policy": pin_policy, "touch_policy": policy[1] if policy and len(policy) == 2 else None,
            "form_factor": form[0] if form else None,
        })

    def _check_chain(self, leaf, inter):
        chain = [leaf] + inter
        for i, cert in enumerate(chain):
            issuer = chain[i + 1] if i + 1 < len(chain) and chain[i + 1].subject == cert.issuer else None
            if issuer is None:
                root = next((r for r in self._roots if r.subject == cert.issuer), None)
                if root is None:
                    raise AttestationError("the YubiKey chain does not reach a Yubico root")
                _check_cert_signature(cert, root)
                return
            _check_cert_signature(cert, issuer)
        raise AttestationError("the YubiKey chain does not reach a Yubico root")
