"""TPM 2.0 proof that a line key lives inside a TPM (ticket J5, D-31).

The line's TPM sends, as JSON:
  ek_chain      the endorsement key certificate, then its intermediates (DER, base64)
  ak_public     the attestation key's public area (TPMT_PUBLIC, base64)
  key_public    the line key's public area (TPMT_PUBLIC, base64)
  certify_info  the TPM's signed statement about the line key (TPMS_ATTEST, base64)
  signature     the attestation key's signature over certify_info (base64)
  ak_proof      proof the attestation key sits in the same TPM as the endorsement key

The checker accepts only when all of these hold:
1. the endorsement certificate chains to a root on the configured list of TPM makers;
2. the attestation key is bound to that endorsement key (`binder`, credential activation);
3. the statement is a TPM certify statement signed by the attestation key;
4. the statement's extra data is this challenge, so it cannot be replayed;
5. the statement names the line key (its name is the hash of the key's public area);
6. the key is P-256 ECC, made in the TPM (sensitiveDataOrigin), never leaves it
   (fixedTPM, fixedParent), is a decryption key (ECDH) and not a restricted key;
7. the public point in the key's public area is the point being registered.

Step 2 needs the TPM credential-activation exchange (MakeCredential on the server,
ActivateCredential on the line). It is not built yet: without a binder this checker
refuses everything, so it cannot be switched on by mistake.
"""

import base64
import hashlib
import json
import struct
from datetime import datetime, timezone
from typing import Callable, List, Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from .line_keys import Attestation, AttestationError

TPM_GENERATED = 0xFF544347
ST_ATTEST_CERTIFY = 0x8017
ALG_ECC, ALG_SHA256, ALG_NULL, ALG_ECDH, ALG_RSA = 0x0023, 0x000B, 0x0010, 0x0019, 0x0001
CURVE_P256 = 0x0003
FIXED_TPM, FIXED_PARENT, SENSITIVE_DATA_ORIGIN = 1 << 1, 1 << 4, 1 << 5
RESTRICTED, DECRYPT = 1 << 16, 1 << 17


def _b64d(s) -> bytes:
    return base64.b64decode(s, validate=True)


class _Reader:
    def __init__(self, data: bytes):
        self.d, self.i = data, 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.i + n > len(self.d):
            raise AttestationError("TPM structure is cut short")
        out = self.d[self.i:self.i + n]
        self.i += n
        return out

    def u8(self): return self.take(1)[0]
    def u16(self): return struct.unpack(">H", self.take(2))[0]
    def u32(self): return struct.unpack(">I", self.take(4))[0]
    def u64(self): return struct.unpack(">Q", self.take(8))[0]
    def sized(self): return self.take(self.u16())  # a TPM2B

    def done(self):
        if self.i != len(self.d):
            raise AttestationError("TPM structure has extra bytes")


def parse_public(blob: bytes) -> dict:
    """TPMT_PUBLIC for an ECC or RSA key. Returns its type, attributes and key."""
    r = _Reader(blob)
    kind, name_alg, attrs = r.u16(), r.u16(), r.u32()
    r.sized()  # authPolicy
    if kind == ALG_ECC:
        sym, scheme = r.u16(), r.u16()
        if scheme != ALG_NULL:
            r.u16()  # scheme hash
        curve, kdf = r.u16(), r.u16()
        if kdf != ALG_NULL:
            r.u16()
        x, y = r.sized(), r.sized()
        r.done()
        return {"type": "ecc", "name_alg": name_alg, "attrs": attrs, "sym": sym, "scheme": scheme,
                "curve": curve, "x": x, "y": y}
    if kind == ALG_RSA:
        sym = r.u16()
        if sym != ALG_NULL:
            r.u16(); r.u16()
        scheme = r.u16()
        if scheme != ALG_NULL:
            r.u16()
        bits, exp = r.u16(), r.u32()
        modulus = r.sized()
        r.done()
        return {"type": "rsa", "name_alg": name_alg, "attrs": attrs, "modulus": modulus,
                "exponent": exp or 65537, "bits": bits}
    raise AttestationError("unsupported TPM key type")


def tpm_name(public_area: bytes) -> bytes:
    """A TPM key's name: its name algorithm then the hash of its public area."""
    if parse_public(public_area)["name_alg"] != ALG_SHA256:
        raise AttestationError("key name algorithm is not SHA-256")
    return struct.pack(">H", ALG_SHA256) + hashlib.sha256(public_area).digest()


def parse_certify(blob: bytes) -> dict:
    r = _Reader(blob)
    if r.u32() != TPM_GENERATED:
        raise AttestationError("statement was not made by a TPM")
    if r.u16() != ST_ATTEST_CERTIFY:
        raise AttestationError("statement is not a key certification")
    r.sized()  # qualifiedSigner
    extra = r.sized()
    r.take(8 + 4 + 4 + 1 + 8)  # clock, reset, restart, safe, firmware
    name, qualified = r.sized(), r.sized()
    r.done()
    return {"extra": extra, "name": name, "qualified_name": qualified}


def _ak_key(public_area: bytes):
    p = parse_public(public_area)
    if p["type"] == "ecc":
        if p["curve"] != CURVE_P256:
            raise AttestationError("attestation key is not P-256")
        return ec.EllipticCurvePublicNumbers(
            int.from_bytes(p["x"], "big"), int.from_bytes(p["y"], "big"), ec.SECP256R1()).public_key()
    return rsa.RSAPublicNumbers(p["exponent"], int.from_bytes(p["modulus"], "big")).public_key()


def _verify_signature(ak_public, message: bytes, sig: bytes) -> None:
    try:
        if isinstance(ak_public, ec.EllipticCurvePublicKey):
            if len(sig) != 64:
                raise AttestationError("attestation signature must be 64 bytes (r then s)")
            der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
            ak_public.verify(der, message, ec.ECDSA(hashes.SHA256()))
        else:
            ak_public.verify(sig, message, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature as exc:
        raise AttestationError("attestation signature is not the attestation key's") from exc


def _check_cert_signature(cert: x509.Certificate, issuer: x509.Certificate) -> None:
    pub = issuer.public_key()
    try:
        if isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
        elif isinstance(pub, rsa.RSAPublicKey):
            pub.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
        else:
            raise AttestationError("unsupported certificate key type")
    except InvalidSignature as exc:
        raise AttestationError("endorsement certificate chain has a bad signature") from exc


def verify_ek_chain(chain_der: List[bytes], roots: List[x509.Certificate], now: Optional[datetime] = None) -> bytes:
    """Check the EK certificate chains to a trusted root. Returns the EK public key (DER)."""
    if not chain_der or len(chain_der) > 6:
        raise AttestationError("endorsement chain is missing or too long")
    try:
        certs = [x509.load_der_x509_certificate(c) for c in chain_der]
    except ValueError as exc:
        raise AttestationError("endorsement certificate is damaged") from exc
    t = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    for c in certs:
        # TPM makers often issue EK certificates with open-ended validity; only reject a not-yet-valid one.
        if t < c.not_valid_before_utc:
            raise AttestationError("endorsement certificate is not yet valid")
    trusted = {r.fingerprint(hashes.SHA256()): r for r in roots}
    for i, cert in enumerate(certs):
        issuer = next((r for r in roots if r.subject == cert.issuer), None)
        if issuer is None and i + 1 < len(certs) and certs[i + 1].subject == cert.issuer:
            issuer = certs[i + 1]
        if issuer is None:
            raise AttestationError("endorsement chain does not reach a trusted TPM maker")
        _check_cert_signature(cert, issuer)
        if issuer.fingerprint(hashes.SHA256()) in trusted:
            break
    else:
        raise AttestationError("endorsement chain does not reach a trusted TPM maker")
    return certs[0].public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


class TpmAttestor:
    """`binder(ek_public_der, ak_name, ak_proof) -> bool` runs the credential-activation check."""

    kind = "tpm"

    def __init__(self, roots: List[x509.Certificate], binder: Optional[Callable] = None, now=None):
        self._roots = list(roots)
        self._binder = binder
        self._now = now

    def verify(self, evidence: bytes, point: bytes, challenge: bytes) -> Attestation:
        if self._binder is None:
            raise AttestationError("TPM checking is not switched on: no credential-activation step")
        if not self._roots:
            raise AttestationError("no TPM maker roots are configured")
        try:
            doc = json.loads(evidence)
            chain = [_b64d(c) for c in doc["ek_chain"]]
            ak_public, key_public = _b64d(doc["ak_public"]), _b64d(doc["key_public"])
            info, sig = _b64d(doc["certify_info"]), _b64d(doc["signature"])
            ak_proof = _b64d(doc["ak_proof"])
        except AttestationError:
            raise
        except Exception as exc:
            raise AttestationError("evidence is damaged") from exc
        ek_der = verify_ek_chain(chain, self._roots, self._now)
        if not self._binder(ek_der, tpm_name(ak_public), ak_proof):
            raise AttestationError("the attestation key is not shown to be in the endorsed TPM")
        _verify_signature(_ak_key(ak_public), info, sig)
        stmt = parse_certify(info)
        if stmt["extra"] != challenge:
            raise AttestationError("the proof does not answer this challenge")
        if stmt["name"] != tpm_name(key_public):
            raise AttestationError("the statement is about a different key")
        k = parse_public(key_public)
        if k["type"] != "ecc" or k["curve"] != CURVE_P256:
            raise AttestationError("the line key is not a P-256 key")
        need = FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | DECRYPT
        if k["attrs"] & need != need:
            raise AttestationError("the key was not made inside the TPM and locked to it")
        if k["attrs"] & RESTRICTED:
            raise AttestationError("the key is a restricted key")
        if k["scheme"] not in (ALG_ECDH, ALG_NULL):
            raise AttestationError("the key cannot do ECDH")
        if b"\x04" + k["x"].rjust(32, b"\0") + k["y"].rjust(32, b"\0") != point:
            raise AttestationError("the proof is for a different key")
        return Attestation("tpm", hashlib.sha256(ek_der).hexdigest(), {"proven": True, "attrs": k["attrs"]})
