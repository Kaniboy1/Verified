"""TPM credential activation: proof the attestation key sits in the same TPM as the endorsement key.

The registry wraps a secret for the endorsement key (TPM2_MakeCredential, done here in software)
and names the attestation key it should be released to. Only a TPM that holds both that
endorsement private key and that attestation key will release the secret (TPM2_ActivateCredential).
The line sends the released secret back as `ak_proof`.

The secret is HMAC(server secret, EK key || AK name), so the registry stores nothing between the
two steps. A released secret is only ever good for that one EK and AK pair.

Follows TCG TPM 2.0 Part 1 (credential protection, KDFa and KDFe), name algorithm SHA-256.
"""

import hashlib
import hmac
import os
import struct
from typing import Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

try:  # cryptography 43 and later keep CFB (the TPM's own mode) in the decrepit module
    from cryptography.hazmat.decrepit.ciphers.modes import CFB
except ImportError:  # older versions
    from cryptography.hazmat.primitives.ciphers.modes import CFB

from .line_keys import AttestationError


def kdfa(key: bytes, label: bytes, ctx_u: bytes, ctx_v: bytes, bits: int) -> bytes:
    out, i = b"", 1
    while len(out) * 8 < bits:
        out += hmac.new(key, struct.pack(">I", i) + label + b"\0" + ctx_u + ctx_v + struct.pack(">I", bits),
                        hashlib.sha256).digest()
        i += 1
    return out[:(bits + 7) // 8]


def kdfe(z: bytes, label: bytes, party_u: bytes, party_v: bytes, bits: int) -> bytes:
    out, i = b"", 1
    while len(out) * 8 < bits:
        out += hashlib.sha256(struct.pack(">I", i) + z + label + b"\0" + party_u + party_v).digest()
        i += 1
    return out[:(bits + 7) // 8]


def _sized(b: bytes) -> bytes:
    return struct.pack(">H", len(b)) + b


def _seal(seed: bytes, ak_name: bytes, credential: bytes) -> bytes:
    sym = kdfa(seed, b"STORAGE", ak_name, b"", 128)
    mac_key = kdfa(seed, b"INTEGRITY", b"", b"", 256)
    enc = Cipher(algorithms.AES(sym), CFB(b"\0" * 16)).encryptor()
    enc_identity = enc.update(_sized(credential)) + enc.finalize()
    outer = hmac.new(mac_key, enc_identity + ak_name, hashlib.sha256).digest()
    return _sized(_sized(outer) + enc_identity)  # TPM2B_ID_OBJECT


def make_credential(ek_der: bytes, ak_name: bytes, credential: bytes) -> Tuple[bytes, bytes]:
    """Returns (credential blob, encrypted seed) to hand to the line's TPM."""
    ek = serialization.load_der_public_key(ek_der)
    if isinstance(ek, rsa.RSAPublicKey):
        seed = os.urandom(32)
        secret = ek.encrypt(seed, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(),
                                               label=b"IDENTITY\0"))
    elif isinstance(ek, ec.EllipticCurvePublicKey) and isinstance(ek.curve, ec.SECP256R1):
        eph = ec.generate_private_key(ec.SECP256R1())
        z = eph.exchange(ec.ECDH(), ek)
        en, nums = eph.public_key().public_numbers(), ek.public_numbers()
        ex, kx = en.x.to_bytes(32, "big"), nums.x.to_bytes(32, "big")
        seed = kdfe(z, b"IDENTITY", ex, kx, 256)
        secret = _sized(ex) + _sized(en.y.to_bytes(32, "big"))
    else:
        raise AttestationError("endorsement key type is not supported")
    return _seal(seed, ak_name, credential), secret


def activate_credential(ek_private, ak_name: bytes, blob: bytes, secret: bytes) -> bytes:
    """What a TPM does. Software version, for tests and for a software TPM at the pilot."""
    if isinstance(ek_private, rsa.RSAPrivateKey):
        seed = ek_private.decrypt(secret, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                                       algorithm=hashes.SHA256(), label=b"IDENTITY\0"))
    else:
        xl = struct.unpack(">H", secret[:2])[0]
        x, y = secret[2:2 + xl], secret[4 + xl:]
        eph = ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"),
                                            ec.SECP256R1()).public_key()
        z = ek_private.exchange(ec.ECDH(), eph)
        kx = ek_private.public_key().public_numbers().x.to_bytes(32, "big")
        seed = kdfe(z, b"IDENTITY", x, kx, 256)
    inner = blob[2:]
    ol = struct.unpack(">H", inner[:2])[0]
    outer, enc_identity = inner[2:2 + ol], inner[2 + ol:]
    mac_key = kdfa(seed, b"INTEGRITY", b"", b"", 256)
    if not hmac.compare_digest(hmac.new(mac_key, enc_identity + ak_name, hashlib.sha256).digest(), outer):
        raise AttestationError("credential is not for this attestation key")
    dec = Cipher(algorithms.AES(kdfa(seed, b"STORAGE", ak_name, b"", 128)), CFB(b"\0" * 16)).decryptor()
    plain = dec.update(enc_identity) + dec.finalize()
    return plain[2:2 + struct.unpack(">H", plain[:2])[0]]


class CredentialBinder:
    """Step 2 of the TPM proof. Hand `binder` to TpmAttestor.

    1. `challenge(ek_der, ak_name)` gives the line a blob and an encrypted seed.
    2. The line's TPM releases the secret and sends it back as `ak_proof`.
    3. `binder` accepts only the secret made for that endorsement key and attestation key.
    """

    def __init__(self, server_secret: bytes):
        if len(server_secret) < 16:
            raise ValueError("server secret is too short")
        self._s = server_secret

    def _expected(self, ek_der: bytes, ak_name: bytes) -> bytes:
        return hmac.new(self._s, b"tpm-credential|" + _sized(ek_der) + _sized(ak_name), hashlib.sha256).digest()

    def challenge(self, ek_der: bytes, ak_name: bytes) -> Tuple[bytes, bytes]:
        return make_credential(ek_der, ak_name, self._expected(ek_der, ak_name))

    def binder(self, ek_der: bytes, ak_name: bytes, proof: bytes) -> bool:
        return hmac.compare_digest(self._expected(ek_der, ak_name), proof)
