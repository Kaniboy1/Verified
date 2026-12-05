"""Encrypting a block of codes to one line's key (ticket J6, D-30).

A block of codes goes to the production line only in encrypted form, and only
that line's key can open it. The line's key is a P-256 key made inside the
computer's security chip or a USB security key, so the private half never
leaves it. Verified holds the public half.

For each block: a new throwaway P-256 key (so every block has its own
encryption key), ECDH with the line's public key, HKDF-SHA256 to a 256-bit
key, and AES-256-GCM. The header (block, product, batch, which line key,
the throwaway public key) is authenticated, so an envelope cannot be moved to
another block or another line without the opening failing.

Public keys travel as the 65-byte uncompressed point (0x04 || X || Y), which
is what TPMs and USB keys export. An envelope is UTF-8 JSON.
"""

import base64
import hashlib
import json
import os
from typing import List

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VERSION = 1
ALG = "ECDH-P256+HKDF-SHA256+AES-256-GCM"
_INFO = b"verified/block-wrap/v1"


class WrapError(Exception):
    """The block could not be sealed, or the envelope could not be opened."""


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:
        raise WrapError("envelope is damaged") from exc


def public_point(private_key: ec.EllipticCurvePrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def load_public_point(point: bytes) -> ec.EllipticCurvePublicKey:
    """A valid P-256 point or WrapError. Rejects other curves and off-curve points."""
    if len(point) != 65 or point[0] != 4:
        raise WrapError("a line key is a 65-byte uncompressed P-256 point")
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
    except ValueError as exc:
        raise WrapError("not a valid P-256 point") from exc


def key_fingerprint(point: bytes) -> str:
    """Short name for a line key: the first 16 hex characters of SHA-256 of the point."""
    return hashlib.sha256(point).hexdigest()[:16]


def generate_line_key() -> ec.EllipticCurvePrivateKey:
    """For tests and the test connector only. Real line keys are made in the line's chip."""
    return ec.generate_private_key(ec.SECP256R1())


def _aad(header: dict) -> bytes:
    fields = ("v", "alg", "block_id", "gtin", "batch", "line_key", "epk")
    return json.dumps({k: header[k] for k in fields}, separators=(",", ":"), sort_keys=True).encode()


def _derive(shared: bytes, line_key: str, block_id: str) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None,
        info=_INFO + b"|" + line_key.encode() + b"|" + block_id.encode(),
    ).derive(shared)


def seal_block(codes: List[str], line_point: bytes, block_id: str, gtin: str, batch: str) -> bytes:
    """Encrypt a block's codes to the line key. Returns the envelope."""
    if not codes:
        raise WrapError("nothing to seal")
    line_public = load_public_point(line_point)
    ephemeral = ec.generate_private_key(ec.SECP256R1())
    header = {
        "v": VERSION, "alg": ALG, "block_id": block_id, "gtin": gtin, "batch": batch,
        "line_key": key_fingerprint(line_point), "epk": _b64(public_point(ephemeral)),
    }
    key = _derive(ephemeral.exchange(ec.ECDH(), line_public), header["line_key"], block_id)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, "\n".join(codes).encode("ascii"), _aad(header))
    header["nonce"] = _b64(nonce)
    header["ct"] = _b64(ct)
    return json.dumps(header, separators=(",", ":")).encode()


def open_block(envelope: bytes, line_private: ec.EllipticCurvePrivateKey,
               expect_block_id: str = None) -> List[str]:
    """Decrypt an envelope with the line's private key. This is the Line Connector's job;
    here it serves the test connector and the tests."""
    try:
        header = json.loads(envelope)
        for field in ("v", "alg", "block_id", "gtin", "batch", "line_key", "epk", "nonce", "ct"):
            if field not in header:
                raise WrapError("envelope is damaged")
    except (ValueError, TypeError) as exc:
        raise WrapError("envelope is damaged") from exc
    if header["v"] != VERSION or header["alg"] != ALG:
        raise WrapError("unsupported envelope version")
    if expect_block_id is not None and header["block_id"] != expect_block_id:
        raise WrapError("envelope is for a different block")
    if header["line_key"] != key_fingerprint(public_point(line_private)):
        raise WrapError("envelope is for a different line key")
    ephemeral_public = load_public_point(_unb64(header["epk"]))
    key = _derive(line_private.exchange(ec.ECDH(), ephemeral_public), header["line_key"], header["block_id"])
    try:
        plain = AESGCM(key).decrypt(_unb64(header["nonce"]), _unb64(header["ct"]), _aad(header))
    except InvalidTag as exc:
        raise WrapError("envelope has been changed or is not for this key") from exc
    return plain.decode("ascii").split("\n")
