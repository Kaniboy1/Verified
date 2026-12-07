"""Builds the line-key service from settings (ticket J5, D-31). Used by linectl.

Settings (environment variables; files are kept apart from the repo and the database):
  VERIFIED_DSN                 the database
  VERIFIED_LINE_CA_FILE        PEM file holding the line CA's private key (software key for now; an HSM replaces it)
  VERIFIED_LINE_SECRET_FILE    file holding a hex secret (at least 16 bytes) for challenges and TPM binding
  VERIFIED_LINE_ATTESTORS      comma list of proof kinds to switch on: tpm, piv. Default: none (every key is refused)
  VERIFIED_TPM_ROOTS_DIR, VERIFIED_TPM_APPROVALS      folder of TPM maker certificates and the auditor's approval file
  VERIFIED_PIV_ROOTS_DIR, VERIFIED_PIV_APPROVALS      the same for Yubico
  VERIFIED_PIV_REQUIRE_FIPS    "no" to accept a YubiKey that is not FIPS certified (default: required)
The `test` kind, which proves nothing, is never switched on here.
"""

import hashlib
import os
from typing import Dict

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .audit import AuditLog
from .keyloading import load_audit_key
from .line_keys import LineCA, LineKeys
from .piv_attest import PivAttestor
from .tpm_attest import TpmAttestor
from .tpm_credential import CredentialBinder
from .trust_roots import RootsError, load_approved

KNOWN = ("tpm", "piv")


class LineConfigError(Exception):
    pass


def write_ca_key(path: str) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)


def write_secret(path: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    with os.fdopen(fd, "w") as f:
        f.write(os.urandom(32).hex() + "\n")


def load_ca(path: str) -> LineCA:
    with open(path, "rb") as f:
        key = serialization.load_pem_private_key(f.read(), password=None)
    return LineCA(key)


def load_secret(path: str) -> bytes:
    with open(path) as f:
        return bytes.fromhex(f.read().strip())


def build_attestors(env, secret: bytes) -> Dict[str, object]:
    names = [n.strip() for n in env.get("VERIFIED_LINE_ATTESTORS", "").split(",") if n.strip()]
    out: Dict[str, object] = {}
    for n in names:
        if n not in KNOWN:
            raise LineConfigError(f"unknown proof kind {n!r}; allowed: {', '.join(KNOWN)}")
        prefix = "VERIFIED_" + n.upper()
        try:
            folder, approvals = env[prefix + "_ROOTS_DIR"], env[prefix + "_APPROVALS"]
        except KeyError as exc:
            raise LineConfigError(f"{n}: set {prefix}_ROOTS_DIR and {prefix}_APPROVALS") from exc
        try:
            loaded = load_approved(folder, approvals)
        except RootsError as exc:
            raise LineConfigError(f"{n}: {exc}") from exc
        if not loaded.roots:
            raise LineConfigError(f"{n}: no approved roots in {folder}; the checker would refuse everything")
        if n == "tpm":
            binder = CredentialBinder(hashlib.sha256(b"tpm-binder|" + secret).digest())
            out[n] = TpmAttestor(loaded.roots, binder=binder.binder)
        else:
            out[n] = PivAttestor(loaded.roots, require_fips=env.get("VERIFIED_PIV_REQUIRE_FIPS", "yes") != "no")
    return out


def build_line_keys(env=os.environ) -> LineKeys:
    try:
        dsn, ca_file, secret_file = env["VERIFIED_DSN"], env["VERIFIED_LINE_CA_FILE"], env["VERIFIED_LINE_SECRET_FILE"]
    except KeyError as exc:
        raise LineConfigError(f"set {exc.args[0]}") from exc
    secret = load_secret(secret_file)
    audit_key = load_audit_key()
    audit = AuditLog(dsn, audit_key) if audit_key is not None else None
    return LineKeys(dsn, load_ca(ca_file), audit, build_attestors(env, secret), secret)


def credential_binder(env=os.environ) -> CredentialBinder:
    """For the step where a line's TPM is sent its credential-activation challenge."""
    secret = load_secret(env["VERIFIED_LINE_SECRET_FILE"])
    return CredentialBinder(hashlib.sha256(b"tpm-binder|" + secret).digest())
