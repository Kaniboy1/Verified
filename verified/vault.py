"""A software key vault (ticket E1).

The HSM decision is open (spec section 18), so this is the "else software
vault" the plan names. All keys live in one file, sealed with AES-256-GCM
under a master key that is kept apart from the file (a root-only file or a
service credential, never beside the vault). The rest of the code asks the
vault for a Signer, a Permuter or a Hasher and never sees key bytes, so an HSM
or cloud key service replaces this class and nothing else changes.

What this does not do: keys are still in the server's memory once loaded, so
a person who can read that memory can read the keys. An HSM is what removes
that. What it does give now: keys are not sitting in plain text in an
environment file, the file is useless without the master key, and changes to
keys go through two-person approval (approvals.py) and the audit log.
"""

import json
import os
import secrets
import tempfile
from typing import Dict, List, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import crockford
from .hashing import KeyedHashService
from .interfaces import MIN_HASH_KEY_BYTES, SoftwareHasher, SoftwarePermuter, SoftwareSigner

MAGIC = b"VVAULT1\n"
_AAD = b"verified-vault-v1"
MASTER_BYTES = 32
SIGNING_KEY_BYTES = 32


class VaultError(Exception):
    pass


class WrongMasterKey(VaultError):
    """The vault did not open: wrong master key or a changed file."""


def _seal(master: bytes, plain: bytes) -> bytes:
    nonce = os.urandom(12)
    return MAGIC + nonce + AESGCM(master).encrypt(nonce, plain, _AAD)


def _open(master: bytes, blob: bytes) -> bytes:
    if not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + 12 + 16:
        raise VaultError("not a Verified vault file")
    nonce = blob[len(MAGIC): len(MAGIC) + 12]
    try:
        return AESGCM(master).decrypt(nonce, blob[len(MAGIC) + 12:], _AAD)
    except InvalidTag:
        raise WrongMasterKey("vault did not open: wrong master key, or the file was changed") from None


def new_master_key() -> bytes:
    return secrets.token_bytes(MASTER_BYTES)


class VaultSigner(SoftwareSigner):
    """The Signer the registry uses. It signs and says which key IDs it has; it
    has no way to hand a key out."""

    def __init__(self, keys: Dict[str, bytes]):
        super().__init__(keys)

    def __repr__(self) -> str:
        return "VaultSigner(key_ids=%s)" % sorted(self._keys)


class SoftwareVault:
    """Keys by purpose:

    signing        key ID (one Crockford character) -> key. One new ID a year.
    permutation    the FF1 key. Never changed.
    short_code     version -> key for hashing short codes. Changed only with a
                   planned re-hash.
    seal           version -> key for hashing carton seal codes (D3).
    audit          the audit chain key.
    pepper         the PIN pepper.
    """

    def __init__(self, path: str, master_key: bytes, data: dict):
        self._path = path
        self._master = master_key
        self._data = data

    # --- file -------------------------------------------------------------

    @classmethod
    def create(cls, path: str, master_key: bytes, *, signing: Dict[str, bytes], current_signing: str,
               permutation: bytes, short_code: Optional[Dict[str, bytes]] = None,
               current_short_code: Optional[str] = None, audit: Optional[bytes] = None,
               pepper: Optional[bytes] = None, seal: Optional[Dict[str, bytes]] = None,
               current_seal: Optional[str] = None) -> "SoftwareVault":
        if os.path.exists(path):
            raise VaultError("a vault file already exists there; refusing to overwrite it")
        if len(master_key) != MASTER_BYTES:
            raise VaultError("the master key must be 32 bytes")
        if current_signing not in signing:
            raise VaultError("the current signing key ID is not among the signing keys")
        for kid in signing:
            if len(kid) != 1 or kid not in crockford.ALPHABET:
                raise VaultError("signing key ID must be one Crockford character")
        short_code = short_code or {}
        if short_code and current_short_code not in short_code:
            raise VaultError("the current short-code key version is not among the keys")
        seal = seal or {}
        if seal and current_seal not in seal:
            raise VaultError("the current seal-code key version is not among the keys")
        data = {
            "format": 1,
            "signing": {k: v.hex() for k, v in signing.items()},
            "signing_state": {k: "active" for k in signing},
            "current_signing": current_signing,
            "permutation": permutation.hex(),
            "short_code": {k: v.hex() for k, v in short_code.items()},
            "current_short_code": current_short_code,
            "seal": {k: v.hex() for k, v in seal.items()},
            "current_seal": current_seal,
            "audit": audit.hex() if audit else None,
            "pepper": pepper.hex() if pepper else None,
        }
        vault = cls(path, master_key, data)
        vault._write()
        return vault

    @classmethod
    def open(cls, path: str, master_key: bytes) -> "SoftwareVault":
        with open(path, "rb") as f:
            blob = f.read()
        data = json.loads(_open(master_key, blob).decode("utf-8"))
        if data.get("format") != 1:
            raise VaultError("unknown vault format")
        return cls(path, master_key, data)

    def _write(self) -> None:
        """Seal and replace the file in one step, so a crash never leaves half a vault."""
        blob = _seal(self._master, json.dumps(self._data, sort_keys=True).encode("utf-8"))
        directory = os.path.dirname(os.path.abspath(self._path))
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".vault-")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(blob)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self._path)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    # --- what the rest of the code asks for ---------------------------------

    def signer(self) -> VaultSigner:
        return VaultSigner({k: bytes.fromhex(v) for k, v in self._data["signing"].items()})

    @property
    def current_signing_id(self) -> str:
        return self._data["current_signing"]

    def permuter(self) -> SoftwarePermuter:
        return SoftwarePermuter(bytes.fromhex(self._data["permutation"]))

    def hasher(self) -> Optional[SoftwareHasher]:
        version = self._data.get("current_short_code")
        if not version:
            return None
        return SoftwareHasher(bytes.fromhex(self._data["short_code"][version]))

    def hash_service(self) -> KeyedHashService:
        """The keyed hashing service (D3): one versioned key per data type."""
        keys, current = {}, {}
        for data_type, field in (("short_code", "short_code"), ("seal", "seal")):
            held = self._data.get(field) or {}
            if held:
                keys[data_type] = {int(v): bytes.fromhex(k) for v, k in held.items()}
                current[data_type] = int(self._data["current_" + field])
        return KeyedHashService(keys, current)

    def audit_key(self) -> Optional[bytes]:
        return bytes.fromhex(self._data["audit"]) if self._data.get("audit") else None

    def pepper(self) -> Optional[bytes]:
        return bytes.fromhex(self._data["pepper"]) if self._data.get("pepper") else None

    # --- listing (never key material) ---------------------------------------

    def signing_key_ids(self) -> List[str]:
        return sorted(self._data["signing"])

    def key_state(self, key_id: str) -> str:
        return self._data["signing_state"][key_id]

    # --- changes (called only after two-person approval) --------------------

    def assert_id_unused(self, key_id: str) -> None:
        if len(key_id) != 1 or key_id not in crockford.ALPHABET:
            raise VaultError("signing key ID must be one Crockford character")
        if key_id in self._data["signing_state"]:
            raise VaultError("that key ID already exists, or was used before")

    def add_signing_key(self, key_id: str) -> None:
        """Make a new random signing key. Its bytes are never shown."""
        self.assert_id_unused(key_id)
        self._data["signing"][key_id] = secrets.token_bytes(SIGNING_KEY_BYTES).hex()
        self._data["signing_state"][key_id] = "active"
        self._write()

    def set_current_signing(self, key_id: str) -> None:
        if key_id not in self._data["signing"]:
            raise VaultError("no such signing key")
        if self._data["signing_state"][key_id] != "active":
            raise VaultError("a retired key cannot be the current one")
        self._data["current_signing"] = key_id
        self._write()

    def retire_signing_key(self, key_id: str) -> None:
        """No new codes under it; it still verifies the codes already issued."""
        if key_id not in self._data["signing"]:
            raise VaultError("no such signing key")
        if key_id == self._data["current_signing"]:
            raise VaultError("the current key cannot be retired; make another key current first")
        self._data["signing_state"][key_id] = "retired"
        self._write()

    def destroy_signing_key(self, key_id: str) -> None:
        """Remove a retired key for good. The ID stays on record so it is never reused."""
        if key_id not in self._data["signing"]:
            raise VaultError("no such signing key")
        if self._data["signing_state"][key_id] != "retired":
            raise VaultError("only a retired key can be destroyed")
        del self._data["signing"][key_id]
        self._data["signing_state"][key_id] = "destroyed"
        self._write()
