"""Where the services get their keys: the sealed vault when VERIFIED_VAULT_FILE
is set, otherwise the older environment variables. Shared by the issuing
service (wsgi.py) and the check service (wsgi_check.py)."""

import os

from .interfaces import SoftwareHasher, SoftwarePermuter, SoftwareSigner


def keys_from_vault():
    from .vault import SoftwareVault

    with open(os.environ["VERIFIED_VAULT_MASTER_FILE"]) as f:
        master = bytes.fromhex(f.read().strip())
    vault = SoftwareVault.open(os.environ["VERIFIED_VAULT_FILE"], master)
    return vault.signer(), vault.permuter(), vault.hasher(), vault.current_signing_id


def keys_from_environment():
    keys = {}
    for pair in os.environ["VERIFIED_SIGNING_KEYS"].split(","):
        key_id, hex_key = pair.split(":")
        keys[key_id.strip()] = bytes.fromhex(hex_key.strip())
    permuter = SoftwarePermuter(bytes.fromhex(os.environ["VERIFIED_FF1_KEY"]))
    short_key = os.environ.get("VERIFIED_SHORT_CODE_KEY", "")
    hasher = SoftwareHasher(bytes.fromhex(short_key)) if short_key else None
    return SoftwareSigner(keys), permuter, hasher, os.environ["VERIFIED_CURRENT_KEY"]


def load_keys():
    """(signer, permuter, hasher, current signing key ID)."""
    if os.environ.get("VERIFIED_VAULT_FILE"):
        return keys_from_vault()
    return keys_from_environment()
