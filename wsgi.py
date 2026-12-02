"""Production entry point: gunicorn wsgi:app

Settings come from environment variables (never from the repo):
  VERIFIED_DSN          PostgreSQL connection string
  VERIFIED_DOMAIN       public domain used in pack links
  VERIFIED_API_KEY      shared key the website sends in X-API-Key
  VERIFIED_SIGNING_KEYS key ID and hex key pairs, e.g. "0:ab12...,1:cd34..."
  VERIFIED_CURRENT_KEY  key ID used for new codes
  VERIFIED_FF1_KEY      hex AES key (16, 24 or 32 bytes) for serial scrambling
  VERIFIED_REDIS_URL    optional; shared rate limits across workers (C2). Without it
                        each worker counts in its own memory
  VERIFIED_SHORT_CODE_KEY  hex key (at least 16 bytes) for short-code hashing;
                        without it short codes are switched off
Or, instead of the four key variables above (signing, current, FF1, short
code), a sealed key vault (ticket E1):
  VERIFIED_VAULT_FILE         the sealed vault file
  VERIFIED_VAULT_MASTER_FILE  file holding the vault's master key as hex,
                              kept apart from the vault file
Keys here are the software versions; an HSM or vault replaces them later.
"""

import os

from verified.app import create_app
from verified.db import PgCounter, apply_migrations
from verified.interfaces import SoftwareHasher, SoftwarePermuter, SoftwareSigner
from verified.pg_registry import PgRegistry
from verified.ratelimit import build_limiter
from verified.serials import SerialIssuer


def keys_from_vault():
    from verified.vault import SoftwareVault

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


def build():
    dsn = os.environ["VERIFIED_DSN"]
    if os.environ.get("VERIFIED_VAULT_FILE"):
        signer, permuter, hasher, current_key = keys_from_vault()
    else:
        signer, permuter, hasher, current_key = keys_from_environment()
    apply_migrations(dsn)
    serials = SerialIssuer(permuter, PgCounter(dsn))
    registry = PgRegistry(dsn, serials, signer, current_key, hasher=hasher)
    limiter = build_limiter(os.environ.get("VERIFIED_REDIS_URL"))
    return create_app(registry, os.environ["VERIFIED_DOMAIN"], os.environ.get("VERIFIED_API_KEY", ""), limiter=limiter)


app = build()
