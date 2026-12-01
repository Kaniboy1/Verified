"""Production entry point: gunicorn wsgi:app

Settings come from environment variables (never from the repo):
  VERIFIED_DSN          PostgreSQL connection string
  VERIFIED_DOMAIN       public domain used in pack links
  VERIFIED_API_KEY      shared key the website sends in X-API-Key
  VERIFIED_SIGNING_KEYS key ID and hex key pairs, e.g. "0:ab12...,1:cd34..."
  VERIFIED_CURRENT_KEY  key ID used for new codes
  VERIFIED_FF1_KEY      hex AES key (16, 24 or 32 bytes) for serial scrambling
Keys here are the software versions; an HSM or vault replaces them later.
"""

import os

from verified.app import create_app
from verified.db import PgCounter, apply_migrations
from verified.interfaces import SoftwarePermuter, SoftwareSigner
from verified.pg_registry import PgRegistry
from verified.serials import SerialIssuer


def build():
    dsn = os.environ["VERIFIED_DSN"]
    keys = {}
    for pair in os.environ["VERIFIED_SIGNING_KEYS"].split(","):
        key_id, hex_key = pair.split(":")
        keys[key_id.strip()] = bytes.fromhex(hex_key.strip())
    signer = SoftwareSigner(keys)
    permuter = SoftwarePermuter(bytes.fromhex(os.environ["VERIFIED_FF1_KEY"]))
    apply_migrations(dsn)
    serials = SerialIssuer(permuter, PgCounter(dsn))
    registry = PgRegistry(dsn, serials, signer, os.environ["VERIFIED_CURRENT_KEY"])
    return create_app(registry, os.environ["VERIFIED_DOMAIN"], os.environ.get("VERIFIED_API_KEY", ""))


app = build()
