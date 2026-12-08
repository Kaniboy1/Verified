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
  VERIFIED_TILL_ROUTES  set to "on" to serve the till check routes under /till/v1
                        (needs till tokens: python -m verified.tillctl issue ...)
  VERIFIED_APPROVAL_GATE  set to "on" to refuse code orders and releases for a
                        product whose regulatory approvals are not confirmed
                        (tickets J1, J2). Off by default until products and
                        approvals are entered
Or, instead of the four key variables above (signing, current, FF1, short
code), a sealed key vault (ticket E1):
  VERIFIED_VAULT_FILE         the sealed vault file
  VERIFIED_VAULT_MASTER_FILE  file holding the vault's master key as hex,
                              kept apart from the vault file
Keys here are the software versions; an HSM or vault replaces them later.
"""

import os

from verified.app import create_app
from verified.approval_gate import ApprovalGate
from verified.db import PgCounter, apply_migrations
from verified.keyloading import load_keys
from verified.pg_registry import PgRegistry
from verified.ratelimit import build_limiter
from verified.serials import SerialIssuer


def build():
    dsn = os.environ["VERIFIED_DSN"]
    signer, permuter, hasher, current_key = load_keys()
    apply_migrations(dsn)
    serials = SerialIssuer(permuter, PgCounter(dsn))
    gate = ApprovalGate(dsn) if os.environ.get("VERIFIED_APPROVAL_GATE") == "on" else None
    registry = PgRegistry(dsn, serials, signer, current_key, hasher=hasher, gate=gate)
    limiter = build_limiter(os.environ.get("VERIFIED_REDIS_URL"))
    app = create_app(registry, os.environ["VERIFIED_DOMAIN"], os.environ.get("VERIFIED_API_KEY", ""), limiter=limiter)
    if os.environ.get("VERIFIED_TILL_ROUTES") == "on":
        from verified.till_check import TillCheck
        from verified.till_ops import TillOps
        from verified.till_queue import queue_events
        from verified.till_routes import till_blueprint
        from verified.till_tokens import TillTokens
        from verified.write_queue import PgQueue

        queue = PgQueue(dsn)
        till = TillCheck(dsn, registry, event_sink=queue_events(queue))
        app.register_blueprint(till_blueprint(till, TillOps(till), TillTokens(dsn), queue))
    return app


app = build()
