"""The check service (ticket E3): gunicorn wsgi_check:app

The public check, and nothing else. It connects to the database as a role that
can only read `codes` and `short_codes` (deploy/check_role.sql), runs no
migrations, and holds no way to issue, release or sell a code: it is built on
`PgChecks`, which has no such methods. The issuing service (wsgi.py) stays on
its own port and is not exposed to the internet.

Settings (environment):
  VERIFIED_CHECK_DSN    connection string for the read-only role
  VERIFIED_DOMAIN       public domain used in pack links
  VERIFIED_API_KEY      shared key the website sends in X-API-Key
  VERIFIED_REDIS_URL    optional; shared rate limits (C2)
  plus the key settings described in wsgi.py (vault file and master key file,
  or the older key variables). Only the signing and short-code keys are used.
"""

import os

from verified.app import create_app
from verified.keyloading import load_keys
from verified.pg_registry import PgChecks
from verified.ratelimit import build_limiter


def build():
    signer, _permuter, hasher, _current = load_keys()
    checks = PgChecks(os.environ["VERIFIED_CHECK_DSN"], signer, hasher)
    limiter = build_limiter(os.environ.get("VERIFIED_REDIS_URL"))
    return create_app(checks, os.environ["VERIFIED_DOMAIN"], os.environ.get("VERIFIED_API_KEY", ""), limiter=limiter)


app = build()
