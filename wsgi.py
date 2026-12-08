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
  VERIFIED_STAFF_ROUTES  set to "on" to serve the staff, maker and print house routes and
                        the /staff, /trade and /maker pages. Needs the sealed vault (for the PIN key,
                        the audit key and the carton-seal key), or VERIFIED_PIN_PEPPER and
                        VERIFIED_SEAL_KEY (hex) without one. Staff accounts: python -m verified.vaultctl
                        bootstrap-admin <login>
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


def _service_keys():
    """(PIN key, audit key, carton-seal hasher) from the sealed vault, or from the environment."""
    if os.environ.get("VERIFIED_VAULT_FILE"):
        from verified.vault import SoftwareVault

        with open(os.environ["VERIFIED_VAULT_MASTER_FILE"]) as f:
            master = bytes.fromhex(f.read().strip())
        v = SoftwareVault.open(os.environ["VERIFIED_VAULT_FILE"], master)
        try:
            hasher = v.hash_service()
        except Exception:  # no seal key in this vault: packing stays off
            hasher = None
        return v.pepper(), v.audit_key(), hasher
    from verified.hashing import KeyedHashService
    from verified.keyloading import load_audit_key

    pepper = bytes.fromhex(os.environ["VERIFIED_PIN_PEPPER"]) if os.environ.get("VERIFIED_PIN_PEPPER") else None
    seal = os.environ.get("VERIFIED_SEAL_KEY")
    hasher = KeyedHashService({"seal": {1: bytes.fromhex(seal)}}, {"seal": 1}) if seal else None
    return pepper, load_audit_key(), hasher


def build():
    dsn = os.environ["VERIFIED_DSN"]
    signer, permuter, hasher, current_key = load_keys()
    apply_migrations(dsn)
    serials = SerialIssuer(permuter, PgCounter(dsn))
    gate = ApprovalGate(dsn) if os.environ.get("VERIFIED_APPROVAL_GATE") == "on" else None
    registry = PgRegistry(dsn, serials, signer, current_key, hasher=hasher, gate=gate)
    limiter = build_limiter(os.environ.get("VERIFIED_REDIS_URL"))
    app = create_app(registry, os.environ["VERIFIED_DOMAIN"], os.environ.get("VERIFIED_API_KEY", ""), limiter=limiter)
    till_on = os.environ.get("VERIFIED_TILL_ROUTES") == "on"
    staff_on = os.environ.get("VERIFIED_STAFF_ROUTES") == "on"
    if till_on or staff_on:
        from verified.audit import AuditLog
        from verified.till_check import TillCheck
        from verified.till_ops import TillOps
        from verified.till_queue import queue_events
        from verified.till_tokens import TillTokens
        from verified.ui_routes import ui_blueprint
        from verified.write_queue import PgQueue

        pepper, audit_key, seal_hasher = _service_keys()
        audit = AuditLog(dsn, audit_key) if audit_key is not None else None
        queue = PgQueue(dsn)
        till = TillCheck(dsn, registry, audit=audit, event_sink=queue_events(queue))
        ops = TillOps(till)
        till_tokens = TillTokens(dsn, "till")
        if till_on:
            from verified.till_routes import till_blueprint

            app.register_blueprint(till_blueprint(till, ops, till_tokens, queue))
        if staff_on:
            from verified.accounts import AccountService
            from verified.packing import Packing
            from verified.people_routes import people_blueprint
            from verified.print_house import PrintHouse
            from verified.till_feeds import feeds_blueprint
            from verified.sessions import Sessions

            if pepper is None:
                raise RuntimeError("VERIFIED_STAFF_ROUTES needs the PIN key (vault, or VERIFIED_PIN_PEPPER)")
            sessions = Sessions(dsn, AccountService(dsn, pepper, audit=audit))
            packing = Packing(dsn, registry, seal_hasher, audit) if seal_hasher is not None else None
            app.register_blueprint(people_blueprint(
                till, ops, sessions, till_tokens, TillTokens(dsn, "printer"),
                print_house=PrintHouse(dsn, registry, audit), packing=packing, audit=audit))
            app.register_blueprint(feeds_blueprint(till, ops, sessions, audit))
        app.register_blueprint(ui_blueprint())
    return app


app = build()
