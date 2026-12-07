"""Command line for lines, line keys and certificates (ticket J5, D-31).
Run on the server as the service user:  python -m verified.linectl <command>

Settings come from the environment (see line_service.py). Every change is audit-logged under --actor.
Nothing here prints a private key.

  init                          make the line CA key and the challenge secret (once)
  ca-public                     print the CA's public key (PEM), for whoever checks certificates
  add-line PARTY NAME           add a production line for a maker
  challenge LINE                print a challenge for the line (base64, valid 15 minutes)
  register LINE KIND POINT EVIDENCE_FILE CHALLENGE
                                register a key: POINT is the 65-byte public point (hex), EVIDENCE_FILE the proof
  certify KEY AUDITOR GTIN...   certify a registered key for 12 months and these products
  revoke KEY REASON [--compromised-at ISO]
  check KEY GTIN                say whether the key may be sent codes for the product now
  seal BLOCK KEY OUT_FILE       seal a block to a certified key and write the envelope
  list                          every key with its status
"""

import argparse
import base64
import os
import sys
from datetime import datetime

import psycopg

from .line_keys import LineError, LineNotCertified
from .line_service import LineConfigError, build_line_keys, load_ca, write_ca_key, write_secret


def _actor(args) -> str:
    return args.actor or os.environ.get("USER", "unknown")


def cmd_init(_a):
    write_ca_key(os.environ["VERIFIED_LINE_CA_FILE"])
    write_secret(os.environ["VERIFIED_LINE_SECRET_FILE"])
    print("Line CA key and challenge secret created. Back both files up apart from the database.")


def cmd_ca_public(_a):
    from cryptography.hazmat.primitives import serialization
    pem = load_ca(os.environ["VERIFIED_LINE_CA_FILE"]).public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    sys.stdout.write(pem.decode())


def cmd_add_line(a):
    print(build_line_keys().add_line(a.party, a.name, _actor(a)))


def cmd_challenge(a):
    print(base64.b64encode(build_line_keys().challenge_for(a.line)).decode())


def cmd_register(a):
    with open(a.evidence_file, "rb") as f:
        evidence = f.read()
    key_id = build_line_keys().register_key(a.line, a.kind, bytes.fromhex(a.point), evidence,
                                            base64.b64decode(a.challenge), _actor(a))
    print(key_id)


def cmd_certify(a):
    cert = build_line_keys().certify(a.key, a.auditor or _actor(a), a.gtins)
    print(f"certified {a.key}: {len(cert)} byte certificate")


def cmd_revoke(a):
    when = datetime.fromisoformat(a.compromised_at) if a.compromised_at else None
    build_line_keys().revoke(a.key, _actor(a), a.reason, compromised_at=when)
    print(f"revoked {a.key}")


def cmd_check(a):
    body = build_line_keys().check_line(a.key, a.gtin)
    print(f"ok until {body['not_after']} for line {body['line_id']}")


def cmd_seal(a):
    from .db import PgCounter
    from .keyloading import load_keys
    from .pg_registry import PgRegistry
    from .serials import SerialIssuer
    dsn = os.environ["VERIFIED_DSN"]
    signer, permuter, hasher, current = load_keys()
    registry = PgRegistry(dsn, SerialIssuer(permuter, PgCounter(dsn)), signer, current, hasher=hasher)
    envelope = build_line_keys().seal_block(registry, a.block, a.key)
    fd = os.open(a.out_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(envelope)
    print(f"sealed {a.block} to {a.key}: {len(envelope)} bytes written")


def cmd_list(_a):
    with psycopg.connect(os.environ["VERIFIED_DSN"]) as conn:
        rows = conn.execute(
            "SELECT k.key_id, k.line_id, l.name, k.hardware, k.device_id, k.status FROM line_keys k"
            " JOIN lines l USING (line_id) ORDER BY k.key_id").fetchall()
    for r in rows:
        print("\t".join(str(x) for x in r))


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="linectl")
    p.add_argument("--actor", help="who is doing this, for the audit log (default: the login name)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init").set_defaults(fn=cmd_init)
    sub.add_parser("ca-public").set_defaults(fn=cmd_ca_public)
    s = sub.add_parser("add-line"); s.add_argument("party"); s.add_argument("name"); s.set_defaults(fn=cmd_add_line)
    s = sub.add_parser("challenge"); s.add_argument("line"); s.set_defaults(fn=cmd_challenge)
    s = sub.add_parser("register")
    for n in ("line", "kind", "point", "evidence_file", "challenge"):
        s.add_argument(n)
    s.set_defaults(fn=cmd_register)
    s = sub.add_parser("certify"); s.add_argument("key"); s.add_argument("auditor"); s.add_argument("gtins", nargs="+")
    s.set_defaults(fn=cmd_certify)
    s = sub.add_parser("revoke"); s.add_argument("key"); s.add_argument("reason")
    s.add_argument("--compromised-at"); s.set_defaults(fn=cmd_revoke)
    s = sub.add_parser("check"); s.add_argument("key"); s.add_argument("gtin"); s.set_defaults(fn=cmd_check)
    s = sub.add_parser("seal"); s.add_argument("block"); s.add_argument("key"); s.add_argument("out_file")
    s.set_defaults(fn=cmd_seal)
    sub.add_parser("list").set_defaults(fn=cmd_list)
    a = p.parse_args(argv)
    try:
        a.fn(a)
    except (LineError, LineNotCertified, LineConfigError, KeyError, FileExistsError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
