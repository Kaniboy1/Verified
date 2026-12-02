"""Command line for the key vault (ticket E1). Run on the server as the
service user:  python -m verified.vaultctl <command>

Settings come from the environment:
  VERIFIED_VAULT_FILE         where the sealed vault file is
  VERIFIED_VAULT_MASTER_FILE  a file holding the master key as hex, kept apart
                              from the vault (root-only, or a service credential)
  VERIFIED_DSN                the database, for approvals and accounts

Nothing here ever prints a key.
"""

import argparse
import getpass
import os
import secrets
import sys

from .access import Role
from .accounts import AccountService
from .approvals import ACTIONS, KeyApprovals
from .audit import AuditLog
from .vault import MASTER_BYTES, SoftwareVault, new_master_key


def _master() -> bytes:
    path = os.environ["VERIFIED_VAULT_MASTER_FILE"]
    with open(path) as f:
        return bytes.fromhex(f.read().strip())


def _vault() -> SoftwareVault:
    return SoftwareVault.open(os.environ["VERIFIED_VAULT_FILE"], _master())


def _write_master(path: str) -> bytes:
    key = new_master_key()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    with os.fdopen(fd, "w") as f:
        f.write(key.hex() + "\n")
    return key


def cmd_init(_args) -> None:
    master = _write_master(os.environ["VERIFIED_VAULT_MASTER_FILE"])
    SoftwareVault.create(
        os.environ["VERIFIED_VAULT_FILE"], master,
        signing={"0": secrets.token_bytes(32)}, current_signing="0",
        permutation=secrets.token_bytes(16),
        short_code={"1": secrets.token_bytes(32)}, current_short_code="1",
        seal={"1": secrets.token_bytes(32)}, current_seal="1",
        audit=secrets.token_bytes(32), pepper=secrets.token_bytes(32),
    )
    print("Vault created. Back up the master key file separately from the vault file.")


def cmd_import_env(_args) -> None:
    """Move the keys now in the environment into a vault, unchanged, so codes
    already issued keep verifying. Audit key and pepper are new."""
    signing = {}
    for pair in os.environ["VERIFIED_SIGNING_KEYS"].split(","):
        kid, hx = pair.split(":")
        signing[kid.strip()] = bytes.fromhex(hx.strip())
    short = os.environ.get("VERIFIED_SHORT_CODE_KEY", "")
    master = _write_master(os.environ["VERIFIED_VAULT_MASTER_FILE"])
    SoftwareVault.create(
        os.environ["VERIFIED_VAULT_FILE"], master,
        signing=signing, current_signing=os.environ["VERIFIED_CURRENT_KEY"],
        permutation=bytes.fromhex(os.environ["VERIFIED_FF1_KEY"]),
        short_code={"1": bytes.fromhex(short)} if short else None,
        current_short_code="1" if short else None,
        seal={"1": secrets.token_bytes(32)}, current_seal="1",
        audit=secrets.token_bytes(32), pepper=secrets.token_bytes(32),
    )
    print("Vault created from the environment keys. Now remove them from the environment file.")


def cmd_list(_args) -> None:
    v = _vault()
    for kid in v.signing_key_ids():
        mark = "  (current)" if kid == v.current_signing_id else ""
        print(f"signing key {kid}: {v.key_state(kid)}{mark}")
    print("short-code hasher:", "on" if v.hasher() else "off")


def _services():
    v = _vault()
    dsn = os.environ["VERIFIED_DSN"]
    audit = AuditLog(dsn, v.audit_key())
    accounts = AccountService(dsn, v.pepper(), audit=audit)
    return v, accounts, KeyApprovals(dsn, accounts, audit, v)


def _who():
    return input("Your login: ").strip(), getpass.getpass("Your PIN: ")


def cmd_bootstrap_admin(args) -> None:
    _, accounts, _ = _services()
    pin = getpass.getpass("New PIN for %s: " % args.login)
    accounts.create_account(args.login, pin, Role.ADMIN, actor="vaultctl")
    print("Admin account created.")


def cmd_request(args) -> None:
    _, _, approvals = _services()
    login, pin = _who()
    rid = approvals.request(login, pin, args.action, args.key_id, args.reason)
    print(f"Request {rid} made. Two people must approve it, then it can be run.")


def cmd_approve(args) -> None:
    _, _, approvals = _services()
    login, pin = _who()
    print(f"Approved. {approvals.approve(args.request_id, login, pin)} approval(s) so far.")


def cmd_execute(args) -> None:
    _, _, approvals = _services()
    login, pin = _who()
    approvals.execute(args.request_id, login, pin)
    print("Done.")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="vaultctl")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init").set_defaults(fn=cmd_init)
    sub.add_parser("import-env").set_defaults(fn=cmd_import_env)
    sub.add_parser("list").set_defaults(fn=cmd_list)
    b = sub.add_parser("bootstrap-admin")
    b.add_argument("login")
    b.set_defaults(fn=cmd_bootstrap_admin)
    r = sub.add_parser("request")
    r.add_argument("action", choices=ACTIONS)
    r.add_argument("key_id")
    r.add_argument("--reason", required=True)
    r.set_defaults(fn=cmd_request)
    for name, fn in (("approve", cmd_approve), ("execute", cmd_execute)):
        s = sub.add_parser(name)
        s.add_argument("request_id", type=int)
        s.set_defaults(fn=fn)
    args = p.parse_args(argv)
    try:
        args.fn(args)
    except Exception as exc:  # show the reason, never a traceback with secrets in scope
        print("Error:", exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
