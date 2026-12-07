# Running line keys from the server (J5)

`python -m verified.linectl <command>` runs the line-key steps on the server as the service user. Every change is written to the audit log under `--actor` (default: the login name). It never prints a private key and never overwrites a key or an output file.

## Settings

Files are kept apart from the repo and the database, owner read-only.

- `VERIFIED_LINE_CA_FILE` and `VERIFIED_LINE_SECRET_FILE`: made once by `linectl init`. Back both up apart from the database; losing the CA file means every certificate must be reissued, and anyone holding it can issue certificates. A hardware module replaces the CA file later (open).
- `VERIFIED_LINE_ATTESTORS`: which proof kinds are switched on (`tpm`, `piv`). Default none, so every key is refused. The `test` kind is never switched on here.
- For each kind switched on: `VERIFIED_TPM_ROOTS_DIR` and `VERIFIED_TPM_APPROVALS`, or `VERIFIED_PIV_ROOTS_DIR` and `VERIFIED_PIV_APPROVALS`. A kind with no approved roots stops with an error instead of starting. See maker-roots.md.
- `VERIFIED_PIV_REQUIRE_FIPS=no` accepts a YubiKey that is not FIPS certified. Default: required.
- The database and the signing, audit and short-code keys are the same settings the service uses.

## Steps for one line

1. `add-line PARTY NAME` prints the line ID.
2. `challenge LINE` prints a challenge, good for 15 minutes.
3. The line sends its public key (65-byte point, hex) and its proof file. `register LINE KIND POINT EVIDENCE_FILE CHALLENGE` checks the proof and prints the key ID.
4. After the auditor's visit: `certify KEY AUDITOR GTIN...` (12 months, those products only). Run it again to renew.
5. `check KEY GTIN` says whether the key may be sent codes for a product now.
6. `seal BLOCK KEY OUT_FILE` writes the sealed block for the line. A block belongs to the first line it is sealed to.
7. `revoke KEY REASON [--compromised-at ISO-time]` stops a key for good and records when it may first have been exposed. `list` shows every key and its status.

## Not built

Web routes for makers (asking for a challenge, sending a proof, receiving a sealed block). They need staff sign-in and the Line Connector decisions (J9), so for now these steps run from the server. The TPM credential-activation exchange has code (`line_service.credential_binder`) but no command yet.
