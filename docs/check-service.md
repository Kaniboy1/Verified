# Check service (ticket E3)

Two services now run from the same code:

| Service | Entry | Port | Database role | Exposed to the internet |
| --- | --- | --- | --- | --- |
| Issuing and admin | `wsgi.py` | 8000 | `verified` (full access) | No |
| Public check | `wsgi_check.py` | 8001 | `verified_check` (read only) | Yes, through the tunnel |

The check service is built on `PgChecks`, a class with the three check methods and nothing else. It runs no migrations. Its database role can read `codes` and `short_codes` and nothing more, so a flaw in the public service cannot write a code, release a batch or sell a unit, and cannot read accounts, the audit log or offline packs.

## Honest limit
Both services still run as the same operating-system user on one server and read the same vault file, so someone who takes over the check service's process could read the keys. Full separation needs a second OS user with a vault holding only the signing and short-code keys, or a second server. That comes with the B3 and C1 hosting decision.

## Setting it up on staging
Run `deploy/check_role.sql` after creating the role with a long random password, create `/etc/verified-check.env` (root-only), install `deploy/verified-check.service`, then point the Cloudflare tunnel at port 8001. The steps are in the E3 deploy script.
