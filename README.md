# Verified: code core

Sprint 1 build of tickets A1 to A5, B1, B2, D1 and D2 from the Sprint 1 plan.

| Ticket | What | File |
| --- | --- | --- |
| A1 | One global counter, scrambled with FF1 | `serials.py`, `ff1.py` |
| A2 | Signature v2 over serial, GTIN, batch; 1-character key ID | `codes.py` |
| A3 | Digital Link v2 with batch segment; fallback link; GS1 element string | `digital_link.py` |
| A4 | 10-digit carton seal code with attempt limit | `seal.py` |
| A5 | Code states; live only after release and applied report | `registry.py` |
| B1 | PostgreSQL schema, 256 partitions on the scrambled serial | `sql/001_schema.sql`, `db.py` |
| B2 | PostgreSQL registry with the same methods as the in-memory one | `pg_registry.py` |
| D1 | Accounts, roles, slow-hash PINs, sign-in lock | `accounts.py`, `access.py`, `sql/002_accounts.sql` |
| D2 | Hash-chained audit log with a verifier | `audit.py` |

The HSM and FF1 placement are still open, so keys sit behind the `Signer` and
`Permuter` interfaces in `interfaces.py`. The in-memory implementations are for
development only.

## Run

```
pip install -r requirements.txt
python -m pytest                      # in-memory tests; PostgreSQL tests are skipped
```

To run everything on PostgreSQL, point the tests at a database server (they
create and drop a `verified_test` database):

```
export VERIFIED_TEST_DSN="host=localhost user=postgres dbname=postgres"
export VERIFIED_REQUIRE_PG=1          # in CI: fail instead of skip
python -m pytest
```

Every registry and route test runs on both backends. See `docs/decisions.md`
for the choices to confirm.
