# Decision log (Sprint 1, code core)

Choices made while building tickets A1 to A5. Each is a proposal for the product lead to confirm.

| ID | Decision | Why | Ticket |
| --- | --- | --- | --- |
| D-1 | The 55-bit serial is 2 epoch bits and a 53-bit counter, scrambled together with FF1 (radix 32, 11 characters). | The architecture says the counter space is split by key epoch if the permutation key ever changes. 53 bits is about 9 quadrillion codes per epoch against about 35 bits (30 billion) needed per year. | A1 |
| D-2 | Batch IDs are stored and printed in upper case: 1 to 20 characters from A-Z, 0-9 and hyphen. | The Digital Link is printed upper case for the QR's compact mode, and the signature covers the batch, so the form must be canonical. GS1 AI 10 allows 20 characters. | A2, A3 |
| D-3 | Signature input is length-prefixed fields: domain tag, serial, GTIN, batch. | Stops two different field splits producing the same bytes. | A2 |
| D-4 | A coding-run report must account for every code in the block: applied plus spoiled equals the block. Codes never printed are reported as spoiled (destroyed). | Matches "applied and spoiled codes do not add up to the block: batch held" in the architecture. Needs confirming with makers. | A5 |
| D-5 | GTIN must be 14 digits with a valid GS1 check digit. | AI 01 in the Digital Link path is 14 digits. | A3 |
| D-6 | Codes are range-partitioned into 256 partitions on the top 8 bits of the 55-bit serial. The primary key is the numeric serial. | Serials are scrambled, so partitions fill evenly. Range partitions can later be spread across shards. A unique key on a partitioned table must include the partition key, so the numeric serial is the key. | B1 |
| D-7 | `batches` has no foreign key to `products` yet. | Product approval and the Greenbook check are Sprint 3. | B1 |
| D-8 | The serial counter is one PostgreSQL sequence with a 53-bit maximum. A change of epoch needs a new sequence and a new issuer epoch. | Matches D-1. | B1 |
| D-9 | Each registry call is one short transaction. Selling a code is a conditional update (`state='live'`), so two sellers cannot both win. | Sale ingestion in Sprint 4 builds on this. | B2 |
| D-10 | `mark_sold` now requires all 20 characters of the code to match, not only the serial. | A code is found only when all 20 characters match. | A5 |
| D-11 | Audit entries are chained with HMAC-SHA256 under an audit key, over the previous hash, time, actor, action and object, as length-prefixed fields. | A plain hash chain can be rebuilt by anyone who can write to the database. With a key, only the key holder can. The key belongs with the other keys (E1) and should be kept apart from the database credentials. | D2 |
| D-12 | The newest entry's id and hash (`head()`) is saved outside the database on a schedule, and `verify(expected_head=...)` checks against it. | A chain that is cut off at the end still verifies on its own. The saved head is what shows a missing tail. Who receives the copy (second site, regulator) is open. | D2 |
| D-13 | Eight roles: admin, regulator, maker, importer, distributor, retailer, vendor, venue. Each permission names the roles that hold it (`access.py`). | A starting set for Sprint 2's registration. Written without re-reading the specification's user roles, so check the names and the permission list against it. | D1 |
| D-14 | PINs are 4 to 8 digits, and refuse one repeated digit and runs such as 1234 or 9876. | Short PINs are the weak point, so the obvious ones are refused. The length range is a proposal. | D1 |
| D-15 | A PIN is stored as scrypt over a keyed digest (HMAC with a pepper). The pepper is held with the other keys, not in the database. | A 4-digit PIN has only 10,000 values, so a stolen database could be cracked in seconds without the pepper. | D1 |
| D-16 | Five wrong tries lock an account for 15 minutes. Wrong PIN, unknown login, locked and suspended all show the same message. | Matches the carton seal rule. The same message stops a caller finding out which logins exist. The reason goes to the audit log only. | D1 |
| D-17 | PINs live on `accounts`, not `parties`. The `pin_hash` column on `parties` is dropped. | A company can have several staff, each with their own PIN. | D1 |
| D-18 | Keys live in a sealed software vault behind Signer, Permuter and Hasher interfaces. Any key change needs two different admins to approve within 24 hours, is audit-logged, and a signing key ID is never reused. Existing keys are imported unchanged. | Keys are no longer plain text in an environment file, and no one person can change them. An HSM replaces the vault later without touching the registry. Who holds the root key and admin role is open. | E1 |

## Left to later tickets

- B3: send checks to a read replica. B4: flags matched on seller ID (the table and its unique key exist).
- D3: the keyed hasher in `seal.py` is an interim version.
- C2: seal attempt counters move to Redis.
- D1: sign-in by phone or one-time code for the public apps, and PIN reset by an admin, come with registration in Sprint 2. Rate limits per IP are C2.
- D2: schedule the head copy and the verifier run (E4 alerts if it fails). Which actions are logged comes with each feature.
- E1: the vault is software. An HSM or enclave backend replaces it once chosen; keys still sit in process memory until then.
- A6: offline pack v2.
