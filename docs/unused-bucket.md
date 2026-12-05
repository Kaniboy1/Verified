# The unused bucket and block expiry (J7)

A coding line ends a run by reporting the block it was given. Every code in the block must be in exactly one of three lists:

- **applied**: printed and read back on a unit.
- **spoiled**: printed badly or damaged, destroyed under record.
- **unused**: never printed.

`report_applied(block_id, applied, spoiled, unused)` returns True when the three lists together equal the block. If a code is missing, the block does not reconcile and the batch cannot be released (`BatchHeld`). A code in two lists, or one that is not in the block, is refused. A corrected report replaces the earlier one until the batch is released.

`reconciliation(block_id)` gives counts by serial: block size, applied, spoiled, unused, unaccounted, whether it balances, whether it expired. The counts stay the same after release.

## At release

Applied codes go live. Everything else is voided, including unused codes. Before release an unused code reads "not released", like any unreleased code. After release it reads "do not use".

## Expiry

A block whose batch is still a draft 30 days after the block was made expires: all its codes are voided and the block can no longer be reported. The maker orders a new block for the batch. The batch can still release if its other blocks reconcile. A released batch never expires.

`python -m verified.block_expiry` runs the job. `deploy/verified-expiry.timer` runs it daily at 02:10. Each expiry is written to the audit log as `block.expired`. The 30 days can be changed with `VERIFIED_BLOCK_LIFE_DAYS`.

## Not built here

- Where "spoiled labels are destroyed under record" is recorded (a field for the destruction record).
- A warning to the maker before a block expires.
