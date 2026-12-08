# Approval gate (tickets J1, J2)

Verified issues no codes for a product until every approval its category needs has been confirmed with the agency that granted it. The gate checks three times: when the product is registered (`register`), when codes are ordered (`order`) and before the batch is released (`release`). `PgRegistry` calls it at order and release when it is given a gate. A failure names each approval that failed and why: missing, pending, expired, suspended, withdrawn, rejected, an unregistered product, a category with no rules, or an importer problem (see below).

## Tables
- `approvals`: one record per approval a product holds. Agency, type, reference, expiry, status, source (data link, daily file or officer confirmation), when confirmed and last checked, and the holder name the agency shows. A per-shipment approval carries the batch ID.
- `category_requirements`: which approvals each category needs. Rows that share an `alt_group` are alternatives. A condition limits a row (imported, local, standard applies). Category `*` applies to every category. Rows marked per-batch are checked at release against that batch's own approval, such as a SONCAP certificate of conformity.

The starting rules are in `sql/004_approvals.sql`. They are read from the approval-checks paper of 4 Dec 2026, and each agency has yet to confirm them.

## Importer match (J2, migration `008_importer_match.sql`, 8 Dec 2026)
An imported product carries its registered importer's name (`products.importer_name`). Every approval that counts towards an imported product, including the per-shipment certificate at release, must show a holder name (`approvals.holder_name`) that matches it. Names are compared ignoring case, punctuation and spacing, with "Ltd" and "Limited" treated as the same word; any other difference is a mismatch ("Acme Ltd" and "Acme Nigeria Ltd" are different companies). Three failures are named: `importer_not_registered` (the product has no importer name), `importer_unconfirmed` (the approval has no holder name) and `importer_mismatch`. All fail closed. Local products are not checked. The holder name comes from a `holder_name` column in an agency's daily file or from the officer who enters the approval. A second approval of the same type that does match still satisfies the requirement.

Not covered: the CAC status of the importer. That needs the CAC register or an officer's confirmation, and is still open.

## Switching it on
`wsgi.py` creates the gate only when `VERIFIED_APPROVAL_GATE=on`. It is off by default: until products and approvals are entered, turning it on would stop every order on staging.

## Not built yet
- The CAC status of the importer (see above).
- The `register` stage has no product registration flow calling it yet.

## Getting approvals in (ticket J3)
`approval_import.py`. An agency's daily file goes through an adapter (`CsvAdapter`, one per agency, with column renaming) and `import_daily_file`. It reports applied rows and skipped rows by line number: unknown product, unknown status, bad date, missing fields. A file can confirm, suspend or withdraw an approval but cannot restore one an officer withdrew or rejected. `officer_record` and `officer_set` let an officer enter or change an approval by hand; both need an officer account and write to the audit log. Not built: fetching files from the agencies automatically, and a screen for officers. Each agency's real file layout is still to be agreed.

## When an approval lapses or is withdrawn (ticket J4)
- Orders and releases stop by themselves: the gate fails on a suspended, withdrawn or expired approval.
- Warning before expiry: `ApprovalGate.expiring(days)` lists confirmed approvals that lapse within the window. The monitor checks it every run (30 days) and alerts the operators. Not built: telling the maker directly. That needs the maker's contact details and mail sending from the registry.
- Codes already on the market: on the regulator's instruction an officer sets a market hold (`market_holds.py`), amber (caution) or red (do not buy), for a whole product or one batch, with a reason. Every set and clear is audit-logged. The check result carries it as `advisory` (`amber`, `red` or null) beside the normal outcome, and the check API returns it. Holds apply to live and sold codes. If the hold lookup itself fails, the check fails with an error rather than showing a plain result.
- The website shows it (tested on staging, 5 Dec 2026): amber keeps "Genuine product" and adds a caution box; red leads with "Do not buy" and says underneath that the code is registered.
- Table `market_holds` (`sql/005_market_holds.sql`). The read-only check role can read it and cannot change it. After adding it, run `deploy/check_role.sql` again before restarting the check service.
