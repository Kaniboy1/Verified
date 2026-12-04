# Approval gate (tickets J1, J2)

Verified issues no codes for a product until every approval its category needs has been confirmed with the agency that granted it. The gate checks three times: when the product is registered (`register`), when codes are ordered (`order`) and before the batch is released (`release`). `PgRegistry` calls it at order and release when it is given a gate. A failure names each approval that failed and why: missing, pending, expired, suspended, withdrawn, rejected, an unregistered product, or a category with no rules.

## Tables
- `approvals`: one record per approval a product holds. Agency, type, reference, expiry, status, source (data link, daily file or officer confirmation), when confirmed and last checked. A per-shipment approval carries the batch ID.
- `category_requirements`: which approvals each category needs. Rows that share an `alt_group` are alternatives. A condition limits a row (imported, local, standard applies). Category `*` applies to every category. Rows marked per-batch are checked at release against that batch's own approval, such as a SONCAP certificate of conformity.

The starting rules are in `sql/004_approvals.sql`. They are read from the approval-checks paper of 4 Dec 2026, and each agency has yet to confirm them.

## Switching it on
`wsgi.py` creates the gate only when `VERIFIED_APPROVAL_GATE=on`. It is off by default: until products and approvals are entered, turning it on would stop every order on staging.

## Not built yet
- Confirmation inputs: loading a daily file and an officer confirming in a portal (J3). Today `ApprovalGate.record` and `set_status` are the entry points.
- The importer's name matching the registration, and CAC status of the importer (J2, rest).
- Suspension and expiry effects: warnings before expiry, and amber or red on codes already on the market on the regulator's instruction (J4).
- The `register` stage has no product registration flow calling it yet.
