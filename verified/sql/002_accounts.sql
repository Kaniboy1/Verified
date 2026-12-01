-- Accounts and roles (ticket D1). Registration and approval flows are Sprint 2;
-- this is the table and the sign-in rules they build on.

-- PINs live on accounts, not parties: a company can have several people.
ALTER TABLE parties DROP COLUMN pin_hash;

CREATE TABLE accounts (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    login          text NOT NULL CHECK (login = lower(login) AND length(login) BETWEEN 3 AND 64),
    party_id       uuid REFERENCES parties(id),    -- null for platform staff
    role           text NOT NULL
        CHECK (role IN ('admin','regulator','maker','importer','distributor','retailer','vendor','venue')),
    pin_hash       text NOT NULL,                  -- scrypt over a keyed digest, never the PIN
    state          text NOT NULL DEFAULT 'active' CHECK (state IN ('active','suspended')),
    failed_tries   integer NOT NULL DEFAULT 0,
    locked_until   timestamptz,
    pin_changed_at timestamptz NOT NULL DEFAULT now(),
    created_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (login)
);
CREATE INDEX accounts_party_idx ON accounts (party_id);
