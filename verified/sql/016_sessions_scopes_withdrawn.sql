-- Staff and maker sign-in sessions, credentials for print houses, and the withdrawn hold.
CREATE TABLE sessions (
    token_hash   text PRIMARY KEY,
    account_id   uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    revoked      boolean NOT NULL DEFAULT false
);
CREATE INDEX sessions_account_idx ON sessions (account_id);

-- one credential table for tills and print houses; the scope says which routes a token opens
ALTER TABLE till_tokens ADD COLUMN scope text NOT NULL DEFAULT 'till' CHECK (scope IN ('till','printer'));

-- a genuine unit that inspection took off sale (damaged, spoiled) without calling it a copy
ALTER TABLE codes DROP CONSTRAINT codes_hold_check;
ALTER TABLE codes ADD CONSTRAINT codes_hold_check CHECK (hold IN ('under_check','copied','restricted','withdrawn'));
