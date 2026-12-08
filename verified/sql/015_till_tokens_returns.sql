-- Till web routes: one credential per till or app, tied to one store (a till can act only for
-- its own store). Only a hash of the token is kept. And customer returns: a returned unit
-- opens an inspection case before it can go back on sale.
CREATE TABLE till_tokens (
    id            bigserial PRIMARY KEY,
    store_id      uuid NOT NULL REFERENCES parties(id) ON DELETE CASCADE,
    label         text NOT NULL,
    token_hash    text NOT NULL UNIQUE,
    active        boolean NOT NULL DEFAULT true,
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_used_at  timestamptz
);

ALTER TABLE till_cases DROP CONSTRAINT till_cases_kind_check;
ALTER TABLE till_cases ADD CONSTRAINT till_cases_kind_check
    CHECK (kind IN ('two_units','sync_conflict','reconciliation','return'));
