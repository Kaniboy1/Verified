-- Market holds (ticket J4): a regulator's instruction that codes already on the
-- market should show caution (amber) or do-not-buy (red) when scanned. A hold
-- covers every code of a product, or one batch of it. It is set and cleared by
-- an officer, never by an automatic rule, and is kept after it is cleared.
CREATE TABLE market_holds (
    id          bigserial PRIMARY KEY,
    gtin        char(14) NOT NULL,
    batch_id    text,                       -- null: the whole product
    level       text NOT NULL CHECK (level IN ('amber','red')),
    reason      text NOT NULL,
    set_by      text NOT NULL,
    set_at      timestamptz NOT NULL DEFAULT now(),
    cleared_by  text,
    cleared_at  timestamptz
);
CREATE INDEX market_holds_active_idx ON market_holds (gtin) WHERE cleared_at IS NULL;
