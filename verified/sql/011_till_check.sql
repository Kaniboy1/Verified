-- Till check core (spec v1.2): code holds, reservations, the enrolled list, modes per store
-- and GTIN, and the counted older-stock allowance with its 14-day limit.
ALTER TABLE codes ADD COLUMN hold text CHECK (hold IN ('under_check','copied','restricted'));
ALTER TABLE codes ADD COLUMN restricted_store uuid;

CREATE TABLE till_enrolled (
    store_id       uuid NOT NULL REFERENCES parties(id),
    gtin           char(14) NOT NULL,
    mode           text NOT NULL DEFAULT 'TRANSITION' CHECK (mode IN ('TRANSITION','STRICT')),
    allowance      integer NOT NULL DEFAULT 0 CHECK (allowance >= 0),   -- older units left to sell without a code
    go_live        timestamptz NOT NULL,
    limit_at       timestamptz NOT NULL,                                -- day 14 unless extended
    PRIMARY KEY (store_id, gtin)
);

CREATE TABLE till_reservations (
    serial_num     bigint PRIMARY KEY,
    store_id       uuid NOT NULL,
    sale_id        text NOT NULL,
    reserved_at    timestamptz NOT NULL,
    expires_at     timestamptz NOT NULL
);

-- older units sold without a code, held against the allowance until the sale is confirmed
CREATE TABLE till_older_lines (
    id             bigserial PRIMARY KEY,
    store_id       uuid NOT NULL,
    sale_id        text NOT NULL,
    gtin           char(14) NOT NULL,
    status         text NOT NULL DEFAULT 'held' CHECK (status IN ('held','sold','released')),
    at             timestamptz NOT NULL
);
CREATE INDEX till_older_lines_sale_idx ON till_older_lines (store_id, sale_id);

CREATE TABLE till_events (
    id             bigserial PRIMARY KEY,
    store_id       uuid NOT NULL,
    sale_id        text NOT NULL,
    gtin           char(14) NOT NULL,
    serial_num     bigint,
    result         text NOT NULL,
    at             timestamptz NOT NULL
);
