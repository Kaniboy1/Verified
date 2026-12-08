-- Till check, the rest: cases (two units with one code, sync conflicts, reconciliation gaps),
-- overrides, daily sales files, blocked stock, offline packs and the store's in-transit list.
ALTER TABLE till_enrolled ADD COLUMN require_receipt boolean NOT NULL DEFAULT false;

CREATE TABLE till_cases (
    id            bigserial PRIMARY KEY,
    kind          text NOT NULL CHECK (kind IN ('two_units','sync_conflict','reconciliation')),
    serial_num    bigint,
    store_id      uuid NOT NULL,
    gtin          char(14),
    sale_id       text,
    detail        jsonb NOT NULL DEFAULT '{}',
    status        text NOT NULL DEFAULT 'open' CHECK (status IN ('open','resolved')),
    resolution    text,
    action        text,
    resolved_by   text,
    reason        text,
    opened_at     timestamptz NOT NULL DEFAULT now(),
    resolved_at   timestamptz
);
CREATE INDEX till_cases_open_idx ON till_cases (status, kind);

CREATE TABLE till_overrides (
    id            bigserial PRIMARY KEY,
    store_id      uuid NOT NULL,
    sale_id       text NOT NULL,
    gtin          char(14) NOT NULL,
    kind          text NOT NULL CHECK (kind IN ('no_signal','manager')),
    manager       text NOT NULL,
    reason        text NOT NULL,
    units         integer NOT NULL DEFAULT 1 CHECK (units > 0),
    at            timestamptz NOT NULL,
    reviewed_by   text,
    reviewed_at   timestamptz
);

CREATE TABLE till_sales_files (
    store_id      uuid NOT NULL,
    day           date NOT NULL,
    gtin          char(14) NOT NULL,
    units_sold    integer NOT NULL CHECK (units_sold >= 0),
    loaded_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (store_id, day, gtin)
);

CREATE TABLE till_blocked (
    id            bigserial PRIMARY KEY,
    serial_num    bigint,
    store_id      uuid NOT NULL,
    reported_by   text NOT NULL,
    result        text NOT NULL,
    custody       text,
    holder_id     uuid,
    at            timestamptz NOT NULL,
    manufacturer_informed_at timestamptz,
    informed_by   text
);

CREATE TABLE till_packs (
    pack_id       text PRIMARY KEY,
    store_id      uuid NOT NULL,
    issued_at     timestamptz NOT NULL,
    expires_at    timestamptz NOT NULL
);

CREATE TABLE till_transit (
    store_id      uuid NOT NULL,
    serial_num    bigint NOT NULL,
    added_at      timestamptz NOT NULL,
    received_at   timestamptz,
    PRIMARY KEY (store_id, serial_num)
);
