-- P2: the packing scan. The manufacturer scans each applied unit into its carton in the
-- Trade app, closes the carton (a 10-digit seal code is made, stored only as a keyed hash),
-- then reports from the scans and releases the batch.
CREATE TABLE cartons (
    carton_id    text PRIMARY KEY,
    block_id     text NOT NULL REFERENCES blocks(block_id),
    opened_by    text NOT NULL,
    status       text NOT NULL DEFAULT 'open' CHECK (status IN ('open','sealed')),
    seal_hash    text,
    opened_at    timestamptz NOT NULL DEFAULT now(),
    sealed_at    timestamptz
);

CREATE TABLE carton_units (
    serial_num   bigint PRIMARY KEY,                       -- a unit sits in one carton only
    carton_id    text NOT NULL REFERENCES cartons(carton_id),
    scanned_by   text NOT NULL,
    scanned_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX carton_units_carton_idx ON carton_units (carton_id);
