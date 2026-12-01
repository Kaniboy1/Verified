-- Verified registry schema, version 1 (ticket B1).
-- Entities follow architecture v4, section 8. Codes live in 256 range
-- partitions on the scrambled serial, so they fill evenly and can later be
-- spread across shards: partition = top 8 bits of the 55-bit serial.

CREATE TABLE schema_migrations (
    version     text PRIMARY KEY,
    applied_at  timestamptz NOT NULL DEFAULT now()
);

-- One global counter (A1). 2 epoch bits are added before scrambling, so the
-- counter itself has 53 bits.
CREATE SEQUENCE serial_counter
    MINVALUE 0 START WITH 0 MAXVALUE 9007199254740991 NO CYCLE;

CREATE SEQUENCE block_id_seq START WITH 1;

-- ---------------------------------------------------------------- central

CREATE TABLE parties (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    cac_number       text UNIQUE,
    name             text NOT NULL,
    roles            text[] NOT NULL DEFAULT '{}',
    licences         jsonb NOT NULL DEFAULT '[]',
    approval_state   text NOT NULL DEFAULT 'submitted'
        CHECK (approval_state IN ('submitted','under_review','approved','active','suspended','revoked')),
    premises_lat     double precision,
    premises_lng     double precision,
    location_number  text,            -- GS1 GLN, for medicine parties
    pin_hash         text,            -- keyed hash, never the PIN
    created_at       timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE registered_devices (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    party_id    uuid NOT NULL REFERENCES parties(id),
    kind        text NOT NULL CHECK (kind IN ('till','vendor_app','venue_device','line','printer')),
    serial_no   text NOT NULL UNIQUE,
    active      boolean NOT NULL DEFAULT true
);

CREATE TABLE products (
    gtin            char(14) PRIMARY KEY,
    name            text NOT NULL,
    category        text NOT NULL,
    nafdac_number   text,
    pack_sizes      jsonb NOT NULL DEFAULT '[]',
    code_placement  text
);

-- No foreign key to products yet: product approval is Sprint 3.
CREATE TABLE batches (
    gtin           char(14) NOT NULL,
    batch_id       text NOT NULL CHECK (batch_id ~ '^[A-Z0-9-]{1,20}$'),
    made_date      date,
    expiry_date    date,
    release_state  text NOT NULL DEFAULT 'draft' CHECK (release_state IN ('draft','released','recalled')),
    released_at    timestamptz,
    PRIMARY KEY (gtin, batch_id)
);

CREATE TABLE blocks (
    block_id     text PRIMARY KEY,
    gtin         char(14) NOT NULL,
    batch_id     text NOT NULL,
    holder_id    uuid,                       -- the certified line or printer
    quantity     integer NOT NULL CHECK (quantity > 0),
    reported     boolean NOT NULL DEFAULT false,
    reconciled   boolean NOT NULL DEFAULT false,
    created_at   timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (gtin, batch_id) REFERENCES batches (gtin, batch_id)
);
CREATE INDEX blocks_batch_idx ON blocks (gtin, batch_id);

-- Applied and spoiled lists are large; they live in the object store.
CREATE TABLE line_reports (
    id             bigserial PRIMARY KEY,
    block_id       text NOT NULL REFERENCES blocks(block_id),
    applied_count  integer NOT NULL,
    spoiled_count  integer NOT NULL,
    report_ref     text,
    received_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE shipments (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    sender_id   uuid NOT NULL REFERENCES parties(id),
    receiver_id uuid NOT NULL REFERENCES parties(id),
    reference   text,
    status      text NOT NULL DEFAULT 'in_transit'
);

CREATE TABLE offline_packs (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    till_id           uuid NOT NULL REFERENCES registered_devices(id),
    serials           bigint[] NOT NULL,       -- serials only, never full codes
    fingerprints      text[] NOT NULL,
    recalled_batches  jsonb NOT NULL DEFAULT '[]',
    expires_at        timestamptz NOT NULL,
    signature         text NOT NULL,
    CHECK (cardinality(serials) <= 500 AND cardinality(serials) = cardinality(fingerprints))
);

-- ------------------------------------------- codes: 256 range partitions

CREATE TABLE codes (
    serial_num   bigint NOT NULL CHECK (serial_num >= 0 AND serial_num < (1::bigint << 55)),
    key_id       char(1) NOT NULL,
    signature    char(8) NOT NULL,
    gtin         char(14) NOT NULL,
    batch_id     text NOT NULL,
    block_id     text NOT NULL,
    seq          integer NOT NULL,              -- order within the block
    kind         text NOT NULL DEFAULT 'unit' CHECK (kind IN ('unit','carton')),
    parent_carton bigint,
    seal_hash    text,                          -- cartons only: keyed hash
    state        text NOT NULL DEFAULT 'issued'
        CHECK (state IN ('issued','applied','live','sold','voided')),
    holder_id    uuid,
    custody      text,
    sold_at      timestamptz,
    sale         jsonb,
    PRIMARY KEY (serial_num)
) PARTITION BY RANGE (serial_num);

DO $$
BEGIN
    FOR i IN 0..255 LOOP
        EXECUTE format(
            'CREATE TABLE codes_p%s PARTITION OF codes FOR VALUES FROM (%s) TO (%s)',
            lpad(i::text, 3, '0'), (i::bigint << 47), ((i + 1)::bigint << 47));
    END LOOP;
END $$;

CREATE INDEX codes_block_idx ON codes (block_id, seq);
CREATE INDEX codes_batch_state_idx ON codes (gtin, batch_id, state);

CREATE TABLE short_codes (
    code_hash   text PRIMARY KEY,               -- keyed hash of the short code
    serial_num  bigint NOT NULL
);

CREATE TABLE inner_codes (
    code_hash   text PRIMARY KEY,
    serial_num  bigint NOT NULL,
    state       text NOT NULL DEFAULT 'unredeemed' CHECK (state IN ('unredeemed','redeemed'))
);

-- ------------------------------------------------------------ trade data

CREATE TABLE receipts (
    seller_id        uuid NOT NULL,
    idempotency_key  text NOT NULL,
    channel          text NOT NULL,
    outcome          jsonb NOT NULL DEFAULT '{}',   -- outcome per code
    created_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (seller_id, idempotency_key)
);

CREATE TABLE tag_requests (
    id            bigserial PRIMARY KEY,
    serial_num    bigint NOT NULL,
    venue_id      uuid NOT NULL,
    table_label   text,
    scan_token    text NOT NULL,
    state         text NOT NULL DEFAULT 'requested'
        CHECK (state IN ('requested','confirmed','lapsed','released')),
    lapse_at      timestamptz NOT NULL,
    release_count integer NOT NULL DEFAULT 0
);

CREATE TABLE flags (
    id            bigserial PRIMARY KEY,
    rule          text NOT NULL,
    subject       text NOT NULL,
    seller_id     uuid,
    window_start  timestamptz NOT NULL,
    window_end    timestamptz NOT NULL,
    raised_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (rule, subject, window_start, window_end)
);

CREATE TABLE cases (
    id          bigserial PRIMARY KEY,
    flag_id     bigint REFERENCES flags(id),
    regulator   text NOT NULL,
    state       text NOT NULL DEFAULT 'open',
    outcome     text,
    opened_at   timestamptz NOT NULL DEFAULT now()
);

-- ----------------------------------------------- append-only: events, audit

CREATE TABLE events (
    id           bigserial PRIMARY KEY,
    event_type   text NOT NULL,
    serial_num   bigint,
    occurred_at  timestamptz NOT NULL DEFAULT now(),
    epcis        jsonb NOT NULL DEFAULT '{}'      -- EPCIS 2.0 shape, Sprint 4
);

CREATE TABLE audit_log (
    id          bigserial PRIMARY KEY,
    at          timestamptz NOT NULL DEFAULT now(),
    actor       text NOT NULL,
    action      text NOT NULL,
    object      text NOT NULL,
    prev_hash   bytea,
    hash        bytea NOT NULL                     -- chain filled in by D2
);

CREATE FUNCTION refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END $$;

CREATE TRIGGER events_append_only BEFORE UPDATE OR DELETE ON events
    FOR EACH ROW EXECUTE FUNCTION refuse_change();
CREATE TRIGGER events_no_truncate BEFORE TRUNCATE ON events
    FOR EACH STATEMENT EXECUTE FUNCTION refuse_change();
CREATE TRIGGER audit_append_only BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION refuse_change();
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION refuse_change();
