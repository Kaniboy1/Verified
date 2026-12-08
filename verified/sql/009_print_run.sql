-- P1: the print-house flow (playbook 8.4). Verified orders labels for a batch with about 2%
-- spare codes, the print house prints and reads back every label, rolls are numbered and
-- delivered, spoiled labels are destroyed under witness, and a lost roll's codes are voided.
ALTER TABLE codes ADD COLUMN void_reason text;

CREATE TABLE print_runs (
    run_id        bigserial PRIMARY KEY,
    block_id      text NOT NULL UNIQUE REFERENCES blocks(block_id),
    printer       text NOT NULL,
    units         integer NOT NULL CHECK (units > 0),      -- labels the maker asked for
    spare         integer NOT NULL CHECK (spare >= 0),     -- extra codes for spoilage
    roll_size     integer NOT NULL CHECK (roll_size > 0),
    status        text NOT NULL DEFAULT 'ordered' CHECK (status IN ('ordered','printed')),
    created_at    timestamptz NOT NULL DEFAULT now(),
    printed_at    timestamptz
);

CREATE TABLE label_rolls (
    roll_id       text PRIMARY KEY,
    run_id        bigint NOT NULL REFERENCES print_runs(run_id),
    serials       bigint[] NOT NULL,                       -- serials only, never full codes
    status        text NOT NULL DEFAULT 'printed'
        CHECK (status IN ('printed','delivered','lost','returned')),
    changed_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE label_destruction (
    id            bigserial PRIMARY KEY,
    run_id        bigint NOT NULL REFERENCES print_runs(run_id),
    serials       bigint[] NOT NULL,
    witness       text NOT NULL,
    destroyed_at  timestamptz NOT NULL DEFAULT now()
);
