-- J5: production lines, their keys and certificates (D-31).
-- A line key is a P-256 key made inside a TPM or a USB security key. A key is registered
-- with proof of where it lives, then certified by an auditor for 12 months and a set of
-- products. A revoked key can never be certified again.
CREATE TABLE lines (
    line_id     uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    party_id    uuid NOT NULL REFERENCES parties(id),
    name        text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE line_keys (
    key_id          text PRIMARY KEY,            -- first 16 hex of SHA-256 of the public point
    line_id         uuid NOT NULL REFERENCES lines(line_id),
    public_point    bytea NOT NULL UNIQUE,       -- 65-byte uncompressed P-256 point
    hardware        text NOT NULL CHECK (hardware IN ('tpm','piv','test')),
    device_id       text NOT NULL,               -- TPM endorsement key hash or YubiKey serial
    facts           jsonb NOT NULL DEFAULT '{}', -- what the proof showed (firmware, PIN policy, FIPS)
    status          text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','certified','revoked')),
    registered_at   timestamptz NOT NULL DEFAULT now(),
    revoked_at      timestamptz,
    revoke_reason   text,
    compromised_at  timestamptz                  -- when the key may first have been exposed
);

CREATE TABLE line_certificates (
    cert_id      bigserial PRIMARY KEY,
    key_id       text NOT NULL REFERENCES line_keys(key_id),
    issued_at    timestamptz NOT NULL,
    not_before   timestamptz NOT NULL,
    not_after    timestamptz NOT NULL,
    products     text[] NOT NULL,
    auditor      text NOT NULL,
    certificate  bytea NOT NULL                  -- the signed certificate, as issued
);

ALTER TABLE blocks ADD CONSTRAINT blocks_holder_fk FOREIGN KEY (holder_id) REFERENCES lines(line_id);
