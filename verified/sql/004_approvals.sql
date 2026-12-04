-- Regulatory approvals and the approval gate (tickets J1, J2).
-- One record per approval a product holds, and a table saying which approvals
-- each category needs. The category rules below are a starting set read from
-- the approval-checks paper of 4 Dec 2026; each agency must confirm them.

ALTER TABLE products
    ADD COLUMN imported          boolean NOT NULL DEFAULT false,
    ADD COLUMN standard_applies  boolean NOT NULL DEFAULT false;

CREATE TABLE approvals (
    id              bigserial PRIMARY KEY,
    gtin            char(14) NOT NULL REFERENCES products(gtin),
    batch_id        text,                       -- set for per-shipment approvals, such as a SONCAP certificate of conformity
    agency          text NOT NULL,
    approval_type   text NOT NULL,
    reference       text NOT NULL,
    expires_on      date,
    status          text NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','confirmed','rejected','suspended','withdrawn')),
    source          text NOT NULL CHECK (source IN ('data_link','daily_file','officer')),
    confirmed_at    timestamptz,
    last_checked_at timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX approvals_unique
    ON approvals (gtin, coalesce(batch_id, ''), agency, approval_type, reference);
CREATE INDEX approvals_gtin_idx ON approvals (gtin);

-- Which approvals a category needs. Rows sharing an alt_group within a category
-- are alternatives (any one satisfies the group). A condition limits a row to
-- some products; category '*' applies to every category. per_batch rows are
-- checked at release against the batch's own approval.
CREATE TABLE category_requirements (
    category       text NOT NULL,
    agency         text NOT NULL,
    approval_type  text NOT NULL,
    alt_group      text NOT NULL DEFAULT '',
    condition      text NOT NULL DEFAULT 'always'
        CHECK (condition IN ('always','imported','local','standard','local_standard','imported_standard')),
    per_batch      boolean NOT NULL DEFAULT false,
    PRIMARY KEY (category, agency, approval_type, condition)
);

INSERT INTO category_requirements (category, agency, approval_type, alt_group, condition, per_batch) VALUES
    ('*',                    'CAC',     'company',               '',          'always',            false),
    ('medicines',            'NAFDAC',  'greenbook',             '',          'always',            false),
    ('medicines',            'NAFDAC',  'company_licence',       '',          'always',            false),
    ('food_drink_water',     'NAFDAC',  'registered_product',    'registration', 'always',         false),
    ('food_drink_water',     'NAFDAC',  'napams',                'registration', 'always',         false),
    ('cosmetics_detergents', 'NAFDAC',  'registered_product',    '',          'always',            false),
    ('spirits_beer_cigarettes', 'NAFDAC', 'registered_product',  '',          'always',            false),
    ('spirits_beer_cigarettes', 'CUSTOMS', 'excise_register',    '',          'always',            false),
    ('engine_oil',           'SON',     'mancap',                'son',       'local',             false),
    ('engine_oil',           'SON',     'soncap_product_certificate', 'son',  'imported',          false),
    ('engine_oil',           'SON',     'soncap_conformity',     '',          'imported',          true),
    ('engine_oil',           'NMDPRA',  'approval',              '',          'always',            false),
    ('fertiliser',           'MINAG',   'fertiliser_approval',   '',          'always',            false),
    ('seeds',                'NASC',    'seed_approval',         '',          'always',            false),
    ('*',                    'SON',     'mancap',                '',          'local_standard',    false),
    ('*',                    'SON',     'soncap_product_certificate', '',     'imported_standard', false),
    ('*',                    'SON',     'soncap_conformity',     '',          'imported_standard', true);
