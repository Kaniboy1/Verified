-- J7: the unused bucket and block expiry (D-29).
-- A line reports every code in a block as applied, spoiled or unused. Unused codes stay
-- as issued until release, then are voided. A block not released in time expires.
ALTER TABLE codes ADD COLUMN reported_unused boolean NOT NULL DEFAULT false;
ALTER TABLE blocks ADD COLUMN expired boolean NOT NULL DEFAULT false;
ALTER TABLE line_reports ADD COLUMN unused_count integer NOT NULL DEFAULT 0;
