-- Importer match (ticket J2, rest). An imported product names its registered importer;
-- each approval records the holder name the agency shows. At the gate they must match.
ALTER TABLE products  ADD COLUMN importer_name text;
ALTER TABLE approvals ADD COLUMN holder_name   text;
