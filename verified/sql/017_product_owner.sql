-- Each product belongs to the maker company that is allowed to order, print and pack it.
-- Maker routes check this; a product with no owner cannot be used by a maker.
ALTER TABLE products ADD COLUMN owner_party_id uuid REFERENCES parties(id) ON DELETE SET NULL;
CREATE INDEX products_owner_idx ON products (owner_party_id);
