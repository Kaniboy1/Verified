"""Short codes are stored only as keyed hashes."""


def test_short_codes_store_only_hashes(pg_clean, signer, permuter, hasher):
    import psycopg
    from verified.db import PgCounter
    from verified.pg_registry import PgRegistry
    from verified.serials import SerialIssuer
    from tests.conftest import GTIN

    reg = PgRegistry(pg_clean, SerialIssuer(permuter, PgCounter(pg_clean)), signer, "0", hasher=hasher)
    reg.register_batch(GTIN, "LOT42")
    block = reg.issue_block(GTIN, "LOT42", 3)
    shorts = reg.issue_short_codes(block.block_id)
    with psycopg.connect(pg_clean) as conn:
        rows = conn.execute("SELECT code_hash FROM short_codes").fetchall()
    assert len(rows) == 3
    plain = {s.replace(" ", "") for s in shorts}
    for (h,) in rows:
        assert len(h) == 64 and h not in plain and not any(p in h for p in plain)
