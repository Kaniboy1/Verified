"""B1: the PostgreSQL schema."""

import psycopg
import pytest

SHIFT = 47  # partition = top 8 bits of the 55-bit serial


@pytest.fixture
def conn(pg_clean):
    with psycopg.connect(pg_clean, autocommit=True) as c:
        yield c


def insert_code(conn, serial_num, block="B000001"):
    conn.execute(
        "INSERT INTO batches (gtin, batch_id) VALUES ('06150123456785','LOT1') ON CONFLICT DO NOTHING"
    )
    conn.execute(
        "INSERT INTO blocks (block_id, gtin, batch_id, quantity) VALUES (%s,'06150123456785','LOT1',1)"
        " ON CONFLICT DO NOTHING",
        (block,),
    )
    conn.execute(
        "INSERT INTO codes (serial_num, key_id, signature, gtin, batch_id, block_id, seq)"
        " VALUES (%s,'0','ABCDEFGH','06150123456785','LOT1',%s,0)",
        (serial_num, block),
    )


def test_codes_has_256_partitions(conn):
    count = conn.execute(
        "SELECT count(*) FROM pg_inherits WHERE inhparent = 'codes'::regclass"
    ).fetchone()[0]
    assert count == 256


@pytest.mark.parametrize("partition", [0, 1, 17, 128, 255])
def test_codes_route_to_the_partition_of_their_top_8_bits(conn, partition):
    serial = (partition << SHIFT) + 12345
    insert_code(conn, serial)
    table = conn.execute(
        "SELECT tableoid::regclass::text FROM codes WHERE serial_num=%s", (serial,)
    ).fetchone()[0]
    assert table == f"codes_p{partition:03d}"


def test_a_serial_past_55_bits_is_refused(conn):
    with pytest.raises(psycopg.errors.Error):
        insert_code(conn, 1 << 55)


def test_serial_is_unique_across_partitions(conn):
    insert_code(conn, 5)
    with pytest.raises(psycopg.errors.UniqueViolation):
        insert_code(conn, 5)


def test_code_state_is_constrained(conn):
    insert_code(conn, 7)
    with pytest.raises(psycopg.errors.CheckViolation):
        conn.execute("UPDATE codes SET state='frozen' WHERE serial_num=7")


def test_counter_is_one_sequence_of_53_bits(conn):
    assert conn.execute("SELECT nextval('serial_counter')").fetchone()[0] == 0
    assert conn.execute("SELECT nextval('serial_counter')").fetchone()[0] == 1
    top = conn.execute(
        "SELECT seqmax FROM pg_sequence WHERE seqrelid='serial_counter'::regclass"
    ).fetchone()[0]
    assert top == (1 << 53) - 1


def test_events_and_audit_log_are_append_only(conn):
    conn.execute("INSERT INTO events (event_type) VALUES ('issue')")
    with pytest.raises(psycopg.errors.RaiseException):
        conn.execute("UPDATE events SET event_type='x'")
    with pytest.raises(psycopg.errors.RaiseException):
        conn.execute("DELETE FROM events")
    with pytest.raises(psycopg.errors.RaiseException):
        conn.execute("TRUNCATE events")
    conn.execute("INSERT INTO audit_log (actor, action, object, hash) VALUES ('a','b','c','\\x00')")
    with pytest.raises(psycopg.errors.RaiseException):
        conn.execute("DELETE FROM audit_log")


def test_a_flag_is_unique_on_rule_subject_and_window(conn):
    sql = (
        "INSERT INTO flags (rule, subject, window_start, window_end)"
        " VALUES ('copies','S1','2026-12-01','2026-12-02')"
    )
    conn.execute(sql)
    with pytest.raises(psycopg.errors.UniqueViolation):
        conn.execute(sql)
    conn.execute(sql.replace("S1", "S2"))  # another subject is fine


def test_receipts_are_idempotent_per_seller_and_key(conn):
    sql = (
        "INSERT INTO receipts (seller_id, idempotency_key, channel)"
        " VALUES ('00000000-0000-0000-0000-000000000001','K1','till')"
    )
    conn.execute(sql)
    with pytest.raises(psycopg.errors.UniqueViolation):
        conn.execute(sql)


def test_offline_pack_holds_at_most_500_units(conn):
    conn.execute(
        "INSERT INTO parties (id, name) VALUES ('00000000-0000-0000-0000-000000000002','P')"
    )
    conn.execute(
        "INSERT INTO registered_devices (id, party_id, kind, serial_no)"
        " VALUES ('00000000-0000-0000-0000-000000000003','00000000-0000-0000-0000-000000000002','till','T1')"
    )
    too_many = list(range(501))
    with pytest.raises(psycopg.errors.CheckViolation):
        conn.execute(
            "INSERT INTO offline_packs (till_id, serials, fingerprints, expires_at, signature)"
            " VALUES ('00000000-0000-0000-0000-000000000003', %s, %s, now(), 's')",
            (too_many, [str(i) for i in too_many]),
        )


def test_migrations_are_recorded_and_not_reapplied(pg_dsn):
    from verified.db import SQL_DIR, apply_migrations

    assert apply_migrations(pg_dsn) == []
    expected = sorted(p.stem for p in SQL_DIR.glob("*.sql"))
    with psycopg.connect(pg_dsn) as c:
        recorded = [r[0] for r in c.execute("SELECT version FROM schema_migrations ORDER BY version")]
    assert recorded == expected
