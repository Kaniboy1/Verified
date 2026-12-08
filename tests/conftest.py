import os
import sys

import psycopg
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from verified.interfaces import SoftwareHasher, SoftwarePermuter, SoftwareSigner  # noqa: E402
from verified.db import PgCounter, apply_migrations  # noqa: E402
from verified.pg_registry import PgRegistry  # noqa: E402
from verified.registry import Registry  # noqa: E402
from verified.serials import SerialIssuer  # noqa: E402

# Point this at an empty PostgreSQL database server. In CI set
# VERIFIED_REQUIRE_PG=1 so a missing database fails the run instead of skipping.
PG_ADMIN_DSN = os.environ.get("VERIFIED_TEST_DSN")
REQUIRE_PG = os.environ.get("VERIFIED_REQUIRE_PG") == "1"


def make_gtin(first13: str) -> str:
    digits = [int(c) for c in first13]
    total = sum(d * (3 if i % 2 == 0 else 1) for i, d in enumerate(digits))
    return first13 + str((10 - total % 10) % 10)


GTIN = make_gtin("0615012345678")
OTHER_GTIN = make_gtin("0615099999999")
PERM_KEY = bytes.fromhex("2B7E151628AED2A6ABF7158809CF4F3C")


@pytest.fixture
def signer():
    return SoftwareSigner({"0": b"k" * 32, "1": b"j" * 32})


@pytest.fixture
def permuter():
    return SoftwarePermuter(PERM_KEY)


@pytest.fixture
def hasher():
    return SoftwareHasher(b"h" * 32)


@pytest.fixture(scope="session")
def pg_dsn():
    """A fresh database with the schema applied, once per run."""
    if not PG_ADMIN_DSN:
        if REQUIRE_PG:
            pytest.fail("VERIFIED_REQUIRE_PG=1 but VERIFIED_TEST_DSN is not set")
        pytest.skip("VERIFIED_TEST_DSN not set")
    name = "verified_test"
    with psycopg.connect(PG_ADMIN_DSN, autocommit=True) as conn:
        conn.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")
        conn.execute(f"CREATE DATABASE {name}")
    info = psycopg.conninfo.conninfo_to_dict(PG_ADMIN_DSN)
    info["dbname"] = name
    dsn = psycopg.conninfo.make_conninfo(**info)
    apply_migrations(dsn)
    yield dsn
    with psycopg.connect(PG_ADMIN_DSN, autocommit=True) as conn:
        conn.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")


@pytest.fixture
def pg_clean(pg_dsn):
    """Empty the tables and restart the sequences between tests."""
    with psycopg.connect(pg_dsn, autocommit=True) as conn:
        # DELETE, not TRUNCATE: truncating 256 partitions costs about a second a test.
        for table in (
            "write_queue", "till_transit", "till_packs", "till_blocked", "till_sales_files", "till_overrides", "till_cases", "till_events", "till_older_lines", "till_reservations", "till_enrolled", "carton_units", "cartons", "label_destruction", "label_rolls", "print_runs", "line_reports", "market_holds", "codes", "blocks", "line_certificates", "line_keys", "lines", "batches", "short_codes", "inner_codes",
            "receipts", "tag_requests", "cases", "flags", "offline_packs", "shipments",
            "registered_devices", "key_approvals", "key_requests", "accounts", "parties", "approvals", "products",
        ):
            conn.execute(f"DELETE FROM {table}")
        conn.execute("ALTER SEQUENCE serial_counter RESTART WITH 0")
        conn.execute("ALTER SEQUENCE block_id_seq RESTART WITH 1")
    return pg_dsn


@pytest.fixture(params=["memory", "postgres"])
def registry(request, signer, permuter, hasher):
    """Every registry test runs on both backends."""
    if request.param == "memory":
        return Registry(SerialIssuer(permuter), signer, key_id="0", hasher=hasher)
    dsn = request.getfixturevalue("pg_clean")
    return PgRegistry(dsn, SerialIssuer(permuter, PgCounter(dsn)), signer, key_id="0", hasher=hasher)
