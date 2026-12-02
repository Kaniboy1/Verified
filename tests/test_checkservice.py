"""E3: the check service runs on a read-only database role and cannot issue."""

from pathlib import Path

import psycopg
import pytest

from verified.app import create_app
from verified.db import PgCounter
from verified.pg_registry import PgChecks, PgRegistry
from verified.registry import Outcome
from verified.serials import SerialIssuer
from tests.conftest import GTIN
from tests.test_short_api import H

ROLE_SQL = Path(__file__).parent.parent / "deploy" / "check_role.sql"


@pytest.fixture
def check_dsn(pg_clean):
    """The test database with the read-only role set up exactly as deploy/check_role.sql says."""
    with psycopg.connect(pg_clean, autocommit=True) as conn:
        conn.execute("""
            DO $$ BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'verified_check') THEN
                    CREATE ROLE verified_check LOGIN;
                END IF;
            END $$""")
        conn.execute("ALTER ROLE verified_check PASSWORD 'check-test-pw'")
        conn.execute(ROLE_SQL.read_text())
    info = psycopg.conninfo.conninfo_to_dict(pg_clean)
    info["user"] = "verified_check"
    info["password"] = "check-test-pw"
    return psycopg.conninfo.make_conninfo(**info)


@pytest.fixture
def issued(pg_clean, signer, permuter, hasher):
    reg = PgRegistry(pg_clean, SerialIssuer(permuter, PgCounter(pg_clean)), signer, "0", hasher=hasher)
    reg.register_batch(GTIN, "LOT42")
    block = reg.issue_block(GTIN, "LOT42", 3)
    codes = reg.block_codes(block.block_id)
    shorts = reg.issue_short_codes(block.block_id)
    reg.report_applied(block.block_id, codes, [])
    reg.release_batch(GTIN, "LOT42")
    reg.mark_sold(codes[2])
    return codes, shorts


def test_checks_work_under_the_read_only_role(check_dsn, issued, signer, hasher):
    codes, shorts = issued
    checks = PgChecks(check_dsn, signer, hasher)
    assert checks.check(codes[0], GTIN, "LOT42").outcome is Outcome.LIVE
    assert checks.check_by_code(codes[2]).outcome is Outcome.SOLD
    assert checks.check_by_short_code(shorts[0]).outcome is Outcome.LIVE
    assert checks.check_by_short_code("1111 1111 1111 1111").outcome is Outcome.NOT_FOUND
    assert checks.lookups >= 3


def test_the_role_cannot_write_anything(check_dsn, issued):
    codes, _ = issued
    with psycopg.connect(check_dsn, autocommit=True) as conn:
        for statement in (
            "UPDATE codes SET state='voided'",
            "DELETE FROM codes",
            "INSERT INTO short_codes (code_hash, serial_num) VALUES ('x', 1)",
            "DELETE FROM short_codes",
        ):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(statement)
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("CREATE TABLE intruder (x int)")


def test_the_role_cannot_read_anything_else(check_dsn, issued):
    with psycopg.connect(check_dsn, autocommit=True) as conn:
        for table in ("accounts", "audit_log", "offline_packs", "batches", "key_requests",
                      "parties", "flags", "events"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(f"SELECT 1 FROM {table} LIMIT 1")


def test_the_role_can_read_what_a_check_needs(check_dsn, issued):
    with psycopg.connect(check_dsn) as conn:
        assert conn.execute("SELECT count(*) FROM codes").fetchone()[0] == 3
        assert conn.execute("SELECT count(*) FROM short_codes").fetchone()[0] == 3


def test_the_check_object_has_no_way_to_issue_release_or_sell():
    for name in ("register_batch", "issue_block", "issue_short_codes", "report_applied",
                 "release_batch", "mark_sold", "block_codes"):
        assert not hasattr(PgChecks, name), name
    for name in ("check", "check_by_code", "check_by_short_code"):
        assert hasattr(PgChecks, name)


def test_the_public_routes_run_on_the_check_service(check_dsn, issued, signer, hasher):
    codes, shorts = issued
    app = create_app(PgChecks(check_dsn, signer, hasher), "verified.example.ng", api_key="secret")
    client = app.test_client()
    assert client.get(f"/v/{codes[0]}").get_json()["outcome"] == "live"
    assert client.get(f"/v/{codes[2]}").get_json()["outcome"] == "sold"
    assert client.post("/api/check", json={"code": codes[0]}, headers=H).get_json()["outcome"] == "live"
    assert client.post("/api/check", json={"short_code": shorts[1], "client": "203.0.113.9"},
                       headers=H).get_json()["outcome"] == "live"
    assert client.get("/health").get_json() == {"status": "ok"}


def test_the_service_has_no_issuing_routes():
    class Nothing:
        def check(self, *a): ...
        def check_by_code(self, *a): ...
        def check_by_short_code(self, *a): ...

    app = create_app(Nothing(), "verified.example.ng", api_key="secret")
    routes = {r.rule for r in app.url_map.iter_rules()}
    assert routes == {"/01/<gtin>/10/<batch>/21/<code>", "/v/<code>", "/api/check", "/health", "/static/<path:filename>"}


def test_the_issuing_registry_is_still_a_check_object(pg_clean, signer, permuter, hasher):
    reg = PgRegistry(pg_clean, SerialIssuer(permuter, PgCounter(pg_clean)), signer, "0", hasher=hasher)
    assert isinstance(reg, PgChecks)
