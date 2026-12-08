"""P2: the packing scan."""
import psycopg
import pytest

from tests.conftest import GTIN
from verified.audit import AuditLog
from verified.db import PgCounter
from verified.hashing import KeyedHashService
from verified.packing import Packing, PackingError
from verified.pg_registry import PgRegistry
from verified.print_house import PrintHouse
from verified.registry import BatchHeld, Outcome, SerialIssuer


@pytest.fixture
def reg(pg_clean, signer, permuter, hasher):
    return PgRegistry(pg_clean, SerialIssuer(permuter, PgCounter(pg_clean)), signer, key_id="0", hasher=hasher)


@pytest.fixture
def hs():
    return KeyedHashService({"seal": {1: b"s" * 32}, "short_code": {1: b"h" * 32}}, {"seal": 1, "short_code": 1})


@pytest.fixture
def pk(pg_clean, reg, hs):
    with psycopg.connect(pg_clean, autocommit=True) as c:
        c.execute("ALTER TABLE audit_log DISABLE TRIGGER USER")
        c.execute("DELETE FROM audit_log")
        c.execute("ALTER SEQUENCE audit_log_id_seq RESTART WITH 1")
        c.execute("ALTER TABLE audit_log ENABLE TRIGGER USER")
    return Packing(pg_clean, reg, hs, AuditLog(pg_clean, b"a" * 32))


def block(reg, n=10):
    reg.register_batch(GTIN, "LOT1")
    b = reg.issue_block(GTIN, "LOT1", n)
    return b.block_id, reg.block_codes(b.block_id)


def test_scan_close_report_release_end_to_end(reg, pk, hs):
    bid, codes = block(reg, 10)
    pk.open_carton(bid, "C1", "maker")
    pk.open_carton(bid, "C2", "maker")
    for c in codes[:5]:
        assert pk.scan_unit("C1", c, "packer") == "added"
    for c in codes[5:9]:
        pk.scan_unit("C2", c, "packer")
    assert pk.progress(bid)["left"] == 1
    s1 = pk.close_carton("C1", "maker")
    pk.close_carton("C2", "maker")
    assert s1["units"] == 5 and len(s1["seal_code"]) == 10
    with psycopg.connect(reg._dsn) as c:
        stored = c.execute("SELECT seal_hash FROM cartons WHERE carton_id='C1'").fetchone()[0]
    assert stored != s1["seal_code"] and hs.verify("seal", s1["seal_code"], stored)
    assert pk.report_from_scans(bid, spoiled=[], unused=codes[9:]) is True
    reg.release_batch(GTIN, "LOT1")
    assert reg.check(codes[0], GTIN, "LOT1").outcome == Outcome.LIVE
    assert reg.check(codes[9], GTIN, "LOT1").outcome == Outcome.NEVER_APPLIED


def test_scanning_twice_is_safe_but_two_cartons_is_not(reg, pk):
    bid, codes = block(reg)
    pk.open_carton(bid, "C1", "m")
    pk.open_carton(bid, "C2", "m")
    pk.scan_unit("C1", codes[0], "p")
    assert pk.scan_unit("C1", codes[0], "p") == "already_here"
    with pytest.raises(PackingError):
        pk.scan_unit("C2", codes[0], "p")
    assert pk.progress(bid)["scanned"] == 1


def test_foreign_voided_and_unknown_codes_are_refused(reg, pk, pg_clean):
    bid, codes = block(reg)
    reg.register_batch(GTIN, "LOT2")
    other = reg.issue_block(GTIN, "LOT2", 2)
    pk.open_carton(bid, "C1", "m")
    with pytest.raises(PackingError):
        pk.scan_unit("C1", reg.block_codes(other.block_id)[0], "p")
    with pytest.raises(PackingError):
        pk.scan_unit("C1", "NOTACODE", "p")
    ph = PrintHouse(pg_clean, reg)
    with psycopg.connect(pg_clean) as c:
        c.execute("INSERT INTO print_runs (block_id, printer, units, spare, roll_size) VALUES (%s,'P',9,1,10)", (bid,))
        run_id = c.execute("SELECT run_id FROM print_runs WHERE block_id=%s", (bid,)).fetchone()[0]
    ph.record_destruction(run_id, codes[:1], "W", "p")
    with pytest.raises(PackingError):
        pk.scan_unit("C1", codes[0], "p")
    with pytest.raises(PackingError):
        pk.scan_unit("NOPE", codes[1], "p")


def test_sealed_carton_takes_no_more_and_empty_cannot_seal(reg, pk):
    bid, codes = block(reg)
    pk.open_carton(bid, "C1", "m")
    with pytest.raises(PackingError):
        pk.close_carton("C1", "m")
    pk.scan_unit("C1", codes[0], "p")
    pk.close_carton("C1", "m")
    with pytest.raises(PackingError):
        pk.scan_unit("C1", codes[1], "p")
    with pytest.raises(PackingError):
        pk.close_carton("C1", "m")
    with pytest.raises(PackingError):
        pk.open_carton(bid, "C1", "m")


def test_report_needs_every_carton_sealed(reg, pk):
    bid, codes = block(reg)
    pk.open_carton(bid, "C1", "m")
    pk.scan_unit("C1", codes[0], "p")
    with pytest.raises(PackingError):
        pk.report_from_scans(bid, unused=codes[1:])


def test_an_unscanned_unit_holds_the_batch(reg, pk):
    bid, codes = block(reg, 6)
    pk.open_carton(bid, "C1", "m")
    for c in codes[:4]:
        pk.scan_unit("C1", c, "p")
    pk.close_carton("C1", "m")
    assert pk.report_from_scans(bid, spoiled=codes[4:5]) is False  # codes[5] unaccounted
    with pytest.raises(BatchHeld):
        reg.release_batch(GTIN, "LOT1")
    assert pk.report_from_scans(bid, spoiled=codes[4:5], unused=codes[5:]) is True
    reg.release_batch(GTIN, "LOT1")


def test_a_scanned_unit_cannot_be_called_spoiled_or_unused(reg, pk):
    bid, codes = block(reg, 4)
    pk.open_carton(bid, "C1", "m")
    pk.scan_unit("C1", codes[0], "p")
    pk.close_carton("C1", "m")
    with pytest.raises(PackingError):
        pk.report_from_scans(bid, spoiled=codes[:1], unused=codes[1:])
    with pytest.raises(PackingError):
        pk.report_from_scans(bid, unused=codes)


def test_works_with_print_house_voids(reg, pk, pg_clean):
    ph = PrintHouse(pg_clean, reg)
    reg.register_batch(GTIN, "LOT1")
    run = ph.order_labels(GTIN, "LOT1", 50, "PrintCo", "o")
    codes = reg.block_codes(run["block_id"])
    ph.report_print(run["run_id"], {"R1": codes[:30], "R2": codes[30:50]}, codes[50:], "p")  # the spare failed read-back
    pk.open_carton(run["block_id"], "C1", "m")
    for c in codes[:50]:
        pk.scan_unit("C1", c, "p")
    pk.close_carton("C1", "m")
    assert pk.progress(run["block_id"])["left"] == 0
    assert pk.report_from_scans(run["block_id"]) is True
    reg.release_batch(GTIN, "LOT1")


def test_steps_are_audit_logged(reg, pk, pg_clean):
    bid, codes = block(reg, 3)
    pk.open_carton(bid, "C1", "m")
    pk.scan_unit("C1", codes[0], "p")
    pk.close_carton("C1", "m")
    pk.report_from_scans(bid, unused=codes[1:])
    with psycopg.connect(pg_clean) as c:
        acts = {r[0] for r in c.execute("SELECT action FROM audit_log")}
    assert {"carton.opened", "carton.sealed", "carton.reported"} <= acts
    assert pk._audit.verify().ok
