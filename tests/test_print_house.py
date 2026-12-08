"""P1: the print-house flow."""
import psycopg
import pytest

from tests.conftest import GTIN
from verified.audit import AuditLog
from verified.block_wrap import generate_line_key, open_block, public_point
from verified.db import PgCounter
from verified.pg_registry import PgRegistry
from verified.print_house import PrintError, PrintHouse
from verified.registry import Outcome, RegistryError, SerialIssuer


@pytest.fixture
def reg(pg_clean, signer, permuter, hasher):
    return PgRegistry(pg_clean, SerialIssuer(permuter, PgCounter(pg_clean)), signer, key_id="0", hasher=hasher)


@pytest.fixture
def audit(pg_clean):
    with psycopg.connect(pg_clean, autocommit=True) as c:  # the log is append-only; reset it as test_audit does
        c.execute("ALTER TABLE audit_log DISABLE TRIGGER USER")
        c.execute("DELETE FROM audit_log")
        c.execute("ALTER SEQUENCE audit_log_id_seq RESTART WITH 1")
        c.execute("ALTER TABLE audit_log ENABLE TRIGGER USER")
    return AuditLog(pg_clean, b"a" * 32)


@pytest.fixture
def ph(pg_clean, reg, audit):
    return PrintHouse(pg_clean, reg, audit)


def start(reg, ph, units=100, roll_size=40):
    reg.register_batch(GTIN, "LOT1")
    run = ph.order_labels(GTIN, "LOT1", units, "PrintCo", "officer", roll_size=roll_size)
    return run, reg.block_codes(run["block_id"])


def split(codes, size):
    return {f"R{i + 1}": codes[i * size:(i + 1) * size] for i in range((len(codes) + size - 1) // size)}


def test_the_order_adds_two_percent_spare(reg, ph):
    run, codes = start(reg, ph, units=100)
    assert run["spare"] == 2 and run["quantity"] == 102 == len(codes)


def test_spare_rounds_up(reg, ph):
    run, _ = start(reg, ph, units=10)
    assert run["spare"] == 1


def test_codes_reach_the_printer_only_sealed(reg, ph):
    run, codes = start(reg, ph)
    key = generate_line_key()
    envelope = ph.seal_for_printer(run["run_id"], public_point(key))
    assert open_block(envelope, key, expect_block_id=run["block_id"]) == codes


def test_print_report_records_rolls_and_voids_failed_read_backs(reg, ph):
    run, codes = start(reg, ph)
    failed = codes[:2]
    rep = ph.report_print(run["run_id"], split(codes[2:], 40), failed, "printco")
    assert rep == {"rolls": 3, "labels": 100, "failed": 2}
    st = ph.status(run["run_id"])
    assert st["status"] == "printed" and st["rolls"] == {"printed": 3} and st["voided"] == {"failed_read_back": 2}


def test_a_code_cannot_be_on_two_rolls_or_on_a_roll_and_failed(reg, ph):
    run, codes = start(reg, ph)
    with pytest.raises(PrintError):
        ph.report_print(run["run_id"], {"R1": codes[:10], "R2": codes[5:15]}, [], "p")
    with pytest.raises(PrintError):
        ph.report_print(run["run_id"], {"R1": codes[:10]}, codes[3:4], "p")
    with pytest.raises(PrintError):
        ph.report_print(run["run_id"], {"R1": codes[:41]}, [], "p")  # over the roll size


def test_a_foreign_code_is_refused(reg, ph):
    run, codes = start(reg, ph)
    reg.register_batch(GTIN, "LOT2")
    other = reg.issue_block(GTIN, "LOT2", 3)
    with pytest.raises(PrintError):
        ph.report_print(run["run_id"], {"R1": reg.block_codes(other.block_id)[:1]}, [], "p")


def test_the_report_comes_once_and_roll_numbers_are_unique(reg, ph):
    run, codes = start(reg, ph)
    ph.report_print(run["run_id"], {"R1": codes[:10]}, [], "p")
    with pytest.raises(PrintError):
        ph.report_print(run["run_id"], {"R2": codes[10:20]}, [], "p")
    run2, codes2 = None, None
    reg.register_batch(GTIN, "LOT3")
    run2 = ph.order_labels(GTIN, "LOT3", 10, "PrintCo", "officer")
    with pytest.raises(PrintError):
        ph.report_print(run2["run_id"], {"R1": reg.block_codes(run2["block_id"])[:5]}, [], "p")


def test_deliver_then_lose_a_roll_voids_its_unapplied_codes(reg, ph, pg_clean):
    run, codes = start(reg, ph)
    ph.report_print(run["run_id"], split(codes, 40), [], "p")
    ph.deliver_roll("R1", "courier")
    with pytest.raises(PrintError):
        ph.deliver_roll("R1", "courier")
    assert ph.lost_roll("R1", "officer") == 40
    assert ph.lost_roll("R1", "officer") == 0
    check = reg.check(codes[0], GTIN, "LOT1")
    assert check.outcome == Outcome.NEVER_APPLIED
    assert ph.status(run["run_id"])["voided"] == {"lost_roll": 40}


def test_a_lost_roll_leaves_applied_codes_alone(reg, ph):
    run, codes = start(reg, ph)
    ph.report_print(run["run_id"], split(codes, 40), [], "p")
    reg.report_applied(run["block_id"], codes[:5], [], [])
    assert ph.lost_roll("R1", "officer") == 35
    with psycopg.connect(reg._dsn) as c:
        states = dict(c.execute("SELECT state, count(*) FROM codes WHERE block_id=%s GROUP BY state",
                                (run["block_id"],)).fetchall())
    assert states["applied"] == 5 and states["voided"] == 35


def test_destruction_needs_a_witness_and_refuses_applied_labels(reg, ph):
    run, codes = start(reg, ph)
    with pytest.raises(PrintError):
        ph.record_destruction(run["run_id"], codes[:2], " ", "p")
    reg.report_applied(run["block_id"], codes[:1], [], [])
    with pytest.raises(PrintError):
        ph.record_destruction(run["run_id"], codes[:2], "A. Witness", "p")
    assert ph.record_destruction(run["run_id"], codes[1:3], "A. Witness", "p") == 2
    assert ph.status(run["run_id"])["voided"] == {"destroyed": 2}


def test_a_returned_roll_keeps_its_codes_issued_for_the_unused_report(reg, ph):
    run, codes = start(reg, ph)
    ph.report_print(run["run_id"], split(codes, 40), [], "p")
    ph.return_roll("R3", "officer")
    with pytest.raises(PrintError):
        ph.return_roll("R3", "officer")
    assert ph.status(run["run_id"])["voided"] == {}


def test_full_run_balances_with_print_house_voids(reg, ph):
    """Spare labels destroyed, one roll lost, the rest applied: the maker reports only what
    they applied and unused, and the block still balances by serial."""
    run, codes = start(reg, ph, units=100, roll_size=40)
    rolls = split(codes, 40)
    ph.report_print(run["run_id"], rolls, [], "p")
    ph.lost_roll("R3", "officer")  # the 22 codes on the last roll
    applied = rolls["R1"] + rolls["R2"][:38]
    spoiled_at_maker = rolls["R2"][38:40]
    assert reg.report_applied(run["block_id"], applied, spoiled_at_maker, [])
    rec = reg.reconciliation(run["block_id"])
    assert rec["reconciled"] and rec["unaccounted"] == 0
    assert rec["applied"] == 78 and rec["spoiled"] == 24


def test_maker_cannot_apply_or_return_a_voided_code(reg, ph):
    run, codes = start(reg, ph)
    ph.record_destruction(run["run_id"], codes[:1], "W", "p")
    with pytest.raises(RegistryError):
        reg.report_applied(run["block_id"], codes[:1], [], [])
    with pytest.raises(RegistryError):
        reg.report_applied(run["block_id"], [], [], codes[:1])


def test_the_maker_may_still_list_a_voided_code_as_spoiled(reg, ph):
    run, codes = start(reg, ph, units=10)
    ph.record_destruction(run["run_id"], codes[:1], "W", "p")
    assert reg.report_applied(run["block_id"], codes[1:], codes[:1], [])


def test_every_step_is_in_the_audit_log(reg, ph, audit):
    run, codes = start(reg, ph)
    ph.report_print(run["run_id"], split(codes, 40), [], "p")
    ph.deliver_roll("R1", "courier")
    ph.lost_roll("R2", "officer")
    ph.record_destruction(run["run_id"], codes[80:82], "W", "p")
    assert audit.verify().ok
    with psycopg.connect(reg._dsn) as c:
        actions = [r[0] for r in c.execute("SELECT action FROM audit_log ORDER BY 1").fetchall()]
    for a in ("print.ordered", "print.reported", "print.delivered", "print.roll_lost", "print.destroyed"):
        assert a in actions


def test_an_unapproved_order_is_refused_by_the_gate(pg_clean, signer, permuter, hasher, audit):
    class Closed:
        def require(self, *a, **k):
            raise RegistryError("not approved")
    reg = PgRegistry(pg_clean, SerialIssuer(permuter, PgCounter(pg_clean)), signer, key_id="0", hasher=hasher)
    reg._gate = Closed()
    ph = PrintHouse(pg_clean, reg, audit)
    reg.register_batch(GTIN, "LOT1")
    with pytest.raises(RegistryError):
        ph.order_labels(GTIN, "LOT1", 10, "PrintCo", "officer")
