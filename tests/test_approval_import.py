"""J3: daily files and officer confirmation."""
from datetime import date

import psycopg
import pytest

from verified.approval_gate import ApprovalGate
from verified.approval_import import CsvAdapter, import_daily_file, officer_record, officer_set
from verified.audit import AuditLog
from tests.conftest import GTIN

TODAY = date(2026, 12, 4)


@pytest.fixture
def gate(pg_clean):
    g = ApprovalGate(pg_clean, today=lambda: TODAY)
    g.add_product(GTIN, "Paracetamol", "medicines")
    return g


@pytest.fixture
def audit(pg_clean):
    return AuditLog(pg_clean, b"a" * 32)


def status_of(dsn, atype):
    with psycopg.connect(dsn) as c:
        return c.execute("SELECT status, source FROM approvals WHERE approval_type=%s", (atype,)).fetchone()


FILE = f"""gtin,approval_type,reference,status,expires_on
{GTIN},greenbook,A4-1234,Active,2027-06-30
{GTIN},company_licence,L-9,under review,
99999999999999,greenbook,X1,active,
{GTIN},greenbook,A4-5555,maybe,
{GTIN},greenbook,A4-6666,active,30/06/2027
,greenbook,,active,
"""


def test_file_rows_are_applied_and_bad_rows_reported_by_line(gate, pg_clean, audit):
    s = import_daily_file(gate, CsvAdapter("NAFDAC"), FILE, audit)
    assert s.applied == 2
    lines = " ".join(s.skipped)
    assert "line 4: product 99999999999999 is not registered" in lines
    assert "line 5: unknown status 'maybe'" in lines
    assert "line 6: bad date" in lines
    assert "line 7: gtin, approval_type and reference are required" in lines
    assert status_of(pg_clean, "greenbook") == ("confirmed", "daily_file")
    assert status_of(pg_clean, "company_licence") == ("pending", "daily_file")
    assert audit.verify()


def test_a_later_file_can_suspend_and_withdraw(gate, pg_clean):
    a = CsvAdapter("NAFDAC")
    import_daily_file(gate, a, f"gtin,approval_type,reference,status,expires_on\n{GTIN},greenbook,G,active,\n")
    import_daily_file(gate, a, f"gtin,approval_type,reference,status,expires_on\n{GTIN},greenbook,G,suspended,\n")
    assert status_of(pg_clean, "greenbook")[0] == "suspended"
    import_daily_file(gate, a, f"gtin,approval_type,reference,status,expires_on\n{GTIN},greenbook,G,revoked,\n")
    assert status_of(pg_clean, "greenbook")[0] == "withdrawn"


def test_a_file_cannot_restore_what_an_officer_withdrew(gate, pg_clean, audit):
    a = CsvAdapter("NAFDAC")
    aid = officer_record(gate, "officer1", audit, GTIN, "NAFDAC", "greenbook", "G", note="seen certificate")
    officer_set(gate, aid, "withdrawn", "officer1", audit, "agency letter")
    s = import_daily_file(gate, a, f"gtin,approval_type,reference,status,expires_on\n{GTIN},greenbook,G,active,\n")
    assert s.applied == 0 and "only an officer can restore" in s.skipped[0]
    assert status_of(pg_clean, "greenbook") == ("withdrawn", "officer")
    officer_set(gate, aid, "confirmed", "officer2", audit)
    assert status_of(pg_clean, "greenbook")[0] == "confirmed"


def test_officer_actions_are_logged_and_need_an_officer(gate, audit):
    aid = officer_record(gate, "officer1", audit, GTIN, "CAC", "company", "RC1")
    assert aid
    assert audit.head() is not None and audit.verify()
    with pytest.raises(ValueError):
        officer_set(gate, aid, "confirmed", "", audit)
    with pytest.raises(ValueError):
        officer_record(gate, "", audit, GTIN, "CAC", "company", "RC2")


def test_adapter_can_rename_columns(gate, pg_clean):
    class Odd(CsvAdapter):
        columns = {"gtin": "Barcode", "approval_type": "Type", "reference": "RegNo", "status": "State", "expires_on": "Valid To"}

    text = f"Barcode,Type,RegNo,State,Valid To\n{GTIN},greenbook,G,Valid,2027-01-01\n"
    assert import_daily_file(gate, Odd("NAFDAC"), text).applied == 1


def test_daily_file_carries_the_holder_name_for_the_importer_match(gate, pg_clean):
    gate.add_product(GTIN, "Oil", "engine_oil", imported=True, importer_name="Acme Limited")
    text = f"gtin,approval_type,reference,status,expires_on,holder_name\n{GTIN},approval,N-1,active,2027-06-30,ACME LTD\n"
    s = import_daily_file(gate, CsvAdapter("NMDPRA"), text)
    assert s.applied == 1
    with psycopg.connect(pg_clean) as c:
        assert c.execute("SELECT holder_name FROM approvals WHERE reference='N-1'").fetchone()[0] == "ACME LTD"
