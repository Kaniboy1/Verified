"""J1, J2: approval records, category rules and the gate at order and release."""

from datetime import date, timedelta

import psycopg
import pytest

from verified.approval_gate import ApprovalFailed, ApprovalGate
from verified.db import PgCounter
from verified.pg_registry import PgRegistry
from verified.registry import BatchHeld
from verified.serials import SerialIssuer
from tests.conftest import GTIN, OTHER_GTIN

TODAY = date(2026, 12, 4)


@pytest.fixture
def gate(pg_clean):
    return ApprovalGate(pg_clean, today=lambda: TODAY)


def confirm(gate, gtin, agency, atype, ref="R1", holder="Acme Ltd", **kw):
    return gate.record(gtin, agency, atype, ref, "officer", status="confirmed", holder_name=holder, **kw)


def medicine(gate, gtin=GTIN, **kw):
    gate.add_product(gtin, "Paracetamol", "medicines", "A4-1234", **kw)


def reasons(result):
    return {(f.agency, f.approval_type): f.reason for f in result.failures}


def test_unknown_product_and_unknown_category_fail_closed(gate):
    assert reasons(gate.check(GTIN, "order")) == {("VERIFIED", "product"): "not_registered"}
    gate.add_product(GTIN, "Mystery", "gadgets")
    assert reasons(gate.check(GTIN, "order")) == {("VERIFIED", "gadgets"): "no_rules"}


def test_medicine_needs_greenbook_licence_and_cac(gate):
    medicine(gate)
    r = gate.check(GTIN, "order")
    assert not r.ok
    assert set(reasons(r)) == {("NAFDAC", "greenbook"), ("NAFDAC", "company_licence"), ("CAC", "company")}
    assert set(reasons(r).values()) == {"missing"}
    confirm(gate, GTIN, "NAFDAC", "greenbook")
    confirm(gate, GTIN, "NAFDAC", "company_licence")
    assert reasons(gate.check(GTIN, "order")) == {("CAC", "company"): "missing"}
    confirm(gate, GTIN, "CAC", "company")
    assert gate.check(GTIN, "order").ok


def test_each_failure_reason_is_named(gate):
    medicine(gate)
    confirm(gate, GTIN, "CAC", "company")
    confirm(gate, GTIN, "NAFDAC", "company_licence")
    g = gate.record(GTIN, "NAFDAC", "greenbook", "G1", "daily_file")  # pending
    assert reasons(gate.check(GTIN, "order")) == {("NAFDAC", "greenbook"): "pending"}
    gate.set_status(g, "confirmed", "data_link")
    assert gate.check(GTIN, "order").ok
    gate.set_status(g, "suspended")
    assert reasons(gate.check(GTIN, "order")) == {("NAFDAC", "greenbook"): "suspended"}
    gate.set_status(g, "withdrawn")
    assert reasons(gate.check(GTIN, "order")) == {("NAFDAC", "greenbook"): "withdrawn"}
    gate.set_status(g, "rejected")
    assert reasons(gate.check(GTIN, "order")) == {("NAFDAC", "greenbook"): "rejected"}


def test_expiry(gate):
    medicine(gate)
    confirm(gate, GTIN, "CAC", "company")
    confirm(gate, GTIN, "NAFDAC", "company_licence")
    confirm(gate, GTIN, "NAFDAC", "greenbook", expires_on=TODAY - timedelta(days=1))
    assert reasons(gate.check(GTIN, "order")) == {("NAFDAC", "greenbook"): "expired"}
    confirm(gate, GTIN, "NAFDAC", "greenbook", expires_on=TODAY)  # valid on its last day
    assert gate.check(GTIN, "order").ok


def test_alternatives_any_one_passes(gate):
    gate.add_product(GTIN, "Water", "food_drink_water")
    confirm(gate, GTIN, "CAC", "company")
    r = gate.check(GTIN, "order")
    assert reasons(r) == {("NAFDAC", "napams or registered_product"): "missing"}
    confirm(gate, GTIN, "NAFDAC", "napams")
    assert gate.check(GTIN, "order").ok


def test_conditions_standard_and_import(gate):
    gate.add_product(GTIN, "Soap", "cosmetics_detergents")
    confirm(gate, GTIN, "CAC", "company")
    confirm(gate, GTIN, "NAFDAC", "registered_product")
    assert gate.check(GTIN, "order").ok  # no standard applies
    gate.add_product(GTIN, "Soap", "cosmetics_detergents", standard_applies=True)
    assert reasons(gate.check(GTIN, "order")) == {("SON", "mancap"): "missing"}  # local: MANCAP
    confirm(gate, GTIN, "SON", "mancap")
    assert gate.check(GTIN, "order").ok
    gate.add_product(GTIN, "Soap", "cosmetics_detergents", imported=True, standard_applies=True, importer_name="Acme Limited")
    assert reasons(gate.check(GTIN, "order")) == {("SON", "soncap_product_certificate"): "missing"}


def test_engine_oil_always_needs_son_and_nmdpra(gate):
    gate.add_product(GTIN, "Oil", "engine_oil")  # no standard flag set: SON still required
    confirm(gate, GTIN, "CAC", "company")
    confirm(gate, GTIN, "NMDPRA", "approval")
    assert reasons(gate.check(GTIN, "order")) == {("SON", "mancap"): "missing"}  # local oil: MANCAP
    confirm(gate, GTIN, "SON", "mancap")
    assert gate.check(GTIN, "order").ok
    gate.add_product(GTIN, "Oil", "engine_oil", imported=True, importer_name="Acme Limited")  # imported oil: SONCAP, no flag needed
    assert reasons(gate.check(GTIN, "order")) == {("SON", "soncap_product_certificate"): "missing"}


def test_imported_standard_goods_need_a_certificate_of_conformity_at_release(gate):
    gate.add_product(GTIN, "Oil", "engine_oil", imported=True, standard_applies=True, importer_name="Acme Limited")
    for agency, atype in (("CAC", "company"), ("NMDPRA", "approval"),
                          ("SON", "soncap_product_certificate")):
        confirm(gate, GTIN, agency, atype)
    assert gate.check(GTIN, "order", "LOT1").ok            # shipment approval is not an order check
    r = gate.check(GTIN, "release", "LOT1")
    assert reasons(r) == {("SON", "soncap_conformity"): "missing"}
    confirm(gate, GTIN, "SON", "soncap_conformity", ref="CoC-1", batch_id="LOT2")  # another shipment
    assert not gate.check(GTIN, "release", "LOT1").ok
    confirm(gate, GTIN, "SON", "soncap_conformity", ref="CoC-2", batch_id="LOT1")
    assert gate.check(GTIN, "release", "LOT1").ok
    assert not gate.check(GTIN, "release").ok               # no batch named


def test_recording_again_updates_instead_of_duplicating(gate, pg_clean):
    medicine(gate)
    a = gate.record(GTIN, "NAFDAC", "greenbook", "G1", "daily_file")
    b = gate.record(GTIN, "NAFDAC", "greenbook", "G1", "officer", status="confirmed")
    assert a == b
    with psycopg.connect(pg_clean) as c:
        assert c.execute("SELECT count(*) FROM approvals").fetchone()[0] == 1
    with pytest.raises(ValueError):
        gate.record(GTIN, "NAFDAC", "greenbook", "G1", "email")
    with pytest.raises(Exception):
        gate.set_status(9999, "confirmed")


def gated_registry(pg_clean, gate, signer, permuter, hasher):
    return PgRegistry(pg_clean, SerialIssuer(permuter, PgCounter(pg_clean)), signer, "0",
                      hasher=hasher, gate=gate)


def approve_all(gate):
    medicine(gate)
    for agency, atype in (("CAC", "company"), ("NAFDAC", "greenbook"), ("NAFDAC", "company_licence")):
        confirm(gate, GTIN, agency, atype)


def test_ordering_is_refused_without_approvals_and_names_them(pg_clean, gate, signer, permuter, hasher):
    reg = gated_registry(pg_clean, gate, signer, permuter, hasher)
    medicine(gate)
    reg.register_batch(GTIN, "LOT42")
    with pytest.raises(ApprovalFailed) as e:
        reg.issue_block(GTIN, "LOT42", 3)
    assert "NAFDAC greenbook: missing" in str(e.value)
    with psycopg.connect(pg_clean) as c:
        assert c.execute("SELECT count(*) FROM codes").fetchone()[0] == 0
        assert c.execute("SELECT count(*) FROM blocks").fetchone()[0] == 0


def test_a_suspension_after_the_order_holds_the_release(pg_clean, gate, signer, permuter, hasher):
    reg = gated_registry(pg_clean, gate, signer, permuter, hasher)
    approve_all(gate)
    reg.register_batch(GTIN, "LOT42")
    block = reg.issue_block(GTIN, "LOT42", 2)
    codes = reg.block_codes(block.block_id)
    reg.report_applied(block.block_id, codes, [])
    with psycopg.connect(pg_clean) as c:
        gid = c.execute("SELECT id FROM approvals WHERE approval_type='greenbook'").fetchone()[0]
    gate.set_status(gid, "suspended")
    with pytest.raises(ApprovalFailed):
        reg.release_batch(GTIN, "LOT42")
    with psycopg.connect(pg_clean) as c:
        assert c.execute("SELECT count(*) FROM codes WHERE state='live'").fetchone()[0] == 0
    gate.set_status(gid, "confirmed")
    reg.release_batch(GTIN, "LOT42")
    with psycopg.connect(pg_clean) as c:
        assert c.execute("SELECT count(*) FROM codes WHERE state='live'").fetchone()[0] == 2
    gate.set_status(gid, "withdrawn")
    reg.release_batch(GTIN, "LOT42")  # already released: nothing more to hold


def test_orders_stop_once_an_approval_lapses(pg_clean, gate, signer, permuter, hasher):
    reg = gated_registry(pg_clean, gate, signer, permuter, hasher)
    approve_all(gate)
    reg.register_batch(GTIN, "LOT1")
    reg.issue_block(GTIN, "LOT1", 1)
    confirm(gate, GTIN, "NAFDAC", "company_licence", expires_on=TODAY - timedelta(days=1))
    reg.register_batch(GTIN, "LOT2")
    with pytest.raises(ApprovalFailed) as e:
        reg.issue_block(GTIN, "LOT2", 1)
    assert "company_licence: expired" in str(e.value)


def test_without_a_gate_behaviour_is_unchanged(pg_clean, signer, permuter, hasher):
    reg = gated_registry(pg_clean, None, signer, permuter, hasher)
    reg.register_batch(GTIN, "LOT42")
    assert reg.issue_block(GTIN, "LOT42", 1).quantity == 1


def test_the_release_still_holds_a_batch_that_does_not_reconcile(pg_clean, gate, signer, permuter, hasher):
    reg = gated_registry(pg_clean, gate, signer, permuter, hasher)
    approve_all(gate)
    reg.register_batch(GTIN, "LOT42")
    block = reg.issue_block(GTIN, "LOT42", 3)
    codes = reg.block_codes(block.block_id)
    reg.report_applied(block.block_id, codes[:2], [])
    with pytest.raises(BatchHeld):
        reg.release_batch(GTIN, "LOT42")


def imported_oil(gate, importer="Acme Limited"):
    gate.add_product(GTIN, "Oil", "engine_oil", imported=True, importer_name=importer)
    for agency, atype in (("CAC", "company"), ("NMDPRA", "approval"), ("SON", "soncap_product_certificate")):
        confirm(gate, GTIN, agency, atype)


def test_imported_product_passes_when_approvals_are_held_by_its_importer(gate):
    imported_oil(gate)
    assert gate.check(GTIN, "order").ok


def test_importer_name_comparison_ignores_case_punctuation_and_ltd_limited(gate):
    imported_oil(gate, importer="ACME  LIMITED.")
    assert gate.check(GTIN, "order").ok
    gate.add_product(GTIN, "Oil", "engine_oil", imported=True, importer_name="Acme & Sons Ltd")
    confirm(gate, GTIN, "CAC", "company", holder="ACME AND SONS LIMITED")
    assert reasons(gate.check(GTIN, "order")).get(("CAC", "company")) is None


def test_a_different_company_name_is_a_mismatch_and_is_named(gate):
    imported_oil(gate)
    confirm(gate, GTIN, "SON", "soncap_product_certificate", ref="R2", holder="Acme Nigeria Ltd")
    gate.add_product(GTIN, "Oil", "engine_oil", imported=True, importer_name="Beta Ltd")
    r = reasons(gate.check(GTIN, "order"))
    assert r == {("CAC", "company"): "importer_mismatch", ("NMDPRA", "approval"): "importer_mismatch",
                 ("SON", "soncap_product_certificate"): "importer_mismatch"}


def test_an_approval_without_a_holder_name_does_not_pass_for_an_imported_product(gate):
    imported_oil(gate)
    confirm(gate, GTIN, "NMDPRA", "approval", holder=None)  # same record, no new name: keeps the old one
    assert gate.check(GTIN, "order").ok
    gate.add_product(GTIN, "Oil2", "engine_oil", imported=True, importer_name="Acme Limited")
    with psycopg.connect(gate._dsn) as c:
        c.execute("UPDATE approvals SET holder_name=NULL WHERE agency='CAC'")
    assert reasons(gate.check(GTIN, "order")) == {("CAC", "company"): "importer_unconfirmed"}


def test_an_imported_product_with_no_registered_importer_fails_closed(gate):
    gate.add_product(GTIN, "Oil", "engine_oil", imported=True)
    for agency, atype in (("CAC", "company"), ("NMDPRA", "approval"), ("SON", "soncap_product_certificate")):
        confirm(gate, GTIN, agency, atype)
    assert set(reasons(gate.check(GTIN, "order")).values()) == {"importer_not_registered"}


def test_a_second_matching_approval_can_satisfy_a_mismatched_one(gate):
    imported_oil(gate)
    confirm(gate, GTIN, "CAC", "company", ref="R-other", holder="Someone Else Ltd")
    assert gate.check(GTIN, "order").ok  # the first CAC record still matches


def test_the_shipment_certificate_must_name_the_importer_too(gate):
    gate.add_product(GTIN, "Oil", "engine_oil", imported=True, standard_applies=True, importer_name="Acme Limited")
    for agency, atype in (("CAC", "company"), ("NMDPRA", "approval"), ("SON", "soncap_product_certificate")):
        confirm(gate, GTIN, agency, atype)
    confirm(gate, GTIN, "SON", "soncap_conformity", ref="CoC-1", batch_id="LOT1", holder="Other Ltd")
    assert reasons(gate.check(GTIN, "release", "LOT1")) == {("SON", "soncap_conformity"): "importer_mismatch"}


def test_local_products_are_not_checked_for_an_importer(gate):
    gate.add_product(GTIN, "Soap", "cosmetics_detergents")
    confirm(gate, GTIN, "CAC", "company", holder=None)
    confirm(gate, GTIN, "NAFDAC", "registered_product", holder="Anyone")
    assert gate.check(GTIN, "order").ok
