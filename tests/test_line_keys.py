"""J5: line keys, certification, revocation and sealing only to certified lines."""
from datetime import datetime, timedelta, timezone

import psycopg
import pytest

from tests.conftest import GTIN, OTHER_GTIN
from verified.audit import AuditLog
from verified.block_wrap import generate_line_key, open_block, public_point, key_fingerprint
from verified.line_keys import (
    AttestationError, LineCA, LineError, LineKeys, LineNotCertified, UnprovenAttestor,
    make_challenge, unproven_evidence, verify_certificate,
)
from verified.pg_registry import PgRegistry
from verified.registry import SerialIssuer
from verified.db import PgCounter

T0 = datetime(2026, 12, 6, 9, 0, tzinfo=timezone.utc)


@pytest.fixture
def audit(pg_clean):
    return AuditLog(pg_clean, b"a" * 32)


@pytest.fixture
def ca():
    return LineCA.generate()


@pytest.fixture
def lk(pg_clean, ca, audit):
    return LineKeys(pg_clean, ca, audit, {"test": UnprovenAttestor()}, b"s" * 32)


@pytest.fixture
def maker(pg_clean):
    with psycopg.connect(pg_clean) as c:
        return str(c.execute("INSERT INTO parties (name, roles) VALUES ('Maker','{maker}') RETURNING id").fetchone()[0])


def register(lk, maker, now=T0, key=None):
    key = key or generate_line_key()
    point = public_point(key)
    line = lk.add_line(maker, "Line 1", "officer1")
    ch = lk.challenge_for(line, now)
    kid = lk.register_key(line, "test", point, unproven_evidence(point, ch), ch, "officer1", now)
    return key, point, line, kid


def test_register_certify_and_check(lk, maker):
    _, point, line, kid = register(lk, maker)
    assert kid == key_fingerprint(point)
    with pytest.raises(LineNotCertified) as e:
        lk.check_line(kid, GTIN, T0)
    assert e.value.reason == "not_certified"
    cert = lk.certify(kid, "auditor1", [GTIN], now=T0)
    body = lk.check_line(kid, GTIN, T0 + timedelta(days=1))
    assert body["line_id"] == line and body["maker"] == maker and body["products"] == [GTIN]
    assert verify_certificate(cert, lk._ca.public_key, T0 + timedelta(days=1))["key_id"] == kid


def test_certificate_runs_twelve_months_then_expires(lk, maker):
    _, _, _, kid = register(lk, maker)
    lk.certify(kid, "auditor1", [GTIN], now=T0)
    lk.check_line(kid, GTIN, T0 + timedelta(days=364))
    with pytest.raises(LineNotCertified) as e:
        lk.check_line(kid, GTIN, T0 + timedelta(days=366))
    assert e.value.reason == "expired"
    lk.certify(kid, "auditor1", [GTIN], now=T0 + timedelta(days=360))  # renewal
    lk.check_line(kid, GTIN, T0 + timedelta(days=500))


def test_product_scope(lk, maker):
    _, _, _, kid = register(lk, maker)
    lk.certify(kid, "auditor1", [GTIN], now=T0)
    with pytest.raises(LineNotCertified) as e:
        lk.check_line(kid, OTHER_GTIN, T0)
    assert e.value.reason == "product_not_covered"
    for bad in ([], ["123"], ["x" * 14]):
        with pytest.raises(LineError):
            lk.certify(kid, "auditor1", bad, now=T0)


def test_revoked_key_is_refused_for_ever(lk, maker, pg_clean):
    _, _, _, kid = register(lk, maker)
    lk.certify(kid, "auditor1", [GTIN], now=T0)
    lk.revoke(kid, "officer2", "line stolen", compromised_at=T0 - timedelta(days=2), now=T0 + timedelta(days=3))
    with pytest.raises(LineNotCertified) as e:
        lk.check_line(kid, GTIN, T0 + timedelta(days=4))
    assert e.value.reason == "revoked"
    with pytest.raises(LineError):
        lk.certify(kid, "auditor1", [GTIN], now=T0 + timedelta(days=5))
    with psycopg.connect(pg_clean) as c:
        row = c.execute("SELECT status, compromised_at, revoke_reason FROM line_keys WHERE key_id=%s", (kid,)).fetchone()
    assert row[0] == "revoked" and row[1] == T0 - timedelta(days=2) and row[2] == "line stolen"


def test_a_forged_or_swapped_certificate_is_refused(lk, maker, pg_clean):
    _, _, _, kid = register(lk, maker)
    lk.certify(kid, "auditor1", [GTIN], now=T0)
    with psycopg.connect(pg_clean) as c:  # someone widens the product list in the database
        cert = bytes(c.execute("SELECT certificate FROM line_certificates").fetchone()[0])
        forged = cert.replace(GTIN.encode(), OTHER_GTIN.encode())
        c.execute("UPDATE line_certificates SET certificate=%s", (forged,))
    with pytest.raises(LineNotCertified) as e:
        lk.check_line(kid, OTHER_GTIN, T0)
    assert e.value.reason == "certificate_invalid"
    other_ca = LineCA.generate()
    with pytest.raises(LineError):
        verify_certificate(cert, other_ca.public_key)


def test_proof_must_match_key_and_challenge(lk, maker):
    key = generate_line_key()
    point = public_point(key)
    line = lk.add_line(maker, "L", "o")
    ch = lk.challenge_for(line, T0)
    other = public_point(generate_line_key())
    with pytest.raises(AttestationError):
        lk.register_key(line, "test", point, unproven_evidence(other, ch), ch, "o", T0)
    with pytest.raises(AttestationError):
        lk.register_key(line, "test", point, unproven_evidence(point, b"x" * 40), ch, "o", T0)
    with pytest.raises(AttestationError):
        lk.register_key(line, "tpm", point, b"{}", ch, "o", T0)  # no verifier for that hardware
    with pytest.raises(AttestationError):
        lk.register_key(line, "test", point, b"junk", ch, "o", T0)


def test_challenge_is_for_one_line_and_expires(lk, maker):
    key = generate_line_key()
    point = public_point(key)
    line = lk.add_line(maker, "L", "o")
    line2 = lk.add_line(maker, "L2", "o")
    ch2 = lk.challenge_for(line2, T0)
    with pytest.raises(AttestationError):
        lk.register_key(line, "test", point, unproven_evidence(point, ch2), ch2, "o", T0)
    ch = lk.challenge_for(line, T0)
    with pytest.raises(AttestationError):
        lk.register_key(line, "test", point, unproven_evidence(point, ch), ch, "o", T0 + timedelta(minutes=16))
    bad = ch[:-1] + bytes([ch[-1] ^ 1])
    with pytest.raises(AttestationError):
        lk.register_key(line, "test", point, unproven_evidence(point, bad), bad, "o", T0)


def test_key_belongs_to_one_line_and_bad_points_are_refused(lk, maker):
    key, point, line, kid = register(lk, maker)
    line2 = lk.add_line(maker, "Line 2", "o")
    ch = lk.challenge_for(line2, T0)
    with pytest.raises(LineError):
        lk.register_key(line2, "test", point, unproven_evidence(point, ch), ch, "o", T0)
    ch = lk.challenge_for(line, T0)
    assert lk.register_key(line, "test", point, unproven_evidence(point, ch), ch, "o", T0) == kid  # same line: same id
    junk = b"\x04" + b"\x01" * 64
    ch = lk.challenge_for(line, T0)
    with pytest.raises(LineError):
        lk.register_key(line, "test", junk, unproven_evidence(junk, ch), ch, "o", T0)


@pytest.fixture
def reg(pg_clean, signer, permuter, hasher):
    return PgRegistry(pg_clean, SerialIssuer(permuter, PgCounter(pg_clean)), signer, key_id="0", hasher=hasher)


def test_sealing_needs_a_certificate_and_binds_the_block_to_the_line(lk, maker, reg):
    key, _, _, kid = register(lk, maker)
    reg.register_batch(GTIN, "LOT7")
    block_id = reg.issue_block(GTIN, "LOT7", 3).block_id
    with pytest.raises(LineNotCertified):
        lk.seal_block(reg, block_id, kid, T0)
    lk.certify(kid, "auditor1", [GTIN], now=T0)
    env = lk.seal_block(reg, block_id, kid, T0 + timedelta(days=1))
    assert len(open_block(env, key, expect_block_id=block_id)) > 0
    key2, _, _, kid2 = register(lk, maker, key=generate_line_key())
    lk.certify(kid2, "auditor1", [GTIN], now=T0)
    with pytest.raises(LineError):
        lk.seal_block(reg, block_id, kid2, T0)  # already belongs to the first line
    lk.revoke(kid, "officer", "lost", now=T0 + timedelta(days=2))
    with pytest.raises(LineNotCertified):
        lk.seal_block(reg, block_id, kid, T0 + timedelta(days=3))


def test_every_step_is_in_the_audit_log(lk, maker, audit):
    _, _, _, kid = register(lk, maker)
    lk.certify(kid, "auditor1", [GTIN], now=T0)
    lk.revoke(kid, "officer2", "lost", now=T0)
    with psycopg.connect(lk._dsn) as c:
        acts = [r[0] for r in c.execute("SELECT action FROM audit_log ORDER BY id")][-4:]  # the log is never cleared between tests
    assert acts == ["line.added", "line_key.registered", "line_key.certified", "line_key.revoked"]
    assert audit.verify()
