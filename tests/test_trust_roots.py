"""J5: the approved list of maker roots."""
import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from verified.trust_roots import RootsError, load_approved, review_table, scan


def make(cn, days=3650):
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(timezone.utc)
    return (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=2))
            .not_valid_after(now + timedelta(days=days)).sign(k, hashes.SHA256()))


def fp(c):
    return c.fingerprint(hashes.SHA256()).hex()


def approval(tmp_path, certs, **extra):
    p = tmp_path / "approved.json"
    p.write_text(json.dumps({"approved": [dict({"sha256": fp(c), "name": "x", "approved_by": "Auditor", "date": "2026-12-07"}, **extra) for c in certs]}))
    return str(p)


@pytest.fixture
def folder(tmp_path):
    d = tmp_path / "roots"
    d.mkdir()
    return d


def test_only_approved_certificates_are_trusted(tmp_path, folder):
    a, b = make("Maker A Root"), make("Maker B Root")
    (folder / "a.cer").write_bytes(a.public_bytes(serialization.Encoding.DER))
    (folder / "b.pem").write_bytes(b.public_bytes(serialization.Encoding.PEM))
    r = load_approved(str(folder), approval(tmp_path, [a]))
    assert [fp(c) for c in r.roots] == [fp(a)]
    assert [f.sha256 for f in r.not_approved] == [fp(b)]


def test_dropping_a_file_in_the_folder_does_not_widen_trust(tmp_path, folder):
    a = make("Maker A Root")
    (folder / "a.cer").write_bytes(a.public_bytes(serialization.Encoding.DER))
    ap = approval(tmp_path, [a])
    (folder / "evil.cer").write_bytes(make("Evil Root").public_bytes(serialization.Encoding.DER))
    assert len(load_approved(str(folder), ap).roots) == 1


def test_expired_approved_root_is_left_out(tmp_path, folder):
    a = make("Old Root", days=1)
    (folder / "a.cer").write_bytes(a.public_bytes(serialization.Encoding.DER))
    r = load_approved(str(folder), approval(tmp_path, [a]), now=datetime.now(timezone.utc) + timedelta(days=5))
    assert r.roots == [] and len(r.expired) == 1


def test_approved_but_missing_is_reported(tmp_path, folder):
    a = make("Gone Root")
    r = load_approved(str(folder), approval(tmp_path, [a]))
    assert r.roots == [] and r.missing == [fp(a)]


def test_bundle_pem_with_several_certificates_and_duplicates(tmp_path, folder):
    a, b = make("A"), make("B")
    pem = b"".join(c.public_bytes(serialization.Encoding.PEM) for c in (a, b, a))
    (folder / "bundle.pem").write_bytes(pem)
    assert len(scan(str(folder))) == 2


def test_damaged_files_and_approvals_refused(tmp_path, folder):
    (folder / "x.cer").write_bytes(b"junk")
    with pytest.raises(RootsError, match="not a certificate"):
        scan(str(folder))
    for body in ("not json", "{}", json.dumps({"approved": [{"sha256": "zz", "approved_by": "a", "date": "d"}]}),
                 json.dumps({"approved": [{"sha256": "a" * 64}]})):
        p = tmp_path / "bad.json"
        p.write_text(body)
        with pytest.raises(RootsError, match="approval file"):
            load_approved(str(tmp_path / "roots"), str(p))
    with pytest.raises(RootsError, match="does not exist"):
        scan(str(tmp_path / "nope"))


def test_review_table_lists_fingerprints(tmp_path, folder):
    a = make("Maker A Root")
    (folder / "a.cer").write_bytes(a.public_bytes(serialization.Encoding.DER))
    t = review_table(str(folder))
    assert fp(a) in t and "Maker A Root" in t and "yes" in t
