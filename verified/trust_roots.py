"""The lists of hardware-maker roots the proof checkers trust (ticket J5, D-31).

The roots are not in the code. A folder holds the certificate files collected from the makers
(TPM makers: the bundle Microsoft publishes as TrustedTpm.cab, or the maker's own site; YubiKey:
Yubico's attestation roots). A separate approval file lists, by SHA-256 fingerprint, the ones the
auditor has reviewed and approved. Only approved certificates are loaded. A certificate in the
folder that is not on the approval list is reported, never trusted, so dropping a file into the
folder cannot widen trust.

approval file (JSON):
  {"approved": [{"sha256": "<64 hex>", "name": "...", "approved_by": "...", "date": "2026-12-07"}]}
"""

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes

SUFFIXES = {".cer", ".crt", ".der", ".pem"}


class RootsError(Exception):
    pass


@dataclass
class Found:
    path: str
    subject: str
    sha256: str
    self_signed: bool
    not_after: datetime
    cert: x509.Certificate


@dataclass
class Loaded:
    roots: List[x509.Certificate]
    not_approved: List[Found]   # in the folder but not on the approval list
    expired: List[Found]        # approved but past their end date, so left out
    missing: List[str]          # approved fingerprints with no certificate in the folder


def _load_file(path: Path) -> List[x509.Certificate]:
    raw = path.read_bytes()
    try:
        if b"-----BEGIN" in raw:
            return x509.load_pem_x509_certificates(raw)
        return [x509.load_der_x509_certificate(raw)]
    except ValueError as exc:
        raise RootsError(f"{path.name}: not a certificate") from exc


def scan(folder: str) -> List[Found]:
    """Every certificate in the folder, deduplicated by fingerprint. Does not trust any."""
    d = Path(folder)
    if not d.is_dir():
        raise RootsError("the roots folder does not exist")
    seen, out = set(), []
    for p in sorted(d.rglob("*")):
        if p.suffix.lower() not in SUFFIXES or not p.is_file():
            continue
        for c in _load_file(p):
            fp = c.fingerprint(hashes.SHA256()).hex()
            if fp in seen:
                continue
            seen.add(fp)
            out.append(Found(p.name, c.subject.rfc4514_string(), fp, c.subject == c.issuer,
                             c.not_valid_after_utc, c))
    return out


def read_approvals(path: str) -> dict:
    try:
        doc = json.loads(Path(path).read_text())
        entries = doc["approved"]
        out = {}
        for e in entries:
            fp = str(e["sha256"]).lower()
            if len(fp) != 64 or any(ch not in "0123456789abcdef" for ch in fp):
                raise ValueError("bad fingerprint")
            if not e.get("approved_by") or not e.get("date"):
                raise ValueError("approval needs approved_by and date")
            out[fp] = e
        return out
    except RootsError:
        raise
    except Exception as exc:
        raise RootsError("the approval file is missing or damaged") from exc


def load_approved(folder: str, approval_file: str, now: Optional[datetime] = None) -> Loaded:
    approvals = read_approvals(approval_file)
    t = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    found = scan(folder)
    by_fp = {f.sha256: f for f in found}
    roots, expired = [], []
    for f in found:
        if f.sha256 not in approvals:
            continue
        if f.not_after < t:
            expired.append(f)
        else:
            roots.append(f.cert)
    return Loaded(
        roots=roots,
        not_approved=[f for f in found if f.sha256 not in approvals],
        expired=expired,
        missing=sorted(fp for fp in approvals if fp not in by_fp),
    )


def review_table(folder: str) -> str:
    """What the auditor reads: one line per certificate, to copy fingerprints into the approval file."""
    lines = ["sha256\tself-signed\tnot after\tsubject\tfile"]
    for f in scan(folder):
        lines.append(f"{f.sha256}\t{'yes' if f.self_signed else 'no'}\t{f.not_after:%Y-%m-%d}\t{f.subject}\t{f.path}")
    return "\n".join(lines)


if __name__ == "__main__":  # python -m verified.trust_roots <folder> [approval.json]
    import sys
    if len(sys.argv) == 2:
        print(review_table(sys.argv[1]))
    elif len(sys.argv) == 3:
        r = load_approved(sys.argv[1], sys.argv[2])
        print(f"trusted {len(r.roots)}; not approved {len(r.not_approved)}; expired {len(r.expired)}; "
              f"approved but missing {len(r.missing)}")
    else:
        sys.exit("usage: python -m verified.trust_roots <folder> [approval.json]")
