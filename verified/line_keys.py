"""Line keys, certification and the line certificate (ticket J5, D-31).

A production line holds one P-256 key made inside a TPM or a USB security key,
so the private half never leaves it. The steps:

1. The registry makes a challenge for the line (`challenge_for`).
2. The line sends its public key with proof of where the key lives
   (`register_key`). A verifier for that kind of hardware checks the proof,
   which must cover this key and this challenge. Until a hardware verifier
   exists for a kind, that kind is refused.
3. An auditor visits, then `certify` issues a 12-month certificate, signed by
   the Verified line CA, naming the line, the key and the products it may code.
4. Blocks go to the line only through `seal_block`, which checks the
   certificate again and encrypts the block to the line's key (J6). A block
   belongs to the first line it is sealed to.
5. `revoke` stops a key for good.

The CA key here is a software key. The real one belongs in an HSM (open).
"""

import base64
import hashlib
import hmac
import json
import re
import struct
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

import psycopg
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .block_wrap import WrapError, key_fingerprint, load_public_point
from .registry import RegistryError

CHALLENGE_LIFE = timedelta(minutes=15)
CERT_DAYS = 365
_GTIN = re.compile(r"^\d{14}$")
_TIME = "%Y-%m-%dT%H:%M:%SZ"


class LineError(RegistryError):
    pass


class AttestationError(LineError):
    """The proof of where a key lives is missing, wrong, stale or for another key."""


class LineNotCertified(LineError):
    """A line cannot be sent codes. `reason` says why."""

    def __init__(self, reason: str):
        super().__init__(f"line not certified: {reason}")
        self.reason = reason


def _now(now: Optional[datetime]) -> datetime:
    return (now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)


def _stamp(t: datetime) -> str:
    return t.strftime(_TIME)


def _unstamp(s: str) -> datetime:
    return datetime.strptime(s, _TIME).replace(tzinfo=timezone.utc)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


# --- proof of where a key lives ---------------------------------------------


@dataclass(frozen=True)
class Attestation:
    kind: str       # tpm, piv or test
    device_id: str  # the TPM endorsement key's hash, or the YubiKey's serial number
    facts: dict     # what the proof showed: firmware, PIN policy, FIPS and so on


class UnprovenAttestor:
    """Proves nothing. Evidence is JSON naming the key and the challenge. For tests and
    for staging before real hardware exists; production must not register it."""

    kind = "test"

    def verify(self, evidence: bytes, point: bytes, challenge: bytes) -> Attestation:
        try:
            doc = json.loads(evidence)
            same_key = base64.b64decode(doc["point"]) == point
            same_challenge = base64.b64decode(doc["challenge"]) == challenge
            device = str(doc["device_id"])
        except Exception as exc:
            raise AttestationError("evidence is damaged") from exc
        if not same_key:
            raise AttestationError("the proof is for a different key")
        if not same_challenge:
            raise AttestationError("the proof does not answer this challenge")
        return Attestation("test", device, {"proven": False})


def unproven_evidence(point: bytes, challenge: bytes, device_id: str = "test-device") -> bytes:
    return json.dumps({"point": _b64(point), "challenge": _b64(challenge), "device_id": device_id}).encode()


def make_challenge(secret: bytes, line_id: str, now: Optional[datetime] = None) -> bytes:
    """8 bytes of time then a keyed MAC over the line and the time. Nothing is stored."""
    head = struct.pack(">Q", int(_now(now).timestamp()))
    return head + hmac.new(secret, b"line-challenge|" + str(line_id).encode() + b"|" + head, hashlib.sha256).digest()


def check_challenge(secret: bytes, line_id: str, challenge: bytes, now: Optional[datetime] = None) -> None:
    if len(challenge) != 40:
        raise AttestationError("bad challenge")
    head = challenge[:8]
    good = hmac.new(secret, b"line-challenge|" + str(line_id).encode() + b"|" + head, hashlib.sha256).digest()
    if not hmac.compare_digest(good, challenge[8:]):
        raise AttestationError("challenge is not for this line")
    issued = datetime.fromtimestamp(struct.unpack(">Q", head)[0], tz=timezone.utc)
    age = _now(now) - issued
    if age < timedelta(seconds=-5) or age > CHALLENGE_LIFE:
        raise AttestationError("challenge has expired; ask for a new one")


# --- the certificate ----------------------------------------------------------


def _canonical(body: dict) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


class LineCA:
    """Signs line certificates with a P-256 key. A software key for now."""

    def __init__(self, private_key: ec.EllipticCurvePrivateKey, issuer: str = "verified-line-ca-1"):
        if not isinstance(private_key.curve, ec.SECP256R1):
            raise ValueError("the CA key must be P-256")
        self._key = private_key
        self.issuer = issuer

    @classmethod
    def generate(cls, issuer: str = "verified-line-ca-1") -> "LineCA":
        return cls(ec.generate_private_key(ec.SECP256R1()), issuer)

    @property
    def public_key(self) -> ec.EllipticCurvePublicKey:
        return self._key.public_key()

    def sign(self, body: dict) -> bytes:
        sig = self._key.sign(_canonical(body), ec.ECDSA(hashes.SHA256()))
        return json.dumps({"body": body, "sig": _b64(sig)}, separators=(",", ":")).encode()


def verify_certificate(cert: bytes, ca_public: ec.EllipticCurvePublicKey,
                       now: Optional[datetime] = None) -> dict:
    """The certificate's body if its signature is the CA's and it is in date. Else LineError."""
    try:
        doc = json.loads(cert)
        body, sig = doc["body"], base64.b64decode(doc["sig"])
    except Exception as exc:
        raise LineError("certificate is damaged") from exc
    try:
        ca_public.verify(sig, _canonical(body), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise LineError("certificate signature is not the CA's") from exc
    if now is not None:
        t = _now(now)
        if t < _unstamp(body["not_before"]):
            raise LineError("certificate is not yet valid")
        if t > _unstamp(body["not_after"]):
            raise LineError("certificate has expired")
    return body


# --- the registry of lines ----------------------------------------------------


class LineKeys:
    def __init__(self, dsn: str, ca: LineCA, audit, attestors: Dict[str, object], challenge_secret: bytes):
        if len(challenge_secret) < 16:
            raise ValueError("challenge secret is too short")
        self._dsn = dsn
        self._ca = ca
        self._audit = audit
        self._attestors = dict(attestors)
        self._secret = challenge_secret

    def _log(self, actor: str, action: str, obj: str) -> None:
        if self._audit is not None:
            self._audit.append(actor, action, obj)

    def add_line(self, party_id: str, name: str, actor: str) -> str:
        with psycopg.connect(self._dsn) as conn:
            line_id = conn.execute(
                "INSERT INTO lines (party_id, name) VALUES (%s,%s) RETURNING line_id", (party_id, name)
            ).fetchone()[0]
        self._log(actor, "line.added", f"{line_id} {name} party {party_id}")
        return str(line_id)

    def challenge_for(self, line_id: str, now: Optional[datetime] = None) -> bytes:
        return make_challenge(self._secret, line_id, now)

    def register_key(self, line_id: str, kind: str, point: bytes, evidence: bytes, challenge: bytes,
                     actor: str, now: Optional[datetime] = None) -> str:
        """Register a line's public key with proof of where it lives. Returns the key ID.
        Registering the same key again for the same line returns the same ID."""
        attestor = self._attestors.get(kind)
        if attestor is None:
            raise AttestationError(f"no verifier for {kind!r} hardware")
        try:
            load_public_point(point)
        except WrapError as exc:
            raise LineError(str(exc)) from exc
        check_challenge(self._secret, line_id, challenge, now)
        att = attestor.verify(evidence, point, challenge)
        key_id = key_fingerprint(point)
        with psycopg.connect(self._dsn) as conn:
            if conn.execute("SELECT 1 FROM lines WHERE line_id=%s", (line_id,)).fetchone() is None:
                raise LineError("unknown line")
            row = conn.execute("SELECT line_id FROM line_keys WHERE key_id=%s", (key_id,)).fetchone()
            if row is not None:
                if str(row[0]) != str(line_id):
                    raise LineError("this key is already registered to another line")
                return key_id
            conn.execute(
                "INSERT INTO line_keys (key_id, line_id, public_point, hardware, device_id, facts)"
                " VALUES (%s,%s,%s,%s,%s,%s)",
                (key_id, line_id, point, att.kind, att.device_id, json.dumps(att.facts)),
            )
        self._log(actor, "line_key.registered", f"{key_id} line {line_id} {att.kind} {att.device_id}")
        return key_id

    def certify(self, key_id: str, auditor: str, products: List[str], days: int = CERT_DAYS,
                now: Optional[datetime] = None) -> bytes:
        """Issue a certificate for a registered key after the auditor's visit.
        Calling it again renews. A revoked key is refused for ever."""
        products = sorted(set(products))
        if not products or not all(_GTIN.match(p) for p in products):
            raise LineError("name at least one product, each a 14-digit GTIN")
        issued = _now(now)
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute(
                "SELECT k.status, k.public_point, k.hardware, k.device_id, k.line_id, l.party_id"
                " FROM line_keys k JOIN lines l ON l.line_id=k.line_id WHERE k.key_id=%s FOR UPDATE OF k",
                (key_id,),
            ).fetchone()
            if row is None:
                raise LineError("unknown key")
            status, point, hardware, device_id, line_id, party_id = row
            if status == "revoked":
                raise LineError("a revoked key cannot be certified")
            cert_id = conn.execute(
                "SELECT nextval(pg_get_serial_sequence('line_certificates','cert_id'))"
            ).fetchone()[0]
            body = {
                "v": 1, "cert_id": cert_id, "issuer": self._ca.issuer, "line_id": str(line_id),
                "maker": str(party_id), "key_id": key_id, "point": _b64(bytes(point)),
                "hardware": hardware, "device_id": device_id, "products": products, "auditor": auditor,
                "not_before": _stamp(issued), "not_after": _stamp(issued + timedelta(days=days)),
            }
            cert = self._ca.sign(body)
            conn.execute(
                "INSERT INTO line_certificates (cert_id, key_id, issued_at, not_before, not_after, products,"
                " auditor, certificate) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                (cert_id, key_id, issued, issued, issued + timedelta(days=days), products, auditor, cert),
            )
            conn.execute("UPDATE line_keys SET status='certified' WHERE key_id=%s", (key_id,))
        self._log(auditor, "line_key.certified", f"{key_id} cert {cert_id} until {body['not_after']} products {len(products)}")
        return cert

    def revoke(self, key_id: str, actor: str, reason: str, compromised_at: Optional[datetime] = None,
               now: Optional[datetime] = None) -> None:
        """Stop a key now. `compromised_at` is when it may first have been exposed, so reports
        made between then and now can be reviewed."""
        when = _now(now)
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute("SELECT status FROM line_keys WHERE key_id=%s FOR UPDATE", (key_id,)).fetchone()
            if row is None:
                raise LineError("unknown key")
            if row[0] == "revoked":
                return
            conn.execute(
                "UPDATE line_keys SET status='revoked', revoked_at=%s, revoke_reason=%s, compromised_at=%s"
                " WHERE key_id=%s",
                (when, reason, compromised_at, key_id),
            )
        self._log(actor, "line_key.revoked", f"{key_id}: {reason}")

    def check_line(self, key_id: str, gtin: str, now: Optional[datetime] = None) -> dict:
        """The certificate's body if this key may be sent codes for this product now.
        Otherwise LineNotCertified with a reason. The signature is checked every time."""
        t = _now(now)
        with psycopg.connect(self._dsn) as conn:
            key = conn.execute("SELECT status FROM line_keys WHERE key_id=%s", (key_id,)).fetchone()
            if key is None:
                raise LineNotCertified("unknown_key")
            if key[0] == "revoked":
                raise LineNotCertified("revoked")
            cert = conn.execute(
                "SELECT certificate FROM line_certificates WHERE key_id=%s ORDER BY cert_id DESC LIMIT 1",
                (key_id,),
            ).fetchone()
        if cert is None:
            raise LineNotCertified("not_certified")
        try:
            body = verify_certificate(bytes(cert[0]), self._ca.public_key)
        except LineError:
            raise LineNotCertified("certificate_invalid") from None
        if body["key_id"] != key_id:
            raise LineNotCertified("certificate_invalid")
        if t < _unstamp(body["not_before"]):
            raise LineNotCertified("not_yet_valid")
        if t > _unstamp(body["not_after"]):
            raise LineNotCertified("expired")
        if gtin not in body["products"]:
            raise LineNotCertified("product_not_covered")
        return body

    def seal_block(self, registry, block_id: str, key_id: str, now: Optional[datetime] = None) -> bytes:
        """The only way a block goes to a line: checks the line's certificate for the block's
        product, encrypts the block to the line's key, and records the line as its holder. A block
        belongs to one line; sending it to another is refused."""
        with psycopg.connect(self._dsn) as conn:
            blk = conn.execute("SELECT gtin, holder_id FROM blocks WHERE block_id=%s", (block_id,)).fetchone()
        if blk is None:
            raise RegistryError("unknown block")
        body = self.check_line(key_id, blk[0], now)
        line_id = body["line_id"]
        if blk[1] is not None and str(blk[1]) != line_id:
            raise LineError("this block already belongs to another line")
        envelope = registry.sealed_block(block_id, base64.b64decode(body["point"]))
        with psycopg.connect(self._dsn) as conn:
            claimed = conn.execute(
                "UPDATE blocks SET holder_id=%s WHERE block_id=%s AND (holder_id IS NULL OR holder_id=%s)"
                " RETURNING 1",
                (line_id, block_id, line_id),
            ).fetchone()
        if claimed is None:
            raise LineError("this block already belongs to another line")
        self._log(f"line:{line_id}", "block.sealed", f"{block_id} to key {key_id}")
        return envelope
