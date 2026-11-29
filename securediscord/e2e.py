"""Client-side crypto in Python. Mirrors static/js/e2e.js so bots and tests can talk to browsers.

Sealing a message:
  1. fresh AES-256-GCM key + 12 byte IV, encrypt {"text": ...}
  2. wrap the AES key with RSA-OAEP(SHA-256) for every recipient (and the sender)
  3. sign the canonical envelope with the sender's ECDSA P-256 key
"""

from __future__ import annotations

import datetime as dt
import json
import os
import uuid
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import pki, protocol
from .common import b64d, b64e

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def _spki(key) -> bytes:
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def now_ts() -> str:
    now = dt.datetime.now(dt.UTC)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


@dataclass
class Identity:
    username: str
    sign_key: ec.EllipticCurvePrivateKey = field(default_factory=lambda: ec.generate_private_key(ec.SECP256R1()))
    enc_key: rsa.RSAPrivateKey = field(
        default_factory=lambda: rsa.generate_private_key(public_exponent=65537, key_size=3072)
    )
    cert: x509.Certificate | None = None

    @property
    def sign_spki(self) -> bytes:
        return _spki(self.sign_key.public_key())

    @property
    def enc_spki(self) -> bytes:
        return _spki(self.enc_key.public_key())

    def proof_of_possession(self, nonce: str) -> bytes:
        msg = pki.pop_message(self.username, nonce, self.sign_spki, self.enc_spki)
        return pki.der_to_raw_signature(self.sign_key.sign(msg, ec.ECDSA(hashes.SHA256())))


def recipient_key(cert: x509.Certificate) -> rsa.RSAPublicKey:
    return pki.load_encryption_key(pki.encryption_spki_of(cert))


def seal(me: Identity, to_type: str, to_name: str, text: str, recipients: dict[str, x509.Certificate]) -> dict:
    if me.cert is None:
        raise RuntimeError("enroll before sending")
    aes_key = AESGCM.generate_key(bit_length=256)
    iv = os.urandom(12)
    ct = AESGCM(aes_key).encrypt(iv, json.dumps({"text": text}).encode(), None)

    everyone = dict(recipients)
    everyone[me.username] = me.cert
    env = {
        "v": protocol.VERSION,
        "id": str(uuid.uuid4()),
        "from": me.username,
        "to": {"type": to_type, "name": to_name},
        "ts": now_ts(),
        "cert_serial": pki.serial_hex(me.cert),
        "iv": b64e(iv),
        "ct": b64e(ct),
        "keys": {user: b64e(recipient_key(cert).encrypt(aes_key, OAEP)) for user, cert in everyone.items()},
        "sig": "",
    }
    der = me.sign_key.sign(protocol.signing_input(env), ec.ECDSA(hashes.SHA256()))
    env["sig"] = b64e(pki.der_to_raw_signature(der))
    return env


def verify_signature(env: dict, sender_cert: x509.Certificate) -> bool:
    if pki.username_of(sender_cert) != env["from"] or pki.serial_hex(sender_cert) != env["cert_serial"]:
        return False
    key = sender_cert.public_key()
    try:
        key.verify(
            pki.raw_to_der_signature(b64d(env["sig"], expected_len=64)),
            protocol.signing_input(env),
            ec.ECDSA(hashes.SHA256()),
        )
    except (InvalidSignature, ValueError):
        return False
    return True


def open_envelope(me: Identity, env: dict) -> str:
    wrapped = env["keys"].get(me.username)
    if wrapped is None:
        raise LookupError("message was not encrypted for this identity")
    try:
        aes_key = me.enc_key.decrypt(b64d(wrapped), OAEP)
        plain = AESGCM(aes_key).decrypt(b64d(env["iv"]), b64d(env["ct"]), None)
    except (ValueError, InvalidTag) as exc:
        raise LookupError("could not decrypt (different key?)") from exc
    return json.loads(plain)["text"]
