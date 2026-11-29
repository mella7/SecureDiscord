"""The internal certificate authority.

Every user owns two key pairs, both generated in their browser:

* an ECDSA P-256 *signing* key - the certificate's subject key, used to sign messages
* an RSA-OAEP 3072 *encryption* key - used by others to wrap message keys for them

The CA binds both keys to an LDAP username in one short-lived X.509 certificate.
The encryption key travels inside a private, non-critical extension so a single
signature from the CA covers the whole identity. Before issuing, the CA checks a
proof-of-possession signature made with the signing key over a server nonce, so
nobody can get a certificate for a key they don't hold.
"""

from __future__ import annotations

import datetime as dt
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.x509.oid import NameOID

from .common import b64e, is_username

# 2.25.<uuid> is the standard way to mint an OID without registering an arc (ITU-T X.667).
ENCRYPTION_KEY_OID = x509.ObjectIdentifier("2.25.147609745125000604768546114434425051921")

ORG_NAME = "SecureDiscord"
CA_COMMON_NAME = "SecureDiscord Root CA"
POP_CONTEXT = "securediscord/enroll/v1"
MIN_RSA_BITS = 3072


class EnrollmentError(ValueError):
    """The enrollment request was rejected. The message is safe to show to the user."""


# --------------------------------------------------------------------------- signatures


def raw_to_der_signature(raw: bytes) -> bytes:
    """WebCrypto produces ECDSA signatures as r||s, cryptography wants DER."""
    if len(raw) != 64:
        raise ValueError("P-256 signatures are 64 bytes")
    return encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))


def der_to_raw_signature(der: bytes) -> bytes:
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def pop_message(username: str, nonce: str, sign_spki: bytes, enc_spki: bytes) -> bytes:
    """What the client signs to prove it holds the signing key. Must match e2e.js."""
    return "\n".join([POP_CONTEXT, username, nonce, b64e(sign_spki), b64e(enc_spki)]).encode()


# --------------------------------------------------------------------------- key checks


def load_signing_key(spki_der: bytes) -> ec.EllipticCurvePublicKey:
    try:
        key = serialization.load_der_public_key(spki_der)
    except ValueError as exc:
        raise EnrollmentError("signing key is not a valid SubjectPublicKeyInfo") from exc
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise EnrollmentError("signing key must be ECDSA P-256")
    return key


def load_encryption_key(spki_der: bytes) -> rsa.RSAPublicKey:
    try:
        key = serialization.load_der_public_key(spki_der)
    except ValueError as exc:
        raise EnrollmentError("encryption key is not a valid SubjectPublicKeyInfo") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise EnrollmentError("encryption key must be RSA")
    if key.key_size < MIN_RSA_BITS:
        raise EnrollmentError(f"encryption key must be at least {MIN_RSA_BITS} bits")
    if key.public_numbers().e != 65537:
        raise EnrollmentError("encryption key must use e=65537")
    return key


# --------------------------------------------------------------------------- certificate helpers


def username_of(cert: x509.Certificate) -> str | None:
    names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(names[0].value) if names else None


def encryption_spki_of(cert: x509.Certificate) -> bytes:
    ext = cert.extensions.get_extension_for_oid(ENCRYPTION_KEY_OID)
    return ext.value.value  # UnrecognizedExtension -> raw extnValue bytes


def fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex(":").upper()


def serial_hex(cert: x509.Certificate) -> str:
    return format(cert.serial_number, "x")


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


@dataclass
class VerifyResult:
    valid: bool
    reason: str = "ok"


# --------------------------------------------------------------------------- the CA


class CertificateAuthority:
    def __init__(self, key: ec.EllipticCurvePrivateKey, cert: x509.Certificate):
        self.key = key
        self.cert = cert

    # -- persistence ---------------------------------------------------------

    @classmethod
    def load_or_create(cls, directory: Path | str, passphrase: bytes | None = None) -> CertificateAuthority:
        directory = Path(directory)
        key_path, cert_path = directory / "ca.key", directory / "ca.crt"
        if key_path.exists() and cert_path.exists():
            key = serialization.load_pem_private_key(key_path.read_bytes(), password=passphrase)
            cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
            if not isinstance(key, ec.EllipticCurvePrivateKey):
                raise RuntimeError("CA key must be an EC key")
            return cls(key, cert)

        directory.mkdir(parents=True, exist_ok=True)
        ca = cls.create()
        encryption = serialization.BestAvailableEncryption(passphrase) if passphrase else serialization.NoEncryption()
        key_pem = ca.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption)
        # Create the key file with 0600 from the start instead of chmod-ing afterwards.
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(key_pem)
        cert_path.write_bytes(ca.cert_pem.encode())
        return ca

    @classmethod
    def create(cls, *, years: int = 10) -> CertificateAuthority:
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG_NAME),
                x509.NameAttribute(NameOID.COMMON_NAME, CA_COMMON_NAME),
            ]
        )
        now = _now()
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=365 * years))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256())
        )
        return cls(key, cert)

    @property
    def cert_pem(self) -> str:
        return self.cert.public_bytes(serialization.Encoding.PEM).decode()

    # -- issuing -------------------------------------------------------------

    def issue(
        self,
        *,
        username: str,
        sign_spki: bytes,
        enc_spki: bytes,
        nonce: str,
        pop_signature: bytes,
        days: int = 7,
    ) -> x509.Certificate:
        if not is_username(username):
            raise EnrollmentError("invalid username")
        if not isinstance(nonce, str) or not 16 <= len(nonce) <= 128:
            raise EnrollmentError("invalid nonce")

        sign_key = load_signing_key(sign_spki)
        load_encryption_key(enc_spki)

        try:
            sign_key.verify(
                raw_to_der_signature(pop_signature),
                pop_message(username, nonce, sign_spki, enc_spki),
                ec.ECDSA(hashes.SHA256()),
            )
        except (InvalidSignature, ValueError) as exc:
            raise EnrollmentError("proof of possession failed") from exc

        now = _now()
        return (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name(
                    [
                        x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG_NAME),
                        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "users"),
                        x509.NameAttribute(NameOID.COMMON_NAME, username),
                    ]
                )
            )
            .issuer_name(self.cert.subject)
            .public_key(sign_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(sign_key), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), critical=False)
            .add_extension(x509.UnrecognizedExtension(ENCRYPTION_KEY_OID, enc_spki), critical=False)
            .sign(self.key, hashes.SHA256())
        )

    # -- verifying -----------------------------------------------------------

    def verify(self, cert: x509.Certificate, *, at: dt.datetime | None = None) -> VerifyResult:
        return verify_certificate(cert, self.cert, at=at)


def verify_certificate(
    cert: x509.Certificate, ca_cert: x509.Certificate, *, at: dt.datetime | None = None
) -> VerifyResult:
    """What every client does with a peer certificate: issuer signature, validity window, our extension."""
    at = at or _now()
    try:
        cert.verify_directly_issued_by(ca_cert)
    except (ValueError, TypeError, InvalidSignature):
        return VerifyResult(False, "not issued by this CA")
    if not cert.not_valid_before_utc <= at <= cert.not_valid_after_utc:
        return VerifyResult(False, "expired or not yet valid")
    try:
        encryption_spki_of(cert)
    except x509.ExtensionNotFound:
        return VerifyResult(False, "missing encryption key extension")
    return VerifyResult(True)
