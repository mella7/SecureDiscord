import datetime as dt

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from securediscord import e2e, pki


def _enroll(ca, ident, nonce="n" * 32, **overrides):
    kwargs = dict(
        username=ident.username,
        sign_spki=ident.sign_spki,
        enc_spki=ident.enc_spki,
        nonce=nonce,
        pop_signature=ident.proof_of_possession(nonce),
    )
    kwargs.update(overrides)
    return ca.issue(**kwargs)


@pytest.fixture(scope="module")
def alice():
    return e2e.Identity("alice")


def test_issued_certificate_binds_both_keys(ca, alice):
    cert = _enroll(ca, alice)
    assert pki.username_of(cert) == "alice"
    assert cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo) == alice.sign_spki
    assert pki.encryption_spki_of(cert) == alice.enc_spki
    assert ca.verify(cert).valid
    assert cert.not_valid_after_utc - cert.not_valid_before_utc < dt.timedelta(days=8)


def test_proof_of_possession_is_checked(ca, alice):
    other = e2e.Identity("alice")
    with pytest.raises(pki.EnrollmentError, match="proof of possession"):
        _enroll(ca, alice, pop_signature=other.proof_of_possession("n" * 32))


def test_pop_is_bound_to_nonce_and_username(ca, alice):
    with pytest.raises(pki.EnrollmentError):
        _enroll(ca, alice, pop_signature=alice.proof_of_possession("m" * 32))
    with pytest.raises(pki.EnrollmentError):
        _enroll(ca, alice, username="bob")


def test_weak_or_wrong_keys_are_rejected(ca, alice):
    small_rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    p384 = ec.generate_private_key(ec.SECP384R1()).public_key()
    spki = lambda k: k.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)  # noqa: E731
    with pytest.raises(pki.EnrollmentError, match="3072"):
        _enroll(ca, alice, enc_spki=spki(small_rsa))
    with pytest.raises(pki.EnrollmentError, match="P-256"):
        _enroll(ca, alice, sign_spki=spki(p384))


@pytest.mark.parametrize("name", ["Alice", "a", "alice,ou=admins", "../etc", "x" * 40, "al ice"])
def test_usernames_are_strict(ca, alice, name):
    with pytest.raises(pki.EnrollmentError, match="username"):
        _enroll(ca, alice, username=name)


def test_other_ca_and_expiry_fail_verification(ca, alice):
    cert = _enroll(ca, alice)
    assert not pki.CertificateAuthority.create().verify(cert).valid
    later = dt.datetime.now(dt.UTC) + dt.timedelta(days=30)
    assert ca.verify(cert, at=later).reason == "expired or not yet valid"


def test_ca_key_is_encrypted_and_private_on_disk(tmp_path):
    ca = pki.CertificateAuthority.load_or_create(tmp_path, b"hunter2")
    key_file = tmp_path / "ca.key"
    assert b"ENCRYPTED" in key_file.read_bytes()
    assert key_file.stat().st_mode & 0o777 == 0o600
    again = pki.CertificateAuthority.load_or_create(tmp_path, b"hunter2")
    assert pki.fingerprint(again.cert) == pki.fingerprint(ca.cert)
    with pytest.raises((TypeError, ValueError)):
        pki.CertificateAuthority.load_or_create(tmp_path, b"wrong")
