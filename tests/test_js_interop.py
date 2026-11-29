"""Run the browser crypto under Node against the Python implementation, in both directions."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

from securediscord import e2e, pki, protocol
from securediscord.common import b64d, b64e

NODE = shutil.which("node")
SCRIPT = Path(__file__).parent / "js" / "interop.mjs"
NONCE = "interop-nonce-0123456789"

pytestmark = pytest.mark.skipif(NODE is None, reason="node not installed")


def _issue(ca, ident):
    return ca.issue(
        username=ident.username,
        sign_spki=ident.sign_spki,
        enc_spki=ident.enc_spki,
        nonce=NONCE,
        pop_signature=ident.proof_of_possession(NONCE),
    )


def _pkcs8(key):
    return b64e(
        key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )


@pytest.fixture(scope="module")
def run(ca, tmp_path_factory):
    alice, bob = e2e.Identity("alice"), e2e.Identity("bob")
    alice.cert, bob.cert = _issue(ca, alice), _issue(ca, bob)
    env = e2e.seal(alice, "user", "bob", "hello from python", {"bob": bob.cert})
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM).decode()  # noqa: E731
    fixture = {
        "ca_pem": ca.cert_pem,
        "other_ca_pem": pki.CertificateAuthority.create().cert_pem,
        "alice_cert_pem": pem(alice.cert),
        "bob_cert_pem": pem(bob.cert),
        "bob_sign_pkcs8": _pkcs8(bob.sign_key),
        "bob_enc_pkcs8": _pkcs8(bob.enc_key),
        "bob_enc_spki": b64e(bob.enc_spki),
        "py_envelope": env,
        "nonce": NONCE,
    }
    tmp = tmp_path_factory.mktemp("interop")
    (tmp / "fx.json").write_text(json.dumps(fixture))
    subprocess.run([NODE, str(SCRIPT), str(tmp / "fx.json"), str(tmp / "out.json")], check=True, timeout=120)
    return {"out": json.loads((tmp / "out.json").read_text()), "alice": alice, "bob": bob, "env": env, "ca": ca}


def test_js_parses_and_verifies_python_certs(run):
    out = run["out"]
    assert out["ca_fingerprint"] == pki.fingerprint(run["ca"].cert)
    assert out["alice_cert_ok"] is True
    assert out["alice_serial"] == pki.serial_hex(run["alice"].cert)
    assert out["wrong_name_rejected"] and out["other_ca_rejected"] and out["expired_rejected"]


def test_python_to_js(run):
    out = run["out"]
    assert out["py_to_js_text"] == "hello from python"
    assert out["py_to_js_sig"] is True
    assert out["tamper_detected"] is True
    assert b64d(out["signing_input_b64"]) == protocol.signing_input(run["env"])


def test_js_to_python(run):
    env = run["out"]["js_envelope"]
    protocol.validate(env, sender="bob")
    assert e2e.open_envelope(run["alice"], env) == "héllo from the browser side 🔐"
    assert e2e.verify_signature(env, run["bob"].cert)


def test_js_proof_of_possession_accepted_by_ca(run):
    bob, ca = run["bob"], run["ca"]
    cert = ca.issue(
        username="bob",
        sign_spki=bob.sign_spki,
        enc_spki=bob.enc_spki,
        nonce=NONCE,
        pop_signature=b64d(run["out"]["js_pop"]),
    )
    assert pki.username_of(cert) == "bob"


def test_fresh_browser_identity_enrolls(run):
    req = run["out"]["fresh_enrollment"]
    cert = run["ca"].issue(
        username="dave",
        sign_spki=b64d(req["sign_spki"]),
        enc_spki=b64d(req["enc_spki"]),
        nonce=NONCE,
        pop_signature=b64d(req["pop"]),
    )
    assert run["ca"].verify(cert).valid
