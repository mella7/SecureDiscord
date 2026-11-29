import copy
import datetime as dt

import pytest

from securediscord import e2e, pki, protocol


@pytest.fixture(scope="module")
def people(ca):
    out = {}
    for name in ("alice", "bob", "eve"):
        ident = e2e.Identity(name)
        nonce = "x" * 32
        ident.cert = ca.issue(
            username=name,
            sign_spki=ident.sign_spki,
            enc_spki=ident.enc_spki,
            nonce=nonce,
            pop_signature=ident.proof_of_possession(nonce),
        )
        out[name] = ident
    return out


def test_roundtrip_dm(people):
    alice, bob = people["alice"], people["bob"]
    env = e2e.seal(alice, "user", "bob", "hello bob", {"bob": bob.cert})
    assert protocol.validate(env, sender="alice") is env
    assert e2e.open_envelope(bob, env) == "hello bob"
    assert e2e.open_envelope(alice, env) == "hello bob"  # sender can read their own history
    assert e2e.verify_signature(env, alice.cert)


def test_non_recipient_cannot_read(people):
    env = e2e.seal(people["alice"], "user", "bob", "secret", {"bob": people["bob"].cert})
    with pytest.raises(LookupError):
        e2e.open_envelope(people["eve"], env)


@pytest.mark.parametrize(
    "tamper",
    [
        lambda e: e.update(ts=e2e.now_ts()) or e.update(to={"type": "user", "name": "eve"}),
        lambda e: e["keys"].pop("alice"),
        lambda e: e.update(ct=e["ct"][:-4] + "AAAA"),
    ],
)
def test_tampering_breaks_signature(people, tamper):
    env = e2e.seal(people["alice"], "user", "bob", "hi", {"bob": people["bob"].cert})
    bad = copy.deepcopy(env)
    tamper(bad)
    assert not e2e.verify_signature(bad, people["alice"].cert)


def test_signature_from_someone_else_fails(people):
    env = e2e.seal(people["eve"], "user", "bob", "i am alice", {"bob": people["bob"].cert})
    env["from"] = "alice"
    assert not e2e.verify_signature(env, people["alice"].cert)


def _valid(people):
    return e2e.seal(people["alice"], "room", "devops", "x", {"bob": people["bob"].cert})


@pytest.mark.parametrize(
    "mutate,error",
    [
        (lambda e: e.update(extra=1), "fields"),
        (lambda e: e.update(v=2), "version"),
        (lambda e: e.update(id="not-a-uuid"), "uuid"),
        (lambda e: e.update(to={"type": "room", "name": "Dev Ops"}), "room"),
        (lambda e: e.update(to={"type": "group", "name": "x"}), "type"),
        (lambda e: e.update(ts="2020-01-01T00:00:00.000Z"), "timestamp"),
        (lambda e: e.update(iv="AAAA"), "iv|bytes"),
        (lambda e: e.update(sig="!!!"), "base64"),
        (lambda e: e.update(keys={}), "keys"),
        (lambda e: e["keys"].update({"bob": "AAAA"}), "wrapped"),
        (lambda e: e.update(cert_serial="XYZ"), "serial"),
    ],
)
def test_validation_rejects(people, mutate, error):
    env = _valid(people)
    mutate(env)
    with pytest.raises(protocol.EnvelopeError, match=error):
        protocol.validate(env, sender="alice")


def test_sender_must_match_session(people):
    with pytest.raises(protocol.EnvelopeError, match="sender"):
        protocol.validate(_valid(people), sender="bob")


def test_routing_keys(people):
    env = _valid(people)
    assert protocol.routing_key(env) == "room.devops"
    env["to"] = {"type": "user", "name": "bob"}
    assert protocol.routing_key(env) == "user.bob"


def test_clock_skew_window(people):
    env = _valid(people)
    ts = protocol.parse_ts(env["ts"])
    protocol.validate(env, sender="alice", now=ts + dt.timedelta(minutes=4))
    with pytest.raises(protocol.EnvelopeError):
        protocol.validate(env, sender="alice", now=ts + dt.timedelta(minutes=6))


def test_serial_matches_certificate(people):
    env = _valid(people)
    assert env["cert_serial"] == pki.serial_hex(people["alice"].cert)
