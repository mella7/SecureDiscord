from cryptography import x509

from securediscord import e2e


def enroll(client, username):
    ident = e2e.Identity(username)
    nonce = client.get("/api/enroll/nonce").get_json()["nonce"]
    r = client.post(
        "/api/enroll",
        json={
            "sign_spki": e2e.b64e(ident.sign_spki),
            "enc_spki": e2e.b64e(ident.enc_spki),
            "pop": e2e.b64e(ident.proof_of_possession(nonce)),
        },
    )
    assert r.status_code == 200, r.get_json()
    ident.cert = x509.load_pem_x509_certificate(r.get_json()["cert_pem"].encode())
    return ident


def test_login_and_me(client_for):
    c = client_for("alice")
    me = c.get("/api/me").get_json()
    assert me == {
        "username": "alice",
        "display_name": "Alice",
        "rooms": ["devops", "general", "security"],
        "cert_pem": None,
    }


def test_bad_login_and_throttle(app):
    c = app.test_client()
    h = {"X-SecureDiscord": "1"}
    for _ in range(5):
        assert c.post("/api/login", json={"username": "bob", "password": "nope"}, headers=h).status_code == 401
    assert c.post("/api/login", json={"username": "bob", "password": "bob-pw"}, headers=h).status_code == 429


def test_csrf_header_required(app):
    r = app.test_client().post("/api/login", json={"username": "alice", "password": "alice-pw"})
    assert r.status_code == 403


def test_security_headers(app):
    r = app.test_client().get("/login")
    assert "script-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Content-Type-Options"] == "nosniff"


def test_api_requires_login(app):
    assert app.test_client().get("/api/me").status_code == 401
    assert app.test_client().get("/").status_code == 302


def test_enroll_publishes_certificate(client_for, directory):
    c = client_for("bob")
    ident = enroll(c, "bob")
    assert directory.get_certificate("bob") is not None
    pem = c.get("/api/users/bob/cert").get_json()["cert_pem"]
    assert x509.load_pem_x509_certificate(pem.encode()).serial_number == ident.cert.serial_number


def test_enroll_nonce_is_single_use(client_for):
    c = client_for("bob")
    ident = e2e.Identity("bob")
    nonce = c.get("/api/enroll/nonce").get_json()["nonce"]
    body = {
        "sign_spki": e2e.b64e(ident.sign_spki),
        "enc_spki": e2e.b64e(ident.enc_spki),
        "pop": e2e.b64e(ident.proof_of_possession(nonce)),
    }
    assert c.post("/api/enroll", json=body).status_code == 200
    assert c.post("/api/enroll", json=body).status_code == 400


def test_enroll_username_comes_from_session(client_for):
    """Carol cannot get a certificate that says alice: the CA is told 'carol' and the PoP won't match."""
    c = client_for("carol")
    mallory = e2e.Identity("alice")
    nonce = c.get("/api/enroll/nonce").get_json()["nonce"]
    r = c.post(
        "/api/enroll",
        json={
            "sign_spki": e2e.b64e(mallory.sign_spki),
            "enc_spki": e2e.b64e(mallory.enc_spki),
            "pop": e2e.b64e(mallory.proof_of_possession(nonce)),
        },
    )
    assert r.status_code == 400


def test_room_members_require_membership(client_for):
    c = client_for("carol")
    assert c.get("/api/rooms/devops/members").status_code == 403
    members = c.get("/api/rooms/security/members").get_json()["members"]
    assert [m["username"] for m in members] == ["alice", "carol"]


def test_send_dm_end_to_end(client_for, broker):
    alice_c, bob_c = client_for("alice"), client_for("bob")
    alice, bob = enroll(alice_c, "alice"), enroll(bob_c, "bob")

    env = e2e.seal(alice, "user", "bob", "ping", {"bob": bob.cert})
    assert alice_c.post("/api/messages", json=env).status_code == 202
    assert [k for k, _ in broker.published] == ["user.bob", "user.alice"]

    body = bob_c.get("/api/stream").get_data(as_text=True)
    assert '"from":"alice"' in body
    assert "ping" not in body  # the server only ever handled ciphertext
    assert e2e.open_envelope(bob, broker.published[0][1]) == "ping"


def test_cannot_post_to_foreign_room_or_spoof_sender(client_for):
    carol_c, alice_c = client_for("carol"), client_for("alice")
    carol = enroll(carol_c, "carol")
    env = e2e.seal(carol, "room", "devops", "let me in", {})
    assert carol_c.post("/api/messages", json=env).status_code == 403
    env = e2e.seal(carol, "room", "general", "hi", {})
    assert alice_c.post("/api/messages", json=env).status_code == 400  # from=carol, session=alice


def test_rotated_certificates_stay_retrievable(client_for, ca_service, tmp_path):
    ca_service.audit_dir = tmp_path
    c = client_for("alice")
    old = enroll(c, "alice")
    enroll(c, "alice")  # rotate
    serial = format(old.cert.serial_number, "x")
    pem = c.get(f"/api/certs/{serial}").get_json()["cert_pem"]
    assert x509.load_pem_x509_certificate(pem.encode()).serial_number == old.cert.serial_number
    assert c.get("/api/certs/deadbeef").status_code == 404
    assert c.get("/api/certs/..%2Fca.key").status_code == 404


def test_me_includes_own_certificate(client_for):
    c = client_for("carol")
    assert c.get("/api/me").get_json()["cert_pem"] is None
    enroll(c, "carol")
    assert "BEGIN CERTIFICATE" in c.get("/api/me").get_json()["cert_pem"]
