"""A terminal client that speaks the same protocol as the browser.

    export SD_PASSWORD=...
    python -m securediscord.cli --user carol send --room general "hello from the terminal"
    python -m securediscord.cli --user carol send --to alice "psst"
    python -m securediscord.cli --user carol listen

Keys live in --state (default ~/.securediscord/<user>). The CA certificate is
pinned on first use; if it ever changes, the client refuses to continue.
"""

from __future__ import annotations

import argparse
import datetime as dt
import getpass
import json
import os
import sys
from pathlib import Path

import requests
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import e2e, pki, protocol


class Client:
    def __init__(self, url: str, username: str, state: Path):
        self.url = url.rstrip("/")
        self.http = requests.Session()
        self.http.headers["X-SecureDiscord"] = "1"
        self.state = state
        self.me = e2e.Identity(username) if not (state / "sign.pem").exists() else self._load_identity(username)
        self.ca: x509.Certificate | None = None
        self._certs: dict[str, x509.Certificate] = {}

    # -- plumbing ------------------------------------------------------------

    def _get(self, path: str) -> dict:
        r = self.http.get(self.url + path, timeout=15)
        if r.status_code >= 400:
            raise SystemExit(f"GET {path}: {r.status_code} {r.text.strip()}")
        return r.json()

    def _post(self, path: str, body: dict) -> dict:
        r = self.http.post(self.url + path, json=body, timeout=30)
        if r.status_code >= 400:
            raise SystemExit(f"POST {path}: {r.status_code} {r.text.strip()}")
        return r.json()

    def _load_identity(self, username: str) -> e2e.Identity:
        sign = serialization.load_pem_private_key((self.state / "sign.pem").read_bytes(), None)
        enc = serialization.load_pem_private_key((self.state / "enc.pem").read_bytes(), None)
        cert_path = self.state / "cert.pem"
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes()) if cert_path.exists() else None
        return e2e.Identity(username, sign_key=sign, enc_key=enc, cert=cert)

    def _save_identity(self) -> None:
        self.state.mkdir(parents=True, exist_ok=True, mode=0o700)
        for name, key in (("sign.pem", self.me.sign_key), ("enc.pem", self.me.enc_key)):
            pem = key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
            fd = os.open(self.state / name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(pem)
        if self.me.cert is not None:
            (self.state / "cert.pem").write_bytes(self.me.cert.public_bytes(serialization.Encoding.PEM))

    # -- session -------------------------------------------------------------

    def login(self, password: str) -> None:
        self._post("/api/login", {"username": self.me.username, "password": password})
        self._pin_ca()
        self._ensure_enrolled()

    def _pin_ca(self) -> None:
        self.ca = x509.load_pem_x509_certificate(self._get("/api/ca")["cert_pem"].encode())
        pin = self.state / "ca.fingerprint"
        fp = pki.fingerprint(self.ca)
        if pin.exists() and pin.read_text().strip() != fp:
            raise SystemExit(f"CA certificate changed!\n pinned {pin.read_text().strip()}\n   now  {fp}")
        self.state.mkdir(parents=True, exist_ok=True, mode=0o700)
        pin.write_text(fp + "\n")

    def _ensure_enrolled(self) -> None:
        cert = self.me.cert
        fresh = cert is not None and cert.not_valid_after_utc - dt.datetime.now(dt.UTC) > dt.timedelta(days=1)
        published = self._get_cert(self.me.username, cache=False)
        if fresh and published is not None and pki.serial_hex(published) == pki.serial_hex(cert):
            return
        if cert is not None:
            self.me = e2e.Identity(self.me.username)  # rotate keys together with the certificate
        nonce = self._get("/api/enroll/nonce")["nonce"]
        reply = self._post(
            "/api/enroll",
            {
                "sign_spki": e2e.b64e(self.me.sign_spki),
                "enc_spki": e2e.b64e(self.me.enc_spki),
                "pop": e2e.b64e(self.me.proof_of_possession(nonce)),
            },
        )
        self.me.cert = x509.load_pem_x509_certificate(reply["cert_pem"].encode())
        self._check(self.me.cert, self.me.username)
        self._save_identity()
        print(f"enrolled, certificate serial {reply['serial']}", file=sys.stderr)

    # -- certificates --------------------------------------------------------

    def _check(self, cert: x509.Certificate, username: str) -> x509.Certificate:
        result = pki.verify_certificate(cert, self.ca)
        if not result.valid or pki.username_of(cert) != username:
            raise ValueError(f"certificate for {username} rejected: {result.reason}")
        return cert

    def _get_cert(self, username: str, cache: bool = True) -> x509.Certificate | None:
        if cache and username in self._certs:
            return self._certs[username]
        r = self.http.get(f"{self.url}/api/users/{username}/cert", timeout=15)
        if r.status_code == 404:
            return None
        r.raise_for_status()
        cert = self._check(x509.load_pem_x509_certificate(r.json()["cert_pem"].encode()), username)
        self._certs[username] = cert
        return cert

    def _cert_by_serial(self, username: str, serial: str, at: dt.datetime) -> x509.Certificate | None:
        r = self.http.get(f"{self.url}/api/certs/{serial}", timeout=15)
        if r.status_code != 200:
            return None
        try:
            return self._check_at(x509.load_pem_x509_certificate(r.json()["cert_pem"].encode()), username, at)
        except ValueError:
            return None

    def _check_at(self, cert: x509.Certificate, username: str, at: dt.datetime) -> x509.Certificate:
        # An old certificate may have expired since; it only had to be valid when the message was signed.
        result = pki.verify_certificate(cert, self.ca, at=at)
        if not result.valid or pki.username_of(cert) != username:
            raise ValueError("rejected")
        return cert

    # -- messaging -----------------------------------------------------------

    def send(self, text: str, room: str | None = None, to: str | None = None) -> str:
        if room:
            members = self._get(f"/api/rooms/{room}/members")["members"]
            recipients = {}
            for m in members:
                if m["cert_pem"]:
                    try:
                        cert = x509.load_pem_x509_certificate(m["cert_pem"].encode())
                        recipients[m["username"]] = self._check(cert, m["username"])
                    except ValueError as exc:
                        print(f"skipping {m['username']}: {exc}", file=sys.stderr)
            env = e2e.seal(self.me, "room", room, text, recipients)
        else:
            cert = self._get_cert(to)
            if cert is None:
                raise SystemExit(f"{to} has not enrolled a device yet")
            env = e2e.seal(self.me, "user", to, text, {to: cert})
        return self._post("/api/messages", env)["id"]

    def listen(self, once: bool = False):
        with self.http.get(self.url + "/api/stream", stream=True, timeout=(10, 60)) as r:
            r.raise_for_status()
            event = None
            for line in r.iter_lines(decode_unicode=True):
                if line.startswith("event:"):
                    event = line[6:].strip()
                elif line.startswith("data:") and event == "envelope":
                    yield self.describe(json.loads(line[5:]))
                    if once:
                        return

    def describe(self, env: dict) -> dict:
        where = f"#{env['to']['name']}" if env["to"]["type"] == "room" else f"@{env['to']['name']}"
        try:
            text = e2e.open_envelope(self.me, env)
        except LookupError as exc:
            text = f"[{exc}]"
        sender = self._get_cert(env["from"])
        if sender is not None and pki.serial_hex(sender) != env["cert_serial"]:
            sender = self._cert_by_serial(env["from"], env["cert_serial"], protocol.parse_ts(env["ts"]))
        verified = sender is not None and e2e.verify_signature(env, sender)
        return {"id": env["id"], "from": env["from"], "where": where, "text": text, "verified": verified}


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="securediscord")
    p.add_argument("--url", default=os.environ.get("SD_URL", "http://localhost:8080"))
    p.add_argument("--user", required=True)
    p.add_argument("--state", type=Path)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("send")
    target = s.add_mutually_exclusive_group(required=True)
    target.add_argument("--room")
    target.add_argument("--to")
    s.add_argument("text")
    listen = sub.add_parser("listen")
    listen.add_argument("--once", action="store_true")
    args = p.parse_args(argv)

    state = args.state or Path.home() / ".securediscord" / args.user
    password = os.environ.get("SD_PASSWORD") or getpass.getpass(f"LDAP password for {args.user}: ")
    client = Client(args.url, args.user, state)
    client.login(password)

    if args.cmd == "send":
        print(client.send(args.text, room=args.room, to=args.to))
    else:
        for msg in client.listen(once=args.once):
            mark = "verified" if msg["verified"] else "UNVERIFIED"
            print(f"{msg['where']:<12} {msg['from']:<10} [{mark}] {msg['text']}", flush=True)


if __name__ == "__main__":
    main()
