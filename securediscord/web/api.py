"""JSON + SSE API used by the browser client."""

from __future__ import annotations

import json
import logging
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from functools import wraps

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from flask import Blueprint, Response, abort, current_app, jsonify, request, session

from .. import protocol
from ..broker import RpcError
from ..common import is_room, is_username
from ..directory import DirectoryUnavailable

log = logging.getLogger("securediscord.web")
bp = Blueprint("api", __name__, url_prefix="/api")

CSRF_HEADER = "X-SecureDiscord"


def services():
    return current_app.extensions["securediscord"]


# --------------------------------------------------------------------------- guards


class LoginThrottle:
    """At most `limit` failed logins per username per `window` seconds. Per process, which is fine here."""

    def __init__(self, limit: int = 5, window: float = 300):
        self.limit, self.window = limit, window
        self._fails: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def blocked(self, key: str) -> bool:
        with self._lock:
            q = self._fails[key]
            while q and q[0] < time.monotonic() - self.window:
                q.popleft()
            return len(q) >= self.limit

    def fail(self, key: str) -> None:
        with self._lock:
            self._fails[key].append(time.monotonic())

    def reset(self, key: str) -> None:
        with self._lock:
            self._fails.pop(key, None)


def throttle() -> LoginThrottle:
    return current_app.extensions.setdefault("securediscord.throttle", LoginThrottle())


@bp.before_request
def csrf_guard():
    # Browsers won't attach a custom header to a cross-site request without a CORS
    # preflight, and we never answer preflights. Together with SameSite=Strict cookies
    # that is enough CSRF protection for a JSON API.
    if request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get(CSRF_HEADER) != "1":
        abort(403, description="missing CSRF header")


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "username" not in session:
            abort(401)
        return fn(*args, **kwargs)

    return wrapper


@bp.errorhandler(400)
@bp.errorhandler(401)
@bp.errorhandler(403)
@bp.errorhandler(404)
@bp.errorhandler(429)
@bp.errorhandler(502)
@bp.errorhandler(503)
def json_error(err):
    return jsonify(error=getattr(err, "description", str(err))), err.code


@bp.errorhandler(DirectoryUnavailable)
def directory_down(err):
    log.error("directory unavailable: %s", err)
    return jsonify(error="directory unavailable"), 503


def _pem(der: bytes | None) -> str | None:
    if der is None:
        return None
    return x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM).decode()


def _body() -> dict:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        abort(400, description="expected a JSON object")
    return data


# --------------------------------------------------------------------------- session


@bp.post("/login")
def login():
    data = _body()
    username = str(data.get("username", "")).strip().lower()
    password = data.get("password", "")
    key = f"{username}|{request.remote_addr}"
    if throttle().blocked(key):
        abort(429, description="too many attempts, try again in a few minutes")

    user = services().directory.authenticate(username, password)
    if user is None:
        throttle().fail(key)
        abort(401, description="wrong username or password")
    throttle().reset(key)

    session.clear()
    session.permanent = True
    session["username"] = user.username
    session["display_name"] = user.display_name
    session["groups"] = user.groups
    services().broker.ensure_inbox(user.username, user.groups)
    log.info("login %s groups=%s", user.username, ",".join(user.groups))
    return jsonify(username=user.username)


@bp.post("/logout")
def logout():
    session.clear()
    return jsonify(ok=True)


@bp.get("/me")
@login_required
def me():
    user = services().directory.get_user(session["username"])
    if user is None:
        session.clear()
        abort(401)
    session["groups"] = user.groups
    return jsonify(
        username=user.username,
        display_name=user.display_name,
        rooms=user.groups,
        cert_pem=_pem(services().directory.get_certificate(user.username)),
    )


# --------------------------------------------------------------------------- PKI


@bp.get("/ca")
@login_required
def ca_cert():
    cached = current_app.config.get("SD_CA_CACHE")
    if cached is None:
        try:
            reply = services().broker.rpc("ca_cert", {})
        except RpcError as exc:
            abort(503, description=str(exc))
        if not reply.get("ok"):
            abort(502, description="CA error")
        cached = current_app.config["SD_CA_CACHE"] = {"cert_pem": reply["cert_pem"]}
    return jsonify(cached)


@bp.get("/enroll/nonce")
@login_required
def enroll_nonce():
    session["enroll_nonce"] = secrets.token_urlsafe(32)
    return jsonify(nonce=session["enroll_nonce"])


@bp.post("/enroll")
@login_required
def enroll():
    data = _body()
    nonce = session.pop("enroll_nonce", None)
    if nonce is None:
        abort(400, description="ask for a nonce first")
    try:
        reply = services().broker.rpc(
            "enroll",
            {
                # The username comes from the authenticated session, never from the client.
                "username": session["username"],
                "nonce": nonce,
                "sign_spki": str(data.get("sign_spki", "")),
                "enc_spki": str(data.get("enc_spki", "")),
                "pop": str(data.get("pop", "")),
            },
        )
    except RpcError as exc:
        abort(503, description=str(exc))
    if not reply.get("ok"):
        abort(400, description=reply.get("error", "enrollment failed"))
    return jsonify(cert_pem=reply["cert_pem"], serial=reply["serial"])


# --------------------------------------------------------------------------- directory


@bp.get("/users")
@login_required
def users():
    return jsonify(
        users=[
            {"username": u.username, "display_name": u.display_name, "enrolled": u.certificate is not None}
            for u in services().directory.list_users()
        ]
    )


@bp.get("/users/<username>/cert")
@login_required
def user_cert(username: str):
    if not is_username(username):
        abort(404)
    der = services().directory.get_certificate(username)
    if der is None:
        abort(404, description=f"{username} has not enrolled a device yet")
    return jsonify(username=username, cert_pem=_pem(der))


@bp.get("/certs/<serial>")
@login_required
def cert_by_serial(serial: str):
    """Certificates that were replaced by a key rotation, so old signatures can still be checked."""
    if not re.fullmatch(r"[0-9a-f]{1,40}", serial):
        abort(404)
    try:
        reply = services().broker.rpc("cert_by_serial", {"serial": serial})
    except RpcError as exc:
        abort(503, description=str(exc))
    if not reply.get("ok"):
        abort(404, description="unknown certificate")
    return jsonify(cert_pem=reply["cert_pem"])


@bp.get("/rooms/<room>/members")
@login_required
def room_members(room: str):
    if not is_room(room) or room not in session.get("groups", []):
        abort(403, description="you are not a member of this room")
    directory = services().directory
    members = set(directory.group_members(room))
    out = [
        {"username": u.username, "display_name": u.display_name, "cert_pem": _pem(u.certificate)}
        for u in directory.list_users()
        if u.username in members
    ]
    return jsonify(room=room, members=out)


# --------------------------------------------------------------------------- messages


@bp.post("/messages")
@login_required
def post_message():
    me_ = session["username"]
    try:
        env = protocol.validate(_body(), sender=me_)
    except protocol.EnvelopeError as exc:
        abort(400, description=str(exc))

    to = env["to"]
    if to["type"] == "room":
        if to["name"] not in session.get("groups", []):
            abort(403, description="you are not a member of this room")
    elif services().directory.get_user(to["name"]) is None:
        abort(404, description="no such user")

    services().broker.publish(protocol.routing_key(env), env)
    if to["type"] == "user" and to["name"] != me_:
        # Copy to the sender's own inbox so their other sessions see the DM too.
        services().broker.publish(f"user.{me_}", env)
    return jsonify(id=env["id"]), 202


@bp.get("/stream")
@login_required
def stream():
    username, rooms = session["username"], list(session.get("groups", []))
    broker = services().broker

    def events():
        yield "retry: 3000\n: connected\n\n"
        for envelope in broker.stream(username, rooms):
            if envelope is None:
                yield ": keepalive\n\n"
            else:
                yield f"event: envelope\ndata: {json.dumps(envelope, separators=(',', ':'))}\n\n"

    return Response(
        events(),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )
