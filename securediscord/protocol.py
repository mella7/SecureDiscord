"""The message envelope.

The server never sees plaintext. What it does see, validate and route is this:

    {
      "v": 1,
      "id": "<uuid4>",
      "from": "alice",
      "to": {"type": "room", "name": "devops"},     # or {"type": "user", "name": "bob"}
      "ts": "2026-11-28T21:04:05.123Z",
      "cert_serial": "<hex serial of the sender's certificate>",
      "iv": "<base64, 12 bytes>",
      "ct": "<base64 AES-256-GCM ciphertext of {\"text\": ...}>",
      "keys": {"alice": "<base64 RSA-OAEP wrapped AES key>", "bob": "..."},
      "sig": "<base64 raw ECDSA P-256 signature over signing_input()>"
    }

The browser (static/js/e2e.js) and the Python client (e2e.py) must build
signing_input() byte for byte the same way, which is why it is a compact JSON
array of ASCII strings: both json.dumps and JSON.stringify agree on that.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import uuid

from .common import b64d, is_room, is_username

VERSION = 1
SIG_CONTEXT = "securediscord/msg/v1"
MAX_CIPHERTEXT = 64 * 1024
MAX_RECIPIENTS = 64
WRAPPED_KEY_LEN = 384  # RSA-3072
CLOCK_SKEW = dt.timedelta(minutes=5)

_FIELDS = {"v", "id", "from", "to", "ts", "cert_serial", "iv", "ct", "keys", "sig"}
_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
_SERIAL_RE = re.compile(r"^[0-9a-f]{1,40}$")


class EnvelopeError(ValueError):
    pass


def signing_input(env: dict) -> bytes:
    keys = [[user, env["keys"][user]] for user in sorted(env["keys"])]
    payload = [
        SIG_CONTEXT,
        env["id"],
        env["from"],
        env["to"]["type"],
        env["to"]["name"],
        env["ts"],
        env["cert_serial"],
        env["iv"],
        env["ct"],
        keys,
    ]
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def routing_key(env: dict) -> str:
    kind = "room" if env["to"]["type"] == "room" else "user"
    return f"{kind}.{env['to']['name']}"


def parse_ts(value: str) -> dt.datetime:
    return dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=dt.UTC)


def validate(env: object, *, sender: str, now: dt.datetime | None = None) -> dict:
    """Check shape, sizes and sender. Returns the envelope unchanged or raises EnvelopeError."""
    if not isinstance(env, dict) or set(env) != _FIELDS:
        raise EnvelopeError("envelope has missing or unknown fields")
    if env["v"] != VERSION:
        raise EnvelopeError("unsupported envelope version")

    try:
        if str(uuid.UUID(env["id"], version=4)) != env["id"]:
            raise ValueError
    except (ValueError, TypeError, AttributeError) as exc:
        raise EnvelopeError("id must be a lowercase uuid4") from exc

    if env["from"] != sender:
        raise EnvelopeError("sender does not match the logged in user")

    to = env["to"]
    if not isinstance(to, dict) or set(to) != {"type", "name"}:
        raise EnvelopeError("invalid recipient")
    if to["type"] == "room":
        if not is_room(to["name"]):
            raise EnvelopeError("invalid room name")
    elif to["type"] == "user":
        if not is_username(to["name"]):
            raise EnvelopeError("invalid username")
    else:
        raise EnvelopeError("recipient type must be room or user")

    if not isinstance(env["ts"], str) or not _TS_RE.fullmatch(env["ts"]):
        raise EnvelopeError("ts must look like 2026-01-01T00:00:00.000Z")
    now = now or dt.datetime.now(dt.UTC)
    if abs(parse_ts(env["ts"]) - now) > CLOCK_SKEW:
        raise EnvelopeError("timestamp too far from server time")

    if not isinstance(env["cert_serial"], str) or not _SERIAL_RE.fullmatch(env["cert_serial"]):
        raise EnvelopeError("invalid certificate serial")

    try:
        b64d(env["iv"], expected_len=12)
        ct = b64d(env["ct"], max_len=MAX_CIPHERTEXT)
        b64d(env["sig"], expected_len=64)
    except ValueError as exc:
        raise EnvelopeError(f"bad binary field: {exc}") from exc
    if len(ct) < 16:
        raise EnvelopeError("ciphertext too short")

    keys = env["keys"]
    if not isinstance(keys, dict) or not 1 <= len(keys) <= MAX_RECIPIENTS:
        raise EnvelopeError(f"keys must have between 1 and {MAX_RECIPIENTS} entries")
    for user, wrapped in keys.items():
        if not is_username(user):
            raise EnvelopeError("invalid username in keys")
        try:
            b64d(wrapped, expected_len=WRAPPED_KEY_LEN)
        except ValueError as exc:
            raise EnvelopeError(f"bad wrapped key for {user}") from exc

    return env
