"""Small helpers shared by every component."""

from __future__ import annotations

import base64
import binascii
import re

# Usernames end up in LDAP DNs, RabbitMQ routing keys and certificate subjects,
# so they are kept to a boring, safe alphabet everywhere.
USERNAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")
ROOM_RE = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")


def is_username(value: object) -> bool:
    return isinstance(value, str) and USERNAME_RE.fullmatch(value) is not None


def is_room(value: object) -> bool:
    return isinstance(value, str) and ROOM_RE.fullmatch(value) is not None


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(value: str, *, expected_len: int | None = None, max_len: int | None = None) -> bytes:
    """Strict base64 decode. Raises ValueError on anything malformed."""
    if not isinstance(value, str):
        raise ValueError("expected a base64 string")
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise ValueError("invalid base64") from exc
    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(f"expected {expected_len} bytes, got {len(raw)}")
    if max_len is not None and len(raw) > max_len:
        raise ValueError(f"value larger than {max_len} bytes")
    return raw
