#!/usr/bin/env python3
"""Generate every secret the stack needs. Nothing sensitive is committed to the repo.

    python3 scripts/bootstrap.py            # writes .env and deploy/*/generated/*
    python3 scripts/bootstrap.py --force    # rotate everything (wipe the docker volumes too)

Standard library only, so it runs on a fresh machine before anything is installed.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASE_DN = "dc=securediscord,dc=local"

# username, display name, rooms
DEMO_USERS = [
    ("alice", "Alice Martin", ["general", "devops", "security"]),
    ("bob", "Bob Keller", ["general", "devops"]),
    ("carol", "Carol Haddad", ["general", "security"]),
    ("dave", "Dave Schmid", ["general", "devops"]),
]
ROOMS = {
    "general": "Everyone",
    "devops": "Platform and CI/CD",
    "security": "Security team, incident chatter",
}


def token(n: int = 24) -> str:
    return secrets.token_urlsafe(n)


def ssha(password: str) -> str:
    """OpenLDAP {SSHA}: base64(sha1(password + salt) + salt)."""
    salt = os.urandom(8)
    digest = hashlib.sha1(password.encode() + salt).digest()  # noqa: S324 - it's the LDAP scheme, salted
    return "{SSHA}" + base64.b64encode(digest + salt).decode()


def rabbit_hash(password: str) -> str:
    """RabbitMQ rabbit_password_hashing_sha256: base64(salt + sha256(salt + password))."""
    salt = os.urandom(4)
    return base64.b64encode(salt + hashlib.sha256(salt + password.encode()).digest()).decode()


def seed_ldif(env: dict[str, str]) -> str:
    out = [
        f"dn: ou=people,{BASE_DN}\nobjectClass: organizationalUnit\nou: people\n",
        f"dn: ou=groups,{BASE_DN}\nobjectClass: organizationalUnit\nou: groups\n",
        f"dn: ou=services,{BASE_DN}\nobjectClass: organizationalUnit\nou: services\n",
    ]
    for svc, var in (("web", "SD_LDAP_WEB_PASSWORD"), ("ca", "SD_LDAP_CA_PASSWORD")):
        out.append(
            f"dn: cn={svc},ou=services,{BASE_DN}\n"
            "objectClass: organizationalRole\nobjectClass: simpleSecurityObject\n"
            f"cn: {svc}\ndescription: SecureDiscord {svc} service account\n"
            f"userPassword: {ssha(env[var])}\n"
        )
    for i, (uid, name, _) in enumerate(DEMO_USERS):
        first, last = name.split(" ", 1)
        out.append(
            f"dn: uid={uid},ou=people,{BASE_DN}\n"
            "objectClass: inetOrgPerson\n"
            f"uid: {uid}\ncn: {name}\ngivenName: {first}\nsn: {last}\n"
            f"mail: {uid}@securediscord.local\nemployeeNumber: {1000 + i}\n"
            f"userPassword: {ssha(env['DEMO_PASSWORD'])}\n"
        )
    for room, description in ROOMS.items():
        members = "".join(f"member: uid={uid},ou=people,{BASE_DN}\n" for uid, _, rooms in DEMO_USERS if room in rooms)
        out.append(
            f"dn: cn={room},ou=groups,{BASE_DN}\nobjectClass: groupOfNames\ncn: {room}\n"
            f"description: {description}\n{members}"
        )
    return "\n".join(out)


def definitions(env: dict[str, str]) -> dict:
    vhost = "securediscord"

    def user(name, var, tags):
        return {
            "name": name,
            "password_hash": rabbit_hash(env[var]),
            "hashing_algorithm": "rabbit_password_hashing_sha256",
            "tags": tags,
            "limits": {},
        }

    return {
        "users": [
            user("admin", "RABBITMQ_ADMIN_PASSWORD", ["administrator"]),
            user("web", "RABBITMQ_WEB_PASSWORD", []),
            user("ca", "RABBITMQ_CA_PASSWORD", []),
        ],
        "vhosts": [{"name": vhost}],
        "permissions": [
            {"user": "admin", "vhost": vhost, "configure": ".*", "write": ".*", "read": ".*"},
            # web: manage inboxes, publish to chat and to the CA, consume inboxes and RPC replies
            {
                "user": "web",
                "vhost": vhost,
                "configure": r"^(chat|inbox\..+)$",
                "write": r"^(chat|inbox\..+|amq\.default)$",
                "read": r"^(chat|inbox\..+|amq\.rabbitmq\.reply-to.*)$",
            },
            # ca: only its request queue, and replying through the default exchange
            {
                "user": "ca",
                "vhost": vhost,
                "configure": r"^ca\.requests$",
                "write": r"^amq\.default$",
                "read": r"^ca\.requests$",
            },
        ],
        "exchanges": [
            {
                "name": "chat",
                "vhost": vhost,
                "type": "topic",
                "durable": True,
                "auto_delete": False,
                "internal": False,
                "arguments": {},
            }
        ],
        "queues": [{"name": "ca.requests", "vhost": vhost, "durable": True, "auto_delete": False, "arguments": {}}],
        "bindings": [],
        "policies": [],
        "parameters": [],
        "global_parameters": [],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--force", action="store_true", help="overwrite an existing .env")
    ap.add_argument("--demo-password", help="password for the demo users (default: random)")
    ap.add_argument("--public-host", default="localhost", help="host name or IP users open in the browser")
    args = ap.parse_args()

    env_file = ROOT / ".env"
    if env_file.exists() and not args.force:
        print(".env already exists, keeping it (use --force to rotate all secrets)")
        env = dict(
            line.split("=", 1) for line in env_file.read_text().splitlines() if line and not line.startswith("#")
        )
    else:
        env = {
            "SD_PUBLIC_HOST": args.public_host,
            "SD_SECRET_KEY": token(32),
            "SD_CA_KEY_PASSPHRASE": token(),
            "LDAP_ADMIN_PASSWORD": token(),
            "LDAP_CONFIG_PASSWORD": token(),
            "SD_LDAP_WEB_PASSWORD": token(),
            "SD_LDAP_CA_PASSWORD": token(),
            "RABBITMQ_ADMIN_PASSWORD": token(),
            "RABBITMQ_WEB_PASSWORD": token(),
            "RABBITMQ_CA_PASSWORD": token(),
            "DEMO_PASSWORD": args.demo_password or token(9),
        }
        body = "# Generated by scripts/bootstrap.py - do not commit\n" + "".join(f"{k}={v}\n" for k, v in env.items())
        fd = os.open(env_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(body)

    ldap_out = ROOT / "deploy/ldap/generated"
    mq_out = ROOT / "deploy/rabbitmq/generated"
    ldap_out.mkdir(parents=True, exist_ok=True)
    mq_out.mkdir(parents=True, exist_ok=True)
    (ldap_out / "50-seed.ldif").write_text(seed_ldif(env))
    (mq_out / "definitions.json").write_text(json.dumps(definitions(env), indent=2) + "\n")
    # The containers run as their own users and need to read these.
    os.chmod(ldap_out / "50-seed.ldif", 0o644)
    os.chmod(mq_out / "definitions.json", 0o644)

    print("Wrote .env, deploy/ldap/generated/50-seed.ldif, deploy/rabbitmq/generated/definitions.json")
    print(f"Demo users: {', '.join(u for u, _, _ in DEMO_USERS)}   password: {env['DEMO_PASSWORD']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
