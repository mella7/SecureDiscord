"""Settings come from environment variables (see .env.example)."""

from __future__ import annotations

import os
from dataclasses import dataclass


def _env(name: str, default: str | None = None) -> str:
    value = os.environ.get(name, default)
    if value is None:
        raise RuntimeError(f"missing required environment variable {name}")
    return value


def _flag(name: str, default: str = "false") -> bool:
    return _env(name, default).strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class LdapSettings:
    url: str
    base_dn: str
    bind_dn: str
    bind_password: str

    @classmethod
    def from_env(cls) -> LdapSettings:
        return cls(
            url=_env("SD_LDAP_URL", "ldap://localhost:389"),
            base_dn=_env("SD_LDAP_BASE_DN", "dc=securediscord,dc=local"),
            bind_dn=_env("SD_LDAP_BIND_DN"),
            bind_password=_env("SD_LDAP_BIND_PASSWORD"),
        )


@dataclass(frozen=True)
class WebSettings:
    secret_key: str
    rabbitmq_url: str
    cookie_secure: bool
    ldap: LdapSettings

    @classmethod
    def from_env(cls) -> WebSettings:
        return cls(
            secret_key=_env("SD_SECRET_KEY"),
            rabbitmq_url=_env("SD_RABBITMQ_URL"),
            cookie_secure=_flag("SD_COOKIE_SECURE"),
            ldap=LdapSettings.from_env(),
        )


@dataclass(frozen=True)
class CaSettings:
    rabbitmq_url: str
    ca_dir: str
    key_passphrase: bytes | None
    registration_authority: str
    cert_days: int
    ldap: LdapSettings

    @classmethod
    def from_env(cls) -> CaSettings:
        passphrase = os.environ.get("SD_CA_KEY_PASSPHRASE") or None
        return cls(
            rabbitmq_url=_env("SD_RABBITMQ_URL"),
            ca_dir=_env("SD_CA_DIR", "/var/lib/securediscord/ca"),
            key_passphrase=passphrase.encode() if passphrase else None,
            registration_authority=_env("SD_CA_RA_USER", "web"),
            cert_days=int(_env("SD_CERT_DAYS", "7")),
            ldap=LdapSettings.from_env(),
        )
