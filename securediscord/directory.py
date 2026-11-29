"""LDAP: who people are, which rooms they belong to, and where their certificates live.

Directory layout (see deploy/ldap/):

    dc=securediscord,dc=local
    |- ou=people     uid=alice ...   inetOrgPerson, userCertificate;binary
    |- ou=groups     cn=devops ...   groupOfNames  -> each group is a chat room
    '- ou=services   cn=web, cn=ca   service accounts with narrow ACLs
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass, field

from ldap3 import BASE, MODIFY_REPLACE, NONE, SUBTREE, Connection, Server
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars

from .common import is_room, is_username
from .config import LdapSettings

log = logging.getLogger(__name__)

CERT_ATTR = "userCertificate;binary"
ConnectionFactory = Callable[[str, str], Connection]


class DirectoryUnavailable(RuntimeError):
    pass


@dataclass
class User:
    username: str
    dn: str
    display_name: str
    groups: list[str] = field(default_factory=list)
    certificate: bytes | None = None


def real_connection_factory(url: str) -> ConnectionFactory:
    server = Server(url, get_info=NONE, connect_timeout=5)

    def factory(user: str, password: str) -> Connection:
        return Connection(server, user=user, password=password, receive_timeout=10, raise_exceptions=False)

    return factory


class Directory:
    def __init__(self, settings: LdapSettings, connect: ConnectionFactory | None = None):
        self.settings = settings
        self.people_dn = f"ou=people,{settings.base_dn}"
        self.groups_dn = f"ou=groups,{settings.base_dn}"
        self._connect = connect or real_connection_factory(settings.url)

    # -- plumbing ------------------------------------------------------------

    def _service(self) -> Connection:
        conn = self._connect(self.settings.bind_dn, self.settings.bind_password)
        try:
            ok = conn.bind()
        except LDAPException as exc:
            raise DirectoryUnavailable(str(exc)) from exc
        if not ok:
            raise DirectoryUnavailable(f"service bind failed: {conn.result.get('description')}")
        return conn

    def _user_dn(self, username: str) -> str:
        return f"uid={username},{self.people_dn}"

    # -- queries -------------------------------------------------------------

    def authenticate(self, username: str, password: str) -> User | None:
        """Search-then-bind. Returns None for any bad credential, never raises for them."""
        # An empty password is an *unauthenticated* simple bind, which LDAP servers
        # happily accept. Refuse it before it gets anywhere near the server.
        if not is_username(username) or not isinstance(password, str) or not password:
            return None
        user = self.get_user(username)
        if user is None:
            return None
        conn = self._connect(user.dn, password)
        try:
            ok = conn.bind()
        except LDAPException as exc:
            raise DirectoryUnavailable(str(exc)) from exc
        finally:
            conn.unbind()
        return user if ok else None

    def get_user(self, username: str) -> User | None:
        if not is_username(username):
            return None
        conn = self._service()
        try:
            conn.search(
                self.people_dn,
                f"(&(objectClass=inetOrgPerson)(uid={escape_filter_chars(username)}))",
                SUBTREE,
                attributes=["uid", "cn"],
                size_limit=2,
            )
            if len(conn.entries) != 1:
                return None
            entry = conn.entries[0]
            dn = entry.entry_dn
            display = str(entry.cn.value) if "cn" in entry else username
            return User(username=username, dn=dn, display_name=display, groups=self._groups_of(conn, dn))
        finally:
            conn.unbind()

    def _groups_of(self, conn: Connection, dn: str) -> list[str]:
        conn.search(
            self.groups_dn,
            f"(&(objectClass=groupOfNames)(member={escape_filter_chars(dn)}))",
            SUBTREE,
            attributes=["cn"],
        )
        return sorted(str(e.cn.value) for e in conn.entries if is_room(str(e.cn.value)))

    def list_users(self) -> list[User]:
        """Everyone in ou=people, with their current certificate (one query, fine for team sized directories)."""
        conn = self._service()
        try:
            conn.search(self.people_dn, "(objectClass=inetOrgPerson)", SUBTREE, attributes=["uid", "cn", CERT_ATTR])
            users = []
            for item in conn.response:
                if item.get("type") != "searchResEntry":
                    continue
                attrs, raw = item.get("attributes", {}), item.get("raw_attributes", {})
                uid = _first(attrs.get("uid"))
                if not is_username(uid):
                    continue
                users.append(
                    User(
                        username=uid,
                        dn=item["dn"],
                        display_name=_first(attrs.get("cn")) or uid,
                        certificate=_cert_from_raw(raw),
                    )
                )
            return sorted(users, key=lambda u: u.username)
        finally:
            conn.unbind()

    def group_members(self, room: str) -> list[str]:
        if not is_room(room):
            return []
        conn = self._service()
        try:
            conn.search(f"cn={room},{self.groups_dn}", "(objectClass=groupOfNames)", BASE, attributes=["member"])
            if not conn.entries:
                return []
            members = []
            prefix, suffix = "uid=", f",{self.people_dn}".lower()
            for dn in conn.entries[0].member.values:
                dn = str(dn)
                if dn.lower().startswith(prefix) and dn.lower().endswith(suffix):
                    uid = dn[len(prefix) : len(dn) - len(suffix)]
                    if is_username(uid):
                        members.append(uid)
            return sorted(members)
        finally:
            conn.unbind()

    # -- certificates --------------------------------------------------------

    def get_certificate(self, username: str) -> bytes | None:
        if not is_username(username):
            return None
        conn = self._service()
        try:
            conn.search(self._user_dn(username), "(objectClass=*)", BASE, attributes=[CERT_ATTR])
            if not conn.response:
                return None
            return _cert_from_raw(conn.response[0].get("raw_attributes", {}))
        finally:
            conn.unbind()

    def publish_certificate(self, username: str, der: bytes) -> None:
        conn = self._service()
        try:
            conn.modify(self._user_dn(username), {CERT_ATTR: [(MODIFY_REPLACE, [der])]})
            if conn.result.get("result") != 0:
                raise DirectoryUnavailable(f"could not publish certificate: {conn.result.get('description')}")
        finally:
            conn.unbind()


def _first(value):
    if isinstance(value, list):
        return str(value[0]) if value else None
    return str(value) if value is not None else None


def _cert_from_raw(raw: dict) -> bytes | None:
    for key, values in raw.items():
        if key.lower().startswith("usercertificate") and values:
            return bytes(values[0])
    return None
