from __future__ import annotations

import pytest
from ldap3 import MOCK_SYNC, Connection, Server

from securediscord import pki
from securediscord.ca_service import CaService
from securediscord.config import LdapSettings, WebSettings
from securediscord.directory import Directory

BASE = "dc=securediscord,dc=local"
SERVICE_DN = f"cn=web,ou=services,{BASE}"
PASSWORDS = {"alice": "alice-pw", "bob": "bob-pw", "carol": "carol-pw"}
ROOMS = {"general": ["alice", "bob", "carol"], "devops": ["alice", "bob"], "security": ["alice", "carol"]}


def build_mock_directory() -> Directory:
    server = Server("mock-ldap")
    seed = Connection(server, user=SERVICE_DN, password="svc", client_strategy=MOCK_SYNC)
    add = seed.strategy.add_entry
    add(BASE, {"objectClass": ["top", "dcObject", "organization"], "dc": "securediscord", "o": "SecureDiscord"})
    for ou in ("people", "groups", "services"):
        add(f"ou={ou},{BASE}", {"objectClass": ["organizationalUnit"], "ou": ou})
    add(SERVICE_DN, {"objectClass": ["organizationalRole", "simpleSecurityObject"], "cn": "web", "userPassword": "svc"})
    for user, pw in PASSWORDS.items():
        add(
            f"uid={user},ou=people,{BASE}",
            {
                "objectClass": ["top", "inetOrgPerson"],
                "uid": user,
                "cn": user.title(),
                "sn": user.title(),
                "userPassword": pw,
            },
        )
    for room, members in ROOMS.items():
        add(
            f"cn={room},ou=groups,{BASE}",
            {
                "objectClass": ["top", "groupOfNames"],
                "cn": room,
                "member": [f"uid={m},ou=people,{BASE}" for m in members],
            },
        )

    def factory(user: str, password: str) -> Connection:
        return Connection(server, user=user, password=password, client_strategy=MOCK_SYNC)

    settings = LdapSettings(url="ldap://mock", base_dn=BASE, bind_dn=SERVICE_DN, bind_password="svc")
    return Directory(settings, connect=factory)


class FakeBroker:
    """In-memory stand-in for securediscord.broker.Broker. RPCs go straight to a real CaService."""

    user = "web"

    def __init__(self, ca_service: CaService):
        self.ca_service = ca_service
        self.published: list[tuple[str, dict]] = []
        self.inboxes: dict[str, list[str]] = {}

    def ensure_inbox(self, username, rooms):
        self.inboxes[username] = list(rooms)

    def publish(self, routing_key, envelope):
        self.published.append((routing_key, envelope))

    def rpc(self, action, payload, timeout=10.0):
        return self.ca_service.handle({"action": action, **payload})

    def stream(self, username, rooms, keepalive=15.0):
        for key, env in list(self.published):
            if key == f"user.{username}" or key in {f"room.{r}" for r in rooms}:
                yield env


@pytest.fixture(scope="session")
def ca() -> pki.CertificateAuthority:
    return pki.CertificateAuthority.create()


@pytest.fixture
def directory() -> Directory:
    return build_mock_directory()


@pytest.fixture
def ca_service(ca, directory) -> CaService:
    return CaService(ca, directory)


@pytest.fixture
def broker(ca_service) -> FakeBroker:
    return FakeBroker(ca_service)


@pytest.fixture
def app(directory, broker):
    from securediscord.web import Services, create_app

    settings = WebSettings(
        secret_key="test-secret",
        rabbitmq_url="amqp://web:x@localhost/securediscord",
        cookie_secure=False,
        ldap=directory.settings,
    )
    app = create_app(settings, Services(directory=directory, broker=broker))
    app.config["TESTING"] = True
    return app


@pytest.fixture
def client_for(app):
    def make(username: str):
        c = app.test_client()
        c.environ_base["HTTP_X_SECUREDISCORD"] = "1"
        r = c.post("/api/login", json={"username": username, "password": PASSWORDS[username]})
        assert r.status_code == 200, r.get_json()
        return c

    return make
