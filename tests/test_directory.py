import pytest


def test_authenticate(directory):
    user = directory.authenticate("alice", "alice-pw")
    assert user is not None
    assert user.dn == "uid=alice,ou=people,dc=securediscord,dc=local"
    assert user.groups == ["devops", "general", "security"]


@pytest.mark.parametrize(
    "username,password",
    [
        ("alice", "wrong"),
        ("alice", ""),  # unauthenticated bind trick
        ("nobody", "x"),
        ("alice)(uid=*", "x"),  # filter injection
        ("*", "x"),
        ("ALICE", "alice-pw"),
    ],
)
def test_authenticate_rejects(directory, username, password):
    assert directory.authenticate(username, password) is None


def test_group_members(directory):
    assert directory.group_members("devops") == ["alice", "bob"]
    assert directory.group_members("nope") == []
    assert directory.group_members("devops,ou=x") == []


def test_certificates_round_trip(directory):
    assert directory.get_certificate("bob") is None
    directory.publish_certificate("bob", b"\x30\x03\x02\x01\x01")
    assert directory.get_certificate("bob") == b"\x30\x03\x02\x01\x01"
    users = {u.username: u for u in directory.list_users()}
    assert users["bob"].certificate == b"\x30\x03\x02\x01\x01"
    assert users["alice"].certificate is None
