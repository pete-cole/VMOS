"""People, roles and per-machine keys: only the right person's password can open a machine's key."""
import os
import pytest
from vmos.accounts import Accounts, LoginError, Throttled, open_seal, seal
from vmos.crypto import PolicyError
from vmos.index import Index

PW, PW2 = "Alice-Secret-9876!", "Bobby-Secret-5432?"


@pytest.fixture
def acc(cfg, tmp_path):
    ix = Index(tmp_path / "ix.enc", os.urandom(32))
    return Accounts(ix, cfg), ix


def test_login_gives_back_the_private_key_and_wrong_passwords_fail(acc):
    a, _ = acc
    u = a.create("alice", PW, "user")
    user, priv = a.authenticate("ALICE", PW)                    # names are not case sensitive
    assert user["id"] == u["id"] and len(priv) == 32
    with pytest.raises(LoginError):
        a.authenticate("alice", PW2)
    with pytest.raises(LoginError):
        a.authenticate("nobody", PW)                             # same message as a wrong password
    a.set_disabled(u["id"], True)
    with pytest.raises(LoginError):
        a.authenticate("alice", PW)


def test_failed_attempts_are_throttled(acc):
    a, _ = acc
    a.create("alice", PW)
    for _ in range(5):
        with pytest.raises(LoginError):
            a.authenticate("alice", "Wrong-Password-1!")
    with pytest.raises(Throttled):
        a.authenticate("alice", PW)                              # even the right password waits


def test_names_and_passwords_are_checked(acc):
    a, _ = acc
    with pytest.raises(PolicyError):
        a.create("x", PW)
    with pytest.raises(PolicyError):
        a.create("alice", "short")
    with pytest.raises(PolicyError):
        a.create("alice", PW, "root")
    a.create("alice", PW)
    with pytest.raises(PolicyError):
        a.create("Alice", PW2)                                   # taken, ignoring case


def test_a_machine_key_opens_only_for_the_person_it_was_given_to(acc):
    a, _ = acc
    al, bo = a.create("alice", PW), a.create("bobby", PW2)
    dek = os.urandom(32)
    assert not a.keyed("vm1")
    a.give("vm1", al["id"], dek)
    assert a.keyed("vm1") and a.holders("vm1") == [al["id"]]
    _, pa = a.authenticate("alice", PW)
    _, pb = a.authenticate("bobby", PW2)
    assert a.open("vm1", al["id"], pa) == dek
    assert a.open("vm1", bo["id"], pb) is None                   # Bobby has no wrap
    assert a.open("vm1", al["id"], pb) is None                   # and Bobby's key cannot open Alice's wrap
    a.give("vm1", bo["id"], dek)                                 # now shared with Bobby
    assert a.open("vm1", bo["id"], pb) == dek
    a.take_back("vm1", bo["id"])
    assert a.open("vm1", bo["id"], pb) is None


def test_changing_a_password_keeps_access_to_machines(acc):
    a, _ = acc
    al = a.create("alice", PW)
    dek = os.urandom(32)
    a.give("vm1", al["id"], dek)
    a.change_password(al["id"], PW, "New-Secret-1357#x")
    with pytest.raises(LoginError):
        a.authenticate("alice", PW)
    _, p = a.authenticate("alice", "New-Secret-1357#x")
    assert a.open("vm1", al["id"], p) == dek
    with pytest.raises(LoginError):
        a.change_password(al["id"], "wrong", "Another-Secret-1#a")


def test_recovery_code_opens_the_key_once_and_nothing_else_does(acc):
    a, _ = acc
    dek = os.urandom(32)
    code = a.add_recovery("vm1", dek)
    assert a.has_recovery("vm1") and len(code.replace("-", "")) == 32
    assert a.open_recovery("vm1", code) == dek
    assert a.open_recovery("vm1", code.lower().replace("-", " ")) == dek    # typing it loosely still works
    assert a.open_recovery("vm1", "AAAAAAAA-AAAAAAAA-AAAAAAAA-AAAAAAAA") is None
    assert a.open_recovery("vm2", code) is None


def test_seal_is_bound_to_the_machine():
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    k = X25519PrivateKey.generate()
    pub = k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    raw = k.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
    blob = seal(pub, b"s" * 32, b"vmA")
    assert open_seal(raw, blob, b"vmA") == b"s" * 32
    with pytest.raises(Exception):
        open_seal(raw, blob, b"vmB")                              # a wrap cannot be moved to another machine


def test_users_listing_never_contains_secrets(acc):
    a, _ = acc
    a.create("alice", PW)
    row = a.list()[0]
    assert not {"salt", "wrapped_priv", "pub", "recpub", "kt", "km", "kp"} & set(row)         # nothing that could help open a key ever leaves the server
    assert {"id", "name", "role", "kind", "state", "machines"} <= set(row)
