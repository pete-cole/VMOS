"""The directory guest's sign-in check (users.verify), run against stand-ins for Samba's Python modules: what it asks Samba, and what it tells the host."""
import importlib.util
import sys
import types
from pathlib import Path

import pytest

AGENT = Path(__file__).resolve().parent.parent / "tools/directory/overlay/usr/local/lib/vmos-dir/agent.py"


class LdbError(Exception):
    pass


class Entry(dict):
    def get(self, k, d=None):
        return super().get(k, d)


@pytest.fixture
def agent(monkeypatch):
    ldb = types.ModuleType("ldb")
    ldb.LdbError, ldb.SCOPE_SUBTREE = LdbError, 2
    seen = {"binds": []}

    class Creds:
        def guess(self, lp): pass
        def set_username(self, v): seen["user"] = v
        def set_password(self, v): seen["pw"] = v
        def set_domain(self, v): seen["dom"] = v
        def set_kerberos_state(self, v): seen["krb"] = v

    class SamDB:
        def __init__(self, url, credentials, lp):
            seen["url"] = url
            seen["binds"].append(seen.get("user"))
            err = seen.get("fail")
            if err:
                raise LdbError(49, err)

        def get_default_basedn(self): return "DC=corp,DC=local"
        def search(self, **kw):
            seen["expr"] = kw["expression"]
            return [{"sAMAccountName": [b"Bob"], "displayName": [b"Bob Smith"]}] if seen.get("found", True) else []

    class LoadParm:
        def load(self, p): pass
        def set(self, k, v): pass

    mods = {"ldb": ldb, "samba": types.ModuleType("samba"), "samba.credentials": types.ModuleType("samba.credentials"), "samba.param": types.ModuleType("samba.param"),
            "samba.samdb": types.ModuleType("samba.samdb")}
    mods["samba.credentials"].Credentials, mods["samba.credentials"].DONT_USE_KERBEROS = Creds, 1
    mods["samba.param"].LoadParm = LoadParm
    mods["samba.samdb"].SamDB = SamDB
    for k, v in mods.items():
        monkeypatch.setitem(sys.modules, k, v)
    spec = importlib.util.spec_from_file_location("vmos_dir_agent_t", AGENT)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    monkeypatch.setattr(m, "need_running", lambda: {"domain": "CORP", "realm": "corp.local", "provisioned": True})
    monkeypatch.setattr(m, "_s", lambda e, k: (e.get(k) or [b""])[0].decode())
    m.seen = seen
    return m


def test_a_right_password_says_yes_with_the_accounts_own_spelling(agent):
    r = agent.cmd_users_verify({"name": "bob", "password": "Right-Pass-123!x"}, None)
    assert r == {"ok": True, "name": "Bob", "display": "Bob Smith"}
    s = agent.seen
    assert s["url"] == "ldap://127.0.0.1" and s["dom"] == "CORP" and s["krb"] == 1 and s["user"] == "bob"      # the domain's own address, never another host
    assert "(sAMAccountName=bob)" in s["expr"]


def test_a_wrong_password_says_no_and_a_name_that_could_inject_is_refused(agent):
    agent.seen["fail"] = "NT_STATUS_LOGON_FAILURE"
    assert agent.cmd_users_verify({"name": "bob", "password": "x" * 12}, None) == {"ok": False, "reason": "wrong"}
    with pytest.raises(agent.Bad):
        agent.cmd_users_verify({"name": "bob)(objectClass=*", "password": "x" * 12}, None)
    assert agent.seen["binds"] == ["bob"]                                              # the bad name never reached Samba


def test_only_safe_reasons_are_given(agent):
    for text, why in (("NT_STATUS_PASSWORD_MUST_CHANGE", "change"), ("NT_STATUS_PASSWORD_EXPIRED", "change"), ("NT_STATUS_ACCOUNT_LOCKED_OUT", "locked"),
                      ("NT_STATUS_ACCOUNT_DISABLED", "wrong"), ("NT_STATUS_NO_SUCH_USER", "wrong"), ("something else", "wrong")):
        agent.seen["fail"] = text
        assert agent.cmd_users_verify({"name": "bob", "password": "x" * 12}, None) == {"ok": False, "reason": why}, text


def test_an_empty_or_odd_password_is_a_no_without_asking_samba(agent):
    for pw in ("", None, "a\nb", "x" * 200, 5):
        assert agent.cmd_users_verify({"name": "bob", "password": pw}, None) == {"ok": False, "reason": "wrong"}
    assert agent.seen["binds"] == []


def test_the_command_is_registered_and_the_password_is_never_printed(agent):
    assert agent.COMMANDS["users.verify"] is agent.cmd_users_verify
    src = AGENT.read_text()
    body = src[src.index("def cmd_users_verify"):src.index("def verify_reason")]
    assert "log(" not in body and "print(" not in body
