"""The Directory web API: reading needs the signed-in administrator, every change needs the administrator's password again, and a request that cannot be done is a plain-words 400,
never a server error. (The manager behind it is tested in test_directory.py; the page in test_dir_ui.py.)"""
import pytest
from fastapi.testclient import TestClient

from conftest import ADM
from test_console_api import site                                    # noqa: F401  (fixture)
from test_portal_api import H, post

CHANGES = [
    ("/api/directory/create", {"form": {"domain": "lab.local", "clients": ["machines"]}, "dc_password": "Corr3ct-Horse-Battery-9!x"}),
    ("/api/directory/retry", {"dc_password": "Corr3ct-Horse-Battery-9!x"}),
    ("/api/directory/off", {"delete_data": True, "confirm": "x"}),
    ("/api/directory/on", {}),
    ("/api/directory/pause", {"paused": True}),
    ("/api/directory/options", {"auto_update": False}),
    ("/api/directory/policy", {"policy": {"min_len": 14}}),
    ("/api/directory/build", {}),
    ("/api/directory/update", {}),
    ("/api/directory/groups/accept", {}),
    ("/api/directory/users", {"name": "alice", "password": "Tr1cky-Passw0rd-Long!"}),
    ("/api/directory/users/password", {"name": "alice", "password": "Tr1cky-Passw0rd-Long!"}),
    ("/api/directory/users/state", {"name": "alice", "enable": False}),
    ("/api/directory/users/delete", {"name": "alice"}),
    ("/api/directory/groups", {"group": "Lab"}),
    ("/api/directory/groups/member", {"group": "Lab", "member": "alice", "add": True}),
    ("/api/directory/computers/delete", {"name": "PC1"}),
    ("/api/directory/administrator", {"password": "An0ther-Long-Passw0rd!"}),
    ("/api/directory/krbtgt", {}),
    ("/api/directory/snapshots", {}),
    ("/api/directory/snapshots/restore", {"id": "abc"}),
]
READS = ["/api/directory/users", "/api/directory/groups", "/api/directory/groups/Domain%20Admins/members", "/api/directory/computers", "/api/directory/logs/auth", "/api/directory/logs/change"]


def test_every_change_needs_the_admin_password(site):
    app, op, core, g = site
    for url, body in CHANGES:
        for pw in ({}, {"admin_password": "wrong-admin-password"}):
            r = op.post(url, json={**body, **pw}, headers=H)
            assert r.status_code in (400, 401), (url, pw, r.status_code, r.text)
            assert r.status_code < 500
    assert core.fw.policy()["zones"][0]["id"] == "machines" and len(core.fw.policy()["zones"]) == 1        # nothing was touched
    assert core.directory.conf()["enabled"] is False


def test_with_no_directory_everything_answers_in_words_not_errors(site):
    app, op, core, g = site
    for url in READS:
        r = op.get(url, headers=H)
        assert r.status_code == 400 and r.json()["error"], (url, r.status_code, r.text)
    for url, body in CHANGES[2:]:
        r = op.post(url, json={**body, "admin_password": ADM}, headers=H)
        assert r.status_code == 400 and r.json()["error"] and "Traceback" not in r.text, (url, r.status_code, r.text)
    st = op.get("/api/directory", headers=H).json()
    assert st["phase"] == "off" and "preflight" in st and st["zones"][0]["id"] == "machines" and st["suggest"]["host"] == "dc1"
    assert op.get("/api/directory/summary", headers=H).json()["phase"] == "off"


def test_the_names_check_never_errors_and_the_password_maker_follows_the_rules(site):
    app, op, core, g = site
    ok = post(op, "/api/directory/names", domain="Lab.Local").json()
    assert ok["ok"] is True and ok["domain"] == "lab.local" and ok["netbios"] == "LAB" and ok["fqdn"] == "dc1.lab.local"
    for bad in ("", "corp", "a" * 200, "x.123", "bad name.local"):
        r = post(op, "/api/directory/names", domain=bad)
        assert r.status_code == 200 and r.json()["ok"] is False and r.json()["error"]
    pw = post(op, "/api/directory/password", policy={"min_len": 30}).json()["password"]
    assert len(pw) >= 30
    assert post(op, "/api/directory/password", policy={"min_len": 2}).status_code == 400


def test_the_page_data_needs_a_signed_in_administrator(site):
    app, op, core, g = site
    anon = TestClient(app)
    for url in ("/api/directory", "/api/directory/summary", "/api/directory/users"):
        assert anon.get(url, headers=H).status_code in (401, 403), url
    for url, body in CHANGES:
        assert anon.post(url, json={**body, "admin_password": ADM}, headers=H).status_code in (401, 403), url
    assert anon.post("/api/directory/names", json={"domain": "lab.local"}, headers=H).status_code in (401, 403)


def test_a_person_who_is_not_an_administrator_cannot_use_it(site):
    app, op, core, g = site
    r = post(op, "/api/people", name="alice", display="Alice", role="user", admin_password=ADM)
    assert r.status_code == 200, r.text
    c = TestClient(app)
    pw = r.json()["initial_password"]
    assert post(c, "/api/portal/login", name="alice", password=pw).status_code == 200
    for url in ("/api/directory", "/api/directory/users"):
        assert c.get(url, headers=H).status_code in (401, 403), url
    assert c.post("/api/directory/pause", json={"paused": True, "admin_password": ADM}, headers=H).status_code in (401, 403)


@pytest.mark.parametrize("path,kind", [("/api/directory/logs/../../etc", "x"), ("/api/directory/logs/other", "other")])
def test_log_kinds_are_a_closed_list(site, path, kind):
    app, op, core, g = site
    assert op.get(path, headers=H).status_code in (400, 404)
