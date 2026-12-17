"""The administrator's console and the single sign-in, over HTTP: roles, templates, inviting people, and who lands where."""
import threading
import time

import pytest
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from test_portal_api import Echo, EchoHandler, FakeRuntime, H, post
from vmos.api import create_app
from vmos.core import VMOS

FIRST, OWN, ADMIN_OWN = "First-Pass-2026!xy", "Alice-Own-2026!xyz", "Boss-Own-2026!xyzw"
MB = 1 << 20


@pytest.fixture
def site(cfg):
    srv = Echo(("127.0.0.1", 0), EchoHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    core = VMOS(cfg, runtime=FakeRuntime(cfg, srv.server_address[1]))
    app = create_app(cfg, core)
    op = TestClient(app)
    assert op.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H).status_code == 200
    g = core.create_vm("Golden Mint", 0.02, 512, 2)
    st = core._store(g["id"])
    st.write(0, b"BOOT" * 1024)
    st.write(8 * MB, b"APPS" * 1024)
    st.flush()
    yield app, op, core, g["id"]
    app.state.portal.stop()
    if core.vault.unlocked:
        core.lock()
    srv.shutdown()


def person_client(app):
    return TestClient(app)


def wait_machine(c, secs=20):
    end = time.time() + secs
    while time.time() < end:
        st = c.get("/api/portal/me").json()
        if st.get("machines"):
            return st
        if (st.get("provision") or {}).get("status") == "error":
            raise AssertionError(st["provision"])
        time.sleep(0.1)
    raise AssertionError("no machine appeared")


def wait_template(op, label, timeout=30):
    """The copy into a template runs in the background: wait until the template is listed."""
    end = time.time() + timeout
    while time.time() < end:
        got = op.get("/api/templates").json()
        for j in got["jobs"]:
            if j["status"] == "error":
                raise AssertionError(j["error"])
        for t in got["templates"]:
            if t["label"] == label:
                return t
        time.sleep(0.1)
    raise AssertionError("the template never appeared")


def test_the_whole_story_from_template_to_a_running_machine(site):
    app, op, core, g = site
    # 1. the administrator seals a finished machine as a template and points a role at it
    r = post(op, "/api/templates", vm=g, label="Linux Mint", note="Browser, office", admin_password=ADM)
    assert r.status_code == 200 and r.json()["name"] == "Linux Mint"
    tpl = wait_template(op, "Linux Mint")["vm_id"]
    r = post(op, "/api/roles", name="linux-user", label="Linux user", template=tpl, mem_mb=1024, cpus=1, software=["firefox", "libreoffice"],
             folders=[{"name": "Team documents", "access": "write"}], admin_password=ADM)
    assert r.status_code == 200, r.text
    got = op.get("/api/roles").json()
    assert {x["name"] for x in got["roles"]} >= {"admin", "auditor", "user", "linux-user"} and got["templates"][0]["roles"] == ["linux-user"]
    assert next(x for x in got["roles"] if x["name"] == "linux-user")["template_label"] == "Linux Mint"
    r = op.patch("/api/roles/user", json={"allow": ["Login.Example.com", "https://sso.example.com/x"], "admin_password": ADM}, headers=H)
    assert r.status_code == 200 and r.json()["allow"] == ["login.example.com", "sso.example.com"]
    assert op.patch("/api/roles/user", json={"allow": ["not a host"], "admin_password": ADM}, headers=H).status_code == 400
    assert next(x for x in op.get("/api/roles").json()["roles"] if x["name"] == "user")["allow"] == ["login.example.com", "sso.example.com"]
    vms = {v["id"]: v for v in op.get("/api/vms").json()["vms"]}
    assert g in vms and vms[g]["template"] is False and tpl not in vms                # the machine is untouched; the template copy is not listed with the machines
    # 2. add a person: the first password and recovery code are shown once
    r = post(op, "/api/people", name="alice", display="Alice A", role="linux-user", recovery=True, admin_password=ADM)
    assert r.status_code == 200, r.text
    inv = r.json()
    assert inv["initial_password"] and inv["recovery_code"] and inv["sign_in"] == "/portal" and inv["user"]["state"] == "invited"
    assert "initial_password" not in str(op.get("/api/users").json()) and inv["recovery_code"] not in str(op.get("/api/users").json())
    # 3. they sign in: only choosing their own password is open to them
    c = person_client(app)
    st = post(c, "/api/portal/login", name="alice", password=inv["initial_password"]).json()
    assert st["must_change"] is True and "machines" not in st
    assert post(c, "/api/portal/enter", vm="whatever").status_code == 403 and c.get("/api/portal/console").status_code == 403
    assert post(c, "/api/users", name="x", password="y", role="user", admin_password=ADM).status_code == 401      # and certainly no console
    bad = post(c, "/api/portal/first-password", old_password=inv["initial_password"], new_password="short")
    assert bad.status_code == 400 and "needs" in bad.json()["error"]
    assert post(c, "/api/portal/first-password", old_password=inv["initial_password"], new_password=OWN).status_code == 200
    # 4. the machine is built, and appears
    st = wait_machine(c)
    assert st["user"]["kind"] == "user" and st["user"]["role_label"] == "Linux user" and len(st["machines"]) == 1
    m = st["machines"][0]
    assert m["name"] == "Alice A's Linux Mint" and m["mem_mb"] == 1024 and m["cpus"] == 1
    # 5. it is theirs alone: the operator sees it as private and cannot open it
    v = next(v for v in op.get("/api/vms").json()["vms"] if v["id"] == m["id"])
    assert v["private"] and v["owners"] == ["alice"] and v["recovery"] is True
    assert op.post(f"/api/vms/{m['id']}/open", json={}, headers=H).status_code == 400
    # 6. they wake it
    st = post(c, "/api/portal/enter", vm=m["id"]).json()
    assert st["awake"] == m["id"] and st["machines"][0]["state"] == "awake"
    assert [p["user"] for p in op.get("/api/users").json()["sessions"]] == ["alice"]


def test_adding_a_person_needs_the_admin_password_and_a_real_role(site):
    app, op, core, g = site
    assert post(op, "/api/people", name="alice", role="user", admin_password="nope").status_code == 401
    assert post(op, "/api/people", name="alice", role="made-up", admin_password=ADM).status_code == 400
    assert post(op, "/api/people", name="al", role="user", admin_password=ADM).status_code == 400
    assert post(op, "/api/people", name="alice", role="user", password="weak", admin_password=ADM).status_code == 400
    assert op.get("/api/users").json()["users"] == []
    anon = TestClient(app)
    for url in ("/api/roles", "/api/templates", "/api/users"):
        assert anon.get(url).status_code == 401
    assert post(anon, "/api/people", name="alice", role="user", admin_password=ADM).status_code == 401
    assert post(anon, "/api/roles", name="x-y", admin_password=ADM).status_code == 401


def test_an_administrator_signs_in_once_and_lands_on_the_console(site):
    app, op, core, g = site
    inv = post(op, "/api/people", name="boss", role="admin", admin_password=ADM).json()
    c = person_client(app)
    assert post(c, "/api/portal/login", name="boss", password=inv["initial_password"]).json()["must_change"]
    assert c.get("/api/users").status_code == 401                         # not yet: they have not chosen their own password
    st = post(c, "/api/portal/first-password", old_password=inv["initial_password"], new_password=ADMIN_OWN).json()
    assert st["user"]["kind"] == "admin"
    info = c.get("/api/system/info").json()
    assert info["unlocked"] is True and info["person"] == {"name": "boss", "kind": "admin"}      # the console opens with no volume password
    assert c.get("/api/users").status_code == 200 and c.get("/api/roles").status_code == 200
    # sensitive things still ask for the admin password, which a sign-in does not give them
    assert post(c, "/api/people", name="dave", role="user", admin_password="not-it").status_code == 401
    assert post(c, "/api/people", name="dave", role="user", admin_password=ADM).status_code == 200
    # signing out of the portal closes the console too
    assert post(c, "/api/portal/logout").status_code == 200
    assert c.get("/api/users").status_code == 401 and c.get("/api/system/info").json()["unlocked"] is False


def test_turning_an_administrator_off_closes_their_console_at_once(site):
    app, op, core, g = site
    uid = core.create_user("boss", ADMIN_OWN, "admin", ADM)["id"]
    c = person_client(app)
    assert post(c, "/api/portal/login", name="boss", password=ADMIN_OWN).status_code == 200
    assert c.get("/api/users").status_code == 200
    assert op.patch(f"/api/users/{uid}", json={"disabled": True, "admin_password": ADM}, headers=H).status_code == 200
    assert c.get("/api/users").status_code == 401


def test_demoting_an_administrator_takes_the_console_away(site):
    app, op, core, g = site
    uid = core.create_user("boss", ADMIN_OWN, "admin", ADM)["id"]
    c = person_client(app)
    post(c, "/api/portal/login", name="boss", password=ADMIN_OWN)
    assert c.get("/api/users").status_code == 200
    assert op.patch(f"/api/users/{uid}", json={"role": "user", "admin_password": ADM}, headers=H).status_code == 200
    assert c.get("/api/users").status_code == 401


def test_ordinary_people_never_get_the_console_and_auditors_only_read_the_log(site):
    app, op, core, g = site
    core.create_user("alice", OWN, "user", ADM)
    core.create_user("edith", "Edith-Own-2026!xyzabc", "auditor", ADM)
    a, e = person_client(app), person_client(app)
    post(a, "/api/portal/login", name="alice", password=OWN)
    post(e, "/api/portal/login", name="edith", password="Edith-Own-2026!xyzabc")
    assert a.get("/api/users").status_code == 401 and e.get("/api/users").status_code == 401
    assert a.get("/api/portal/audit").status_code == 403
    r = e.get("/api/portal/audit")
    assert r.status_code == 200 and r.json()["chain_ok"] and any(x["event"] == "portal.login" for x in r.json()["events"])
    assert any(x.get("actor_name") == "alice" for x in r.json()["events"])
    assert post(e, "/api/portal/enter", vm=g).status_code in (400, 403)   # an auditor has no machine to open, and cannot open the template
    assert TestClient(app).get("/api/portal/audit").status_code == 401


def test_the_console_lock_button_signs_everyone_out_including_administrators(site):
    app, op, core, g = site
    core.create_user("boss", ADMIN_OWN, "admin", ADM)
    c = person_client(app)
    post(c, "/api/portal/login", name="boss", password=ADMIN_OWN)
    assert c.get("/api/users").status_code == 200
    assert post(op, "/api/lock").status_code == 200
    assert c.get("/api/users").status_code == 401 and c.get("/api/portal/info").json()["open"] is False


def test_provisioning_by_hand_for_someone_who_has_no_machine_yet(site):
    app, op, core, g = site
    post(op, "/api/templates", vm=g, label="Mint", admin_password=ADM)
    tpl = wait_template(op, "Mint")["vm_id"]
    uid = post(op, "/api/people", name="alice", role="user", admin_password=ADM).json()["user"]["id"]
    c = person_client(app)
    inv = post(op, f"/api/people/{uid}/reinvite", admin_password=ADM).json()
    post(c, "/api/portal/login", name="alice", password=inv["initial_password"])
    post(c, "/api/portal/first-password", old_password=inv["initial_password"], new_password=OWN)
    assert core.provisions.get(uid) is None                              # the role has no template, so nothing was built
    assert post(op, f"/api/people/{uid}/provision", admin_password=ADM).status_code == 400
    r = op.patch("/api/roles/user", json={"template": tpl, "admin_password": ADM}, headers=H)
    assert r.status_code == 200, r.text
    assert post(op, f"/api/people/{uid}/provision", admin_password="bad").status_code == 401
    assert post(op, f"/api/people/{uid}/provision", admin_password=ADM).status_code == 200
    assert len(wait_machine(c)["machines"]) == 1
