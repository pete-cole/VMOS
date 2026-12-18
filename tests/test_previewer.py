"""The Public Preview: a hidden person called Preview that visitors sign in as, which can be switched on and off, set back to how it started, and which collects comments.

What is promised: Directory Services never shows it and no operator call can change it; it can only have an ordinary role (so it has no console and no Developers page); turning it off signs everyone
out; Revert deletes what only Preview can open and builds the machine again, and never touches a machine somebody else can open or the comments; the comments are plain text and limited; and everything on
the Developers page's side needs the admin password."""
import time

import pytest
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from test_portal import FakeRuntime
from test_roles import wait_done
from vmos.accounts import LoginError
from vmos.api import create_app
from vmos.core import VMOS
from vmos.portal import Portal
from vmos.previewer import MAX_BODY, MAX_NOTES, PER_HOUR, PreviewError

H = {"X-VMOS": "1"}
PW, PW2, ALICE = "Preview-Pass-2026!xy", "Preview-New-2026!xyz", "Alice-Own-2026!xyz"
MB = 1 << 20


@pytest.fixture
def world(cfg):
    core = VMOS(cfg, runtime=FakeRuntime(cfg))
    core.init(VOL, ADM)
    g = core.create_vm("Golden Mint", 0.02, 512, 2)
    st = core._store(g["id"])
    st.write(0, b"BOOT" * 1024)
    st.flush()
    t = core.make_template(g["id"], "Mint", "", ADM)["vm_id"]
    core.save_role("mint", {"template": t, "mem": 1024}, ADM, True)             # a role that gives each person a copy of the template
    portal = Portal(core)
    core.portal = portal                                                         # as the web program does, so the Preview person's sessions can be found
    yield core, portal
    portal.stop()
    if core.vault.unlocked:
        core.lock()


@pytest.fixture
def web(cfg, world):
    core, _ = world
    app = create_app(cfg, core)
    c = TestClient(app, base_url="https://testserver")
    c.headers.update(H)
    assert c.post("/api/unlock", json={"volume_password": VOL}).status_code == 200
    return c, app


def visitor(app):
    v = TestClient(app, base_url="https://testserver")
    v.headers.update(H)
    return v


# ---- the account --------------------------------------------------------------------------------------------------------------------

def test_the_preview_person_is_made_hidden_and_nothing_the_operator_has_can_see_or_change_it(world):
    core, portal = world
    pv = core.previewer
    assert not pv.enabled() and not pv.status()["exists"]
    with pytest.raises(PreviewError, match="[Pp]assword"):
        pv.enable("short", "user")                                              # the first time a password is needed, and it must pass the policy
    pv.enable(PW, "user")
    uid = pv.uid()
    assert pv.enabled() and uid
    core.accounts.create("alice", ALICE, "user")
    assert [u["name"] for u in core.users()] == ["alice"]                        # Users and groups lists everybody but Preview
    assert {u["name"] for u in core.accounts.list(hidden=True)} == {"alice", "Preview"}                 # (only a list of names for the audit log has it)
    assert next(r for r in core.roles() if r["name"] == "user")["people"] == 1
    for call in (lambda: core.set_user(uid, ADM, disabled=True), lambda: core.delete_user(uid, ADM), lambda: core.reinvite(uid, "", ADM), lambda: core.set_sites(uid, [], ADM),
                 lambda: core.accounts.get(uid, visible=True)):
        with pytest.raises(KeyError):
            call()
    s = portal.login("Preview", PW)
    assert portal.state(s)["preview"] == {"on": True, "you": True}
    assert portal.overview() == []                                              # and it is not among the people signed in
    other = portal.login("alice", ALICE)
    assert portal.state(other)["preview"] == {"on": True, "you": False}
    assert [o["user"] for o in portal.overview()] == ["alice"]
    with pytest.raises(PreviewError, match="already"):
        core.previewer._make(PW, "user")


def test_only_an_ordinary_role_can_be_given_to_it(world):
    core, _ = world
    for bad in ("admin", "auditor"):
        with pytest.raises(PreviewError, match="ordinary role"):
            core.previewer.enable(PW, bad)
    with pytest.raises(PreviewError, match="no such role"):
        core.previewer.enable(PW, "nope")
    assert core.previewer.uid() == "" and {r["name"] for r in core.previewer.roles()} == {"user", "mint", "kiosk"}


def test_a_person_already_called_preview_stops_it_being_made(world):
    core, _ = world
    core.accounts.create("Preview", ALICE, "user")                              # a real one: not touched, and nothing is made beside it
    with pytest.raises(PreviewError, match="already a person called Preview"):
        core.previewer.enable(PW, "user")
    assert [u["name"] for u in core.users()] == ["Preview"]


def test_its_console_is_a_limited_one_and_never_the_developers_page(web):
    c, app = web
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    assert c.post("/api/dev/preview/on", json={"password": PW, "role": "user"}).status_code == 200
    v = visitor(app)
    r = v.post("/api/portal/login", json={"name": "Preview", "password": PW})
    assert r.status_code == 200 and r.json()["user"]["kind"] == "user" and r.json()["preview"] == {"on": True, "you": True}
    assert "vmos" in v.cookies                                                  # it gets a console of its own: the limited one
    assert v.get("/api/system/info").json()["preview_self"]["name"] == "Preview"
    for path in ("/api/roles", "/api/window", "/api/vms", "/api/performance"):
        assert v.get(path).status_code == 200, path                             # it can look
    for path in ("/api/dev/gate", "/api/dev/state", "/api/dev/preview", "/api/users", "/api/backups", "/api/fw/connections", "/api/fw/history", "/api/health", "/api/directory/users", "/api/db/status"):
        r = v.get(path)
        assert r.status_code == 403 and r.json()["detail"] == "This Action is Not Allowed", path
    for path in ("/api/dev/enter", "/api/dev/preview/revert", "/api/dev/preview/off", "/api/dev/preview/visits/download", "/api/dev/preview/visits/delete", "/api/lock", "/api/audit", "/api/backup", "/api/credentials/admin",
                 "/api/credentials/volume", "/api/users", "/api/roles", "/api/people", "/api/multi", "/api/workspace/shutdown", "/api/workspace/restore", "/api/vms/import", "/api/downloads",
                 "/api/templates", "/api/storage/clean", "/api/selftest", "/api/window/start", "/api/fw/wizard/apply"):
        r = v.post(path, json={"admin_password": ADM, "approved": True, "text": "x"})
        assert r.status_code == 403 and r.json()["error"] == "This Action is Not Allowed", path
    r = v.post("/api/portal/password", json={"old_password": PW, "new_password": "Another-Pass-2026!y"})
    assert r.status_code == 400 and "shared" in r.json()["detail"]                # a shared sign-in: only the administrator sets its password
    assert visitor(app).post("/api/portal/login", json={"name": "Preview", "password": PW}).status_code == 200


def test_turning_it_off_signs_everyone_out_and_blocks_sign_in_and_turning_it_on_brings_it_back(world):
    core, portal = world
    pv = core.previewer
    pv.enable(PW, "user")
    s = portal.login("Preview", PW)
    assert pv.status()["sessions"] == 1
    assert pv.disable() == {"signed_out": 1}
    assert not pv.enabled() and portal.sessions.get(s.token) is None and pv.status()["exists"]
    with pytest.raises(LoginError):
        portal.login("Preview", PW)
    with pytest.raises(PreviewError, match="not switched on"):
        pv.add_note("Preview", "comment", "hello")
    pv.enable()                                                                  # no password again: the account was only switched off
    assert pv.enabled() and portal.login("Preview", PW).uid == pv.uid()


def test_a_new_password_makes_the_person_again_and_the_old_one_is_dead(world):
    core, portal = world
    pv = core.previewer
    pv.enable(PW, "mint")
    first = pv.uid()
    wait_done(core, first)
    s = portal.login("Preview", PW)
    with pytest.raises(PreviewError):
        pv.set_password("short")
    assert pv.uid() == first                                                     # a refused password changes nothing
    pv.set_password(PW2)
    assert portal.sessions.get(s.token) is None
    with pytest.raises(LoginError):
        portal.login("Preview", PW)
    assert portal.login("Preview", PW2).uid == pv.uid() != first and pv.status()["on"]
    assert [u["name"] for u in core.users()] == []                               # still hidden
    done = wait_done(core, pv.uid())
    assert done["status"] == "done" and [m["name"] for m in pv.status()["machines"]] == ["Preview's Mint"]


# ---- revert ---------------------------------------------------------------------------------------------------------------------------

def test_revert_deletes_what_only_preview_can_open_and_builds_it_again_but_keeps_other_peoples_machines_and_the_comments(world):
    core, portal = world
    pv = core.previewer
    pv.enable(PW, "mint")
    uid = pv.uid()
    wait_done(core, uid)
    (mine,) = pv.status()["machines"]
    alice = core.accounts.create("alice", ALICE, "user")
    made = core.create_vm("Shared with Alice", 0.01, 256, 1, owner=alice["id"], recovery=True)
    pair = made["id"]
    with pytest.raises(KeyError):
        core.recover_vm(pair, made["recovery_code"], uid, ADM)                   # the operator's own call will not hand anything to Preview ...
    core.accounts.give(pair, uid, core.accounts.open_recovery(pair, made["recovery_code"]))      # ... so give it underneath: a machine Preview can open but Alice can as well
    s = portal.login("Preview", PW)
    pv.add_note("Preview", "idea", "Please add dark mode", key=s.sid)
    assert {m["id"]: m["alone"] for m in pv.status()["machines"]} == {mine["id"]: True, pair: False}
    r = pv.revert()
    assert r["deleted"] == 1 and r["note"] == ""
    assert portal.sessions.get(s.token) is None                                  # signed out
    with pytest.raises(KeyError):
        core.index.vm(mine["id"])                                                # its own machine is gone ...
    assert core.index.vm(pair)["name"] == "Shared with Alice"                    # ... Alice's is not
    done = wait_done(core, uid)
    assert done["status"] == "done" and done["vm"] != mine["id"]                 # and a fresh one was built from the role
    st = pv.status()
    assert {m["id"] for m in st["machines"]} == {done["vm"], pair} and st["reverted"] > 0
    assert st["total"] == 1 and st["comments"][0]["body"] == "Please add dark mode"               # the comments stay
    assert portal.login("Preview", PW).uid == uid                                # same person, same password
    assert any(e.get("event") == "preview.reverted" for e in core.audit_view(50)["events"])


def test_revert_while_it_is_off_keeps_it_off_and_the_machine_comes_back_when_it_is_turned_on(world):
    core, portal = world
    pv = core.previewer
    pv.enable(PW, "mint")
    wait_done(core, pv.uid())
    pv.disable()
    pv.revert()
    assert not pv.enabled() and pv.status()["machines"] == []
    pv.enable()
    assert wait_done(core, pv.uid())["status"] == "done" and len(pv.status()["machines"]) == 1


def test_revert_with_nothing_made_says_so(world):
    core, _ = world
    with pytest.raises(PreviewError, match="not been made"):
        core.previewer.revert()
    with pytest.raises(PreviewError, match="not been made"):
        core.previewer.set_password(PW)


# ---- comments ---------------------------------------------------------------------------------------------------------------------------

@pytest.fixture
def clock(world):
    core, _ = world
    t = {"now": 1_000_000.0}
    core.previewer.now = lambda: t["now"]
    core.previewer.enable(PW, "user")
    return t


def test_a_comment_is_plain_text_trimmed_and_listed_newest_first(world, clock):
    pv = world[0].previewer
    pv.add_note("Preview", "idea", "  <b>Bold</b> idea\u202e\x07 with\r\na second line  ", name="  Sam   <sam@x.org>  ")
    clock["now"] += 10
    pv.add_note("Preview", "bogus", "x" * (MAX_BODY + 500))
    a, b = pv.notes()
    assert b["body"] == "<b>Bold</b> idea with\na second line" and b["kind"] == "idea" and b["name"] == "Sam <sam@x.org>"      # kept as text; the control and direction marks are gone
    assert a["kind"] == "comment" and len(a["body"]) == MAX_BODY and a["who"] == "Preview"
    for empty in ("", "   \n ", "\x07\x08"):
        with pytest.raises(PreviewError, match="Write something"):
            pv.add_note("Preview", "comment", empty)


def test_one_sender_cannot_flood_it_and_the_box_has_a_limit(world, clock):
    core, _ = world
    pv = core.previewer
    pv.add_note("Preview", "comment", "one", key="a")
    with pytest.raises(PreviewError, match="One moment"):
        pv.add_note("Preview", "comment", "two", key="a")
    pv.add_note("Preview", "comment", "from somebody else", key="b")             # the limit is per sign-in session, not for the shared account
    for _ in range(PER_HOUR - 1):
        clock["now"] += 6
        pv.add_note("Preview", "comment", "more", key="a")
    clock["now"] += 6
    with pytest.raises(PreviewError, match="a lot of comments"):
        pv.add_note("Preview", "comment", "too many", key="a")
    clock["now"] += 3600
    pv.add_note("Preview", "comment", "an hour later", key="a")
    core.index.x("DELETE FROM preview_notes")
    for i in range(MAX_NOTES):
        core.index.x("INSERT INTO preview_notes(id,created,kind,name,who,body) VALUES(?,?,?,?,?,?)", f"n{i}", 1.0, "comment", "", "Preview", "x")
    with pytest.raises(PreviewError, match="full"):
        pv.add_note("Preview", "comment", "no room", key="z")


def test_comments_can_be_deleted_one_by_one_or_all_and_survive_a_restart(world, clock, cfg):
    core, _ = world
    pv = core.previewer
    for i in range(3):
        pv.add_note("Preview", "comment", f"note {i}")
        clock["now"] += 10
    first, second, third = (n["id"] for n in reversed(pv.notes()))
    assert pv.delete_note(second) == 1 and pv.delete_note(second) == 0 and [n["body"] for n in pv.notes()] == ["note 2", "note 0"]
    core.lock()
    core2 = VMOS(cfg, runtime=FakeRuntime(cfg))
    core2.unlock(VOL)
    assert [n["body"] for n in core2.previewer.notes()] == ["note 2", "note 0"]    # kept in the encrypted index
    assert core2.previewer.delete_all_notes() == 2 and core2.previewer.notes() == []
    core2.lock()


# ---- the Developers page's side -----------------------------------------------------------------------------------------------------

def test_the_developers_routes_need_the_admin_password_and_the_ticks(web):
    c, app = web
    gated = (("get", "/api/dev/preview"), ("post", "/api/dev/preview/on"), ("post", "/api/dev/preview/off"), ("post", "/api/dev/preview/password"), ("post", "/api/dev/preview/revert"),
             ("post", "/api/dev/preview/comments/delete"))
    for m, u in gated:
        assert getattr(c, m)(u, **({"json": {}} if m == "post" else {})).status_code in (401, 403, 422), u               # closed until the admin password opens the page
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    st = c.get("/api/dev/preview").json()
    assert st["on"] is False and st["exists"] is False and {r["name"] for r in st["roles"]} == {"user", "mint", "kiosk"} and st["staging"] is False
    weak = c.post("/api/dev/preview/on", json={"password": "short", "role": "user"})
    assert weak.status_code == 400 and weak.json()["error"]
    assert c.post("/api/dev/preview/on", json={"password": PW, "role": "admin"}).status_code == 400
    assert c.post("/api/dev/preview/on", json={"password": PW, "role": "user"}).status_code == 200
    assert c.get("/api/dev/preview").json()["on"] is True
    for u, body in (("/api/dev/preview/revert", {}), ("/api/dev/preview/password", {"password": PW2}), ("/api/dev/preview/comments/delete", {"all": True})):
        bad = c.post(u, json=body)
        assert bad.status_code == 400 and "Tick the box" in bad.json()["error"], u                                      # nothing happens without the tick
    assert visitor(app).post("/api/portal/login", json={"name": "Preview", "password": PW}).status_code == 200


def test_visitors_and_the_administrator_leave_comments_and_the_developers_page_reads_and_deletes_them(web):
    c, app = web
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    assert c.post("/api/preview/comments", json={"kind": "idea", "text": "hello"}).status_code == 400          # not while it is off
    assert c.post("/api/dev/preview/on", json={"password": PW, "role": "user"}).status_code == 200
    v = visitor(app)
    assert v.post("/api/portal/comments", json={"kind": "comment", "text": "hello"}).status_code == 401         # signed in at the portal first
    assert v.post("/api/portal/login", json={"name": "Preview", "password": PW}).status_code == 200
    ok = v.post("/api/portal/comments", json={"kind": "idea", "text": "Make the menu smaller", "name": "Sam"})
    assert ok.status_code == 200 and v.post("/api/portal/comments", json={"kind": "idea", "text": "again"}).status_code == 400
    assert v.post("/api/portal/comments", json={"kind": "idea", "text": ""}).status_code == 422
    assert c.post("/api/preview/comments", json={"kind": "comment", "text": "from the administrator"}).status_code == 200
    notes = c.get("/api/dev/preview").json()["comments"]
    assert [(n["who"], n["kind"], n["body"], n["name"]) for n in notes] == [("Administrator", "comment", "from the administrator", ""), ("Preview", "idea", "Make the menu smaller", "Sam")]
    assert c.post("/api/dev/preview/comments/delete", json={"id": notes[0]["id"]}).json() == {"deleted": 1}
    assert c.post("/api/dev/preview/comments/delete", json={"all": True, "approved": True}).json() == {"deleted": 1}
    assert c.get("/api/dev/preview").json()["comments"] == []
    assert c.get("/api/system/info").json()["preview"] is True


def test_the_directory_services_lists_never_show_it_and_its_calls_answer_not_found(web, world):
    c, app = web
    core, _ = world
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    assert c.post("/api/dev/preview/on", json={"password": PW, "role": "user"}).status_code == 200
    assert visitor(app).post("/api/portal/login", json={"name": "Preview", "password": PW}).status_code == 200
    uid = core.previewer.uid()
    r = c.get("/api/users").json()
    assert r["users"] == [] and r["sessions"] == []                              # not the person, and not the session either
    for method, path, body in (("patch", f"/api/users/{uid}", {"admin_password": ADM, "disabled": True}), ("post", f"/api/users/{uid}/delete", {"admin_password": ADM}),
                               ("post", f"/api/people/{uid}/reinvite", {"admin_password": ADM, "password": ""}), ("post", f"/api/people/{uid}/provision", {"admin_password": ADM}),
                               ("post", f"/api/people/{uid}/sites", {"admin_password": ADM, "sites": []})):
        assert getattr(c, method)(path, json=body).status_code == 404, path
    assert core.previewer.enabled() and core.accounts.get(uid)["disabled"] == 0   # none of that touched it


# ---- it can never become an administrator -------------------------------------------------------------------------------------------

def test_it_cannot_make_people_roles_or_an_administrator_and_is_told_so_in_the_same_words(world, web):
    core, _ = world
    c, app = web
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    assert c.post("/api/dev/preview/on", json={"password": PW, "role": "user"}).status_code == 200
    v = visitor(app)
    assert v.post("/api/portal/login", json={"name": "Preview", "password": PW}).status_code == 200
    tries = [
        ("POST", "/api/users", {"name": "mallory", "password": "Mallory-Pass-2026!x", "role": "admin", "admin_password": PW}),
        ("POST", "/api/users", {"name": "mallory", "password": "Mallory-Pass-2026!x", "role": "user", "admin_password": ADM}),
        ("POST", "/api/people", {"name": "mallory", "role": "admin", "admin_password": ADM}),
        ("POST", "/api/roles", {"name": "boss", "kind": "admin", "admin_password": ADM}),
        ("PATCH", "/api/roles/user", {"kind": "admin", "admin_password": ADM}),
        ("POST", "/api/roles/user/delete", {"admin_password": ADM}),
    ]
    for method, path, body in tries:
        r = v.request(method, path, json=body)
        assert r.status_code == 403 and r.json()["detail"] == "This Action is Not Allowed", (method, path)
    assert "mallory" not in [u["name"] for u in c.get("/api/users").json()["users"]]
    assert "boss" not in [r["name"] for r in c.get("/api/roles").json()["roles"]] if isinstance(c.get("/api/roles").json(), dict) else True
    assert any("preview.denied" in str(e) for e in core.audit.read(500))                  # and the administrator can see that it was tried


def test_signing_in_as_preview_in_the_administrators_browser_makes_it_the_previews_console(web):
    c, app = web
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    assert c.post("/api/dev/preview/on", json={"password": PW, "role": "user"}).status_code == 200
    assert c.post("/api/portal/login", json={"name": "Preview", "password": PW}).status_code == 200      # like signing in as anyone else: this browser is now the Preview's
    assert c.get("/api/users").status_code == 403 and c.get("/api/system/info").json()["preview_self"]


def test_even_if_its_role_became_an_administrator_role_the_preview_still_gets_no_console(world, web):
    core, portal = world
    c, app = web
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    assert c.post("/api/dev/preview/on", json={"password": PW, "role": "user"}).status_code == 200
    core.accounts.ix.x("UPDATE roles SET kind='admin' WHERE name='user'")                                 # forced from under it, as a bad edit of the database might
    v = visitor(app)
    r = v.post("/api/portal/login", json={"name": "Preview", "password": PW})
    assert r.status_code == 403 and r.json()["detail"] == "This Action is Not Allowed"
    assert "vmos" not in v.cookies and "vmos_u" not in v.cookies


def test_the_role_it_has_cannot_be_turned_into_an_administrator_role_or_deleted_from_under_it(web):
    c, app = web
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    assert c.post("/api/dev/preview/on", json={"password": PW, "role": "mint"}).status_code == 200
    r = c.patch("/api/roles/mint", json={"kind": "admin", "admin_password": ADM})
    assert r.status_code == 400 and "Public Preview" in r.json()["error"]
    r = c.post("/api/roles/mint/delete", json={"admin_password": ADM})
    assert r.status_code == 400 and "Public Preview" in r.json()["error"]
