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
from vmos.api import create_app
from vmos.core import VMOS
from vmos.portal import Portal
from vmos.previewer import MAX_BODY, MAX_NOTES, PER_HOUR, PreviewError
from vmos.signup import member_name

H = {"X-VMOS": "1"}
PW, ALICE = "Preview-Pass-2026!xy", "Alice-Own-2026!xyz"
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


def join(core, email, pw):
    """Make an e-mail member directly, as signup.claim() would: the only way a visitor reaches the limited console now."""
    pv = core.previewer
    name = member_name(email)
    u = core.accounts.create(name, pw, pv.role(), hidden=True)
    pv.add_member(u["id"], email)
    return u["id"], name


@pytest.fixture(autouse=True)
def _known_preview_password(monkeypatch):
    """The shared Preview account's password is a throwaway nobody is ever told (vmos/previewer.py's _make). Fixing it to PW here lets the tests below sign in to it directly at the Portal
    level, as they always did, to check its business logic (given machines, the limited console, revert, ...). The one route that actually decides whether that sign-in reaches anyone
    (vmos/api.py's portal_login) is tested separately below, and refuses it regardless of this."""
    monkeypatch.setattr("vmos.previewer.make_password", lambda: PW)


# ---- the account --------------------------------------------------------------------------------------------------------------------

def test_the_preview_person_is_made_hidden_and_nothing_the_operator_has_can_see_or_change_it(world):
    core, portal = world
    pv = core.previewer
    assert not pv.enabled() and not pv.status()["exists"]
    pv.enable("user")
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
    _, mname = join(core, "visitor@example.com", PW)                            # a visitor who joined by e-mail: the only kind that ever has a session now
    s = portal.login(mname, PW)
    assert portal.state(s)["preview"] == {"on": True, "you": True}
    assert portal.overview() == []                                              # and it is not among the people signed in
    other = portal.login("alice", ALICE)
    assert portal.state(other)["preview"] == {"on": True, "you": False}
    assert [o["user"] for o in portal.overview()] == ["alice"]
    with pytest.raises(PreviewError, match="already"):
        core.previewer._make("user")


def test_only_an_ordinary_role_can_be_given_to_it(world):
    core, _ = world
    for bad in ("admin", "auditor"):
        with pytest.raises(PreviewError, match="ordinary role"):
            core.previewer.enable(bad)
    with pytest.raises(PreviewError, match="no such role"):
        core.previewer.enable("nope")
    assert core.previewer.uid() == "" and {r["name"] for r in core.previewer.roles()} == {"user", "mint", "kiosk"}


def test_a_person_already_called_preview_stops_it_being_made(world):
    core, _ = world
    core.accounts.create("Preview", ALICE, "user")                              # a real one: not touched, and nothing is made beside it
    with pytest.raises(PreviewError, match="already a person called Preview"):
        core.previewer.enable("user")
    assert [u["name"] for u in core.users()] == ["Preview"]


def test_its_console_is_a_limited_one_and_never_the_developers_page(world, web):
    core, _ = world
    c, app = web
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    assert c.post("/api/dev/preview/on", json={"role": "user"}).status_code == 200
    _, mname = join(core, "visitor@example.com", PW)
    v = visitor(app)
    r = v.post("/api/portal/login", json={"name": "visitor@example.com", "password": PW})
    assert r.status_code == 200 and r.json()["user"]["kind"] == "user" and r.json()["preview"] == {"on": True, "you": True}
    assert "vmos" in v.cookies                                                  # it gets a console of its own: the limited one
    assert v.get("/api/system/info").json()["preview_self"]["name"] == mname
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
    assert r.status_code == 400 and "Public Preview" in r.json()["detail"]
    assert visitor(app).post("/api/portal/login", json={"name": "Preview", "password": PW}).status_code == 401       # the shared account itself: never a way in


def test_the_machines_page_gives_and_takes_back_a_machine_and_the_visitors_console_cannot(world, web):
    core, portal = world
    c, app = web
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    assert c.post("/api/dev/preview/on", json={}).status_code == 200                      # no role needed: it defaults to an ordinary one
    vid = core.create_vm("Demo box", 0.01, 256, 1)["id"]
    r = c.get("/api/vms").json()
    assert r["preview_person"] == {"exists": True, "on": True} and not any(v["given_to_preview"] for v in r["vms"])
    assert c.post(f"/api/vms/{vid}/preview", json={"admin_password": "nope"}).status_code in (400, 401, 403)
    assert c.post(f"/api/vms/{vid}/preview", json={"admin_password": ADM}).status_code == 200
    r = c.get("/api/vms").json()
    assert next(v for v in r["vms"] if v["id"] == vid)["given_to_preview"] is True and next(v for v in r["vms"] if v["id"] == vid)["private"] is False
    assert c.get("/api/dev/preview").json()["machines"] == [{"id": vid, "name": "Demo box", "state": "dormant", "alone": False, "given": True, "held": ""}]
    join(core, "visitor@example.com", PW)
    v = visitor(app)
    assert v.post("/api/portal/login", json={"name": "visitor@example.com", "password": PW}).status_code == 200
    assert [m["id"] for m in v.get("/api/vms").json()["vms"]] == [vid]                                    # it sees its machine in its console, and nobody else's
    for path in (f"/api/vms/{vid}/preview", f"/api/vms/{vid}/preview/take"):
        r = v.post(path, json={"admin_password": ADM})
        assert r.status_code == 403 and r.json()["error"] == "This Action is Not Allowed", path
    d = v.post(f"/api/vms/{vid}/delete", json={"admin_password": ""})
    assert d.status_code in (400, 403) and "This Action is Not Allowed" in str(d.json())
    assert core.index.vm(vid)["name"] == "Demo box"                                                       # still there
    assert c.post(f"/api/vms/{vid}/preview/take", json={"admin_password": ADM}).json() == {"signed_out": 1}
    assert v.get("/api/vms").status_code in (401, 403)                                                    # signed out
    assert next(x for x in c.get("/api/vms").json()["vms"] if x["id"] == vid)["given_to_preview"] is False


def test_turning_it_off_signs_everyone_out_and_blocks_sign_in_and_turning_it_on_brings_it_back(world, web):
    core, _ = world
    c, app = web
    pv = core.previewer
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    assert c.post("/api/dev/preview/on", json={"role": "user"}).status_code == 200
    join(core, "visitor@example.com", PW)
    v = visitor(app)
    assert v.post("/api/portal/login", json={"name": "visitor@example.com", "password": PW}).status_code == 200
    assert pv.status()["sessions"] == 1
    assert c.post("/api/dev/preview/off", json={}).json() == {"signed_out": 1}
    assert not pv.enabled() and pv.status()["exists"]
    assert v.get("/api/vms").status_code in (401, 403)                           # signed out
    assert visitor(app).post("/api/portal/login", json={"name": "visitor@example.com", "password": PW}).status_code == 401    # blocked while off
    with pytest.raises(PreviewError, match="not switched on"):
        pv.add_note("visitor@example.com", "comment", "hello")
    assert c.post("/api/dev/preview/on", json={}).status_code == 200             # turned on again: the account and its members are kept
    assert pv.enabled()
    assert visitor(app).post("/api/portal/login", json={"name": "visitor@example.com", "password": PW}).status_code == 200


# ---- revert ---------------------------------------------------------------------------------------------------------------------------

def test_revert_deletes_what_only_preview_can_open_but_keeps_the_machine_it_was_given_other_peoples_machines_and_the_comments(world):
    core, portal = world
    pv = core.previewer
    pv.enable("user")
    uid = pv.uid()
    own = core.create_vm("Made by Preview", 0.01, 256, 1, owner=uid)["id"]       # sealed for Preview alone, as when a visitor gives a machine to itself
    given = core.create_vm("Demo box", 0.01, 256, 1)["id"]
    core.give_to_preview(given, ADM)
    alice = core.accounts.create("alice", ALICE, "user")
    made = core.create_vm("Shared with Alice", 0.01, 256, 1, owner=alice["id"], recovery=True)
    pair = made["id"]
    core.accounts.give(pair, uid, core.accounts.open_recovery(pair, made["recovery_code"]))      # a machine Preview can open but Alice can as well
    s = portal.login("Preview", PW)
    pv.add_note("Preview", "idea", "Please add dark mode", key=s.sid)
    assert {m["id"]: m["alone"] for m in pv.status()["machines"]} == {own: True, pair: False, given: False}
    r = pv.revert()
    assert r["deleted"] == 1 and r["note"] == ""
    assert portal.sessions.get(s.token) is None                                  # signed out
    with pytest.raises(KeyError):
        core.index.vm(own)                                                       # what it made itself is gone ...
    assert core.index.vm(pair)["name"] == "Shared with Alice"                    # ... Alice's is not ...
    assert core.index.vm(given)["name"] == "Demo box" and pv.is_given(given)     # ... and neither is the machine you gave it
    st = pv.status()
    assert {m["id"] for m in st["machines"]} == {given, pair} and st["reverted"] > 0
    assert st["total"] == 1 and st["comments"][0]["body"] == "Please add dark mode"               # the comments stay
    assert portal.login("Preview", PW).uid == uid                                # same person, same password
    assert any(e.get("event") == "preview.reverted" for e in core.audit_view(50)["events"])


def test_revert_while_it_is_off_keeps_it_off_and_gives_it_no_machine_of_its_own(world):
    core, portal = world
    pv = core.previewer
    pv.enable("user")
    assert pv.status()["machines"] == []                                         # a role never builds it a machine now: you give it one
    pv.disable()
    pv.revert()
    assert not pv.enabled() and pv.status()["machines"] == []
    pv.enable()
    assert pv.enabled() and pv.status()["machines"] == [] and pv.status()["provision"] is None


# ---- a machine given to Preview ---------------------------------------------------------------------------------------------------------

def test_a_machine_given_to_preview_stays_the_administrators_and_preview_opens_it_from_the_portal(world):
    core, portal = world
    pv = core.previewer
    vid = core.create_vm("Demo box", 0.01, 256, 1)["id"]
    with pytest.raises(PreviewError, match="Make the Preview person first"):
        core.give_to_preview(vid, ADM)                                           # nobody to give it to yet
    pv.enable("user")
    with pytest.raises(Exception):
        core.give_to_preview(vid, "not the admin password")                      # it needs the admin password, and nothing changed
    assert not pv.is_given(vid)
    core.give_to_preview(vid, ADM)
    core.give_to_preview(vid, ADM)                                               # again: still given once
    assert pv.given() == [vid] and not core.accounts.keyed(vid) and pv.owns(vid) and vid in pv.own_ids()
    assert [(m["id"], m["given"], m["alone"]) for m in pv.status()["machines"]] == [(vid, True, False)]
    s = portal.login("Preview", PW)
    assert [m["id"] for m in portal.state(s)["machines"]] == [vid]
    portal.enter(s, vid)
    assert core.runtime.active == vid and portal.runs[s.token] == vid            # it woke without a key of Preview's: it was never sealed
    assert core.snapshot(vid)["id"]                                              # and it is still the administrator's: restore points, no "belongs to a person"
    with pytest.raises(Exception, match="backed up by the people who run Yado One"):
        portal.backup(s, vid)
    assert any(e.get("event") == "preview.given" for e in core.audit_view(50)["events"])


def test_taking_a_machine_back_signs_preview_out_and_leaves_the_machine_as_it_was(world):
    core, portal = world
    pv = core.previewer
    pv.enable("user")
    vid = core.create_vm("Demo box", 0.01, 256, 1)["id"]
    other = core.create_vm("Other", 0.01, 256, 1)["id"]
    core.give_to_preview(vid, ADM)
    s = portal.login("Preview", PW)
    portal.enter(s, vid)
    with pytest.raises(Exception):
        core.take_from_preview(vid, "not the admin password")
    assert pv.is_given(vid)
    assert core.take_from_preview(vid, ADM) == {"signed_out": 1}
    assert not pv.is_given(vid) and not pv.owns(vid) and portal.sessions.get(s.token) is None
    assert core.index.vm(vid)["name"] == "Demo box"
    s2 = portal.login("Preview", PW)
    assert portal.state(s2)["machines"] == []
    with pytest.raises(PreviewError, match="not one Preview was given"):
        core.take_from_preview(other, ADM)


def test_a_given_machine_goes_back_to_how_it_was_given_once_a_day_and_not_before(world):
    core, portal = world
    from vmos.previewer import RESET_HOURS
    pv = core.previewer
    pv.enable("user")
    vid = core.create_vm("Demo box", 0.02, 256, 1)["id"]
    st = core._store(vid)
    st.write(0, b"BASELINE" * 512)
    st.flush()
    t = [1_800_000_000.0]
    pv.now = lambda: t[0]
    core.give_to_preview(vid, ADM)
    sid = pv.reset_point(vid)
    assert sid and pv.last_reset(vid) == t[0]
    assert any(s["id"] == sid and s["protected"] for s in core.snapshots(vid))     # the baseline is kept safe from rotation
    st.write(0, b"CHANGED!" * 512)                                                 # a visitor's change
    st.flush()
    t[0] += RESET_HOURS * 3600 - 60                                                # not quite a day yet
    pv.tick()
    assert core._store(vid).read(0, 4096) == b"CHANGED!" * 512
    assert pv.last_reset(vid) == t[0] - (RESET_HOURS * 3600 - 60)                  # untouched
    t[0] += 120                                                                    # now it is overdue
    pv.tick()
    assert core._store(vid).read(0, 4096) == b"BASELINE" * 512                     # back to how it was given
    assert pv.last_reset(vid) == t[0]
    assert any(e.get("event") == "preview.auto_reset" and e.get("vm") == vid for e in core.audit_view(50)["events"])


def test_an_awake_given_machine_is_stopped_before_it_is_reset(world):
    core, portal = world
    from vmos.previewer import RESET_HOURS
    pv = core.previewer
    pv.enable("user")
    vid = core.create_vm("Demo box", 0.02, 256, 1)["id"]
    t = [1_800_000_000.0]
    pv.now = lambda: t[0]
    core.give_to_preview(vid, ADM)
    s = portal.login("Preview", PW)
    portal.enter(s, vid)
    assert core.is_running(vid)
    t[0] += RESET_HOURS * 3600 + 60
    pv.tick()
    assert not core.is_running(vid)


def test_taking_a_machine_back_stops_its_automatic_resets(world):
    core, portal = world
    from vmos.previewer import RESET_HOURS
    pv = core.previewer
    pv.enable("user")
    vid = core.create_vm("Demo box", 0.02, 256, 1)["id"]
    t = [1_800_000_000.0]
    pv.now = lambda: t[0]
    core.give_to_preview(vid, ADM)
    assert pv.reset_point(vid)
    core.take_from_preview(vid, ADM)
    assert pv.reset_point(vid) == "" and pv.last_reset(vid) == 0
    core.give_to_preview(vid, ADM)                                                 # given again later: its own fresh baseline
    assert pv.reset_point(vid) and pv.last_reset(vid) == t[0]


def test_a_machine_trouble_resetting_does_not_stop_the_sweep_or_raise_to_the_caller(world):
    core, portal = world
    from vmos.previewer import RESET_HOURS
    pv = core.previewer
    pv.enable("user")
    bad = core.create_vm("Bad box", 0.02, 256, 1)["id"]
    good = core.create_vm("Good box", 0.02, 256, 1)["id"]
    t = [1_800_000_000.0]
    pv.now = lambda: t[0]
    core.give_to_preview(bad, ADM)
    core.give_to_preview(good, ADM)
    pv._set(f"resetpoint:{bad}", "not-a-real-snapshot-id")                         # simulate a baseline that can no longer be restored
    core.index.save()
    t[0] += RESET_HOURS * 3600 + 60
    pv.tick()                                                                      # must not raise
    assert pv.last_reset(bad) == t[0] - (RESET_HOURS * 3600 + 60)                  # left overdue: tried again next time
    assert pv.last_reset(good) == t[0]
    assert any(e.get("event") == "preview.auto_reset_failed" and e.get("vm") == bad for e in core.audit_view(50)["events"])


def test_only_a_plain_machine_of_the_administrators_can_be_given(world):
    core, portal = world
    pv = core.previewer
    pv.enable("user")
    alice = core.accounts.create("alice", ALICE, "user")
    private = core.create_vm("Alice's", 0.01, 256, 1, owner=alice["id"])["id"]
    with pytest.raises(Exception, match="already belongs to a person"):
        core.give_to_preview(private, ADM)
    src = core.create_vm("A machine to copy", 0.01, 256, 1)["id"]
    tpl = core.make_template(src, "Shared", "", ADM)["vm_id"]                     # the sealed copy that new people are made from
    with pytest.raises(Exception, match="template"):
        core.give_to_preview(tpl, ADM)
    core.give_to_preview(src, ADM)                                               # the machine it was copied from is an ordinary machine again
    assert pv.given() == [src]


def test_a_visitor_can_use_the_machine_it_was_given_but_never_delete_it_hand_it_to_itself_or_rotate_its_restore_points(world):
    core, portal = world
    from vmos.previewer import NOT_ALLOWED, PREVIEW_CTX
    pv = core.previewer
    pv.enable("user")
    vid = core.create_vm("Demo box", 0.01, 256, 1)["id"]
    core.give_to_preview(vid, ADM)
    tok = PREVIEW_CTX.set(True)                                                  # as in a request that comes from the Preview sign-in's console
    try:
        for call in (lambda: core.delete_vm(vid, ""), lambda: core.assign_vm(vid, pv.uid(), False, ""), lambda: core.snapshot_override_rotate(vid, "")):
            with pytest.raises(Exception, match=NOT_ALLOWED):
                call()
        assert core.snapshot(vid)["id"]                                          # taking and restoring restore points is allowed
        made = core.create_vm("Its own", 0.01, 256, 1)["id"]
        pv.mark_made(made)
        core.delete_vm(made, "")                                                 # a machine it made itself is its to delete
    finally:
        PREVIEW_CTX.reset(tok)
    assert core.index.vm(vid)["name"] == "Demo box"


def test_the_machines_it_was_given_do_not_use_up_the_three_it_may_make(world):
    core, portal = world
    from vmos.previewer import MAX_MADE
    pv = core.previewer
    pv.enable("user")
    for i in range(MAX_MADE + 1):
        core.give_to_preview(core.create_vm(f"Given {i}", 0.01, 256, 1)["id"], ADM)
    pv.room_for_one_more()                                                       # given machines are not counted
    for i in range(MAX_MADE):
        pv.mark_made(core.create_vm(f"Made {i}", 0.01, 256, 1)["id"])
    with pytest.raises(PreviewError, match="allows"):
        pv.room_for_one_more()


def test_revert_with_nothing_made_says_so(world):
    core, _ = world
    with pytest.raises(PreviewError, match="not been made"):
        core.previewer.revert()


# ---- comments ---------------------------------------------------------------------------------------------------------------------------

@pytest.fixture
def clock(world):
    core, _ = world
    t = {"now": 1_000_000.0}
    core.previewer.now = lambda: t["now"]
    core.previewer.enable("user")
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
    gated = (("get", "/api/dev/preview"), ("post", "/api/dev/preview/on"), ("post", "/api/dev/preview/off"), ("post", "/api/dev/preview/revert"),
             ("post", "/api/dev/preview/comments/delete"))
    for m, u in gated:
        assert getattr(c, m)(u, **({"json": {}} if m == "post" else {})).status_code in (401, 403, 422), u               # closed until the admin password opens the page
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    st = c.get("/api/dev/preview").json()
    assert st["on"] is False and st["exists"] is False and {r["name"] for r in st["roles"]} == {"user", "mint", "kiosk"} and st["staging"] is False
    assert c.post("/api/dev/preview/on", json={"role": "admin"}).status_code == 400
    assert c.post("/api/dev/preview/on", json={"role": "user"}).status_code == 200
    assert c.get("/api/dev/preview").json()["on"] is True
    for u, body in (("/api/dev/preview/revert", {}), ("/api/dev/preview/comments/delete", {"all": True})):
        bad = c.post(u, json=body)
        assert bad.status_code == 400 and "Tick the box" in bad.json()["error"], u                                      # nothing happens without the tick
    assert visitor(app).post("/api/portal/login", json={"name": "Preview", "password": PW}).status_code == 401          # the shared account itself never signs in, right password or wrong


def test_visitors_and_the_administrator_leave_comments_and_the_developers_page_reads_and_deletes_them(world, web):
    core, _ = world
    c, app = web
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    assert c.post("/api/preview/comments", json={"kind": "idea", "text": "hello"}).status_code == 400          # not while it is off
    assert c.post("/api/dev/preview/on", json={"role": "user"}).status_code == 200
    join(core, "visitor@example.com", PW)
    v = visitor(app)
    assert v.post("/api/portal/comments", json={"kind": "comment", "text": "hello"}).status_code == 401         # signed in at the portal first
    assert v.post("/api/portal/login", json={"name": "visitor@example.com", "password": PW}).status_code == 200
    ok = v.post("/api/portal/comments", json={"kind": "idea", "text": "Make the menu smaller", "name": "Sam"})
    assert ok.status_code == 200 and v.post("/api/portal/comments", json={"kind": "idea", "text": "again"}).status_code == 400
    assert v.post("/api/portal/comments", json={"kind": "idea", "text": ""}).status_code == 422
    assert c.post("/api/preview/comments", json={"kind": "comment", "text": "from the administrator"}).status_code == 200
    notes = c.get("/api/dev/preview").json()["comments"]
    assert [(n["kind"], n["body"], n["name"]) for n in notes] == [("comment", "from the administrator", ""), ("idea", "Make the menu smaller", "Sam")]
    assert notes[0]["who"] == "Administrator"                                   # the visitor's own comment carries its own (hidden) account name, not "Preview"
    assert c.post("/api/dev/preview/comments/delete", json={"id": notes[0]["id"]}).json() == {"deleted": 1}
    assert c.post("/api/dev/preview/comments/delete", json={"all": True, "approved": True}).json() == {"deleted": 1}
    assert c.get("/api/dev/preview").json()["comments"] == []
    assert c.get("/api/system/info").json()["preview"] is True


def test_the_directory_services_lists_never_show_it_and_its_calls_answer_not_found(web, world):
    c, app = web
    core, _ = world
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    assert c.post("/api/dev/preview/on", json={"role": "user"}).status_code == 200
    join(core, "visitor@example.com", PW)
    assert visitor(app).post("/api/portal/login", json={"name": "visitor@example.com", "password": PW}).status_code == 200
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
    assert c.post("/api/dev/preview/on", json={"role": "user"}).status_code == 200
    join(core, "visitor@example.com", PW)
    v = visitor(app)
    assert v.post("/api/portal/login", json={"name": "visitor@example.com", "password": PW}).status_code == 200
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


def test_signing_in_as_preview_itself_is_always_refused_but_a_member_in_the_administrators_browser_gets_its_console(world, web):
    core, _ = world
    c, app = web
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    assert c.post("/api/dev/preview/on", json={"role": "user"}).status_code == 200
    assert c.post("/api/portal/login", json={"name": "Preview", "password": PW}).status_code == 401          # never a way in, even in the administrator's own browser
    join(core, "visitor@example.com", PW)
    assert c.post("/api/portal/login", json={"name": "visitor@example.com", "password": PW}).status_code == 200      # like signing in as anyone else: this browser is now that visitor's
    assert c.get("/api/users").status_code == 403 and c.get("/api/system/info").json()["preview_self"]


def test_even_if_its_role_became_an_administrator_role_the_preview_still_gets_no_console(world, web):
    core, portal = world
    c, app = web
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    assert c.post("/api/dev/preview/on", json={"role": "user"}).status_code == 200
    core.accounts.ix.x("UPDATE roles SET kind='admin' WHERE name='user'")                                 # forced from under it, as a bad edit of the database might
    join(core, "visitor@example.com", PW)
    v = visitor(app)
    r = v.post("/api/portal/login", json={"name": "visitor@example.com", "password": PW})
    assert r.status_code == 403 and r.json()["detail"] == "This Action is Not Allowed"
    assert "vmos" not in v.cookies and "vmos_u" not in v.cookies


def test_the_role_it_has_cannot_be_turned_into_an_administrator_role_or_deleted_from_under_it(web):
    c, app = web
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    assert c.post("/api/dev/preview/on", json={"role": "mint"}).status_code == 200
    r = c.patch("/api/roles/mint", json={"kind": "admin", "admin_password": ADM})
    assert r.status_code == 400 and "Public Preview" in r.json()["error"]
    r = c.post("/api/roles/mint/delete", json={"admin_password": ADM})
    assert r.status_code == 400 and "Public Preview" in r.json()["error"]
