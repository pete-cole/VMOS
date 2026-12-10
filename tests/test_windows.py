"""The admin window and the lock window: a signed-in console can type the admin password once and then make admin changes (or stay unlocked)
for 15 minutes, 30 minutes, 1 hour or 24 hours, and go back to normal at any time."""
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from vmos.adminwin import CHOICES, Windows
from vmos.api import create_app
from vmos.core import VMOS

H = {"X-VMOS": "1"}


# ---- the bookkeeping on its own ------------------------------------------------------------------------------------------------
class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


def make(**kw):
    clock, log = Clock(), []
    w = Windows(clock=clock, timers=False, on_start=lambda k, m: log.append(("start", k, m)), on_end=lambda k, m, why: log.append(("end", k, m, why)), **kw)
    return w, clock, log


def test_the_choices_are_the_four_the_screen_offers():
    assert CHOICES == (15, 30, 60, 1440)


def test_a_window_runs_for_its_time_and_then_ends_by_itself():
    w, clock, log = make()
    w.start("admin", "tok", 15, key="KEY")
    assert w.admin_key("tok") == "KEY" and w.left("admin", "tok") == 900
    clock.now += 899
    assert w.admin_key("tok") == "KEY"
    clock.now += 2
    assert w.admin_key("tok") is None and w.status("tok")["admin"]["open"] is False
    assert log == [("start", "admin", 15), ("end", "admin", 15, "expired")]


def test_a_window_belongs_to_one_console_only():
    w, _, _ = make()
    w.start("admin", "mine", 30, key="KEY")
    w.start("lock", "mine", 60)
    assert w.admin_key("other") is None and not w.lock_open("other") and w.lock_open("mine")
    assert w.admin_key("") is None and w.admin_key(None) is None


def test_back_to_normal_ends_one_or_both_and_says_why():
    w, _, log = make()
    w.start("admin", "t", 15, key="K")
    w.start("lock", "t", 1440)
    w.end("t", "admin")
    assert w.admin_key("t") is None and w.lock_open("t")
    w.end("t")
    assert not w.lock_open("t")
    w.end("t")                                                   # already normal: nothing happens, nothing is logged
    assert log == [("start", "admin", 15), ("start", "lock", 1440), ("end", "admin", 15, "reverted"), ("end", "lock", 1440, "reverted")]


def test_starting_again_replaces_the_old_window_and_only_the_listed_lengths_work():
    w, _, log = make()
    w.start("admin", "t", 15, key="K1")
    w.start("admin", "t", 60, key="K2")
    assert w.admin_key("t") == "K2" and w.left("admin", "t") == 3600
    assert log[-2:] == [("end", "admin", 15, "replaced"), ("start", "admin", 60)]
    for bad in (0, 5, 20, 61, 1441, -15):
        with pytest.raises(ValueError):
            w.start("admin", "t", bad, key="K")
    with pytest.raises(ValueError):
        w.start("other", "t", 15)
    with pytest.raises(ValueError):
        w.start("admin", "", 15)


def test_ending_the_session_or_locking_the_system_ends_every_window():
    w, _, log = make()
    w.start("admin", "a", 15, key="K")
    w.start("lock", "a", 30)
    w.start("admin", "b", 15, key="K")
    w.forget("a", "signed-out")
    assert w.admin_key("a") is None and not w.lock_open("a") and w.admin_key("b") == "K"
    w.clear("locked")
    assert w.admin_key("b") is None
    assert ("end", "admin", 15, "locked") in log and ("end", "lock", 30, "signed-out") in log


def test_the_timer_forgets_a_window_without_anyone_asking():
    w = Windows(timers=False)
    clock = Clock()
    w.clock = clock
    w.start("admin", "t", 15, key="KEY")
    clock.now += 10_000
    w.expire_due()                                               # what the timer thread calls at the moment the time is up
    assert w._w["admin"] == {}                                   # the key is not kept after its time


# ---- through the web API ---------------------------------------------------------------------------------------------------------
@pytest.fixture
def web(cfg):
    core = VMOS(cfg)
    app = create_app(cfg, core)
    c = TestClient(app)
    assert c.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H).status_code == 200
    yield c, core, app
    app.state.portal.stop()
    if core.vault.unlocked:
        core.lock()


def post(c, url, **body):
    return c.post(url, json=body, headers=H)


def start(c, kind, minutes, pw=ADM):
    return post(c, "/api/window/start", kind=kind, minutes=minutes, admin_password=pw)


def events(core, name):
    return [e for e in core.audit.read(500) if e["event"] == name]


def test_without_a_window_every_change_asks_for_the_password(web):
    c, core, _ = web
    r = post(c, "/api/fw/dns", servers=["9.9.9.9"], admin_password="")
    assert r.status_code == 401 and "admin password" in r.json()["error"].lower()
    r = post(c, "/api/fw/dns", servers=["9.9.9.9"])               # not even the field
    assert r.status_code == 401
    assert not any(e.get("action") == "fw.dns" for e in events(core, "admin.denied"))        # nothing typed is not a wrong guess
    assert c.get("/api/window", headers=H).json()["admin"]["open"] is False


def test_the_admin_password_opens_the_window_and_a_wrong_one_does_not(web):
    c, core, _ = web
    r = start(c, "admin", 30, pw="Wrong-Admin-1!zz")
    assert r.status_code == 401 and c.get("/api/window", headers=H).json()["admin"]["open"] is False
    assert start(c, "admin", 30, pw="").status_code == 401        # a window is opened by typing the password, nothing else
    r = start(c, "admin", 30)
    assert r.status_code == 200 and r.json()["admin"] == {"open": True, "minutes": 30, "left_s": r.json()["admin"]["left_s"]}
    assert 1795 <= r.json()["admin"]["left_s"] <= 1800 and r.json()["normal_minutes"] == 15
    assert events(core, "admin.window.start")[-1]["kind"] == "admin" and events(core, "admin.window.start")[-1]["minutes"] == 30
    r = start(c, "admin", 1440, pw="")                              # an open window cannot open or lengthen another one: only the typed password can
    assert r.status_code == 401 and c.get("/api/window", headers=H).json()["admin"]["minutes"] == 30


def test_changes_go_through_without_a_password_while_the_window_is_open_and_are_marked_in_the_log(web):
    c, core, _ = web
    start(c, "admin", 15)
    r = post(c, "/api/fw/dns", servers=["9.9.9.9"])
    assert r.status_code == 200, r.text
    assert c.get("/api/fw", headers=H).json()["policy"]["dns"] == ["9.9.9.9"]
    r = post(c, "/api/roles", name="contractor", label="Contractor", machine="none", net={"internet": "web", "peers": "none", "local": []}, admin_password="")
    assert r.status_code == 200, r.text
    ok = [e for e in events(core, "admin.ok") if e.get("via") == "window"]
    assert any(e["action"] == "fw.dns" for e in ok)
    assert all(ADM not in str(e) for e in core.audit.read(500))      # neither the password nor the key is ever written down
    assert core.audit.verify()[0]


def test_typing_the_password_still_works_while_a_window_is_open(web):
    c, _, _ = web
    start(c, "admin", 15)
    assert post(c, "/api/fw/dns", servers=["1.1.1.1"], admin_password=ADM).status_code == 200
    assert post(c, "/api/fw/dns", servers=["1.1.1.1"], admin_password="Wrong-Admin-1!zz").status_code == 401      # a typed password is always checked


def test_back_to_normal_asks_for_the_password_again_and_needs_no_password_to_do_it(web):
    c, core, _ = web
    start(c, "admin", 60)
    r = post(c, "/api/window/end", kind="admin")
    assert r.status_code == 200 and r.json()["admin"]["open"] is False
    r = post(c, "/api/fw/dns", servers=["9.9.9.9"])
    assert r.status_code == 401 and "admin password" in r.json()["error"].lower()
    assert events(core, "admin.window.end")[-1]["why"] == "reverted"


def test_a_window_that_ran_out_stops_working(web):
    c, core, _ = web
    start(c, "admin", 15)
    real = core.windows.clock
    core.windows.clock = lambda: real() + 901
    try:
        assert post(c, "/api/fw/dns", servers=["9.9.9.9"]).status_code == 401
        assert c.get("/api/window", headers=H).json()["admin"]["open"] is False
    finally:
        core.windows.clock = real
    assert events(core, "admin.window.end")[-1]["why"] == "expired"


def test_the_window_is_only_for_the_console_that_opened_it(web):
    c, core, app = web
    start(c, "admin", 24 * 60)
    other = TestClient(app)                                         # another browser, signed in with the volume password
    assert other.post("/api/unlock", json={"volume_password": VOL}, headers=H).status_code == 200
    assert other.get("/api/window", headers=H).json()["admin"]["open"] is False
    assert post(other, "/api/fw/dns", servers=["9.9.9.9"]).status_code == 401
    assert post(c, "/api/fw/dns", servers=["9.9.9.9"]).status_code == 200


def test_changing_a_password_always_asks_even_in_a_window(web):
    c, _, _ = web
    start(c, "admin", 60)
    assert post(c, "/api/credentials/volume", new_password="Another-Volume-9!word", admin_password="").status_code == 401
    assert post(c, "/api/credentials/admin", new_password="Another-Admin-9!word", admin_password="").status_code == 401
    assert post(c, "/api/credentials/admin", new_password="Another-Admin-9!word", admin_password=ADM).status_code == 200      # typed, so it works


def test_locking_the_system_ends_both_windows_and_unlocking_does_not_bring_them_back(web):
    c, core, _ = web
    start(c, "admin", 60)
    start(c, "lock", 60)
    assert post(c, "/api/lock").status_code == 200
    assert core.windows.status("x")["admin"]["open"] is False and core.windows._w["admin"] == {} and core.windows._w["lock"] == {}
    assert c.post("/api/unlock", json={"volume_password": VOL}, headers=H).status_code == 200
    st = c.get("/api/window", headers=H).json()
    assert st["admin"]["open"] is False and st["lock"]["open"] is False
    assert post(c, "/api/fw/dns", servers=["9.9.9.9"]).status_code == 401
    ends = [e for e in events(core, "admin.window.end") if e["why"] == "locked"]
    assert {e["kind"] for e in ends} == {"admin", "lock"}


def test_a_restart_forgets_every_window(cfg):
    core = VMOS(cfg)
    app = create_app(cfg, core)
    c = TestClient(app)
    c.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H)
    start(c, "admin", 1440)
    app.state.portal.stop()
    core.lock()
    core2 = VMOS(cfg)                                                # the server starts again: nothing was written to disk
    assert core2.windows.status("anything")["admin"]["open"] is False
    assert not any("window" in p.name for p in cfg.vault_dir.rglob("*"))


def test_a_window_works_for_a_snapshot_signature_too(web):
    c, core, _ = web
    vm = core.create_vm("Mint", 0.01, 64, 1)
    core._store(vm["id"]).write(0, b"GOOD" * 100)
    s1 = post(c, f"/api/vms/{vm['id']}/snapshots").json()
    start(c, "admin", 15)
    assert post(c, f"/api/vms/{vm['id']}/snapshots/{s1['id']}/protect").status_code == 200       # signed with the window's key
    snap = next(s for s in c.get(f"/api/vms/{vm['id']}/snapshots", headers=H).json()["snapshots"] if s["id"] == s1["id"])
    assert snap["protected"]


def test_only_the_four_lengths_are_accepted(web):
    c, _, _ = web
    for bad in (5, 20, 90, 0, 1441):
        r = start(c, "admin", bad)
        assert r.status_code == 400 and "15 minutes" in r.json()["error"]
    assert post(c, "/api/window/start", kind="other", minutes=15, admin_password=ADM).status_code == 422


# ---- the lock window -----------------------------------------------------------------------------------------------------------
@pytest.fixture
def quick(cfg):
    cfg.session_idle_s = 2                                           # a console that locks after two idle seconds, so the test can watch it
    core = VMOS(cfg)
    app = create_app(cfg, core)
    c = TestClient(app)
    assert c.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H).status_code == 200
    yield c, core, app
    app.state.portal.stop()
    if core.vault.unlocked:
        core.lock()


def test_a_console_locks_when_idle_unless_a_lock_window_is_open(quick):
    c, core, _ = quick
    assert start(c, "lock", 15, pw="").status_code == 401            # loosening the lock needs the admin password
    assert start(c, "lock", 15, pw="Wrong-Admin-1!zz").status_code == 401
    r = start(c, "lock", 15)
    assert r.status_code == 200 and r.json()["lock"]["open"] and r.json()["lock"]["minutes"] == 15
    time.sleep(2.6)                                                  # longer than the idle time
    assert c.get("/api/window", headers=H).status_code == 200        # still signed in
    assert c.get("/api/status", headers=H).json()["unlocked"] is True
    # back to normal: no password, and the console is then locked by the usual idle rule
    assert post(c, "/api/window/end", kind="lock").status_code == 200
    time.sleep(2.6)
    assert c.get("/api/vms", headers=H).status_code == 401
    assert c.get("/api/status", headers=H).json()["unlocked"] is False
    ends = events(core, "admin.window.end")
    assert any(e["kind"] == "lock" and e["why"] == "reverted" for e in ends)


def test_the_sign_in_lasts_as_long_as_the_lock_window_and_goes_back_to_the_usual_time(quick):
    c, _, _ = quick
    r = start(c, "lock", 60)
    assert "Max-Age=3600" in r.headers["set-cookie"] and "HttpOnly" in r.headers["set-cookie"]      # the browser keeps the cookie for the window
    r = post(c, "/api/window/end", kind="lock")
    assert "Max-Age=2" in r.headers["set-cookie"]                                                  # usual idle time again (two seconds in this test)
    r = post(c, "/api/window/end", kind="all")
    assert "set-cookie" not in r.headers                                                           # no lock window was open: nothing to tighten, nothing to loosen


def test_without_a_lock_window_the_console_locks_after_the_idle_time(quick):
    c, _, _ = quick
    assert c.get("/api/window", headers=H).status_code == 200
    time.sleep(2.6)
    assert c.get("/api/window", headers=H).status_code == 401


def test_an_open_admin_window_lets_you_open_a_lock_window_without_typing_again(quick):
    c, core, _ = quick
    start(c, "admin", 15)
    assert start(c, "lock", 30, pw="").status_code == 200
    assert any(e.get("via") == "window" and e["action"] == "window.lock" for e in events(core, "admin.ok"))


def test_a_lock_window_ends_when_the_console_session_does(quick):
    c, core, _ = quick
    start(c, "lock", 15)
    assert post(c, "/api/lock").status_code == 200
    assert core.windows._w["lock"] == {}


# ---- the screen ----------------------------------------------------------------------------------------------------------------
STATIC = Path(__file__).resolve().parents[1] / "vmos" / "static"


def test_the_key_button_the_prompt_and_the_guide_page_are_wired_together():
    main = (STATIC / "js" / "main.js").read_text()
    assert "windowButton()" in main and 'from "./adminwin.js"' in main
    win = (STATIC / "js" / "adminwin.js").read_text()
    for t in ("15 minutes", "30 minutes", "1 hour", "24 hours", "Back to normal", "Open admin window", "Keep unlocked"):
        assert t in win, t
    assert 'guideUrl("windows")' in win and (STATIC / "guide" / "windows.html").exists()
    dom = (STATIC / "js" / "dom.js").read_text()
    assert "adminHook.open()" in dom and "After this, stop asking for" in dom and "WINDOW_PW" in dom         # no question while the window is open
    api_js = (STATIC / "js" / "api.js").read_text()
    assert 'k === "admin_password" && v === WINDOW_PW ? ""' in api_js                                      # the stand-in is sent as an empty password
    kit = (STATIC / "js" / "views" / "netkit.js").read_text()
    assert "askAdmin(why)" in kit and "HOLD_MS" not in kit and "Keep firewall editing unlocked" not in kit   # the firewall uses the same window as everything else


def test_the_patch_and_set_aside_boxes_do_not_ask_for_a_password_while_an_admin_window_is_open():
    js = (STATIC / "js" / "views" / "vpatch.js").read_text()
    assert 'import { api, WINDOW_PW } from "../api.js"' in js and "adminHook.open()" in js and "i.value = WINDOW_PW" in js
    assert "The admin window has closed" in js and js.count("windowGone(pw,") == 2                      # both boxes explain a window that closed while they were open
