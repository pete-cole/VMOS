"""What a machine shared with the Public Preview goes back to: every 24 hours, and whenever a visitor's own time is over, nothing a visitor did is left on it for the next one."""
import json

import pytest

from conftest import ADM
from test_previewer import H, PW, join, visitor, web, world            # noqa: F401
from test_previewer import _known_preview_password                     # noqa: F401
from test_previewer_console import pv                                  # noqa: F401
from vmos.core import VMOSError
from vmos.previewer import RESET_HOURS

DAY = RESET_HOURS * 3600


def later(core, secs):
    t = core.previewer.now() + secs
    core.previewer.now = core.signup.now = lambda: t


def put(core, vid, word):
    st = core._store(vid)
    st.write(0, word * (4096 // len(word)))
    st.flush()


def head(core, vid):
    return core._store(vid).read(0, 8)


def test_the_disk_settings_and_everything_around_them_go_back(pv):           # noqa: F811
    c, v, core, mid = pv
    was = core.vm_settings(mid)
    r = v.patch(f"/api/vms/{mid}", json={"name": "DEFACED", "mem_mb": 2048, "cpus": 2})
    assert r.status_code == 200, r.text
    put(core, mid, b"VISITOR!")
    core._put_overlay(mid, "/etc/motd", b"queued", kind="edit", base_sha="", fsid="f", rel="etc/motd")
    (core._vmdir(mid) / "thumb.enc").write_bytes(b"x")
    core._store(mid, "nvram").write(0, b"BOOTEVIL" * 512) if (core._vmdir(mid) / "nvram").is_dir() else None
    later(core, DAY + 60)
    core.previewer.tick()
    assert head(core, mid) == bytes(8) and core.vm_settings(mid) == was
    assert core.index.overlay_latest(mid) == [] and not list((core._vmdir(mid) / "overlay").glob("*"))
    assert not (core._vmdir(mid) / "thumb.enc").exists()
    assert not core.previewer.held(mid) and core.roll_status(mid) is None


def test_the_next_visitor_cannot_go_back_to_what_the_last_one_left(pv):       # noqa: F811
    c, v, core, mid = pv
    base = core.previewer.reset_point(mid)
    for _ in range(3):                                                        # day after day, with no pile of old points
        put(core, mid, b"SECRET-1")
        assert v.post(f"/api/vms/{mid}/snapshots", json={}).status_code == 200
        put(core, mid, b"SECRET-2")
        later(core, DAY + 60)
        core.previewer.tick()
        assert [s["id"] for s in core.snapshots(mid)] == [base] and head(core, mid) == bytes(8)
        assert [p.name for p in (core._vmdir(mid) / "disk0" / "snap").iterdir()] == [f"{base}.undo"]
    core.stores.pop((mid, "disk0")).close()                                   # and it holds after the disk is opened afresh
    assert head(core, mid) == bytes(8)


def test_a_locked_point_is_kept_for_the_administrator_and_hidden_from_visitors(pv):     # noqa: F811
    c, v, core, mid = pv
    put(core, mid, b"SECRET-1")
    sid = core.snapshot(mid)["id"]
    core.protect(mid, sid, ADM)
    later(core, DAY + 60)
    core.previewer.tick()
    assert sid in [s["id"] for s in core.snapshots(mid)] and head(core, mid) == bytes(8)
    assert [s["id"] for s in v.get(f"/api/vms/{mid}/snapshots").json()["snapshots"]] == [core.previewer.reset_point(mid)]
    for how in ("restore", "rollback"):
        assert "Not Allowed" in v.post(f"/api/vms/{mid}/snapshots/{sid}/{how}", json={}).text
    assert head(core, mid) == bytes(8)


def test_the_points_from_before_it_was_given_are_not_shown_to_visitors(pv):   # noqa: F811
    c, v, core, mid = pv
    vid = core.create_vm("Second demo", 0.02, 512, 1)["id"]
    put(core, vid, b"PRIVATE!")
    old = core.snapshot(vid)["id"]
    core.give_to_preview(vid, ADM)
    assert old not in v.get(f"/api/vms/{vid}/snapshots").text
    assert v.post(f"/api/vms/{vid}/snapshots/{old}/restore", json={}).status_code == 400


def test_a_visitors_time_running_out_resets_it_at_once(pv):                   # noqa: F811
    c, v, core, mid = pv
    p, t0 = core.previewer, core.previewer.now()
    uid, _ = join(core, "late@example.com", PW)
    d = dict(p.members())
    for u in d:
        d[u] = {**d[u], "at": t0 + (3600 if u == uid else 10 * DAY)}
    p._set("members", json.dumps(d))
    p.now = lambda: t0 + DAY + 60
    p.tick()                                                                  # the daily one
    put(core, mid, b"LATEEDIT")
    p.now = core.signup.now = lambda: t0 + DAY + 3700
    assert core.signup.expire_stale() == 1
    assert head(core, mid) == bytes(8) and p.last_reset(mid) == t0 + DAY + 3700


def test_a_damaged_point_closes_the_machine_instead_of_handing_over_the_altered_disk(pv):      # noqa: F811
    c, v, core, mid = pv
    base = core.previewer.reset_point(mid)
    v.post(f"/api/vms/{mid}/snapshots", json={})
    put(core, mid, b"VANDAL!!")
    core._store(mid).snaps[-1]["damaged"] = True
    later(core, DAY + 60)
    core.previewer.tick()
    core.previewer.tick()
    assert core.previewer.reset_point(mid) == base and core.previewer.held(mid)
    assert sum(e.get("event") == "preview.auto_reset_failed" for e in core.audit_view(80)["events"]) == 1       # said once, not every five minutes
    assert v.post(f"/api/vms/{mid}/open", json={}).status_code == 403
    st = v.post("/api/portal/enter", json={"vm": mid}).json()
    assert st["awake"] is None and "clean copy" in st["note"] and not core.is_running(mid)
    assert c.get("/api/dev/preview").json()["machines"][0]["held"]            # and the administrator is told why
    core._store(mid).snaps[-1]["damaged"] = False                             # once it can be reset, it opens by itself
    core.previewer.tick()
    assert not core.previewer.held(mid) and head(core, mid) == bytes(8) and v.post(f"/api/vms/{mid}/open", json={}).status_code == 200


def test_what_a_visitor_may_change_is_limited_and_the_administrators_changes_stay(pv):         # noqa: F811
    c, v, core, mid = pv
    assert c.patch(f"/api/vms/{mid}", json={"internet": False, "mem_mb": 1024}).status_code == 200
    was = core.vm_settings(mid)
    for bad in ({"internet": True}, {"profile": "compat"}, {"disk": "virtio"}, {"display": "virtio"}, {"drivers": True}, {"mem_mb": 65536}, {"cpus": 32}):
        r = v.patch(f"/api/vms/{mid}", json=bad)
        assert r.status_code == 400 and "Public Preview" in r.text, bad
    assert core.vm_settings(mid) == was
    assert v.post(f"/api/vms/{mid}/install-done", json={}).status_code == 403                 # it would throw the install disc away for good
    later(core, DAY + 60)
    core.previewer.tick()
    assert core.vm_settings(mid) == was                                       # the network the administrator took away stays away


def test_a_machine_is_not_given_without_a_clean_point(world, monkeypatch):    # noqa: F811
    core, _ = world
    core.previewer.enable("user")
    vid = core.create_vm("Demo", 0.02, 256, 1)["id"]
    monkeypatch.setattr(core, "protect", lambda *a, **k: (_ for _ in ()).throw(VMOSError("no")))
    with pytest.raises(VMOSError, match="not given to Preview"):
        core.give_to_preview(vid, ADM)
    assert not core.previewer.is_given(vid) and not core.previewer.reset_point(vid)


def test_a_machine_given_before_this_existed_is_taken_as_it_is(pv):           # noqa: F811
    c, v, core, mid = pv
    for k in ("settings", "old"):
        core.index.kv_del(f"preview:{k}:{mid}")
    core.previewer.tick()
    assert core.previewer.settings(mid) == core.vm_settings(mid) and not core.previewer.held(mid)


def test_the_administrators_names_are_nowhere_in_what_a_visitor_can_read(pv):                # noqa: F811
    from vmos import previewgate
    c, v, core, mid = pv
    o = core.create_vm("PRIVATE-BOX", 0.02, 512, 1)["id"]
    core.make_template(o, "SECRETTPL", "SECRETNOTE", ADM)
    for p in previewgate.OPEN_GET:
        r = v.get(p + ("?q=PRIVATE" if p.endswith("search") else ""))
        assert r.status_code == 200, p
        assert not [k for k in ("PRIVATE-BOX", "SECRETTPL", "SECRETNOTE", "Golden Mint") if k in r.text], p
    assert v.get("/api/storage").json()["path"] == ""
    assert v.get("/api/templates").json()["templates"][0]["label"] == "Example template 1"


def test_it_can_be_given_with_an_open_admin_window_and_no_password_typed(web, world):        # noqa: F811
    c, _ = web
    core, _ = world
    core.previewer.enable("user")
    vid = core.create_vm("Demo", 0.02, 256, 1)["id"]
    r = c.post("/api/window/start", json={"kind": "admin", "minutes": 15, "admin_password": ADM})
    assert r.status_code == 200, r.text
    r = c.post(f"/api/vms/{vid}/preview", json={"admin_password": ""})
    assert r.status_code == 200, r.text
    assert core.previewer.reset_point(vid)
