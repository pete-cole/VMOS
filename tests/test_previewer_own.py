"""A machine a Public Preview visitor makes: theirs alone, small, with no network, and switched off and deleted twenty minutes after it was made."""
import threading

import pytest

from conftest import ADM
from test_previewer import H, PW, join, visitor, web, world            # noqa: F401
from test_previewer import _known_preview_password                     # noqa: F401
from test_previewer_console import pv                                  # noqa: F401
from vmos import previewgate
from vmos.core import NoRoom, VMOSError
from vmos.previewer import MADE_MINUTES, MADE_PER_HOUR, MAX_MADE_ALL, NOT_ALLOWED

NEW = {"name": "Mine", "size_gb": 1, "mem_mb": 512, "cpus": 1}


def later(core, secs):
    t = core.previewer.now() + secs
    core.previewer.now = core.signup.now = lambda: t


@pytest.fixture
def two(pv, web):                                                         # noqa: F811
    """Two visitors, each signed in, and the shared machine: (administrator, Ann, Ben, core, shared machine)."""
    c, ann, core, mid = pv
    ben = visitor(web[1])
    join(core, "ben@example.com", PW)
    assert ben.post("/api/portal/login", json={"name": "ben@example.com", "password": PW}).status_code == 200
    return c, ann, ben, core, mid


def make(v, **kw):
    r = v.post("/api/vms", json={**NEW, **kw})
    assert r.status_code == 200, r.text
    return r.json()


def test_it_is_powered_off_and_deleted_after_thirty_minutes_and_not_before(two):
    c, ann, ben, core, mid = two
    m = make(ann)
    assert MADE_MINUTES == 30 and abs(m["preview_until"] - core.previewer.now() - 1800) < 5
    assert ann.post(f"/api/vms/{m['id']}/open", json={}).status_code == 200 and core.is_running(m["id"])
    later(core, 29 * 60)
    core.previewer.expire_made()
    assert core.is_running(m["id"])
    d = core._vmdir(m["id"])
    assert d.is_dir()
    later(core, 61)
    assert ann.get(f"/api/vms/{m['id']}/snapshots").status_code == 403     # out of reach the second its time is over
    core.previewer.expire_made()
    assert not core.is_running(m["id"]) and not d.exists() and m["id"] not in [v["id"] for v in core.index.vms()]
    assert any(e.get("event") == "preview.made_deleted" for e in core.audit_view(50)["events"])
    assert core.index.vm(mid)                                              # the shared machine is not touched
    make(ann)                                                              # and there is room for another


def test_the_program_deletes_it_by_itself(two):
    import time
    c, ann, ben, core, mid = two
    m = make(ann)
    later(core, 31 * 60)
    for _ in range(80):                                                    # its own thread looks every five seconds
        if m["id"] not in [v["id"] for v in core.index.vms()]:
            return
        time.sleep(0.1)
    pytest.fail("still there")


def test_one_visitor_never_sees_or_reaches_anothers_machine(two):
    c, ann, ben, core, mid = two
    a = make(ann, name="ANN-SECRET")["id"]
    b = make(ben, name="BEN-SECRET")["id"]
    for v in (ann, ben):
        assert v.post("/api/portal/enter", json={"vm": a if v is ann else b}).status_code == 200
    assert core.is_running(a) or core.is_running(b)
    ids = lambda v: {m["id"] for m in v.get("/api/vms").json()["vms"]}                         # noqa: E731
    assert ids(ann) == {a, mid} and ids(ben) == {b, mid}
    assert {m["id"] for m in ben.get("/api/portal/me").json()["machines"]} == {b, mid}
    for p in previewgate.OPEN_GET:
        t = ben.get(p + ("?q=SECRET" if p.endswith("search") else "")).text
        assert "ANN-SECRET" not in t and a not in t, p
    for method, path, body in (("POST", f"/api/vms/{a}/open", {}), ("POST", f"/api/vms/{a}/delete", {"admin_password": ""}), ("PATCH", f"/api/vms/{a}", {"name": "x"}), ("GET", f"/api/vms/{a}/thumb", None),
                               ("GET", f"/api/vms/{a}/fs", None), ("GET", f"/api/vms/{a}/snapshots", None), ("POST", f"/api/vms/{a}/snapshots", {}), ("POST", f"/api/vms/{a}/install-done", {}),
                               ("GET", f"/api/console?vm={a}", None), ("POST", f"/api/workspace/poweroff?vm={a}", {}), ("POST", f"/api/workspace/suspend?vm={a}", {})):
        r = ben.request(method, path, json=body)
        assert r.status_code == 403 and r.json()["detail"] == NOT_ALLOWED, path
    assert ben.post("/api/portal/enter", json={"vm": a}).status_code >= 400
    with pytest.raises(Exception):
        with ben.websocket_connect(f"/api/console/ws?vm={a}", headers={"origin": "https://testserver"}) as ws:
            ws.receive_bytes()
    row = next(v for v in c.get("/api/vms").json()["vms"] if v["id"] == a)                     # the administrator sees whose it is; visitors never do
    assert row["preview_by"] == "visitor@example.com" and "@" not in ben.get("/api/vms").text and "@" not in ann.get("/api/vms").text


def test_it_is_small_has_no_network_and_nothing_else_asked_for_counts(two):
    c, ann, ben, core, mid = two
    m = make(ann, size_gb=4000, mem_mb=200000, cpus=64, internet=True, owner="somebody", recovery=True)
    assert m["size"] == 16 << 30 and m["mem"] == 4096 and m["cpus"] == 2 and "recovery_code" not in m
    assert core.vm_settings(m["id"])["internet"] is False and not core.accounts.keyed(m["id"])
    assert ann.patch(f"/api/vms/{m['id']}", json={"internet": True}).status_code == 400
    assert ann.patch(f"/api/vms/{m['id']}", json={"mem_mb": 65536}).status_code == 400
    assert ann.patch(f"/api/vms/{m['id']}", json={"name": "Renamed"}).status_code == 200


def test_one_at_a_time_so_many_an_hour_and_so_many_in_all(two):
    c, ann, ben, core, mid = two
    first = make(ann)["id"]
    r = ann.post("/api/vms", json=NEW)
    assert r.status_code == 400 and "one machine of your own" in r.text
    assert ann.post(f"/api/vms/{first}/delete", json={"admin_password": ""}).status_code == 200          # it is theirs to delete sooner
    for _ in range(MADE_PER_HOUR - 1):
        ann.post(f"/api/vms/{make(ann)['id']}/delete", json={"admin_password": ""})
    assert "last hour" in ann.post("/api/vms", json=NEW).text
    for i in range(MAX_MADE_ALL):
        core.previewer.mark_made(core.create_vm(f"m{i}", 0.01, 256, 1)["id"], f"someone{i}")
    assert "Other visitors" in ben.post("/api/vms", json=NEW).text


def test_two_requests_at_once_still_make_one_machine(two):
    c, ann, ben, core, mid = two
    uid = next(u for u, m in core.previewer.members().items() if m["email"] == "ben@example.com")
    out = []
    def go():
        try:
            out.append(core.create_for_visitor(uid, "x", 0.02, 256, 1)["id"])
        except Exception:
            pass
    ts = [threading.Thread(target=go) for _ in range(6)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(out) == 1 and core.previewer.made() == out


def test_the_installer_disc_goes_in_and_a_disk_image_or_a_windows_disc_is_refused(two, monkeypatch):
    c, ann, ben, core, mid = two
    from vmos import fetcher
    d = core.cfg.images_dir
    d.mkdir(parents=True, exist_ok=True)
    (d / "linux.iso").write_bytes(b"\0" * 32769 + b"CD001" + b"\0" * 200000)
    (d / "disk.img").write_bytes(b"\0" * 4096)
    monkeypatch.setattr(fetcher, "not_installer", lambda p: "")
    monkeypatch.setattr(fetcher, "firmware_for", lambda p: "bios")
    assert "installer disc" in ann.post("/api/vms", json={**NEW, "iso_image": "disk.img"}).text
    monkeypatch.setattr(fetcher, "is_windows_disc", lambda p: True)
    assert "Windows machine" in ann.post("/api/vms", json={**NEW, "iso_image": "linux.iso"}).text
    monkeypatch.setattr(fetcher, "is_windows_disc", lambda p: False)
    m = make(ann, iso_image="linux.iso")
    assert m["has_cdrom"] and core._store(m["id"], "cdrom").read(32769, 5) == b"CD001" and m["id"] not in core._cloning
    assert ann.post(f"/api/vms/{m['id']}/install-done", json={}).json()["ejected"] is True
    ann.post(f"/api/vms/{m['id']}/delete", json={"admin_password": ""})
    monkeypatch.setattr(core, "_copy_raw", lambda *a, **k: (_ for _ in ()).throw(OSError("full")))
    with pytest.raises(OSError):
        ann.post("/api/vms", json={**NEW, "iso_image": "linux.iso"})
    assert core.previewer.made() == [] and not core._cloning                # nothing half made stays behind


def test_it_goes_with_its_visitor_and_with_a_revert(two):
    c, ann, ben, core, mid = two
    make(ann)
    b = make(ben)["id"]
    uid = next(u for u, m in core.previewer.members().items() if m["email"] == "visitor@example.com")
    core.signup.remove(uid)
    core.previewer.expire_made()
    assert core.previewer.made() == [b]
    assert c.post("/api/dev/preview/revert", json={"approved": True}).status_code == 200
    assert core.previewer.made() == [] and core.index.vm(mid)


def test_starting_one_never_stops_somebody_elses_and_the_reason_names_nobody(two, monkeypatch):
    c, ann, ben, core, mid = two
    a, b = make(ann, name="ANN-SECRET")["id"], make(ben)["id"]
    monkeypatch.setattr(core, "multi_on", lambda: False)
    assert ann.post(f"/api/vms/{a}/open", json={}).status_code == 200
    r = ben.post(f"/api/vms/{b}/open", json={})
    assert r.status_code == 400 and "ANN-SECRET" not in r.text and core.is_running(a)
    monkeypatch.setattr(core, "open_vm", lambda *x, **k: (_ for _ in ()).throw(NoRoom("Turn off “ANN-SECRET” first")))
    r = ben.post(f"/api/vms/{b}/open", json={})
    assert r.status_code == 400 and "ANN-SECRET" not in r.text


def test_a_deletion_that_fails_is_tried_again_and_the_administrator_cannot_hand_it_on(two, monkeypatch):
    c, ann, ben, core, mid = two
    m = make(ann)["id"]
    alice = core.create_user("alice", "Alice-Pass-2026!x", "user", ADM)["id"]
    for call in (lambda: core.give_to_preview(m, ADM), lambda: core.assign_vm(m, alice, False, ADM)):
        with pytest.raises(VMOSError, match="deleted by itself"):
            call()
    later(core, 1801)
    real = core._purge_vm
    monkeypatch.setattr(core, "_purge_vm", lambda v: (_ for _ in ()).throw(OSError("busy")))
    core.previewer.expire_made()
    core.previewer.expire_made()
    assert not core.previewer.owns(m, next(iter(core.previewer.members())))
    monkeypatch.setattr(core, "_purge_vm", real)
    core.previewer.expire_made()
    assert core.previewer.made() == []
