"""Rolling a machine back to a restore point of a big disk takes minutes. It runs on its own, and the person watches: the step it is on, how far, how long is left, and
the machine cannot be started (or changed) until it has finished."""
import threading
import time

import pytest
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from test_portal import FakeRuntime
from vmos.api import create_app
from vmos.blockstore import REC, SECTOR, DiskStore
from vmos.core import VMOS, VMOSError

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
H = {"X-VMOS": "1"}


def wait(cond, t=60):
    end = time.time() + t
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


@pytest.fixture
def world(cfg):
    core = VMOS(cfg, runtime=FakeRuntime(cfg))
    core.init(VOL, ADM)
    vid = core.create_vm("Server 2025", 0.01, 256, 1)["id"]
    st = core._store(vid)
    for n in range(40):
        st.write(n * SECTOR, bytes([1]) * SECTOR)
    st.flush()
    before = st.take_snapshot("pre-patch")                                # the point made before an update
    for n in range(40):
        st.write(n * SECTOR, bytes([2]) * SECTOR)                        # what the update did
    st.flush()
    yield core, vid, before["id"]
    wait(lambda: not any(j["status"] == "running" for j in core._rolling.values()), 10)
    try:
        core.lock()
    except Exception:
        pass


def done(core, vid, t=60):
    assert wait(lambda: core.roll_status(vid)["status"] != "running", t), "the rollback never finished"
    return core.roll_status(vid)


# ---- what the store reports -------------------------------------------------------------------------------------------------------------
def test_the_disk_says_which_step_it_is_on_and_how_much_it_has_read(tmp_path, vault):
    s = DiskStore.create(tmp_path / "vm", "vm1", 5000 * SECTOR, vault.subkey("disk:vm1", 64), vault.subkey("mac:vm1"), vault.subkey("meta:vm1"), vault.admin_pub)
    for n in range(5000):
        s.write(n * SECTOR, bytes([1 + n % 200]) * SECTOR)
    snap = s.take_snapshot("pre-patch")
    for n in range(5000):
        s.write(n * SECTOR, bytes([9]) * SECTOR)
    seen = []
    s.restore(snap["id"], lambda step, done, total: seen.append((step, done, total)))
    steps = [x[0] for x in seen]
    assert steps[0] == "check" and steps[-1] == "flush" and [x for x in dict.fromkeys(steps)] == ["check", "keep", "write", "flush"]
    total = {x[2] for x in seen}
    assert total == {5000 * REC}                                          # one figure for the whole of it: the saved changes, in bytes
    for step in ("check", "write"):
        marks = [x[1] for x in seen if x[0] == step]
        assert marks == sorted(marks) and marks[0] == 0 and 0 < marks[-1] <= 5000 * REC and len(marks) >= 3        # it moves on as it goes, not only at the ends
    assert s.read(0, SECTOR) == bytes([1]) * SECTOR


# ---- the estimate ----------------------------------------------------------------------------------------------------------------------
def test_the_estimate_is_unknown_at_first_then_follows_the_speed_measured(world):
    core, vid, sid = world
    j = {"status": "running", "step": "check", "done": 0, "total": 1, "pct": 0, "eta": None, "marks": {"check": 1000.0}}
    note = lambda step, done, total, at: core._roll_note(j, step, done, total, now=at)       # noqa: E731
    GB = 1 << 30
    note("check", 0, 8 * GB, 1000.5)
    assert j["eta"] is None and j["pct"] == 0                             # nothing measured yet: it does not guess
    note("check", GB, 8 * GB, 1010)                                       # 1 GB in 10 s while checking
    assert 1 <= j["pct"] <= 6
    first = j["eta"]
    assert first is not None and abs(first - 230) < 5                     # 7 GB more checking at 0.1 GB/s, plus the writing, which is guessed to cost twice as much
    note("check", 8 * GB, 8 * GB, 1080)
    note("keep", 0, 8 * GB, 1081)
    assert j["pct"] == 33 and j["eta"] > 100                              # a third of the work is done when checking ends
    note("write", 0, 8 * GB, 1085)
    note("write", 2 * GB, 8 * GB, 1125)                                   # 2 GB in 40 s while writing: from now on that speed is what counts
    assert 50 <= j["pct"] <= 60 and 110 <= j["eta"] <= 130               # 6 GB more at 0.05 GB/s
    note("write", 8 * GB, 8 * GB, 1245)
    note("flush", 8 * GB, 8 * GB, 1246)
    assert j["pct"] == 99 and j["eta"] is None
    pcts = []
    for step, d, t in (("check", 0, 1000.2), ("check", 2 * GB, 1030), ("check", 6 * GB, 1070), ("keep", 0, 1081), ("write", 1 * GB, 1100), ("write", 5 * GB, 1180), ("flush", 8 * GB, 1246)):
        note(step, d, 8 * GB, t)
        pcts.append(j["pct"])
    assert pcts == sorted(pcts) and pcts[-1] < 100                        # never goes backwards, and 100 is kept for when it is really done


# ---- the job ---------------------------------------------------------------------------------------------------------------------------
def test_a_rollback_runs_on_its_own_and_ends_with_the_old_contents_back(world):
    core, vid, sid = world
    r = core.restore_start(vid, sid)
    assert r["status"] in ("running", "done") and r["vm_name"] == "Server 2025" and [s["id"] for s in r["steps"]] == ["check", "keep", "write", "flush", "index"]
    j = done(core, vid)
    assert j["status"] == "done" and j["pct"] == 100 and j["error"] == "" and j["eta"] == 0 and j["elapsed"] >= 0
    assert core._store(vid).read(0, SECTOR) == bytes([1]) * SECTOR and core.index.vm(vid)["state"] == "dormant"
    assert any(s["kind"] == "pre-restore" for s in core.snapshots(vid))
    core.roll_clear(vid)
    assert core.roll_status(vid) is None


def test_the_machine_cannot_be_started_or_changed_while_it_is_being_rolled_back(world, monkeypatch):
    core, vid, sid = world
    hold, started = threading.Event(), threading.Event()
    real = DiskStore.restore

    def slow(self, s, progress=None):
        started.set()
        progress("check", 100, 1000)
        assert hold.wait(30)
        return real(self, s, progress)
    monkeypatch.setattr(DiskStore, "restore", slow)
    core.restore_start(vid, sid)
    assert started.wait(10)
    j = core.roll_status(vid)
    assert j["status"] == "running" and j["step"] == "check" and j["done"] == 100 and j["total"] == 1000
    for call in (lambda: core.open_vm(vid), lambda: core.snapshot(vid), lambda: core.restore_start(vid, sid), lambda: core.restore(vid, sid)):
        with pytest.raises(VMOSError, match="rolled back"):
            call()
    other = core.create_vm("Other", 0.01, 256, 1)["id"]
    st = core._store(other)
    st.write(0, b"x" * 10)
    first = st.take_snapshot("manual")
    with pytest.raises(VMOSError, match="Another machine is being rolled back"):
        core.restore_start(other, first["id"])
    assert core.roll_clear(vid) is None and core.roll_status(vid)["status"] == "running"       # a running one cannot be waved away
    hold.set()
    assert done(core, vid)["status"] == "done"
    core.open_vm(vid)                                                     # and when it has finished the machine starts again


def test_a_damaged_restore_point_stops_it_with_a_plain_reason_and_changes_nothing(world):
    core, vid, sid = world
    st = core._store(vid)
    p = st._lp(sid)
    raw = bytearray(p.read_bytes())
    raw[200] ^= 0xFF
    p.write_bytes(bytes(raw))
    core.restore_start(vid, sid)
    j = done(core, vid)
    assert j["status"] == "error" and "damaged" in j["error"] and "Nothing on the disk was changed" in j["error"]
    assert st.read(0, SECTOR) == bytes([2]) * SECTOR
    core.open_vm(vid)                                                     # a failed rollback does not keep the machine locked


def test_a_restore_point_that_is_gone_is_refused_at_once(world):
    core, vid, sid = world
    with pytest.raises(VMOSError, match="gone"):
        core.restore_start(vid, "nonexistent01")
    assert core.roll_status(vid) is None


def test_the_old_one_step_restore_still_works(world):
    core, vid, sid = world
    seen = []
    r = core.restore(vid, sid, lambda *a: seen.append(a[0]))
    assert r["seconds"] >= 0 and seen[-1] == "index" and core._store(vid).read(0, SECTOR) == bytes([1]) * SECTOR


# ---- the web API ----------------------------------------------------------------------------------------------------------------------
def test_the_web_page_starts_it_watches_it_and_clears_it(cfg):
    core = VMOS(cfg, runtime=FakeRuntime(cfg))
    app = create_app(cfg, core)
    c = TestClient(app)
    assert c.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H).status_code == 200
    vid = core.create_vm("Desk", 0.01, 256, 1)["id"]
    st = core._store(vid)
    st.write(0, b"a" * 100)
    sid = st.take_snapshot("manual")["id"]
    st.write(0, b"b" * 100)
    assert c.get(f"/api/vms/{vid}/rollback", headers=H).json() == {"job": None}
    r = c.post(f"/api/vms/{vid}/snapshots/{sid}/rollback", headers=H)
    assert r.status_code == 200 and r.json()["job"]["status"] in ("running", "done")
    assert wait(lambda: c.get(f"/api/vms/{vid}/rollback", headers=H).json()["job"]["status"] == "done")
    job = c.get(f"/api/vms/{vid}/rollback", headers=H).json()["job"]
    assert job["pct"] == 100 and job["vm"] == vid and set(job) >= {"status", "step", "pct", "eta", "elapsed", "steps", "error", "vm_name"}
    assert "marks" not in job
    assert c.post(f"/api/vms/{vid}/rollback/clear", headers=H).json() == {"ok": True}
    assert c.get(f"/api/vms/{vid}/rollback", headers=H).json() == {"job": None}
    bad = c.post(f"/api/vms/{vid}/snapshots/nonexistent01/rollback", headers=H)
    assert bad.status_code >= 400 and "gone" in bad.text
    core.lock()


def test_the_machine_list_shows_which_machine_is_being_rolled_back(cfg, monkeypatch):
    core = VMOS(cfg, runtime=FakeRuntime(cfg))
    c = TestClient(create_app(cfg, core))
    c.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H)
    vid = core.create_vm("Desk", 0.01, 256, 1)["id"]
    st = core._store(vid)
    sid = st.take_snapshot("manual")["id"]
    hold = threading.Event()
    real = DiskStore.restore
    monkeypatch.setattr(DiskStore, "restore", lambda self, s, progress=None: (progress("check", 10, 100), hold.wait(30), real(self, s, progress))[2])
    core.restore_start(vid, sid)
    assert wait(lambda: core.roll_status(vid)["done"] == 10)
    v = next(x for x in c.get("/api/vms", headers=H).json()["vms"] if x["id"] == vid)
    assert v["rolling"]["pct"] >= 0 and "eta" in v["rolling"]
    hold.set()
    assert done(core, vid)["status"] == "done"
    assert "rolling" not in next(x for x in c.get("/api/vms", headers=H).json()["vms"] if x["id"] == vid)
    core.lock()



def test_a_rollback_that_is_cut_off_half_way_can_be_done_again_or_undone(tmp_path, vault):
    """The guide says so: if the server is switched off in the middle, roll back to the same point again, or to "Before a rollback"."""
    def fresh(name):
        s = DiskStore.create(tmp_path / name, "vm1", 4000 * SECTOR, vault.subkey("disk:vm1", 64), vault.subkey("mac:vm1"), vault.subkey("meta:vm1"), vault.admin_pub)
        for n in range(4000):
            s.write(n * SECTOR, bytes([1 + n % 200]) * SECTOR)
        return s, s.take_snapshot("pre-patch")
    original = lambda s: [s.read(n * SECTOR, SECTOR) for n in range(4000)]          # noqa: E731
    for name, how in (("again", "again"), ("undo", "undo")):
        s, snap = fresh(name)
        at_point = original(s)
        for n in range(4000):
            s.write(n * SECTOR, bytes([9]) * SECTOR)
        after_update = original(s)

        def cut(step, done, total):
            if step == "write" and done >= 1500 * REC:
                raise RuntimeError("the power went")
        with pytest.raises(RuntimeError):
            s.restore(snap["id"], cut)
        mixed = original(s)
        assert mixed != at_point and mixed != after_update                           # half of it is back: that is the state the guide warns about
        if how == "again":
            s.restore(snap["id"])
            assert original(s) == at_point
        else:
            s.restore(next(x["id"] for x in s.snaps if x["kind"] == "pre-restore"))
            assert original(s) == after_update
