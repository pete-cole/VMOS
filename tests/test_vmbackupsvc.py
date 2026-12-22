"""VM Backup & Disaster Recovery wired to a real server: the destination opt-in, the one plan, and running a backup or a restore for real machines
through core (real disk encryption, real keys resolved the way every other per-machine secret is)."""
import os
import shutil
import subprocess
import time

import pytest

from conftest import ADM, VOL
from vmos.core import VMOS, VMOSError
from vmos.vmbackup import VMBackupError

NEEDS_FS = "needs pytsk3, mke2fs and a static busybox"


@pytest.fixture
def core(cfg):
    c = VMOS(cfg)
    c.init(VOL, ADM)
    yield c
    if c.vault.unlocked:
        c.lock()


def machine(core, name="Desk", size_gb=1, mem_mb=256, cpus=1):
    return core.create_vm(name, size_gb, mem_mb, cpus)["id"]


def test_destination_opt_in_rejects_ineligible_and_wrong_password(core):
    rows = core.vmbk.set_allowed(ADM, "system", True)
    assert next(d for d in rows if d["id"] == "system")["allowed"] is True
    assert core.vmbk.ready() is True
    with pytest.raises(Exception):
        core.vmbk.set_allowed("not the password", "system", False)
    with pytest.raises(VMBackupError):
        core.vmbk.set_allowed(ADM, "no-such-destination", True)


def test_plan_set_validates_machines_destination_and_keep_days(core):
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    with pytest.raises(VMBackupError):
        core.vmbk.plan_set(ADM, ["not-a-real-vm"], "system", 30, "incremental")
    with pytest.raises(VMBackupError):
        core.vmbk.plan_set(ADM, [vid], "system", 0, "incremental")             # keep_days out of range
    with pytest.raises(VMBackupError):
        core.vmbk.plan_set(ADM, [vid], "system", 30, "weekly")                 # not a real steady type
    with pytest.raises(VMBackupError):
        core.vmbk.plan_set(ADM, [vid], "not-allowed-yet", 30, "incremental")   # destination never opted in
    plan = core.vmbk.plan_set(ADM, [vid], "system", 14, "differential")
    assert plan == {"machines": [vid], "destination": "system", "keep_days": 14, "steady_type": "differential",
                     "schedule": {"on": False, "every": "week", "day": 5, "time": "02:00"}, "new_full_days": 0.0, "next": 0}


def test_run_now_requires_the_machine_to_be_in_the_plan_and_a_destination_set(core):
    vid = machine(core)
    with pytest.raises(VMBackupError):
        core.vmbk.run_now(ADM, vid)                            # no plan at all yet
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [], "system", 30, "incremental")    # a plan, but this machine is not in it
    with pytest.raises(VMBackupError):
        core.vmbk.run_now(ADM, vid)


def test_full_then_incremental_backup_and_restore_round_trip(core):
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    core._store(vid).write(0, bytes([1]) * 4096)
    full = core.vmbk.run_now(ADM, vid)
    assert full["type"] == "full"
    core._store(vid).write(4096, bytes([2]) * 4096)
    inc = core.vmbk.run_now(ADM, vid)
    assert inc["type"] == "incremental"
    points = core.vmbk.points(vid, "system")
    assert [p["id"] for p in points] == [full["id"], inc["id"]]

    created = core.vmbk.restore_now(ADM, vid, "system", inc["id"], to="new", new_name="Restored copy")
    new_vid = created["vm"]
    assert core._store(new_vid).read(0, 4096) == bytes([1]) * 4096
    assert core._store(new_vid).read(4096, 4096) == bytes([2]) * 4096
    assert core.index.vm(new_vid)["name"] == "Restored copy"


def test_restore_overwrite_refuses_while_the_machine_is_running(core, monkeypatch):
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    core._store(vid).write(0, bytes([3]) * 4096)
    full = core.vmbk.run_now(ADM, vid)
    monkeypatch.setattr(core, "is_running", lambda v: v == vid)
    with pytest.raises(VMOSError):
        core.vmbk.restore_now(ADM, vid, "system", full["id"], to="existing")


def test_forget_removes_points_and_drops_the_machine_from_the_plan(core):
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    core._store(vid).write(0, bytes([4]) * 4096)
    core.vmbk.run_now(ADM, vid)
    core.vmbk.forget(ADM, vid, "system")
    assert core.vmbk.points(vid, "system") == []
    assert vid not in core.vmbk.plan_get()["machines"]


def ext4_point(core, vid, files):
    """Writes a small real ext4 filesystem (with the given {path: text} files) onto the machine's disk0 and backs it up. Returns the finished point."""
    root = core.cfg.vault_dir.parent / "fsroot"
    shutil.rmtree(root, ignore_errors=True)
    for path, text in files.items():
        p = root / path.lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    img = core.cfg.vault_dir.parent / "disk.img"
    subprocess.run(["truncate", "-s", "64M", img], check=True)
    subprocess.run(["mke2fs", "-q", "-t", "ext4", "-d", str(root), str(img)], check=True)
    core._store(vid).write(0, img.read_bytes())
    img.unlink()
    shutil.rmtree(root, ignore_errors=True)
    return core.vmbk.run_now(ADM, vid)


def needs_fs():
    if not (shutil.which("mke2fs") and os.path.exists("/bin/busybox")):
        pytest.skip(NEEDS_FS)


def test_browse_open_reconstructs_a_point_and_lists_its_files(core):
    needs_fs()
    vid = machine(core, size_gb=1)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    point = ext4_point(core, vid, {"docs/report.txt": "Q3 figures"})

    bid = core.vmbk.browse_open(vid, "system", point["id"])
    try:
        vols = core.vmbk.browse_volumes(bid)
        assert vols and vols[0]["type"] == "ext4"
        listing = core.vmbk.browse_list(bid, vols[0]["id"], "/docs")
        assert [e["name"] for e in listing["entries"]] == ["report.txt"]
        name, size, chunks = core.vmbk.browse_file(bid, vols[0]["id"], "/docs/report.txt")
        assert name == "report.txt" and size == len(b"Q3 figures") and b"".join(chunks) == b"Q3 figures"
    finally:
        core.vmbk.browse_close(bid)
    assert bid not in core.vmbk._browse


def test_browsing_a_backup_does_not_touch_the_live_machines_own_disk(core):
    """The whole point of reconstructing onto a scratch disk: looking inside an old backup must not change, or even open, the real machine's disk."""
    needs_fs()
    vid = machine(core, size_gb=1)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    point = ext4_point(core, vid, {"a.txt": "one"})
    before = core._store(vid).read(0, 4096)

    bid = core.vmbk.browse_open(vid, "system", point["id"])
    core.vmbk.browse_list(bid, core.vmbk.browse_volumes(bid)[0]["id"], "/")
    core.vmbk.browse_close(bid)
    assert core._store(vid).read(0, 4096) == before


def test_browse_open_rejects_an_unknown_point(core):
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    with pytest.raises(VMBackupError):
        core.vmbk.browse_open(vid, "system", "no-such-point")


def test_a_closed_browse_handle_is_refused(core):
    needs_fs()
    vid = machine(core, size_gb=1)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    point = ext4_point(core, vid, {"a.txt": "one"})
    bid = core.vmbk.browse_open(vid, "system", point["id"])
    core.vmbk.browse_close(bid)
    with pytest.raises(VMBackupError):
        core.vmbk.browse_volumes(bid)


def test_locking_the_vault_cleans_up_any_open_browse_sessions(core):
    needs_fs()
    vid = machine(core, size_gb=1)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    point = ext4_point(core, vid, {"a.txt": "one"})
    bid = core.vmbk.browse_open(vid, "system", point["id"])
    scratch_dir = core.vmbk._browse[bid]["dir"]
    assert scratch_dir.exists()
    core.lock()
    assert not scratch_dir.exists()


def test_retention_runs_automatically_after_each_backup(core):
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 1, "incremental")        # keep only 1 day
    core._store(vid).write(0, bytes([5]) * 4096)
    old_full = core.vmbk.run_now(ADM, vid)
    # back-date the first chain so it reads as long expired, then make a new chain and let run_now's own retention call prune it
    import json
    import time
    root = core.vmbk._dest_root("system") / vid
    row = json.loads((root / old_full["id"] / "point.json").read_text())
    row["time"] = time.time() - 10 * 86400
    (root / old_full["id"] / "point.json").write_text(json.dumps(row))
    fresh = core.vmbk.run_now(ADM, vid, kind="new_full")
    ids = [p["id"] for p in core.vmbk.points(vid, "system")]
    assert old_full["id"] not in ids and fresh["id"] in ids


# ---- Phase 2: the plan's own schedule --------------------------------------------------------------------------------------------------------
def test_plan_set_validates_and_stores_the_schedule(core):
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    with pytest.raises(VMBackupError):
        core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental", schedule={"on": True, "every": "fortnight"})
    with pytest.raises(VMBackupError):
        core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental", new_full_days=-5)
    plan = core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental",
                               schedule={"on": True, "every": "week", "day": 2, "time": "02:00"}, new_full_days=90)
    assert plan["schedule"] == {"on": True, "every": "week", "day": 2, "time": "02:00"}
    assert plan["new_full_days"] == 90
    assert plan["next"] > time.time()                     # a due time was computed the moment the schedule was turned on

    off = core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")      # schedule omitted -> back to off
    assert off["schedule"] == {"on": False, "every": "week", "day": 5, "time": "02:00"} and off["next"] == 0


def test_new_full_cadence_forces_a_fresh_full_when_the_last_one_is_old_enough(core):
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental", new_full_days=7)
    core._store(vid).write(0, bytes([6]) * 4096)
    old_full = core.vmbk.run_now(ADM, vid)
    assert old_full["type"] == "full"
    root = core.vmbk._dest_root("system") / vid
    import json as _json
    row = _json.loads((root / old_full["id"] / "point.json").read_text())
    row["time"] = time.time() - 8 * 86400                  # older than the 7-day cadence
    (root / old_full["id"] / "point.json").write_text(_json.dumps(row))

    core._store(vid).write(4096, bytes([7]) * 4096)
    again = core.vmbk.run_now(ADM, vid)                      # no explicit kind: the cadence should kick in, not "incremental"
    assert again["type"] == "full"
    ids = [p["id"] for p in core.vmbk.points(vid, "system")]
    assert old_full["id"] not in ids and again["id"] in ids  # new_full discarded the old chain


def test_run_now_with_schedule_source_skips_the_admin_password(core):
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    core._store(vid).write(0, bytes([8]) * 4096)
    with pytest.raises(Exception):
        core.vmbk.run_now("wrong password", vid)                        # manual: the password is checked
    point = core.vmbk.run_now("", vid, source="schedule")                # scheduled: no password needed
    assert point["type"] == "full"


def test_tick_does_nothing_before_the_schedule_is_due(core):
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental",
                        schedule={"on": True, "every": "week", "day": 2, "time": "02:00"})
    core.vmbk.tick(time.time())
    assert core.vmbk.points(vid, "system") == []


def test_tick_runs_every_machine_in_the_plan_once_its_schedule_is_due(core):
    v1, v2 = machine(core, "Desk 1"), machine(core, "Desk 2")
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [v1, v2], "system", 30, "incremental",
                        schedule={"on": True, "every": "day", "time": "02:00"})
    core.vmbk._set_next(time.time() - 1)                    # make it due right now
    core.vmbk._last_tick = 0.0                               # clear the once-a-minute throttle from plan_set's own clock reads
    core.vmbk.tick(time.time())
    assert len(core.vmbk.points(v1, "system")) == 1
    assert len(core.vmbk.points(v2, "system")) == 1
    assert core.vmbk.plan_get()["next"] > time.time()        # moved on to the next occurrence


def test_tick_skips_a_run_the_server_missed_by_more_than_six_hours(core):
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental",
                        schedule={"on": True, "every": "day", "time": "02:00"})
    core.vmbk._set_next(time.time() - 7 * 3600)              # seven hours overdue: the server was off
    core.vmbk._last_tick = 0.0
    core.vmbk.tick(time.time())
    assert core.vmbk.points(vid, "system") == []
    assert core.vmbk.plan_get()["next"] > time.time()        # still moves on rather than getting stuck


def test_tick_is_throttled_to_once_a_minute(core):
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental",
                        schedule={"on": True, "every": "day", "time": "02:00"})
    core.vmbk._set_next(time.time() - 1)
    core.vmbk._last_tick = time.time()                        # pretend a tick only just ran
    core.vmbk.tick(time.time())
    assert core.vmbk.points(vid, "system") == []              # too soon since the last check -- nothing ran
