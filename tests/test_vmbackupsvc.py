"""VM Backup & Disaster Recovery wired to a real server: the destination opt-in, the one plan, and running a backup or a restore for real machines
through core (real disk encryption, real keys resolved the way every other per-machine secret is)."""
import os
import shutil
import subprocess
import threading
import time
import zipfile

import pytest

from conftest import ADM, VOL
from vmos.core import VMOS, VMOSError
from vmos.vmbackup import VMBackupError, point_timestamp, system_tz_name
import vmos.vmbackupsvc as vmbackupsvc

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
                     "schedule": {"on": False, "every": "week", "day": 5, "time": "02:00", "tz": system_tz_name()},
                     "new_full_days": 0.0, "next": 0}


def test_run_now_requires_the_machine_to_be_in_the_plan_and_a_destination_set(core):
    vid = machine(core)
    with pytest.raises(VMBackupError):
        core.vmbk.run_now(ADM, vid)                            # no plan at all yet
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [], "system", 30, "incremental")    # a plan, but this machine is not in it
    with pytest.raises(VMBackupError):
        core.vmbk.run_now(ADM, vid)


def test_run_now_wait_false_runs_in_the_background_and_refuses_a_second_run_meanwhile(core, monkeypatch):
    """The "Back up now" button's own API call uses wait=False so the HTTP request returns at once, however long the backup itself takes --
    watched instead through jobs(). A second run of the same machine while one is still going is refused outright, the same as before it was
    given anywhere to look for jobs: it must not write into the same destination folder at the same time as the one already in progress."""
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    core._store(vid).write(0, bytes([5]) * 4096)

    started, release = threading.Event(), threading.Event()
    real_run_backup = vmbackupsvc.V.run_backup

    def slow_run_backup(*a, **kw):
        started.set()
        release.wait(5)
        return real_run_backup(*a, **kw)

    monkeypatch.setattr(vmbackupsvc.V, "run_backup", slow_run_backup)
    job = core.vmbk.run_now(ADM, vid, wait=False)
    assert job["status"] == "running" and job["vid"] == vid and job["type"] == "full"
    assert started.wait(5)

    with pytest.raises(VMBackupError):
        core.vmbk.run_now(ADM, vid, wait=False)                         # already running -- refused before touching anything
    assert [j["id"] for j in core.vmbk.jobs()] == [job["id"]]            # ...and the refused attempt left no second job behind

    release.set()
    for _ in range(200):
        jobs = core.vmbk.jobs()
        if jobs[0]["status"] != "running":
            break
        time.sleep(0.02)
    assert jobs[0]["status"] == "done" and jobs[0]["point"]["type"] == "full"
    assert [p["id"] for p in core.vmbk.points(vid, "system")] == [jobs[0]["point"]["id"]]

    core.vmbk.dismiss_job(job["id"])
    assert core.vmbk.jobs() == []


def test_cancel_job_stops_a_running_backup_and_discards_the_partial_point(core, monkeypatch):
    """Cancelling asks the background thread to stop at its next chance (inside Progress.update, in vmbackup.py) rather than killing it outright, so
    the job sits as "cancelling" until that actually happens -- then the point it was writing is gone, same as any other failure partway through,
    and nothing from an earlier, completed backup is touched."""
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    core._store(vid).write(0, bytes([6]) * 4096)

    started, release = threading.Event(), threading.Event()
    real_run_backup = vmbackupsvc.V.run_backup

    def slow_run_backup(*a, **kw):
        started.set()
        release.wait(5)
        return real_run_backup(*a, **kw)

    monkeypatch.setattr(vmbackupsvc.V, "run_backup", slow_run_backup)
    job = core.vmbk.run_now(ADM, vid, wait=False)
    assert started.wait(5)

    core.vmbk.cancel_job(ADM, job["id"])
    assert [j["status"] for j in core.vmbk.jobs() if j["id"] == job["id"]] == ["cancelling"]

    release.set()
    row = None
    for _ in range(200):
        row = next(j for j in core.vmbk.jobs() if j["id"] == job["id"])
        if row["status"] != "cancelling":
            break
        time.sleep(0.02)
    assert row["status"] == "cancelled"
    assert core.vmbk.points(vid, "system") == []                       # nothing was left behind


def test_cancel_job_refuses_a_job_that_is_not_running(core):
    with pytest.raises(VMBackupError):
        core.vmbk.cancel_job(ADM, "no-such-job")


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


def test_restoring_as_a_new_machine_with_no_name_given_names_it_after_the_backup(core):
    """With no new_name from the caller (the restore dialog pre-fills one client-side, but the API itself must still cope with none), the new
    machine is named after the source machine and the backup point's own moment -- the same MachineName_Date_TimeStamp convention Dropbox shows the
    backup's own folder under, so the two are recognizable as the same thing."""
    vid = machine(core, name="Front desk")
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    core._store(vid).write(0, bytes([7]) * 4096)
    full = core.vmbk.run_now(ADM, vid)

    created = core.vmbk.restore_now(ADM, vid, "system", full["id"], to="new")
    stamp = vmbackupsvc.V.point_timestamp(full["time"])
    assert core.index.vm(created["vm"])["name"] == f"Front desk_{stamp}"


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


def test_delete_backup_removes_a_lone_full_for_real(core):
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    core._store(vid).write(0, bytes([1]) * 4096)
    full = core.vmbk.run_now(ADM, vid)
    point_dir = core.vmbk._machine_root("system", vid) / full["id"]
    assert point_dir.exists()

    r = core.vmbk.delete_backup(ADM, vid, "system", full["id"])
    assert r == {"deleted": 1}
    assert core.vmbk.points(vid, "system") == []
    assert not point_dir.exists()                                 # the real files are gone, not just dropped from the list


def test_delete_backup_on_a_full_takes_its_whole_chain_with_it(core):
    """Deleting a full that later incrementals were built on must not leave them behind, unrestorable and with no clue why -- it takes the whole
    chain (the full and every incremental after it) with it in one go, the same unit apply_retention already treats as atomic."""
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    core._store(vid).write(0, bytes([1]) * 4096)
    full = core.vmbk.run_now(ADM, vid)
    core._store(vid).write(4096, bytes([2]) * 4096)
    inc1 = core.vmbk.run_now(ADM, vid)
    core._store(vid).write(8192, bytes([3]) * 4096)
    inc2 = core.vmbk.run_now(ADM, vid)
    assert [p["id"] for p in core.vmbk.points(vid, "system")] == [full["id"], inc1["id"], inc2["id"]]

    r = core.vmbk.delete_backup(ADM, vid, "system", full["id"])      # delete the full -- not the chain's last point
    assert r == {"deleted": 3}
    assert core.vmbk.points(vid, "system") == []                    # inc1 and inc2 can never be restored without the full, so they went too


def test_delete_backup_on_one_incremental_also_removes_every_incremental_after_it(core):
    """Asking to delete a single incremental still takes every incremental after it in the same chain with it -- each is only restorable by
    replaying every incremental between the full and itself, in order, so a gap partway through would leave them pointing at nothing. The full,
    and any incremental before the one deleted, stay: they don't depend on it and are still fully restorable on their own."""
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    core._store(vid).write(0, bytes([1]) * 4096)
    full = core.vmbk.run_now(ADM, vid)
    core._store(vid).write(4096, bytes([2]) * 4096)
    inc1 = core.vmbk.run_now(ADM, vid)
    core._store(vid).write(8192, bytes([3]) * 4096)
    inc2 = core.vmbk.run_now(ADM, vid)

    r = core.vmbk.delete_backup(ADM, vid, "system", inc1["id"])
    assert r == {"deleted": 2}                                          # inc1 and inc2 -- not the full
    assert [p["id"] for p in core.vmbk.points(vid, "system")] == [full["id"]]
    assert (core.vmbk._machine_root("system", vid) / full["id"]).exists()
    assert not (core.vmbk._machine_root("system", vid) / inc2["id"]).exists()
    core.vmbk.restore_plan(vid, "system", full["id"])                   # the full is still restorable entirely on its own


def test_delete_backup_on_a_differential_only_removes_that_one_point(core):
    """A differential already holds everything since its own full, so other differentials off the same full don't depend on it -- deleting one
    leaves the full and any other differential fully restorable."""
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "differential")
    core._store(vid).write(0, bytes([1]) * 4096)
    full = core.vmbk.run_now(ADM, vid)
    core._store(vid).write(4096, bytes([2]) * 4096)
    diff1 = core.vmbk.run_now(ADM, vid)

    r = core.vmbk.delete_backup(ADM, vid, "system", diff1["id"])
    assert r == {"deleted": 1}
    assert [p["id"] for p in core.vmbk.points(vid, "system")] == [full["id"]]
    core.vmbk.restore_plan(vid, "system", full["id"])                        # the full itself is untouched and still restorable


def test_delete_backup_rejects_an_unknown_point(core):
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    core._store(vid).write(0, bytes([1]) * 4096)
    core.vmbk.run_now(ADM, vid)
    with pytest.raises(VMBackupError):
        core.vmbk.delete_backup(ADM, vid, "system", "no-such-point")


def test_deleting_a_machines_last_backup_drops_it_from_backup_history(core):
    """Once every backup of a machine at a destination is deleted, its now-empty folder there must go too -- otherwise machines_with_history()
    (and so the Backup History list) would go on reporting it as having history forever, with "No backups yet" underneath and nothing to show."""
    vid = machine(core, name="Linux Mint 27")
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    core._store(vid).write(0, bytes([1]) * 4096)
    full = core.vmbk.run_now(ADM, vid)
    assert vid in core.vmbk.machines_with_history()

    core.vmbk.delete_backup(ADM, vid, "system", full["id"])
    assert vid not in core.vmbk.machines_with_history()
    assert not (core.vmbk._machine_root("system", vid)).exists()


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


def wait_job(core, jid, timeout=10.0):
    """browse_open_start, search_start and browse_download_selected all start a background job and hand back its row at once, the same shape
    run_now's own wait=False does -- this is the test-side equivalent of the frontend's own polling loop: wait for jobs2() to show it finished,
    then return its result (or raise its error, same as the call used to raise directly when these were synchronous)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        job = next((j for j in core.vmbk.jobs2() if j["id"] == jid), None)
        assert job is not None
        if job["status"] != "running":
            if job["status"] == "error":
                raise VMBackupError(job["error"])
            return job["result"]
        time.sleep(0.02)
    raise AssertionError("background job did not finish in time")


def browse_open(core, vid, dest_id, point_id):
    return wait_job(core, core.vmbk.browse_open_start(vid, dest_id, point_id)["id"])["bid"]


def search(core, dest_id, query, **kw):
    return wait_job(core, core.vmbk.search_start(dest_id, query, **kw)["id"])


def test_browse_open_reconstructs_a_point_and_lists_its_files(core):
    needs_fs()
    vid = machine(core, size_gb=1)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    point = ext4_point(core, vid, {"docs/report.txt": "Q3 figures"})

    bid = browse_open(core, vid, "system", point["id"])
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


def test_downloading_a_selected_folder_zips_every_file_under_it(core):
    """browse_download_selected's own folder case: a {"type": "dir"} item expands to every file under it, recursively (prefetch.walk_files), not
    just the folder's own direct children -- the one path test_vmbackupapi.py's round-trip test doesn't reach, since it only ever selects a single
    file."""
    needs_fs()
    vid = machine(core, size_gb=1)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    point = ext4_point(core, vid, {"docs/report.txt": "Q3 figures", "docs/sub/notes.txt": "deeper", "other/skip.txt": "not selected"})

    bid = browse_open(core, vid, "system", point["id"])
    try:
        vol = core.vmbk.browse_volumes(bid)[0]["id"]
        jid = core.vmbk.browse_download_selected(bid, [{"volume": vol, "path": "/docs", "type": "dir"}])["id"]
        result = wait_job(core, jid)
        assert result["files"] == 2 and not result["cut_short"]
        zpath = core.vmbk.browse_zip_path(bid)
        with zipfile.ZipFile(zpath) as z:
            assert set(z.namelist()) == {"docs/report.txt", "docs/sub/notes.txt"}
            assert z.read("docs/report.txt") == b"Q3 figures"
            assert z.read("docs/sub/notes.txt") == b"deeper"
    finally:
        core.vmbk.browse_close(bid)


def test_browsing_a_backup_does_not_touch_the_live_machines_own_disk(core):
    """The whole point of reconstructing onto a scratch disk: looking inside an old backup must not change, or even open, the real machine's disk."""
    needs_fs()
    vid = machine(core, size_gb=1)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    point = ext4_point(core, vid, {"a.txt": "one"})
    before = core._store(vid).read(0, 4096)

    bid = browse_open(core, vid, "system", point["id"])
    core.vmbk.browse_list(bid, core.vmbk.browse_volumes(bid)[0]["id"], "/")
    core.vmbk.browse_close(bid)
    assert core._store(vid).read(0, 4096) == before


def test_browse_open_rejects_an_unknown_point(core):
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    with pytest.raises(VMBackupError):
        browse_open(core, vid, "system", "no-such-point")


def test_a_closed_browse_handle_is_refused(core):
    needs_fs()
    vid = machine(core, size_gb=1)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    point = ext4_point(core, vid, {"a.txt": "one"})
    bid = browse_open(core, vid, "system", point["id"])
    core.vmbk.browse_close(bid)
    with pytest.raises(VMBackupError):
        core.vmbk.browse_volumes(bid)


def test_locking_the_vault_cleans_up_any_open_browse_sessions(core):
    needs_fs()
    vid = machine(core, size_gb=1)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    point = ext4_point(core, vid, {"a.txt": "one"})
    bid = browse_open(core, vid, "system", point["id"])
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
    root = core.vmbk._machine_root("system", vid)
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
                               schedule={"on": True, "every": "week", "day": 2, "time": "02:00", "tz": "Europe/Kiev"}, new_full_days=90)
    assert plan["schedule"] == {"on": True, "every": "week", "day": 2, "time": "02:00", "tz": "Europe/Kiev"}
    assert plan["new_full_days"] == 90
    assert plan["next"] > time.time()                     # a due time was computed the moment the schedule was turned on

    off = core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")      # schedule omitted -> back to off
    assert off["schedule"] == {"on": False, "every": "week", "day": 5, "time": "02:00", "tz": system_tz_name()} and off["next"] == 0


def test_timezones_lists_the_zones_and_names_this_servers_own(core):
    tz = core.vmbk.timezones()
    assert "Europe/Kiev" in tz["zones"] and tz["zones"] == sorted(tz["zones"])
    assert tz["system"] == system_tz_name()


def test_plan_sets_next_due_time_using_the_schedules_own_zone_not_the_servers(core, monkeypatch):
    """Two plans with the same weekday and clock time, in different zones, must not land on the same real moment -- next is computed from the
    schedule's own "tz", never silently from whatever this server's own clock happens to be set to."""
    monkeypatch.setenv("TZ", "Pacific/Auckland")                 # a server whose own clock is nowhere near Kiev
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    plan = core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental",
                               schedule={"on": True, "every": "day", "time": "02:00", "tz": "Europe/Kiev"})
    from zoneinfo import ZoneInfo
    import datetime as dt
    due_in_kiev = dt.datetime.fromtimestamp(plan["next"], ZoneInfo("Europe/Kiev"))
    assert (due_in_kiev.hour, due_in_kiev.minute) == (2, 0)      # the chosen zone's own clock reads 02:00 at the due moment...
    due_in_server = dt.datetime.fromtimestamp(plan["next"], ZoneInfo("Pacific/Auckland"))
    assert (due_in_server.hour, due_in_server.minute) != (2, 0)  # ...even though this server's own clock does not


def test_new_full_cadence_forces_a_fresh_full_when_the_last_one_is_old_enough(core):
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental", new_full_days=7)
    core._store(vid).write(0, bytes([6]) * 4096)
    old_full = core.vmbk.run_now(ADM, vid)
    assert old_full["type"] == "full"
    root = core.vmbk._machine_root("system", vid)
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


# ---- Phase 2b: a machine's history must not vanish when the plan's destination moves on --------------------------------------------------------
def _add_fake_pool(core, monkeypatch, pool_id, mount_dir):
    """A second destination for points()'s own cross-destination tests, without the real Storage layout work (root helper, a real drive) that a
    genuine pool needs: a bare pool record in the index, and C.mount_of redirected to a plain folder under tmp_path. Good enough for vmbackupsvc,
    which only ever asks Storage for the record and the mount path -- never for how a pool got made."""
    core.stor._put("pool", {"id": pool_id, "name": "Spare drive", "kind": "ext4", "level": "", "fs": "ext4", "mount": str(mount_dir),
                             "array": "", "disks": [], "size": 0, "created": time.time()})
    real_mount_of = vmbackupsvc.C.mount_of
    monkeypatch.setattr(vmbackupsvc.C, "mount_of", lambda pid: str(mount_dir) if pid == pool_id else real_mount_of(pid))


def test_points_merges_every_destination_so_a_machines_history_never_vanishes(core, monkeypatch, tmp_path):
    """The bug this guards: back a machine up to one destination, point the plan somewhere else, back it up again -- the first backup must not
    disappear from the machine's own history just because the plan (what "Back up now" currently writes to) moved on. points(vid) with no
    destination given searches every destination this server has ever known, not only the plan's current one, and says where each point lives."""
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    core._store(vid).write(0, bytes([1]) * 4096)
    first = core.vmbk.run_now(ADM, vid)                                      # full backup, on "system"

    _add_fake_pool(core, monkeypatch, "pool1", tmp_path / "pool1mount")
    core.vmbk.set_allowed(ADM, "pool1", True)
    core.vmbk.plan_set(ADM, [vid], "pool1", 30, "incremental")               # the admin switches the plan's destination
    core._store(vid).write(4096, bytes([2]) * 4096)
    second = core.vmbk.run_now(ADM, vid)                                     # full backup (a fresh destination has no chain yet), on "pool1"

    merged = {p["id"]: p for p in core.vmbk.points(vid)}                     # no destination given -- every destination
    assert set(merged) == {first["id"], second["id"]}
    assert merged[first["id"]]["destination"] == "system"
    assert merged[first["id"]]["destination_name"] == "This server's main drive"
    assert merged[second["id"]]["destination"] == "pool1"
    assert merged[second["id"]]["destination_name"] == "Spare drive"
    # an explicit destination still narrows to just that one, as before, each point still tagged with where it lives
    assert [p["id"] for p in core.vmbk.points(vid, "system")] == [first["id"]]
    assert [p["id"] for p in core.vmbk.points(vid, "pool1")] == [second["id"]]


def test_machines_with_history_outlives_being_dropped_from_the_plan(core, monkeypatch, tmp_path):
    """The plan's own "machines to back up" list decides what gets backed up NEXT; it must never decide what stays visible here. A machine taken
    out of the plan (the reported bug: Preview was backed up once, then the plan moved on to another machine) keeps showing up in
    machines_with_history() -- which is what the page now uses, instead of the plan's list alone, to decide which machines get a card."""
    v1, v2 = machine(core, "Preview"), machine(core, "Linux Mint 27")
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [v1], "system", 30, "incremental")
    core._store(v1).write(0, bytes([1]) * 4096)
    core.vmbk.run_now(ADM, v1)
    assert core.vmbk.machines_with_history() == [v1]

    _add_fake_pool(core, monkeypatch, "pool1", tmp_path / "pool1mount")
    core.vmbk.set_allowed(ADM, "pool1", True)
    core.vmbk.plan_set(ADM, [v2], "pool1", 30, "incremental")          # the plan now only covers v2 -- v1 is no longer in it at all
    core._store(v2).write(0, bytes([2]) * 4096)
    core.vmbk.run_now(ADM, v2)

    history = core.vmbk.machines_with_history()
    assert set(history) == {v1, v2}                                   # v1's history survives even though it dropped out of the plan entirely
    assert core.vmbk.plan_get()["machines"] == [v2]                    # the plan itself really did move on -- this isn't testing a no-op


def test_machines_with_history_leaves_out_a_machine_with_only_a_stray_incomplete_point(core):
    """The reported bug (also seen with "Preview" and "Linux Mint 27"): a machine's folder can exist at a destination -- one point.json never got
    written because the run that made it was killed outright -- with nothing in it that could ever be shown or restored. Before the next backup
    or the "Clean up stray files" button gets to sweep it away (see run_backup's own sweep and clean_stray, elsewhere in this file),
    machines_with_history() must still leave it out on its own: a folder existing is not the same as having a finished backup in it, and a card
    with "Backup History: No backups yet." under a "Not in the current plan" chip is confusing, not useful."""
    vid = machine(core, name="Linux Mint 27")
    core.vmbk.set_allowed(ADM, "system", True)
    root = core.vmbk._machine_root("system", vid)
    stray = root / "20260101-000000-000000_stray"
    stray.mkdir(parents=True)
    (stray / "disk0.plain").write_bytes(b"\0" * 1024)                  # a point folder with no point.json: never finished, never restorable
    assert vid not in core.vmbk.machines_with_history()                # never in a plan, never backed up -- just a stray folder on disk

    core._store(vid).write(0, bytes([1]) * 4096)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    full = core.vmbk.run_now(ADM, vid)                                 # a real, finished backup now exists alongside the still-unswept stray one
    assert vid in core.vmbk.machines_with_history()
    assert [p["id"] for p in core.vmbk.points(vid, "system") if p["complete"]] == [full["id"]]


def test_points_still_finds_a_destination_the_administrator_later_turned_off(core, monkeypatch, tmp_path):
    """Turning a destination off (its opt-in for NEW backups) must not hide backups already sitting there -- that would make them both invisible
    and, worse, unrestorable from the page, with the files still really on disk."""
    vid = machine(core)
    _add_fake_pool(core, monkeypatch, "pool1", tmp_path / "pool1mount")
    core.vmbk.set_allowed(ADM, "pool1", True)
    core.vmbk.plan_set(ADM, [vid], "pool1", 30, "incremental")
    core._store(vid).write(0, bytes([3]) * 4096)
    point = core.vmbk.run_now(ADM, vid)

    core.vmbk.set_allowed(ADM, "pool1", False)                               # turned off for new backups
    merged = core.vmbk.points(vid)
    assert [p["id"] for p in merged] == [point["id"]]
    assert merged[0]["destination"] == "pool1"
    explicit = core.vmbk.points(vid, "pool1")                                # asking for that one destination explicitly works the same way
    assert [p["id"] for p in explicit] == [point["id"]]
    assert explicit[0]["destination"] == "pool1"


def test_restore_browse_and_delete_all_keep_working_on_a_destination_turned_off(core, monkeypatch, tmp_path):
    """Restoring, looking inside a backup (file-level recovery), and deleting one are all real operations on data that already exists -- none of
    them should ever need a destination to be currently opted in for NEW backups, only run_now (starting a fresh one) should."""
    vid = machine(core, name="Front desk")
    _add_fake_pool(core, monkeypatch, "pool1", tmp_path / "pool1mount")
    core.vmbk.set_allowed(ADM, "pool1", True)
    core.vmbk.plan_set(ADM, [vid], "pool1", 30, "incremental")
    core._store(vid).write(0, bytes([5]) * 4096)
    full = core.vmbk.run_now(ADM, vid)
    core.vmbk.set_allowed(ADM, "pool1", False)                               # turned off for new backups -- everything below must still work

    assert core.vmbk.restore_plan(vid, "pool1", full["id"])
    created = core.vmbk.restore_now(ADM, vid, "pool1", full["id"], to="new", new_name="Restored")
    assert core._store(created["vm"]).read(0, 4096) == bytes([5]) * 4096

    import vmos.prefetch as prefetch
    if prefetch.available():
        job = core.vmbk.browse_open_start(vid, "pool1", full["id"])
        job = wait_job2(core, job["id"])
        assert job["status"] == "done"
        core.vmbk.browse_close(job["result"]["bid"])

    r = core.vmbk.delete_backup(ADM, vid, "pool1", full["id"])
    assert r == {"deleted": 1}


def wait_job2(core, jid, secs=10):
    end = time.time() + secs
    while time.time() < end:
        job = next((j for j in core.vmbk.jobs2() if j["id"] == jid), None)
        if job and job["status"] != "running":
            return job
        time.sleep(0.05)
    raise AssertionError(f"job {jid} did not finish in time")


# ---- Phase 3: file-level recovery and cross-backup search ------------------------------------------------------------------------------------
def test_a_machine_id_that_is_not_the_real_shape_is_rejected_everywhere(core):
    """Every vmbackupsvc method that turns a vid into a path validates it first -- not just the newest ones. A machine id is always exactly ten
    lowercase hex characters; anything else (not least "..", which pathlib would happily fold into a path) is refused up front."""
    core.vmbk.set_allowed(ADM, "system", True)
    for bad in ("..", "../../etc", "/etc/passwd", "", "toolonggggg", "UPPERCASE1", "has/slash12"):
        with pytest.raises(VMBackupError):
            core.vmbk.points(bad, "system")
        with pytest.raises(VMBackupError):
            core.vmbk.restore_plan(bad, "system", "20260101-000000-000000")
        with pytest.raises(VMBackupError):
            core.vmbk.restore_now(ADM, bad, "system", "20260101-000000-000000")
        with pytest.raises(VMBackupError):
            browse_open(core, bad, "system", "20260101-000000-000000")
        with pytest.raises(VMBackupError):
            core.vmbk.forget(ADM, bad, "system")


def test_browse_open_and_download_are_both_written_to_the_audit_log(core):
    needs_fs()
    vid = machine(core, size_gb=1)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    point = ext4_point(core, vid, {"a.txt": "one"})
    bid = browse_open(core, vid, "system", point["id"])
    vol = core.vmbk.browse_volumes(bid)[0]["id"]
    core.vmbk.browse_file(bid, vol, "/a.txt")
    core.vmbk.browse_close(bid)
    events = [e["event"] for e in core.audit.read()]
    assert "vmbackup.browse_opened" in events and "vmbackup.file_downloaded" in events
    dl = next(e for e in core.audit.read() if e["event"] == "vmbackup.file_downloaded")
    assert dl["vm"] == vid and dl["point"] == point["id"] and dl["path"] == "/a.txt" and dl["bytes"] == len(b"one")


def test_too_many_open_previews_are_refused_until_one_is_closed(core):
    needs_fs()
    vid = machine(core, size_gb=1)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    point = ext4_point(core, vid, {"a.txt": "one"})
    handles = [browse_open(core, vid, "system", point["id"]) for _ in range(vmbackupsvc.MAX_BROWSE_SESSIONS)]
    with pytest.raises(VMBackupError):
        browse_open(core, vid, "system", point["id"])
    core.vmbk.browse_close(handles[0])
    browse_open(core, vid, "system", point["id"])            # room for one more now
    for h in list(core.vmbk._browse):
        core.vmbk.browse_close(h)


def test_search_finds_a_file_everywhere_or_narrowed_to_one_machine(core):
    needs_fs()
    v1, v2 = machine(core, "Desk 1", size_gb=1), machine(core, "Desk 2", size_gb=1)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [v1, v2], "system", 30, "incremental")
    ext4_point(core, v1, {"docs/march_invoice.pdf": "x"})
    ext4_point(core, v2, {"notes/todo.txt": "y"})

    everywhere = search(core, "system", "invoice")
    assert {r["vid"] for r in everywhere["results"]} == {v1}
    assert everywhere["results"][0]["vm_name"] == "Desk 1"
    assert any(m["path"] == "/docs/march_invoice.pdf" for m in everywhere["results"][0]["matches"])
    assert everywhere["truncated"] is False and everywhere["errors"] == []
    assert everywhere["results"][0]["bid"] in core.vmbk._browse   # kept open: a "Download selected" click right after reuses it, no reconstructing again

    just_v2 = search(core, "system", "invoice", vid=v2)
    assert just_v2["results"] == []                              # v2 has no file matching "invoice" -- nothing kept open for it

    nothing_everywhere = search(core, "system", "todo")
    assert {r["vid"] for r in nothing_everywhere["results"]} == {v2}
    assert nothing_everywhere["results"][0]["bid"] in core.vmbk._browse

    # a point that matched nothing had its scratch disk cleaned up at once; a point that matched something stays open until closed
    for r in everywhere["results"] + nothing_everywhere["results"]:
        core.vmbk.browse_close(r["bid"])
    scratch = core.vmbk._scratch_dir("system")
    assert list(scratch.iterdir()) == []


def test_search_results_keep_their_reconstruction_open_for_an_immediate_download(core):
    """The whole point of keeping a match's reconstruction open: "Download selected" right after a search must not have to decrypt the whole
    backup chain all over again -- the search already did that once to look inside it. A result's own "bid" is a real, already-open browse
    session, usable right away with no second browse_open_start/_reconstruct needed."""
    needs_fs()
    vid = machine(core, size_gb=1)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    ext4_point(core, vid, {"docs/march_invoice.pdf": "x"})

    r = search(core, "system", "invoice")
    bid = r["results"][0]["bid"]
    assert bid in core.vmbk._browse                               # already open -- no browse_open_start call needed to use it

    vols = core.vmbk.browse_volumes(bid)                           # works immediately, straight off the search's own reconstruction
    assert vols and vols[0]["type"] == "ext4"
    jid = core.vmbk.browse_download_selected(bid, [{"volume": vols[0]["id"], "path": "/docs/march_invoice.pdf", "type": "file"}])["id"]
    result = wait_job(core, jid)
    assert result["files"] == 1
    with zipfile.ZipFile(core.vmbk.browse_zip_path(bid)) as z:
        assert z.read("docs/march_invoice.pdf") == b"x"

    core.vmbk.browse_close(bid)
    with pytest.raises(VMBackupError):
        core.vmbk.browse_volumes(bid)                              # closed like any other browse session


def test_the_zip_gets_a_real_name_not_selected_files(core):
    """The zip's suggested name is worked out here, server-side, and sent in the download's own Content-Disposition header -- the only thing a
    browser actually goes by for the saved file's name. Computing a nicer name only on the frontend, the first attempt at this, changed nothing
    a person could see: the browser kept using whatever this server told it to, every time."""
    needs_fs()
    vid = machine(core, size_gb=1)                                 # name="Desk" by default
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    point = ext4_point(core, vid, {"docs/march_invoice.pdf": "x", "docs/notes.txt": "y"})
    stamp = point_timestamp(point["time"])

    bid = browse_open(core, vid, "system", point["id"])
    vols = core.vmbk.browse_volumes(bid)
    jid = core.vmbk.browse_download_selected(bid, [{"volume": vols[0]["id"], "path": "/docs/march_invoice.pdf", "type": "file"}])["id"]
    wait_job(core, jid)
    assert core.vmbk.browse_zip_name(bid) == f"Desk_{stamp}_march_invoice.zip"       # one item: named after it, extension dropped

    jid = core.vmbk.browse_download_selected(bid, [{"volume": vols[0]["id"], "path": "/docs/march_invoice.pdf", "type": "file"},
                                                     {"volume": vols[0]["id"], "path": "/docs/notes.txt", "type": "file"}])["id"]
    wait_job(core, jid)
    assert core.vmbk.browse_zip_name(bid) == f"Desk_{stamp}_files.zip"               # more than one item: no single name describes the lot

    core.vmbk.browse_close(bid)


def test_search_falls_back_to_closing_its_reconstruction_once_too_many_browse_sessions_are_open(core, monkeypatch):
    """When there's no room to keep a match's reconstruction open (MAX_BROWSE_SESSIONS already reached by other open previews), a search still
    finds and reports the match -- it just can't offer an instant download for it, so its scratch disk is cleaned up at once instead, same as a
    point that matched nothing. A later download of that file simply reconstructs fresh, same as it always has."""
    needs_fs()
    monkeypatch.setattr(vmbackupsvc, "MAX_BROWSE_SESSIONS", 0)
    vid = machine(core, size_gb=1)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    ext4_point(core, vid, {"docs/march_invoice.pdf": "x"})

    r = search(core, "system", "invoice")
    assert r["results"][0]["bid"] is None
    scratch = core.vmbk._scratch_dir("system")
    assert list(scratch.iterdir()) == []


def test_a_search_reuses_an_already_open_browse_session_for_the_same_point_and_both_must_close_it(core):
    """Search must not duplicate or disturb a point someone already has a "File Level Restore" dialog open on -- it searches straight off that
    same reconstruction instead of building another, and the session is only actually torn down once every holder (the dialog, and this
    search's own result) has released it. Without this, a search landing on an already-open point would either waste a second reconstruction
    on it or, worse, risk the two holders closing out from under each other."""
    needs_fs()
    vid = machine(core, size_gb=1)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    point = ext4_point(core, vid, {"docs/march_invoice.pdf": "x"})

    bid = browse_open(core, vid, "system", point["id"])          # a "File Level Restore" dialog, already open on this exact point
    before = len(core.vmbk._browse)

    r = search(core, "system", "invoice")
    assert r["results"][0]["bid"] == bid                          # reused, not a second reconstruction of the same point
    assert len(core.vmbk._browse) == before                       # no new session was created for it

    core.vmbk.browse_close(bid)                                   # the search result above still holds its own reference to the same session
    assert bid in core.vmbk._browse
    core.vmbk.browse_volumes(bid)                                 # so it's still usable

    core.vmbk.browse_close(bid)                                   # now every holder has let go
    with pytest.raises(VMBackupError):
        core.vmbk.browse_volumes(bid)


def test_a_reused_session_that_matches_nothing_picks_up_no_extra_reference(core):
    """Search touches an already-open point to look inside it, but if nothing there matches, it must not leave behind a reference that was
    never handed to anyone to release -- the point's original opener closing it once must still be enough on its own."""
    needs_fs()
    vid = machine(core, size_gb=1)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    point = ext4_point(core, vid, {"docs/report.txt": "x"})

    bid = browse_open(core, vid, "system", point["id"])
    r = search(core, "system", "zzz-nothing-matches-this")
    assert r["results"] == []

    core.vmbk.browse_close(bid)                                   # one close from the original opener is enough -- no extra reference was added
    with pytest.raises(VMBackupError):
        core.vmbk.browse_volumes(bid)


def test_search_finds_files_inside_a_windows_disks_own_folders(core):
    """The cross-backup search must not quietly leave out a Windows disk's own Windows/Program Files folders the way the live search index does
    (see test_find_also_searches_a_windows_disks_own_folders in test_index_prefetch.py for the direct prefetch.find() case) -- a file like
    notepad.exe, deep in System32, is exactly the kind of thing someone doing a file-level restore is looking for."""
    needs_fs()
    vid = machine(core, size_gb=1)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    ext4_point(core, vid, {"Windows/System32/notepad.exe": "x", "Program Files/Vendor/app.exe": "y", "Users/pete/notes.txt": "z"})

    r = search(core, "system", "notepad")
    assert len(r["results"]) == 1 and r["results"][0]["vid"] == vid
    assert {m["path"] for m in r["results"][0]["matches"]} == {"/Windows/System32/notepad.exe"}
    assert r["errors"] == []


def test_search_can_be_narrowed_to_a_date_range(core):
    import json
    needs_fs()
    vid = machine(core, size_gb=1)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    old = ext4_point(core, vid, {"old_invoice.txt": "x"})
    root = core.vmbk._machine_root("system", vid)
    row = json.loads((root / old["id"] / "point.json").read_text())
    row["time"] = time.time() - 30 * 86400
    (root / old["id"] / "point.json").write_text(json.dumps(row))
    new = ext4_point(core, vid, {"new_invoice.txt": "y"})

    everything = search(core, "system", "invoice")
    assert everything["points_searched"] == 2

    recent_only = search(core, "system", "invoice", since=time.time() - 86400)
    assert recent_only["points_searched"] == 1
    assert recent_only["results"][0]["point_id"] == new["id"]

    old_only = search(core, "system", "invoice", until=time.time() - 10 * 86400)
    assert old_only["points_searched"] == 1
    assert old_only["results"][0]["point_id"] == old["id"]


def test_search_rejects_an_empty_query_and_an_unknown_machine(core):
    core.vmbk.set_allowed(ADM, "system", True)
    with pytest.raises(VMBackupError):
        search(core, "system", "   ")
    with pytest.raises(VMBackupError):
        search(core, "system", "x", vid="not-a-real-id")


def test_search_stops_early_and_says_so_once_too_many_points_match(core, monkeypatch):
    needs_fs()
    monkeypatch.setattr(vmbackupsvc, "MAX_SEARCH_POINTS", 2)
    vid = machine(core, size_gb=1)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    for i in range(3):
        core._store(vid).write(i * 4096, bytes([i + 1]) * 4096)
        core.vmbk.run_now(ADM, vid)                              # full, then two incrementals on top -- three points in the one chain
    r = search(core, "system", "whatever-nothing-matches-this")
    assert r["points_available"] == 3 and r["points_searched"] == 2 and r["truncated"] is True


# ---- stray-file cleanup: a point that never finished, and a scratch folder nobody still has open -----------------------------------------------
def test_run_backup_sweeps_an_incomplete_point_left_by_a_killed_run_before_starting_a_new_one(core):
    """A point folder with no point.json was never finished -- the run that made it is gone for good (a crash, or the server process itself being
    killed, not a Python exception run_backup's own try/except could clean up after). Its real files, however large, can never be restored or
    looked inside, so the next backup of this machine must sweep it away rather than leaving it to grow with every such interruption."""
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    core._store(vid).write(0, bytes([1]) * 4096)
    full = core.vmbk.run_now(ADM, vid)
    root = core.vmbk._machine_root("system", vid)
    stray = root / "20260101-000000-000000_stray"
    stray.mkdir()
    (stray / "disk0.plain").write_bytes(b"\0" * (1 << 20))                  # stands in for a huge, never-packed temp disk left by a killed run
    complete = [p["id"] for p in core.vmbk.points(vid, "system") if p["complete"]]
    assert complete == [full["id"]]                                        # not a complete point, so not part of the visible history...

    core._store(vid).write(4096, bytes([2]) * 4096)
    inc = core.vmbk.run_now(ADM, vid)                                        # ...but still swept before this new point is even started
    assert not stray.exists()
    assert [p["id"] for p in core.vmbk.points(vid, "system")] == [full["id"], inc["id"]]


def test_clean_stray_removes_incomplete_points_everywhere_but_never_a_point_actually_being_written(core):
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    core._store(vid).write(0, bytes([1]) * 4096)
    full = core.vmbk.run_now(ADM, vid)
    root = core.vmbk._machine_root("system", vid)
    stray = root / "20260101-000000-000000_stray"
    stray.mkdir()
    (stray / "disk0.plain").write_bytes(b"\0" * 1024)

    core.vmbk._jobs["fake-job"] = {"vid": vid, "status": "running"}          # a backup of this very machine is (as far as the code can tell) under way
    r = core.vmbk.clean_stray(ADM)
    assert r["points"] == 0 and stray.exists()                              # left alone -- it could be this "running" job's own point, mid-write

    del core.vmbk._jobs["fake-job"]
    r = core.vmbk.clean_stray(ADM)
    assert r["points"] == 1 and not stray.exists()
    assert [p["id"] for p in core.vmbk.points(vid, "system")] == [full["id"]]


class _NoopStore:
    """Stands in for a real ChainDisk in a fake self._browse entry -- close_all_browse (run at vault lock, including test teardown) calls
    store.close() on every open session regardless of what a test is exercising."""
    def close(self):
        pass


def test_clean_stray_removes_scratch_folders_but_never_one_actually_open(core):
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    core._store(vid).write(0, bytes([1]) * 4096)
    core.vmbk.run_now(ADM, vid)
    scratch_root = core.vmbk._scratch_dir("system")
    stray = scratch_root / "browse-leftover123"
    stray.mkdir()
    (stray / "disk0").write_bytes(b"\0" * 1024)                             # stands in for a reconstructed disk from a session a dead process lost track of

    live = scratch_root / "browse-still-open"
    live.mkdir()
    core.vmbk._browse["still-open"] = {"t": time.time(), "dir": live, "store": _NoopStore()}  # a session this process genuinely still has open
    r = core.vmbk.clean_stray(ADM)
    assert r["scratch"] == 1
    assert not stray.exists()
    assert live.exists()                                                     # never torn down out from under a session actually in use


def test_a_fresh_manager_sweeps_every_destinations_scratch_folder_in_the_background(core, monkeypatch, tmp_path):
    """A brand-new VMBackupManager (as vault unlock makes) always starts with no browse session open, so anything already sitting in a
    destination's scratch folder at that moment cannot belong to one -- it was left behind by a previous run of this service that ended without
    going through close_all_browse (a crash, or the process simply being killed), and neither the TTL reaper nor close_all_browse can ever find it
    again, since both only know about sessions in that lost process's own memory."""
    core.vmbk.set_allowed(ADM, "system", True)
    scratch_root = core.vmbk._dest_root("system").parent / ".vmbackup-scratch"
    stray = scratch_root / "browse-fromadeadprocess"
    stray.mkdir(parents=True)
    (stray / "disk0").write_bytes(b"\0" * 1024)

    vmbackupsvc.VMBackupManager(core)                                       # construction alone kicks off the background sweep
    until(lambda: not stray.exists())


def until(fn, secs=5):
    end = time.time() + secs
    while time.time() < end:
        if fn():
            return
        time.sleep(0.05)
    raise AssertionError("condition was never met")


def test_a_vm_backup_is_refused_when_the_servers_own_disk_is_near_full(core, monkeypatch):
    """A backup to a cloud destination grows this server's own disk (the upload cache). It must never be the thing that fills the last of it
    and takes the console down -- the 24 Dec 2026 incident."""
    import collections
    from vmos import core as C
    DU = collections.namedtuple("DU", "total used free")
    vid = machine(core)
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    monkeypatch.setattr(C.shutil, "disk_usage", lambda p: DU(1_000_000_000_000, 950_000_000_000, 50_000_000_000))   # 95% full
    with pytest.raises(VMOSError, match="full"):
        core.vmbk.run_now(ADM, vid)
