"""VM Backup & Disaster Recovery wired to a real server: the destination opt-in, the one plan, and running a backup or a restore for real machines
through core (real disk encryption, real keys resolved the way every other per-machine secret is)."""
import pytest

from conftest import ADM, VOL
from vmos.core import VMOS, VMOSError
from vmos.vmbackup import VMBackupError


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
    assert plan == {"machines": [vid], "destination": "system", "keep_days": 14, "steady_type": "differential"}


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
