"""VM Backup & Disaster Recovery: full/incremental/differential/new-full, and restoring a point onto a different disk (a different machine, or a
different server) under different keys -- that is the whole point of a VM Backup over an ordinary restore point."""
import json
import re
import time
from datetime import datetime
from zoneinfo import ZoneInfo

import pytest

from vmos.blockstore import SECTOR, DiskStore
from vmos.vmbackup import (BackupCancelled, ChainDisk, Progress, VMBackupError, any_allowed, apply_restore, apply_retention, chains, clean_keep_days,
                            clean_new_full_days, clean_schedule, describe_schedule, destination_list, eligible_destination, find_machine_dir,
                            list_machines, list_points, list_timezones, machine_dir_name, new_point_name, next_run, point_timestamp, restore_plan,
                            run_backup, system_tz_name, vm_meta_snapshot)


def make(tmp_path, vault, name, sectors=16):
    d = tmp_path / name
    return DiskStore.create(d, name, sectors * SECTOR, vault.subkey(f"disk:{name}", 64), vault.subkey(f"mac:{name}"), vault.subkey(f"meta:{name}"), vault.admin_pub)


def sec(tag):
    return bytes([tag]) * SECTOR


VM_META = {"name": "vm1", "mem_mb": 2048, "cpus": 2, "profile": "virtio", "net": "nat", "size": 16 * SECTOR}


def test_a_points_folder_name_leads_with_the_machine_name_and_list_points_still_sorts_chronologically():
    names = [new_point_name("Front desk") for _ in range(20)]
    assert all(n.startswith("Front_desk_") for n in names)      # a space isn't safe in every destination's folder names
    assert len(set(names)) == len(names)                        # no two collided
    # the name leads now, so these don't sort chronologically as plain strings any more on their own -- but the same name for all twenty means
    # a plain string sort still happens to agree with creation order here; list_points (tested elsewhere) is what actually guarantees the order
    # once two points can carry two different names, by sorting on each point's own recorded moment instead of its folder name.
    assert names == sorted(names)


def test_a_points_folder_name_falls_back_to_the_bare_timestamp_with_no_machine_name():
    name = new_point_name()
    assert re.match(r"^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}-\d{6}$", name)
    assert name.startswith(point_timestamp(time.time())[:10])  # at least the date part lines up with "now"


def test_an_unsafe_machine_name_is_made_safe_for_a_destination_folder():
    name = new_point_name("Accounts / Payroll: Q4?")
    prefix = name[:-27]                                         # the stamp is a fixed 26 characters, with "_" before it, right at the end
    assert "/" not in prefix and ":" not in prefix and "?" not in prefix


def test_a_full_backups_point_folder_on_disk_carries_the_machine_name(tmp_path, vault):
    src = make(tmp_path, vault, "vm1")
    key = vault.subkey("vmbk:vm1", 32)
    run_backup(tmp_path / "dest", {"disk0": src}, key, VM_META, "full", "vm1")
    folders = [p.name for p in (tmp_path / "dest").iterdir()]
    assert folders and all(f.startswith("vm1_") for f in folders)


def test_list_points_sorts_by_each_points_own_moment_even_across_a_rename(tmp_path, vault):
    """A point's folder name leads with the machine's own name at the moment it was made (new_point_name) -- human-readable, but a rename
    between two backups would put them out of order if list_points just compared folder names as text. It doesn't: it sorts by each point's
    own recorded moment instead."""
    src = make(tmp_path, vault, "vm1")
    key = vault.subkey("vmbk:vm1", 32)
    older = run_backup(tmp_path / "dest", {"disk0": src}, key, {**VM_META, "name": "Zebra Desk"}, "full", "vm1")
    src.write(0, sec(1))
    newer = run_backup(tmp_path / "dest", {"disk0": src}, key, {**VM_META, "name": "Alpha Desk"}, "incremental", "vm1")
    assert older["id"].startswith("Zebra_Desk_") and newer["id"].startswith("Alpha_Desk_")
    assert sorted([older["id"], newer["id"]]) == [newer["id"], older["id"]]    # a plain name sort would get this backwards
    points = list_points(tmp_path / "dest")
    assert [p["id"] for p in points] == [older["id"], newer["id"]]            # list_points gets it right anyway


def test_machine_dir_name_leads_with_the_machines_name_then_its_id():
    assert machine_dir_name("a1b2c3d4e5", "Linux Mint 27") == "Linux_Mint_27_a1b2c3d4e5"
    assert machine_dir_name("a1b2c3d4e5") == "a1b2c3d4e5"           # no name at hand: the bare id, same as every folder here before this existed


def test_find_machine_dir_finds_either_naming_and_nothing_for_a_machine_with_none_yet(tmp_path):
    (tmp_path / "Linux_Mint_27_a1b2c3d4e5").mkdir()
    (tmp_path / "b2c3d4e5f6").mkdir()                                # a bare-id folder, from before machines had readable names here
    assert find_machine_dir(tmp_path, "a1b2c3d4e5") == "Linux_Mint_27_a1b2c3d4e5"
    assert find_machine_dir(tmp_path, "b2c3d4e5f6") == "b2c3d4e5f6"
    assert find_machine_dir(tmp_path, "c3d4e5f6a7") is None


def test_list_machines_reads_the_id_back_out_of_either_naming(tmp_path):
    (tmp_path / "Linux_Mint_27_a1b2c3d4e5").mkdir()
    (tmp_path / "b2c3d4e5f6").mkdir()
    assert list_machines(tmp_path) == ["a1b2c3d4e5", "b2c3d4e5f6"]


def test_full_backup_restores_onto_a_disk_with_different_keys(tmp_path, vault):
    src = make(tmp_path, vault, "vm1")
    src.write(0, sec(1)); src.write(3 * SECTOR, sec(2))
    key = vault.subkey("vmbk:vm1", 32)
    run_backup(tmp_path / "dest", {"disk0": src}, key, VM_META, "full", "vm1")

    tgt = make(tmp_path, vault, "vm2")            # a different machine: different disk/mac/meta keys entirely
    points = list_points(tmp_path / "dest")
    apply_restore(tmp_path / "dest", {"disk0": tgt}, points[-1]["id"], key, "vm1", tmp_path / "scratch")
    assert tgt.read(0, SECTOR) == sec(1)
    assert tgt.read(3 * SECTOR, SECTOR) == sec(2)
    assert tgt.read(SECTOR, SECTOR) == bytes(SECTOR)          # never written: stays zero


def test_full_backup_skips_zero_sectors_but_restore_still_zero_fills(tmp_path, vault):
    src = make(tmp_path, vault, "vm1")
    src.write(5 * SECTOR, sec(9))
    key = vault.subkey("vmbk:vm1", 32)
    p = run_backup(tmp_path / "dest", {"disk0": src}, key, VM_META, "full", "vm1")
    assert p["disks"]["disk0"]["records"] == 1                # only the one non-zero sector was recorded
    tgt = make(tmp_path, vault, "vm2")
    apply_restore(tmp_path / "dest", {"disk0": tgt}, p["id"], key, "vm1", tmp_path / "scratch")
    assert tgt.read(5 * SECTOR, SECTOR) == sec(9)
    assert tgt.read(0, SECTOR) == bytes(SECTOR)


def test_progress_reaches_its_own_total_on_a_full_backup(tmp_path, vault):
    src = make(tmp_path, vault, "vm1")
    src.write(0, sec(1)); src.write(3 * SECTOR, sec(2))
    key = vault.subkey("vmbk:vm1", 32)
    progress = Progress()
    run_backup(tmp_path / "dest", {"disk0": src}, key, VM_META, "full", "vm1", progress=progress)
    done, total = progress.snapshot()
    # Nothing was cancelled, so every byte either phase reported was counted -- but total is only an estimate (full_export_bytes/dirty_bytes aren't
    # on quite the same basis as what each phase actually reports a sector as costing: see run_backup's own comment on this), so done lands close
    # to total rather than exactly on it.
    assert total > 0 and 0.9 * total <= done <= 1.1 * total


def test_progress_reaches_its_own_total_on_an_incremental_backup(tmp_path, vault):
    src = make(tmp_path, vault, "vm1")
    key = vault.subkey("vmbk:vm1", 32)
    run_backup(tmp_path / "dest", {"disk0": src}, key, VM_META, "full", "vm1")             # not tracked -- only the incremental below is
    src.write(0, sec(3))
    progress = Progress()
    run_backup(tmp_path / "dest", {"disk0": src}, key, VM_META, "incremental", "vm1", progress=progress)
    done, total = progress.snapshot()
    assert total > 0 and 0.9 * total <= done <= 1.1 * total


def test_cancelling_partway_discards_only_the_new_point_and_keeps_the_dirty_map(tmp_path, vault):
    src = make(tmp_path, vault, "vm1")
    src.write(0, sec(1))
    key = vault.subkey("vmbk:vm1", 32)
    first = run_backup(tmp_path / "dest", {"disk0": src}, key, VM_META, "full", "vm1")      # an earlier, completed point

    src.write(3 * SECTOR, sec(2))
    progress = Progress()
    progress.cancel()                                                  # cancelled before it starts: its very first update() call raises
    with pytest.raises(BackupCancelled):
        run_backup(tmp_path / "dest", {"disk0": src}, key, VM_META, "incremental", "vm1", progress=progress)

    points = list_points(tmp_path / "dest")
    assert [p["id"] for p in points if p["complete"]] == [first["id"]]  # the cancelled attempt never shows up; the earlier point is untouched

    # the disk's own dirty tracking was never reset by the cancelled attempt, so an ordinary incremental afterwards still sees that same change
    again = run_backup(tmp_path / "dest", {"disk0": src}, key, VM_META, "incremental", "vm1")
    assert again["disks"]["disk0"]["records"] == 1


def test_incremental_chain_restores_to_any_point_in_its_history(tmp_path, vault):
    src = make(tmp_path, vault, "vm1")
    key = vault.subkey("vmbk:vm1", 32)
    dest = tmp_path / "dest"
    src.write(0, sec(1))
    full = run_backup(dest, {"disk0": src}, key, VM_META, "full", "vm1")
    src.write(0, sec(2)); src.write(SECTOR, sec(2))
    inc1 = run_backup(dest, {"disk0": src}, key, VM_META, "incremental", "vm1")
    src.write(0, sec(3)); src.write(2 * SECTOR, sec(3))
    inc2 = run_backup(dest, {"disk0": src}, key, VM_META, "incremental", "vm1")

    for point, want in ((full, {0: 1}), (inc1, {0: 2, 1: 2}), (inc2, {0: 3, 1: 2, 2: 3})):
        tgt = make(tmp_path, vault, f"restore-{point['id']}")
        apply_restore(dest, {"disk0": tgt}, point["id"], key, "vm1", tmp_path / "scratch")
        for n, tag in want.items():
            assert tgt.read(n * SECTOR, SECTOR) == sec(tag), f"point {point['id']} sector {n}"


def test_an_explicitly_zeroed_sector_is_still_a_change_in_an_incremental(tmp_path, vault):
    src = make(tmp_path, vault, "vm1")
    key = vault.subkey("vmbk:vm1", 32)
    dest = tmp_path / "dest"
    src.write(0, sec(7))
    run_backup(dest, {"disk0": src}, key, VM_META, "full", "vm1")
    src.write(0, bytes(SECTOR))                               # the guest zeroed it again
    inc = run_backup(dest, {"disk0": src}, key, VM_META, "incremental", "vm1")
    assert inc["disks"]["disk0"]["records"] == 1               # the zero-write is still recorded, not skipped
    tgt = make(tmp_path, vault, "vm2")
    apply_restore(dest, {"disk0": tgt}, inc["id"], key, "vm1", tmp_path / "scratch")
    assert tgt.read(0, SECTOR) == bytes(SECTOR)


def test_differential_chain_needs_only_the_full_and_the_latest_differential(tmp_path, vault):
    src = make(tmp_path, vault, "vm1")
    key = vault.subkey("vmbk:vm1", 32)
    dest = tmp_path / "dest"
    src.write(0, sec(1))
    full = run_backup(dest, {"disk0": src}, key, VM_META, "full", "vm1")
    src.write(0, sec(2))
    diff1 = run_backup(dest, {"disk0": src}, key, VM_META, "differential", "vm1")
    src.write(1 * SECTOR, sec(5))
    diff2 = run_backup(dest, {"disk0": src}, key, VM_META, "differential", "vm1")

    points = list_points(dest)
    row = lambda want: next(p for p in points if p["id"] == want["id"])   # noqa: E731
    assert [p["id"] for p in restore_plan(points, diff2["id"])] == [full["id"], diff2["id"]]
    assert [p["id"] for p in restore_plan(points, diff1["id"])] == [full["id"], diff1["id"]]
    assert row(diff1) and row(diff2)                                      # (sanity: both are real points)

    tgt = make(tmp_path, vault, "vm2")
    apply_restore(dest, {"disk0": tgt}, diff2["id"], key, "vm1", tmp_path / "scratch")
    assert tgt.read(0, SECTOR) == sec(2) and tgt.read(SECTOR, SECTOR) == sec(5)


def test_chain_disk_matches_a_real_restore_across_an_incremental_chain(tmp_path, vault):
    src = make(tmp_path, vault, "vm1")
    key = vault.subkey("vmbk:vm1", 32)
    dest = tmp_path / "dest"
    src.write(0, sec(1))
    full = run_backup(dest, {"disk0": src}, key, VM_META, "full", "vm1")
    src.write(0, sec(2)); src.write(SECTOR, sec(2))
    inc1 = run_backup(dest, {"disk0": src}, key, VM_META, "incremental", "vm1")
    src.write(0, sec(3)); src.write(2 * SECTOR, sec(3))
    inc2 = run_backup(dest, {"disk0": src}, key, VM_META, "incremental", "vm1")

    for point, want in ((full, {0: 1}), (inc1, {0: 2, 1: 2}), (inc2, {0: 3, 1: 2, 2: 3})):
        tgt = make(tmp_path, vault, f"restore-{point['id']}")
        apply_restore(dest, {"disk0": tgt}, point["id"], key, "vm1", tmp_path / "scratch")
        cd = ChainDisk(dest, point["id"], key, "vm1", tmp_path / f"browse-{point['id']}")
        try:
            assert cd.size == tgt.size
            for n in range(tgt.size // SECTOR):
                assert cd.read(n * SECTOR, SECTOR) == tgt.read(n * SECTOR, SECTOR), f"point {point['id']} sector {n}"
        finally:
            cd.close()


def test_chain_disk_matches_a_real_restore_across_a_differential_chain(tmp_path, vault):
    src = make(tmp_path, vault, "vm1")
    key = vault.subkey("vmbk:vm1", 32)
    dest = tmp_path / "dest"
    src.write(0, sec(1))
    run_backup(dest, {"disk0": src}, key, VM_META, "full", "vm1")
    src.write(0, sec(2))
    run_backup(dest, {"disk0": src}, key, VM_META, "differential", "vm1")
    src.write(SECTOR, sec(5))
    diff2 = run_backup(dest, {"disk0": src}, key, VM_META, "differential", "vm1")

    tgt = make(tmp_path, vault, "vm2")
    apply_restore(dest, {"disk0": tgt}, diff2["id"], key, "vm1", tmp_path / "scratch")
    cd = ChainDisk(dest, diff2["id"], key, "vm1", tmp_path / "browse")
    try:
        for n in range(tgt.size // SECTOR):
            assert cd.read(n * SECTOR, SECTOR) == tgt.read(n * SECTOR, SECTOR)
    finally:
        cd.close()


def test_chain_disk_handles_reads_that_span_several_sectors_and_are_not_sector_aligned(tmp_path, vault):
    src = make(tmp_path, vault, "vm1")
    key = vault.subkey("vmbk:vm1", 32)
    dest = tmp_path / "dest"
    src.write(0, sec(1)); src.write(SECTOR, sec(2)); src.write(2 * SECTOR, sec(3))
    full = run_backup(dest, {"disk0": src}, key, VM_META, "full", "vm1")
    cd = ChainDisk(dest, full["id"], key, "vm1", tmp_path / "browse")
    try:
        assert cd.read(0, 3 * SECTOR) == sec(1) + sec(2) + sec(3)
        assert cd.read(SECTOR // 2, SECTOR) == (sec(1) + sec(2))[SECTOR // 2:SECTOR // 2 + SECTOR]
        assert cd.read(4 * SECTOR, SECTOR) == bytes(SECTOR)              # never written: reads as zero, same as a real restore
    finally:
        cd.close()


def test_chain_disk_close_removes_its_own_scratch_files(tmp_path, vault):
    src = make(tmp_path, vault, "vm1")
    key = vault.subkey("vmbk:vm1", 32)
    dest = tmp_path / "dest"
    src.write(0, sec(1))
    full = run_backup(dest, {"disk0": src}, key, VM_META, "full", "vm1")
    scratch = tmp_path / "browse"
    cd = ChainDisk(dest, full["id"], key, "vm1", scratch)
    assert any(scratch.iterdir())
    cd.close()
    assert not any(scratch.iterdir())


def test_mixing_incremental_and_differential_in_one_chain_is_rejected(tmp_path, vault):
    src = make(tmp_path, vault, "vm1")
    key = vault.subkey("vmbk:vm1", 32)
    dest = tmp_path / "dest"
    run_backup(dest, {"disk0": src}, key, VM_META, "full", "vm1")
    run_backup(dest, {"disk0": src}, key, VM_META, "incremental", "vm1")
    with pytest.raises(VMBackupError):
        run_backup(dest, {"disk0": src}, key, VM_META, "differential", "vm1")


def test_incremental_or_differential_before_any_full_is_rejected(tmp_path, vault):
    src = make(tmp_path, vault, "vm1")
    key = vault.subkey("vmbk:vm1", 32)
    with pytest.raises(VMBackupError):
        run_backup(tmp_path / "dest", {"disk0": src}, key, VM_META, "incremental", "vm1")


def test_new_full_destroys_earlier_points(tmp_path, vault):
    src = make(tmp_path, vault, "vm1")
    key = vault.subkey("vmbk:vm1", 32)
    dest = tmp_path / "dest"
    src.write(0, sec(1))
    run_backup(dest, {"disk0": src}, key, VM_META, "full", "vm1")
    src.write(0, sec(2))
    run_backup(dest, {"disk0": src}, key, VM_META, "incremental", "vm1")
    src.write(0, sec(3))
    fresh = run_backup(dest, {"disk0": src}, key, VM_META, "new_full", "vm1")
    points = list_points(dest)
    assert len(points) == 1 and points[0]["id"] == fresh["id"] and points[0]["type"] == "full"
    tgt = make(tmp_path, vault, "vm2")
    apply_restore(dest, {"disk0": tgt}, fresh["id"], key, "vm1", tmp_path / "scratch")
    assert tgt.read(0, SECTOR) == sec(3)


def test_restoring_with_the_wrong_key_fails_clearly(tmp_path, vault):
    src = make(tmp_path, vault, "vm1")
    key = vault.subkey("vmbk:vm1", 32)
    wrong_key = vault.subkey("vmbk:someone-else", 32)
    dest = tmp_path / "dest"
    src.write(0, sec(1))
    p = run_backup(dest, {"disk0": src}, key, VM_META, "full", "vm1")
    tgt = make(tmp_path, vault, "vm2")
    with pytest.raises(VMBackupError):
        apply_restore(dest, {"disk0": tgt}, p["id"], wrong_key, "vm1", tmp_path / "scratch")


def test_restore_plan_rejects_an_unknown_point(tmp_path, vault):
    src = make(tmp_path, vault, "vm1")
    key = vault.subkey("vmbk:vm1", 32)
    dest = tmp_path / "dest"
    run_backup(dest, {"disk0": src}, key, VM_META, "full", "vm1")
    with pytest.raises(VMBackupError):
        restore_plan(list_points(dest), "20260101-000000-000")


def test_vm_meta_snapshot_carries_what_a_restore_needs_to_recreate_a_machine():
    row = {"name": "Web Server", "mem": 4096, "cpus": 4, "profile": "compat", "net": "nat", "size": 1 << 30}
    assert vm_meta_snapshot(row) == {"name": "Web Server", "mem_mb": 4096, "cpus": 4, "profile": "compat", "net": "nat", "size": 1 << 30}


def age_chain(points, chain_id, new_time):
    """Test helper: every real chain is made within milliseconds in these tests, so to exercise retention at all, back-date a chain's own
    point.json files the way they would read after that much real time had actually passed."""
    for c in chains(points):
        if c[0]["id"] == chain_id:
            for p in c:
                row = json.loads((p["path"] / "point.json").read_text())
                row["time"] = new_time
                (p["path"] / "point.json").write_text(json.dumps(row))


def test_retention_removes_only_whole_expired_chains_and_always_keeps_the_newest(tmp_path, vault):
    src = make(tmp_path, vault, "vm1")
    key = vault.subkey("vmbk:vm1", 32)
    dest = tmp_path / "dest"
    old_full = run_backup(dest, {"disk0": src}, key, VM_META, "full", "vm1")
    run_backup(dest, {"disk0": src}, key, VM_META, "incremental", "vm1")
    mid_full = run_backup(dest, {"disk0": src}, key, VM_META, "full", "vm1")
    recent_full = run_backup(dest, {"disk0": src}, key, VM_META, "full", "vm1")

    now = time.time()
    points = list_points(dest)
    assert len(chains(points)) == 3
    age_chain(points, old_full["id"], now - 45 * 86400)     # the oldest chain: 45 days old
    age_chain(points, mid_full["id"], now - 20 * 86400)     # the middle chain: 20 days old
    age_chain(points, recent_full["id"], now)               # the newest chain: just made

    result = apply_retention(dest, keep_days=30, now=now)
    assert result["removed"] == [old_full["id"]]
    remaining = {p["id"] for p in list_points(dest)}
    assert old_full["id"] not in remaining
    assert mid_full["id"] in remaining and recent_full["id"] in remaining


def test_retention_never_deletes_the_only_chain_even_if_very_old(tmp_path, vault):
    src = make(tmp_path, vault, "vm1")
    key = vault.subkey("vmbk:vm1", 32)
    dest = tmp_path / "dest"
    only = run_backup(dest, {"disk0": src}, key, VM_META, "full", "vm1")
    result = apply_retention(dest, keep_days=1, now=only["time"] + 365 * 86400)
    assert result["removed"] == [] and result["kept"] == 1
    assert [p["id"] for p in list_points(dest)] == [only["id"]]


def test_clean_keep_days_validates_range():
    assert clean_keep_days("30") == 30
    assert clean_keep_days(7) == 7
    with pytest.raises(VMBackupError):
        clean_keep_days(0)
    with pytest.raises(VMBackupError):
        clean_keep_days("not a number")
    with pytest.raises(VMBackupError):
        clean_keep_days(999999)


def test_clean_new_full_days_validates_range_and_zero_means_never():
    assert clean_new_full_days(0) == 0
    assert clean_new_full_days("") == 0
    assert clean_new_full_days(None) == 0
    assert clean_new_full_days("90") == 90
    with pytest.raises(VMBackupError):
        clean_new_full_days(-1)
    with pytest.raises(VMBackupError):
        clean_new_full_days("not a number")
    with pytest.raises(VMBackupError):
        clean_new_full_days(999999)


def test_clean_schedule_defaults_to_off_and_validates_its_fields():
    sys_tz = system_tz_name()
    assert clean_schedule(None) == {"on": False, "every": "week", "day": 5, "time": "02:00", "tz": sys_tz}
    assert clean_schedule({"on": False}) == {"on": False, "every": "week", "day": 5, "time": "02:00", "tz": sys_tz}
    assert clean_schedule({"on": True, "every": "week", "day": 2, "time": "03:30", "tz": "Europe/Kiev"}) == \
        {"on": True, "every": "week", "day": 2, "time": "03:30", "tz": "Europe/Kiev"}
    assert clean_schedule({"on": True, "every": "month", "day": 15, "time": "00:00"})["day"] == 15
    assert clean_schedule({"on": True, "every": "day"})["time"] == "02:00"           # a sensible default time
    assert clean_schedule({"on": True, "every": "day"})["tz"] == sys_tz              # a sensible default time zone: this server's own
    # turning a schedule off keeps whatever time zone it already had, rather than silently losing it the moment the toggle is unchecked
    assert clean_schedule({"on": False, "tz": "Europe/Kiev"})["tz"] == "Europe/Kiev"
    with pytest.raises(VMBackupError):
        clean_schedule({"on": True, "every": "fortnight"})
    with pytest.raises(VMBackupError):
        clean_schedule({"on": True, "every": "week", "day": 2, "time": "3:30"})       # not zero-padded
    with pytest.raises(VMBackupError):
        clean_schedule({"on": True, "every": "week", "day": 9})                      # not a day of the week
    with pytest.raises(VMBackupError):
        clean_schedule({"on": True, "every": "month", "day": 31})                    # not every month has a 31st
    with pytest.raises(VMBackupError):
        clean_schedule({"on": True, "every": "day", "time": "03:00", "tz": "Not/AZone"})   # not a real time zone


def test_next_run_picks_the_right_day_and_time():
    # a Wednesday (2026-01-07) at 10:00
    wed_10 = time.mktime((2026, 1, 7, 10, 0, 0, 0, 0, -1))
    weekly_wed = clean_schedule({"on": True, "every": "week", "day": 2, "time": "02:00"})     # Wednesday at 2am, this server's own time zone
    nxt = time.localtime(next_run(weekly_wed, wed_10))
    assert (nxt.tm_wday, nxt.tm_hour, nxt.tm_mday) == (2, 2, 14)                               # next Wednesday, since today's 2am already passed

    daily = clean_schedule({"on": True, "every": "day", "time": "23:00"})
    nxt = time.localtime(next_run(daily, wed_10))
    assert (nxt.tm_mday, nxt.tm_hour) == (7, 23)                                               # later today

    monthly = clean_schedule({"on": True, "every": "month", "day": 1, "time": "02:00"})
    nxt = time.localtime(next_run(monthly, wed_10))
    assert (nxt.tm_mon, nxt.tm_mday) == (2, 1)                                                 # the 7th has passed this month; next is Feb 1st

    assert next_run(clean_schedule(None), wed_10) == 0.0                                       # off


def test_next_run_is_reckoned_in_the_schedules_own_time_zone_not_the_servers():
    """Kiev is two hours ahead of UTC outside its own daylight saving -- a schedule asking for "Saturday 02:00 Europe/Kiev" is due at 00:00 UTC
    that Saturday, not 02:00 UTC, whatever this sandbox's own system time zone happens to be."""
    sched = clean_schedule({"on": True, "every": "week", "day": 5, "time": "02:00", "tz": "Europe/Kiev"})   # Saturday 2am, Kiev time
    after = datetime(2026, 12, 24, 10, 0, tzinfo=ZoneInfo("UTC")).timestamp()        # Thursday 2026-12-24, 10:00 UTC
    nxt = next_run(sched, after)
    got_kiev = datetime.fromtimestamp(nxt, ZoneInfo("Europe/Kiev"))
    assert (got_kiev.year, got_kiev.month, got_kiev.day, got_kiev.hour, got_kiev.minute, got_kiev.weekday()) == (2026, 12, 26, 2, 0, 5)
    assert datetime.fromtimestamp(nxt, ZoneInfo("UTC")).hour == 0          # Kiev is UTC+2 in December (no daylight saving then)


def test_next_run_keeps_the_same_wall_clock_time_across_a_daylight_saving_change():
    """A daily 02:00 Europe/Kiev schedule keeps firing at 02:00 Kiev wall-clock time straight through the spring-forward change there (the last
    Sunday of March), even though that means its UTC offset -- and so the gap between one run and the next in absolute time -- changes."""
    sched = clean_schedule({"on": True, "every": "day", "time": "02:00", "tz": "Europe/Kiev"})
    after = datetime(2026, 3, 28, 0, 0, tzinfo=ZoneInfo("Europe/Kiev")).timestamp()
    seen = []
    for _ in range(4):
        after = next_run(sched, after)
        d = datetime.fromtimestamp(after, ZoneInfo("Europe/Kiev"))
        seen.append((d.day, d.hour, d.minute, d.utcoffset().total_seconds() / 3600))
    # 2026's last Sunday of March (the 29th) is when Kiev's clocks spring forward, at 03:00 local -- so 02:00 that day is still the old
    # offset, and the 30th is the first day fully in daylight saving; 02:00 every day regardless of which side of that it falls on.
    assert seen == [(28, 2, 0, 2.0), (29, 2, 0, 2.0), (30, 2, 0, 3.0), (31, 2, 0, 3.0)]


def test_system_tz_name_follows_the_tz_environment_variable_first(monkeypatch):
    """time.localtime (and so every schedule that names no zone of its own) honors the "TZ" environment variable ahead of /etc/localtime
    whenever one is set -- system_tz_name must agree, or a schedule's own default zone would silently disagree with what the server's clock
    functions actually do."""
    monkeypatch.setenv("TZ", "Europe/Kiev")
    assert system_tz_name() == "Europe/Kiev"
    monkeypatch.setenv("TZ", "not a real zone")
    assert system_tz_name() != "not a real zone"           # falls back (to /etc/localtime, or UTC) rather than passing through garbage
    monkeypatch.delenv("TZ", raising=False)
    assert system_tz_name() in set(list_timezones()) | {"UTC"}


def test_list_timezones_includes_the_usual_suspects_and_is_sorted():
    zones = list_timezones()
    assert zones == sorted(zones)
    assert {"UTC", "Europe/Kiev", "America/New_York"} <= set(zones)


def test_describe_schedule_reads_in_plain_words():
    assert describe_schedule(clean_schedule(None)) == "Not scheduled -- only when you press “Back up now”"
    assert describe_schedule(clean_schedule({"on": True, "every": "week", "day": 5, "time": "02:00", "tz": "Europe/Kiev"})) == "Every Saturday at 02:00 (Europe/Kiev)"
    assert describe_schedule(clean_schedule({"on": True, "every": "month", "day": 1, "time": "03:00", "tz": "Europe/Kiev"})) == "On day 1 of every month at 03:00 (Europe/Kiev)"
    # a month-day past 7 would index past the end of the 7-day week list if the week and month branches were ever evaluated eagerly together
    assert describe_schedule(clean_schedule({"on": True, "every": "month", "day": 28, "time": "03:00", "tz": "Europe/Kiev"})) == "On day 28 of every month at 03:00 (Europe/Kiev)"
    assert describe_schedule(clean_schedule({"on": True, "every": "day", "time": "23:00", "tz": "Europe/Kiev"})) == "Every day at 23:00 (Europe/Kiev)"


def test_destination_eligibility_excludes_read_only_and_iscsi():
    ok, why = eligible_destination({"ro": True})
    assert not ok and "read-only" in why
    ok, why = eligible_destination({"kind": "iscsi"})
    assert not ok and "iSCSI" in why
    ok, why = eligible_destination({"kind": "smb"})
    assert ok and why == ""


def test_destination_list_marks_allowed_from_the_opt_in_set():
    pools = [{"id": "system", "name": "This server's main drive"}, {"id": "p1", "name": "Pool 1"}]
    conns = [{"id": "c1", "name": "NAS", "kind": "smb"}, {"id": "c2", "name": "Old iSCSI target", "kind": "iscsi"}, {"id": "c3", "name": "RO share", "kind": "nfs", "ro": True}]
    rows = destination_list(pools, conns, allowed={"p1", "c1"})
    by_id = {r["id"]: r for r in rows}
    assert by_id["system"]["allowed"] is False and by_id["system"]["eligible"] is True
    assert by_id["p1"]["allowed"] is True
    assert by_id["c1"]["allowed"] is True
    assert by_id["c2"]["eligible"] is False and by_id["c2"]["allowed"] is False
    assert by_id["c3"]["eligible"] is False and by_id["c3"]["allowed"] is False
    assert any_allowed(rows) is True
    assert any_allowed(destination_list(pools, conns, allowed=set())) is False
