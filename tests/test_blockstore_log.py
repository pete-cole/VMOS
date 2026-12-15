"""Restore points (undo logs) of the encrypted disk store. The log made before a Windows update can be many gigabytes; opening a disk, and rolling it back, must take time for that, never memory
(an earlier version read the whole log into memory when the disk was opened, and the server ran out of memory every time it started)."""
import tracemalloc

import pytest

from vmos.blockstore import REC, SECTOR, DiskStore, IntegrityError


def make(tmp_path, vault, sectors=64):
    return DiskStore.create(tmp_path / "vm", "vm1", sectors * SECTOR, vault.subkey("disk:vm1", 64), vault.subkey("mac:vm1"), vault.subkey("meta:vm1"), vault.admin_pub)


def reopen(s, vault):
    s.close()
    return DiskStore.open(s.dir.parent, "vm1", vault.subkey("disk:vm1", 64), vault.subkey("mac:vm1"), vault.subkey("meta:vm1"), vault.admin_pub)


def sec(n, tag):
    return bytes([tag]) * SECTOR


def test_a_restore_point_brings_the_disk_back_and_an_older_saved_copy_wins(tmp_path, vault):
    s = make(tmp_path, vault)
    s.write(0, sec(0, 1)); s.write(SECTOR, sec(1, 1))
    first = s.take_snapshot("one")
    s.write(0, sec(0, 2)); s.write(2 * SECTOR, sec(2, 2))
    second = s.take_snapshot("two")
    s.write(0, sec(0, 3)); s.write(SECTOR, sec(1, 3)); s.write(2 * SECTOR, sec(2, 3))
    s.restore(second["id"])                                              # back to the state when "two" was made
    assert s.read(0, SECTOR) == sec(0, 2) and s.read(SECTOR, SECTOR) == sec(1, 1) and s.read(2 * SECTOR, SECTOR) == sec(2, 2)
    s.restore(first["id"])                                               # and further back: sector 0 is in both logs, the older copy is the right one
    assert s.read(0, SECTOR) == sec(0, 1) and s.read(SECTOR, SECTOR) == sec(1, 1) and s.read(2 * SECTOR, SECTOR) == bytes(SECTOR)
    assert any(x["kind"] == "pre-restore" for x in s.snaps)               # what was there is kept


def test_a_disk_that_is_opened_again_does_not_save_a_sector_twice(tmp_path, vault):
    s = make(tmp_path, vault)
    s.write(5 * SECTOR, sec(5, 1))
    snap = s.take_snapshot("one")
    s.write(5 * SECTOR, sec(5, 2))
    s = reopen(s, vault)
    s.write(5 * SECTOR, sec(5, 3)); s.write(6 * SECTOR, sec(6, 3))
    assert (s.dir / "snap" / f"{snap['id']}.undo").stat().st_size == 2 * REC                  # sector 5 once (as it was), sector 6 once
    s.restore(snap["id"])
    assert s.read(5 * SECTOR, SECTOR) == sec(5, 1) and s.read(6 * SECTOR, SECTOR) == bytes(SECTOR)


def test_a_damaged_log_stops_a_restore_before_anything_is_written(tmp_path, vault):
    s = make(tmp_path, vault)
    s.write(0, sec(0, 1)); s.write(SECTOR, sec(1, 1))
    snap = s.take_snapshot("one")
    s.write(0, sec(0, 2)); s.write(SECTOR, sec(1, 2))
    s.flush()
    log = s.dir / "snap" / f"{snap['id']}.undo"
    raw = bytearray(log.read_bytes())
    raw[REC + 100] ^= 1                                                  # a bit flipped inside the SECOND record
    log.write_bytes(bytes(raw))
    with pytest.raises(IntegrityError):
        s.restore(snap["id"])
    assert s.read(0, SECTOR) == sec(0, 2) and s.read(SECTOR, SECTOR) == sec(1, 2)       # the first record was fine, and still nothing was put back
    assert not any(x["kind"] == "pre-restore" for x in s.snaps)


def test_a_record_cut_short_by_a_crash_is_ignored(tmp_path, vault):
    s = make(tmp_path, vault)
    s.write(0, sec(0, 1))
    snap = s.take_snapshot("one")
    s.write(0, sec(0, 2))
    s.flush()
    log = s.dir / "snap" / f"{snap['id']}.undo"
    with open(log, "ab") as f:
        f.write(b"\x07" * 1000)                                          # half a record at the end
    s = reopen(s, vault)
    s.restore(snap["id"])
    assert s.read(0, SECTOR) == sec(0, 1)


def test_opening_a_disk_and_rolling_it_back_do_not_need_memory_in_proportion_to_the_log(tmp_path, vault):
    n = 12000                                                            # about 50 MB of saved sectors
    s = make(tmp_path, vault, sectors=n)
    snap = s.take_snapshot("before the update")
    for i in range(n):
        s.write(i * SECTOR, sec(i, 1 + i % 200))                         # a big update: every sector is saved once
    s.flush()
    log = s.dir / "snap" / f"{snap['id']}.undo"
    assert log.stat().st_size == n * REC
    s.close()
    tracemalloc.start()
    try:
        s = DiskStore.open(s.dir.parent, "vm1", vault.subkey("disk:vm1", 64), vault.subkey("mac:vm1"), vault.subkey("meta:vm1"), vault.admin_pub)
        _, opened = tracemalloc.get_traced_memory()
        tracemalloc.reset_peak()
        s.restore(snap["id"])
        _, restored = tracemalloc.get_traced_memory()
        peak = max(opened, tracemalloc.get_traced_memory()[1])
    finally:
        tracemalloc.stop()
    assert peak < 16 << 20 < log.stat().st_size, (peak, log.stat().st_size)       # the log is three times bigger than the most that was ever held
    assert s.read(0, 4 * SECTOR) == bytes(4 * SECTOR) and s.read((n - 1) * SECTOR, SECTOR) == bytes(SECTOR)     # and the disk really is back to empty
