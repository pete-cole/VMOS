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


def test_the_changed_map_is_saved_a_page_at_a_time_and_survives_a_reopen(tmp_path, vault):
    from vmos.blockstore import DPAGE
    s = make(tmp_path, vault, sectors=DPAGE * 8 * 3)                     # three pages of the map
    s.write(5 * SECTOR, sec(5, 1))
    s.write((DPAGE * 8 * 2 + 7) * SECTOR, sec(0, 2))                     # a sector in the last page
    s.flush()
    saved = (s.dir / "dirty.bin").read_bytes()
    assert saved[:DPAGE] == bytes(s.dirty[:DPAGE]) and saved[2 * DPAGE:3 * DPAGE] == bytes(s.dirty[2 * DPAGE:])
    assert saved[DPAGE:2 * DPAGE] in (b"", bytes(DPAGE))                 # the page nothing touched is never written (the file may have a hole there)
    t = reopen(s, vault)
    assert t.dirty == s.dirty and t.dirty_bytes() == 2 * REC


def test_a_changed_map_that_stops_early_or_is_missing_reads_as_unchanged_after_that(tmp_path, vault):
    from vmos.blockstore import DPAGE
    s = make(tmp_path, vault, sectors=DPAGE * 8 * 2)
    s.write(3 * SECTOR, sec(3, 1))
    s.close()
    (s.dir / "dirty.bin").write_bytes((s.dir / "dirty.bin").read_bytes()[:16])        # cut short
    t = DiskStore.open(s.dir.parent, "vm1", s.dk, s.mk, s.metak, s.pub)
    assert len(t.dirty) == DPAGE * 2 and t.dirty_bytes() == REC
    t.close()
    (t.dir / "dirty.bin").unlink()
    u = DiskStore.open(s.dir.parent, "vm1", s.dk, s.mk, s.metak, s.pub)
    assert len(u.dirty) == DPAGE * 2 and u.dirty_bytes() == 0
    u.write(SECTOR, sec(1, 1)); u.close()                                              # and it is saved again from there
    assert DiskStore.open(s.dir.parent, "vm1", s.dk, s.mk, s.metak, s.pub).dirty_bytes() == REC


def test_a_flush_with_nothing_new_to_save_does_no_work(tmp_path, vault, monkeypatch):
    import vmos.blockstore as bs
    s = make(tmp_path, vault)
    s.write(0, sec(0, 1))
    s.flush()
    calls = []
    monkeypatch.setattr(bs, "SYNC", lambda fd: calls.append(fd))
    for _ in range(5):
        s.flush()
    assert calls == []                                                                 # a running Windows asks for a flush all the time: an idle one costs nothing
    s.write(SECTOR, sec(1, 1))
    s.flush()
    assert calls                                                                       # and a flush after a write still reaches the drive


def test_a_backup_empties_the_changed_map_on_the_drive_too(tmp_path, vault):
    s = make(tmp_path, vault)
    s.write(0, sec(0, 1)); s.write(SECTOR, sec(1, 1))
    assert s.export_diff(tmp_path / "bk") == 2
    assert not any((s.dir / "dirty.bin").read_bytes())
    s.write(2 * SECTOR, sec(2, 1))
    t = reopen(s, vault)
    assert t.dirty_bytes() == REC                                                      # only what changed since the backup


def test_a_disk_with_a_damaged_latest_restore_point_still_opens_and_quarantines_it(tmp_path, vault):
    """The 24/25 Dec incident: a restore point's undo log was cut off when the disk filled up, and opening the disk read that log to rebuild its
    state -- so the machine could not start at all. Opening must survive it: the live disk is intact, so quarantine the one damaged point and
    start a fresh one, rather than refusing to open."""
    s = make(tmp_path, vault)
    s.write(0, sec(0, 1))
    snap = s.take_snapshot("one")
    s.write(0, sec(0, 2))                                                # logs the pre-image of sector 0 into "one"'s undo log
    p = s._lp(snap["id"])
    d = bytearray(p.read_bytes())
    assert len(d) >= REC
    d[10] ^= 0xFF                                                        # corrupt a byte inside the record, as a torn/overwritten write would
    p.write_bytes(bytes(d))
    s2 = reopen(s, vault)                                                # must NOT raise
    assert s2.read(0, SECTOR) == sec(0, 2)                               # the live disk is untouched
    assert any(x["id"] == snap["id"] and x.get("damaged") for x in s2.snaps)   # the damaged point is flagged, not silently dropped
    assert s2.snaps[-1]["id"] != snap["id"] and not s2.snaps[-1].get("damaged")  # a fresh point was started to log into
    s2.write(SECTOR, sec(1, 9))                                          # and the machine keeps working normally
    fresh = s2.take_snapshot("after")
    s2.write(SECTOR, sec(1, 10))
    s2.restore(fresh["id"])
    assert s2.read(SECTOR, SECTOR) == sec(1, 9)


def test_rolling_back_to_a_damaged_restore_point_fails_clearly(tmp_path, vault):
    s = make(tmp_path, vault)
    s.write(0, sec(0, 1)); snap = s.take_snapshot("one"); s.write(0, sec(0, 2))
    p = s._lp(snap["id"]); d = bytearray(p.read_bytes()); d[10] ^= 0xFF; p.write_bytes(bytes(d))
    s2 = reopen(s, vault)
    dmg = next(x["id"] for x in s2.snaps if x.get("damaged"))
    with pytest.raises(IntegrityError, match="damaged"):                 # a plain "this restore point is damaged", not a cryptic MAC error mid-way
        s2.restore(dmg)


def test_verify_flags_a_damaged_restore_point_and_drop_removes_it(tmp_path, vault):
    s = make(tmp_path, vault)
    s.write(0, sec(0, 1)); one = s.take_snapshot("one")
    s.write(0, sec(0, 2)); two = s.take_snapshot("two")                  # "one".undo now holds sector 0's pre-image
    s.write(0, sec(0, 3))                                                # "two" is the latest/active log
    p = s._lp(one["id"]); d = bytearray(p.read_bytes()); d[10] ^= 0xFF; p.write_bytes(bytes(d))
    out = s.verify()
    assert any(x["id"] == one["id"] and x.get("damaged") for x in out)   # the corrupt, non-latest point is flagged
    assert not any(x["id"] == two["id"] and x.get("damaged") for x in out)  # the healthy one is not
    s.drop_snapshot(one["id"])                                           # a damaged, non-latest point can be removed
    assert not any(x["id"] == one["id"] for x in s.snaps)


def test_the_newest_restore_point_cannot_be_dropped(tmp_path, vault):
    s = make(tmp_path, vault)
    s.write(0, sec(0, 1)); newest = s.take_snapshot("one")
    with pytest.raises(IntegrityError):                                  # it is where changes are saved right now
        s.drop_snapshot(newest["id"])
