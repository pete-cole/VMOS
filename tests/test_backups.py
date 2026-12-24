"""The weekly backup: once a week, differential, the last two weeks kept, and never a backup that fills the disk.

Sets are made with the real disk store (real encryption, real differential export) so that "restoring" a set can be checked byte for byte against what the disk held at that moment."""
import json
import os
import shutil
import time
from pathlib import Path

import pytest

from conftest import VOL, ADM
from vmos import backups
from vmos.blockstore import DiskStore, REC
from vmos.core import VMOS, VMOSError

DAY = 86400
SEC = 4096


def name_for(t, n=0):
    return time.strftime("%Y%m%d-%H%M%S", time.localtime(t)) + f"-{n:03d}"


class Chain:
    """A real disk and the sets that were taken of it, made `days` days before NOW."""

    def __init__(self, vault, tmp_path, sectors=64):
        self.vault, self.tmp = vault, tmp_path
        self.store = DiskStore.create(tmp_path / "vm", "vm1", sectors * SEC, vault.subkey("disk:vm1", 64), vault.subkey("mac:vm1"), vault.subkey("meta:vm1"), vault.admin_pub)
        self.root = tmp_path / "bk"
        self.root.mkdir()
        self.now = time.time()
        self.truth = {}                                    # the disk as it was when each set was taken
        self.n = 0

    def take(self, days_ago, writes, complete=True, disk="vm1.disk0"):
        for sector, byte in writes.items():
            self.store.write(sector * SEC, bytes([byte]) * SEC)
        self.n += 1
        d = self.root / name_for(self.now - days_ago * DAY, self.n)
        d.mkdir()
        self.store.export_diff(d / f"{disk}.diff")
        if complete:
            (d / "index.enc").write_bytes(b"i" * 10)
            (d / "header.json").write_text("{}")
            (d / "x.meta").write_bytes(b"m")
        self.truth[d.name] = self.store.read(0, self.store.size)
        return d

    def restore(self, names, disk="vm1.disk0"):
        fresh = DiskStore.create(self.tmp / f"restore{len(list(self.tmp.glob('restore*')))}", "vm1", self.store.size, self.store.dk, self.store.mk, self.store.metak, self.store.pub)
        for n in names:
            f = self.root / n / f"{disk}.diff"
            if f.exists():
                fresh.import_diff(f)
        return fresh.read(0, fresh.size)

    def names(self):
        return [s["name"] for s in backups.list_sets(self.root)]


@pytest.fixture
def chain(vault, tmp_path):
    return Chain(vault, tmp_path)


def five_weeks(chain):
    """Sets 35, 28, 21, 14.5 and 7 days old, and one made now; every one changes different sectors, and some change the same ones again."""
    a = chain.take(35, {0: 1, 1: 1, 2: 1})
    b = chain.take(28, {1: 2, 3: 2})
    c = chain.take(21, {4: 3})
    d = chain.take(14.5, {2: 4, 5: 4})
    e = chain.take(7, {0: 5})
    f = chain.take(0, {6: 6})
    return [a.name, b.name, c.name, d.name, e.name, f.name]


# ---- merging ---------------------------------------------------------------------------------------------------------------------------------------
def test_merging_diffs_gives_the_same_disk_as_applying_them_one_after_the_other(chain):
    names = five_weeks(chain)
    files = [chain.root / n / "vm1.disk0.diff" for n in names]
    out = chain.tmp / "merged.diff"
    n = backups.merge_diffs(list(reversed(files)), out)                              # newest first
    assert n == 7 and out.stat().st_size == len(backups.MAGIC) + len(json.dumps({"vm": "vm1", "disk": "disk0", "size": chain.store.size}).encode()) + 1 + 7 * REC
    fresh = DiskStore.create(chain.tmp / "m", "vm1", chain.store.size, chain.store.dk, chain.store.mk, chain.store.metak, chain.store.pub)
    fresh.import_diff(out)
    assert fresh.read(0, fresh.size) == chain.truth[names[-1]]


def test_where_two_diffs_have_the_same_sector_the_newer_one_wins_and_a_cut_short_record_is_ignored(chain):
    a = chain.take(10, {0: 1, 1: 1})
    b = chain.take(5, {1: 2})
    with open(b / "vm1.disk0.diff", "ab") as f:
        f.write(b"\x00" * 100)                                                        # a backup that was killed in the middle of a record
    out = chain.tmp / "m.diff"
    assert backups.merge_diffs([b / "vm1.disk0.diff", a / "vm1.disk0.diff"], out) == 2
    fresh = DiskStore.create(chain.tmp / "m", "vm1", chain.store.size, chain.store.dk, chain.store.mk, chain.store.metak, chain.store.pub)
    fresh.import_diff(out)
    assert fresh.read(SEC, SEC) == bytes([2]) * SEC and fresh.read(0, SEC) == bytes([1]) * SEC


def test_a_file_that_is_not_a_backup_is_refused_and_leaves_nothing_behind(chain, tmp_path):
    bad = tmp_path / "bad.diff"
    bad.write_bytes(b"not a backup\n{}\n")
    with pytest.raises(backups.BackupError):
        backups.merge_diffs([bad], tmp_path / "out.diff")
    assert not (tmp_path / "out.diff").exists()


# ---- what is kept ----------------------------------------------------------------------------------------------------------------------------------
def test_a_set_is_finished_only_when_the_files_that_are_copied_last_are_there(chain):
    d = chain.take(1, {0: 1}, complete=False)
    assert backups.list_sets(chain.root)[0]["complete"] is False
    (d / "index.enc").write_bytes(b"x")
    assert backups.list_sets(chain.root)[0]["complete"] is False                      # the header comes after it
    (d / "header.json").write_text("{}")
    assert backups.list_sets(chain.root)[0]["complete"] is True


def test_the_age_of_a_set_comes_from_its_name_not_from_the_folder(chain):
    d = chain.take(20, {0: 1})
    os.utime(d, None)                                                                  # touched just now, as a fold would
    s = backups.list_sets(chain.root)[0]
    assert abs((chain.now - s["time"]) / DAY - 20) < 0.01


def test_the_plan_folds_what_is_older_than_two_weeks_into_the_next_set_and_never_the_newest_finished_one(chain):
    five_weeks(chain)
    sets = backups.list_sets(chain.root)
    groups = backups.plan(sets, chain.now, 14)
    assert len(groups) == 1 and groups[0][0]["name"] == sets[4]["name"] and [g["name"] for g in groups[0][1]] == [s["name"] for s in sets[:4]]
    assert backups.plan(sets, chain.now, 60) == []                                    # nothing is that old
    assert backups.plan(sets[:1], chain.now, 14) == []                                # the only set is never folded away, however old
    old = backups.list_sets(chain.root)[:2]                                           # both are over two weeks old
    got = backups.plan(old, chain.now, 14)
    assert len(got) == 1 and got[0][0]["name"] == old[1]["name"] and [g["name"] for g in got[0][1]] == [old[0]["name"]]   # the newest finished one stays, however old


def test_a_week_old_set_and_the_one_before_it_are_both_kept(chain):
    chain.take(13, {0: 1})
    chain.take(7, {1: 2})
    chain.take(0, {2: 3})
    assert backups.tidy(chain.root, chain.now, 14)["removed"] == [] and len(chain.names()) == 3


def test_tidying_leaves_the_last_two_weeks_each_one_restorable_on_its_own(chain):
    names = five_weeks(chain)
    done = backups.tidy(chain.root, chain.now, 14)
    assert done["removed"] == names[:4] and done["folded"] == 1 and done["freed"] >= 0 and done["skipped"] == ""
    assert chain.names() == names[4:]
    assert chain.restore(names[4:5]) == chain.truth[names[4]]                         # the oldest set that stays holds everything before it
    assert chain.restore(names[4:]) == chain.truth[names[5]]
    assert not list((chain.root / names[4]).glob(backups.TMP + "*"))
    assert backups.tidy(chain.root, chain.now, 14)["removed"] == []                   # and a second time there is nothing left to do


def test_the_chain_still_restores_after_every_fold_when_it_is_tidied_week_by_week(chain):
    """What really happens: every week a set is added and the old ones are tidied."""
    sets, now = [], chain.now
    for week in range(7):
        chain.now = now - (6 - week) * 7 * DAY + 0                                    # the clock moves on a week at a time
        chain.n += 1
        chain.store.write((week % 8) * SEC, bytes([week + 1]) * SEC)
        d = chain.root / name_for(chain.now, chain.n)
        d.mkdir()
        chain.store.export_diff(d / "vm1.disk0.diff")
        for f, c in (("index.enc", b"i"), ("header.json", b"{}")):
            (d / f).write_bytes(c)
        chain.truth[d.name] = chain.store.read(0, chain.store.size)
        sets.append(d.name)
        backups.tidy(chain.root, chain.now, 14)
        kept = chain.names()
        assert len(kept) <= 3 and kept[-1] == d.name
        assert chain.restore(kept) == chain.truth[d.name]
        assert chain.restore(kept[:1]) == chain.truth[kept[0]]                        # the oldest one kept can be restored by itself


def test_a_set_that_was_interrupted_is_folded_into_the_next_one_even_though_it_is_new(chain):
    a = chain.take(3, {0: 1})
    b = chain.take(2, {1: 2}, complete=False)                                         # killed after this disk was written, before the index was copied
    c = chain.take(1, {2: 3})
    done = backups.tidy(chain.root, chain.now, 14)
    assert done["removed"] == [b.name] and chain.names() == [a.name, c.name]
    assert chain.restore([a.name, c.name]) == chain.truth[c.name]                     # what the interrupted set saved is not lost
    assert chain.restore([c.name])[SEC:2 * SEC] == bytes([2]) * SEC


def test_an_interrupted_set_that_is_the_newest_is_left_alone(chain):
    a = chain.take(3, {0: 1})
    b = chain.take(0, {1: 2}, complete=False)
    assert backups.tidy(chain.root, chain.now, 14)["removed"] == [] and chain.names() == [a.name, b.name]


def test_with_no_finished_set_nothing_is_touched(chain):
    chain.take(40, {0: 1}, complete=False)
    chain.take(30, {1: 1}, complete=False)
    assert backups.tidy(chain.root, chain.now, 14)["removed"] == [] and len(chain.names()) == 2


def test_a_disk_that_only_an_old_set_has_moves_up_instead_of_being_lost(chain):
    a = chain.take(30, {0: 1}, disk="vm1.disk0")
    shutil.copy2(a / "vm1.disk0.diff", a / "vm2.disk0.diff")                          # a machine that was skipped in the later sets
    b = chain.take(1, {1: 2}, disk="vm1.disk0")
    backups.tidy(chain.root, chain.now, 14)
    assert chain.names() == [b.name] and (b / "vm2.disk0.diff").exists() and (b / "vm1.disk0.diff").exists()


def test_not_enough_room_to_merge_changes_nothing(chain):
    names = five_weeks(chain)
    done = backups.tidy(chain.root, chain.now, 14, free=lambda: 0)
    assert "room" in done["skipped"] and done["removed"] == [] and chain.names() == names
    assert chain.restore(chain.names()) == chain.truth[names[-1]]


def test_a_fold_that_is_killed_before_the_old_sets_are_removed_still_restores_and_finishes_next_time(chain, monkeypatch):
    names = five_weeks(chain)

    def die(*a, **k):
        raise RuntimeError("killed")
    monkeypatch.setattr(backups.shutil, "rmtree", die)
    with pytest.raises(RuntimeError):
        backups.tidy(chain.root, chain.now, 14)
    assert chain.names() == names                                                    # everything is still there, and the survivor already holds the merge
    assert chain.restore(names) == chain.truth[names[-1]] and chain.restore(names[4:]) == chain.truth[names[-1]]
    monkeypatch.undo()
    assert backups.tidy(chain.root, chain.now, 14)["removed"] == names[:4] and chain.restore(chain.names()) == chain.truth[names[-1]]


def test_temporary_files_from_a_killed_merge_are_removed(chain):
    names = five_weeks(chain)
    junk = chain.root / names[4] / (backups.TMP + "vm1.disk0.diff.tmp")
    junk.write_bytes(b"half")
    backups.tidy(chain.root, chain.now, 14)
    assert not junk.exists()


def test_names_that_are_not_sets_are_ignored(chain):
    chain.take(40, {0: 1})
    chain.take(0, {1: 1})
    (chain.root / "my-notes").mkdir()
    (chain.root / "20261216-195456-939.zip").write_bytes(b"x")
    assert len(chain.names()) == 2 and backups.tidy(chain.root, chain.now, 14)["removed"] != [] and (chain.root / "my-notes").exists()


# ---- restore_chain: which sets the DR runbook and the Developers page's terminal-restore modal both build their commands from --------------------------
def test_restore_chain_stops_at_the_newest_complete_set():
    sets = [{"name": "a", "complete": True}, {"name": "b", "complete": True}, {"name": "c", "complete": False}]
    assert backups.restore_chain(sets) == ["a", "b"]


def test_restore_chain_is_empty_with_no_complete_set():
    assert backups.restore_chain([{"name": "a", "complete": False}]) == []


def test_restore_chain_is_empty_with_no_sets_at_all():
    assert backups.restore_chain([]) == []


def test_restore_chain_keeps_every_set_when_all_are_complete():
    sets = [{"name": "a", "complete": True}, {"name": "b", "complete": True}]
    assert backups.restore_chain(sets) == ["a", "b"]


# ---- the server: weekly, and never into a full disk ----------------------------------------------------------------------------------------------------
@pytest.fixture
def core(cfg):
    c = VMOS(cfg)
    c.init(VOL, ADM)
    yield c
    if c.vault.unlocked:
        c.lock()


def machine(core, name="Desk"):
    vm = core.create_vm(name, 0.01, 256, 1)
    return vm["id"]


def audit(core, event):
    return [e for e in core.audit.read(200) if e["event"] == event]


def test_a_backup_is_made_once_a_week_and_not_again_the_day_after(core):
    machine(core)
    t = time.time()
    assert core.index.kv_get("last_backup", 0) == 0
    assert core._scheduled_backup(t) is True and len(core.backups_list()) == 1
    assert core._scheduled_backup(t + DAY) is False and core._scheduled_backup(t + 6 * DAY) is False
    assert len(core.backups_list()) == 1
    assert core._scheduled_backup(time.time() + 7 * DAY + 60) is True and len(core.backups_list()) == 2


def test_a_backup_that_did_not_finish_is_not_started_again_at_once(core, monkeypatch):
    """What happened on the server: each restart found "no backup this week" and began another, and the last attempt never counted because it was killed before it finished."""
    machine(core)
    calls = []

    def killed(*a, **k):
        calls.append(1)
        raise RuntimeError("killed half way")
    monkeypatch.setattr(core, "backup", killed)
    t = time.time()
    with pytest.raises(RuntimeError):
        core._scheduled_backup(t)
    assert float(core.index.kv_get("backup_try", 0)) == pytest.approx(t, abs=1)
    for later in (5, 60, 3600, 5 * 3600):                                             # restarts and the scheduler's five-second loop
        assert core._scheduled_backup(t + later) is False
    assert len(calls) == 1
    with pytest.raises(RuntimeError):
        core._scheduled_backup(t + 6 * 3600 + 5)                                      # after six hours it tries once more
    assert len(calls) == 2


def test_the_time_of_the_last_try_survives_a_restart(core, cfg):
    machine(core)
    t = time.time()
    core._scheduled_backup(t)
    core.index.kv_set("last_backup", 0)                                               # pretend the copy never finished
    core.index.save()
    core.lock()
    again = VMOS(cfg)
    again.unlock(VOL)
    try:
        assert again._scheduled_backup(t + 60) is False                               # the attempt was written down before it started
    finally:
        again.lock()


def test_a_backup_that_would_leave_too_little_room_is_refused_and_says_so(core, monkeypatch):
    machine(core)
    before = core.backups_list()
    real = shutil.disk_usage

    def tiny(p):
        u = real(p)
        return type(u)(total=u.total, used=u.total - (1 << 30), free=1 << 30)           # 1 GB free
    monkeypatch.setattr(shutil, "disk_usage", tiny)
    with pytest.raises(VMOSError, match="not enough room for a backup"):
        core.backup()
    assert core.backups_list() == before                                              # not even an empty folder was made
    assert core._scheduled_backup(time.time()) is False
    assert audit(core, "backup.skipped") and "not enough room" in audit(core, "backup.skipped")[-1]["why"]


def test_how_much_a_persons_own_backup_needs_follows_what_changed(core):
    """only=<ids> is a person backing up their own machine (the portal); that still needs its changed sectors. The admin's whole-server backup
    (only=None) no longer depends on any machine's disk at all -- see test_the_whole_server_backup_no_longer_copies_any_machine_disk below."""
    vid = machine(core)
    core.backup()
    small = core._backup_need(only={vid})
    whole = core._backup_need()
    core._store(vid).write(0, os.urandom(SEC * 200))
    assert core._backup_need(only={vid}) >= small + 200 * REC
    assert core._backup_need() == whole


def test_the_whole_server_backup_no_longer_copies_any_machine_disk(core):
    vid = machine(core)
    core._store(vid).write(0, os.urandom(SEC))
    r = core.backup()
    d = core.cfg.backup_dir / r["dir"]
    assert not any(d.glob(f"{vid}.*")) and (d / "index.enc").exists() and (d / "header.json").exists()


def test_a_persons_own_backup_still_copies_just_their_machine(core):
    vid = machine(core)
    core._store(vid).write(0, os.urandom(SEC))
    r = core.backup(only={vid})
    d = core.cfg.backup_dir / r["dir"]
    assert (d / f"{vid}.disk0.diff").exists()


def test_a_backup_while_the_disk_has_room_is_made_whole_and_listed_as_finished(core):
    machine(core)
    r = core.backup()
    b = core.backups_list()[0]
    assert b["name"] == r["dir"] and b["complete"] is True and b["size"] > 0
    assert (core.cfg.backup_dir / r["dir"] / "index.enc").exists() and (core.cfg.backup_dir / r["dir"] / "header.json").exists()


def test_the_list_marks_a_set_that_was_never_finished(core):
    machine(core)
    core.backup()
    broken = core.cfg.backup_dir / name_for(time.time() + 5, 1)
    broken.mkdir()
    (broken / "x.disk0.diff").write_bytes(b"")
    names = [(b["name"], b["complete"]) for b in core.backups_list()]
    assert names[0] == (broken.name, False) and names[1][1] is True                  # newest first


def test_tidying_through_the_server_folds_old_sets_and_writes_it_in_the_activity_log(core):
    vid = machine(core)
    store = core._store(vid)
    root = core.cfg.backup_dir
    now = time.time()
    names = []
    for i, days in enumerate((40, 30, 20, 3)):
        store.write(i * SEC, bytes([i + 1]) * SEC)
        d = root / name_for(now - days * DAY, i)
        d.mkdir(parents=True)
        store.export_diff(d / f"{vid}.disk0.diff")
        (d / "index.enc").write_bytes(b"i")
        (d / "header.json").write_text("{}")
        names.append(d.name)
    r = core.tidy_backups(now)
    assert r["removed"] == names[:3] and [b["name"] for b in core.backups_list()] == [names[3]]
    ev = audit(core, "backup.tidied")[-1]
    assert ev["removed"] == 3 and ev["keep_days"] == 14
    assert core.tidy_backups(now)["removed"] == []


def test_a_backup_starts_tidying_in_the_background_and_only_one_runs_at_a_time(core):
    machine(core)
    assert core._tidy_mu.acquire(blocking=False)
    try:
        core._tidy_in_background()                                                    # one is "running": this does nothing and does not wait
    finally:
        core._tidy_mu.release()
    core.backup()
    for _ in range(100):
        if core._tidy_mu.acquire(blocking=False):
            core._tidy_mu.release()
            break
        time.sleep(0.05)
    assert len(core.backups_list()) == 1


def test_the_api_lists_finished_and_unfinished_sets(cfg, tmp_path):
    from fastapi.testclient import TestClient
    from vmos.api import create_app
    c = VMOS(cfg)
    cl = TestClient(create_app(cfg, c))
    H = {"X-VMOS": "1"}
    cl.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H)
    try:
        assert cl.post("/api/backup", json={}, headers=H).status_code == 200
        (Path(cfg.backup_dir) / name_for(time.time() + 9, 7)).mkdir()
        got = cl.get("/api/backups", headers=H).json()["backups"]
        assert [b["complete"] for b in got] == [False, True] and set(got[0]) == {"name", "size", "mtime", "complete"}
    finally:
        if c.vault.unlocked:
            c.lock()


# ---- a full disk must neither lock the console out nor be fillable by a backup (the 24 Dec 2026 incident) ----
import collections  # noqa: E402

_DU = collections.namedtuple("DU", "total used free")


def test_the_audit_log_drops_an_entry_instead_of_crashing_when_it_cannot_write(tmp_path, capsys):
    """The real lock-out: on a full disk the audit-log write threw, and that OSError bubbled all the way up to a 500 on whatever the
    administrator was doing -- including entering the Developers page. A log line is never worth taking the console down for."""
    from vmos.audit import Audit
    d = tmp_path / "logs"
    d.mkdir()
    a = Audit(d / "audit.log", b"k" * 32)
    a.log("ok")
    before = a.prev
    shutil.rmtree(d)                                   # the drive "fills up": the next write cannot open the file at all
    a.log("while the disk is full")                    # must NOT raise
    assert a.prev == before                            # the in-memory chain is left where the on-disk log really ends
    assert "could not write" in capsys.readouterr().err


def test_the_disk_status_warns_at_85_and_blocks_at_92(core, monkeypatch):
    from vmos import core as C
    monkeypatch.setattr(C.shutil, "disk_usage", lambda p: _DU(1_000_000_000_000, 880_000_000_000, 120_000_000_000))  # 88%: warn, not block
    s = core.disk_status()
    assert s["warn"] is True and s["block"] is False and s["used_pct"] == 88.0
    monkeypatch.setattr(C.shutil, "disk_usage", lambda p: _DU(1_000_000_000_000, 950_000_000_000, 50_000_000_000))   # 95%: both
    assert core.disk_status()["warn"] is True and core.disk_status()["block"] is True
    monkeypatch.setattr(C.shutil, "disk_usage", lambda p: _DU(1_000_000_000_000, 500_000_000_000, 500_000_000_000))  # 50%: neither
    assert core.disk_status()["warn"] is False and core.disk_status()["block"] is False


def test_a_system_backup_can_be_deleted_and_the_others_stay_restorable(core, tmp_path):
    """The user needs to see and delete local system backups (e.g. to free space). Deleting one must not break the incremental chain: a set that
    is not the newest is merged into the next one first, so every remaining backup still restores."""
    machine(core, "One"); core.backup()
    machine(core, "Two"); core.backup()
    machine(core, "Three"); core.backup()
    names = [b["name"] for b in core.backups_list()]                    # newest first
    assert len(names) == 3
    core.delete_system_backup(ADM, names[1])                            # delete the middle restore point
    left = [b["name"] for b in core.backups_list()]
    assert names[1] not in left and len(left) == 2

    from vmos import backups as _b, cli
    from vmos.config import Config
    from vmos.index import Index
    from vmos.vault import Vault
    chain = _b.restore_chain(_b.list_sets(core.cfg.backup_dir))
    into = tmp_path / "restored"
    cli._restore_sets(Config, [str(core.cfg.backup_dir / n) for n in chain], into, VOL)
    v = Vault(Config(vault_dir=into)); v.unlock(VOL)
    idx = Index(into / "index.enc", v.subkey("index"))
    assert {"One", "Two", "Three"} <= {m["name"] for m in idx.vms()}    # the chain restored whole despite the deletion


def test_deleting_the_newest_and_the_oldest_system_backup_both_work(core):
    machine(core, "A"); core.backup()
    machine(core, "B"); core.backup()
    machine(core, "C"); core.backup()
    core.delete_system_backup(ADM, core.backups_list()[0]["name"])      # newest: removed outright
    assert len(core.backups_list()) == 2
    core.delete_system_backup(ADM, core.backups_list()[-1]["name"])     # oldest: folded into the next
    assert len(core.backups_list()) == 1
    assert core.backups_list()[0]["complete"] is True                  # the survivor is a whole, restorable base


def test_deleting_a_backup_that_is_not_there_is_refused(core):
    machine(core); core.backup()
    with pytest.raises(VMOSError, match="no longer here"):
        core.delete_system_backup(ADM, "20200101-000000-000")
