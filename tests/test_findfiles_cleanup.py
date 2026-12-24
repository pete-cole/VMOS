"""core._cleanup_findfiles(): the Jobs page's "Clean up the Find files index" housekeeping. A different job than prune_overlay (that one is
only ever about file edits waiting to be written) -- this one clears out rows left behind by a machine no longer in vms at all, and any
duplicate search-index row. Every way a machine is removed already takes it out of these tables together (core._purge_vm always calls
index.delete_vm), so this normally finds nothing; it exists only as a safety net for an interrupted removal."""
import pytest

from conftest import ADM, VOL
from vmos.core import VMOS


@pytest.fixture
def core(cfg):
    c = VMOS(cfg)
    c.init(VOL, ADM)
    yield c
    if c.vault.unlocked:
        c.lock()


def machine(core, name="Desk"):
    return core.create_vm(name, 0.01, 256, 1)["id"]


def test_finds_nothing_after_an_ordinary_machine_deletion(core):
    vid = machine(core)
    core.index.replace_files(vid, [("/docs/a.txt", 10, 0, "", "hello")])
    core.index.add_favorite("file", vid, "/docs/a.txt", "A doc")
    core.index.save()
    core.delete_vm(vid, ADM)                                    # the ordinary, every-table-together removal path
    assert core._cleanup_findfiles() == {"files": 0, "fts": 0, "favorites": 0, "keywraps": 0, "templates": 0, "duplicate_fts": 0}
    assert not any(e["event"] == "index.findfiles_cleaned" for e in core.audit.read(50))   # nothing to log when there was nothing to do


def test_sweeps_up_rows_an_interrupted_removal_left_behind(core):
    vid = machine(core)
    core.index.replace_files(vid, [("/docs/a.txt", 10, 0, "", "hello")])
    core.index.add_favorite("file", vid, "/docs/a.txt", "A doc")
    core.index.x("INSERT INTO keywraps(vm_id,subject,blob,created) VALUES(?,?,?,?)", vid, "recovery", "blob", 0)
    core.index.save()
    core.index.x("DELETE FROM vms WHERE id=?", vid)              # simulates a crash partway through removal: the vms row is gone, nothing else is
    core.index.save()

    r = core._cleanup_findfiles()
    assert r == {"files": 1, "fts": 1, "favorites": 1, "keywraps": 1, "templates": 0, "duplicate_fts": 0}
    assert core.index.file(vid, "/docs/a.txt") is None
    assert core.index.favorites() == []
    assert core.audit.read(50)[-1]["event"] == "index.findfiles_cleaned"
    assert core._cleanup_findfiles() == {k: 0 for k in r}         # idempotent


def test_a_different_machines_rows_are_never_touched(core):
    keep, gone = machine(core, "Keep"), machine(core, "Gone")
    core.index.replace_files(keep, [("/docs/keep.txt", 1, 0, "", "stay")])
    core.index.replace_files(gone, [("/docs/gone.txt", 1, 0, "", "go")])
    core.index.save()
    core.index.x("DELETE FROM vms WHERE id=?", gone)
    core.index.save()

    core._cleanup_findfiles()
    assert core.index.file(keep, "/docs/keep.txt") is not None
    assert core.index.file(gone, "/docs/gone.txt") is None
