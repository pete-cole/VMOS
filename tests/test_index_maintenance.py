"""Best-practice housekeeping for the file index: core._prune_overlays() removes the overlay rows nothing needs any more (index.py's own
prune_overlay() decides which) and deletes their encrypted files on disk too, since core.py is the one that owns those files. Runs daily off
the scheduler's own thread (core._prune_overlays_in_background()), one at a time, the same way backup tidying already does."""
import time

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


def blob_path(core, vid, row):
    return core._vmdir(vid) / "overlay" / row["blob"]


def test_an_edit_a_newer_one_replaced_is_removed_along_with_its_own_file_on_disk(core):
    vid = machine(core)
    core._put_overlay(vid, "/docs/a.txt", b"version one")
    ver2, rid2 = core._put_overlay(vid, "/docs/a.txt", b"version two, longer text")
    old = [o for o in core.index.q("SELECT * FROM overlay WHERE vm_id=? AND path=?", vid, "/docs/a.txt") if o["version"] != ver2][0]
    old_file, new_file = blob_path(core, vid, old), blob_path(core, vid, core.index.overlay_latest(vid)[0])
    assert old_file.exists() and new_file.exists()
    r = core._prune_overlays()
    assert r == {"rows": 1, "bytes": len(b"version one")}
    assert not old_file.exists()                                     # the orphaned encrypted file is gone, not just the row
    assert new_file.exists()                                         # the still-needed one is untouched
    assert [o["version"] for o in core.index.overlay_latest(vid)] == [ver2]
    assert core.audit.read(50)[-1]["event"] == "index.pruned"


def test_an_edit_already_written_into_its_machine_is_removed_too(core):
    vid = machine(core)
    ver, rid = core._put_overlay(vid, "/docs/b.txt", b"applied content")
    core.index.overlay_status(rid, "applied")
    f = blob_path(core, vid, core.index.overlay_latest(vid)[0])
    assert f.exists()
    r = core._prune_overlays()
    assert r == {"rows": 1, "bytes": len(b"applied content")}
    assert not f.exists()
    assert core.index.overlay_latest(vid) == []


def test_nothing_still_needed_is_ever_touched(core):
    vid = machine(core)
    core._put_overlay(vid, "/docs/c.txt", b"still waiting to be written")
    f = blob_path(core, vid, core.index.overlay_latest(vid)[0])
    assert core._prune_overlays() == {"rows": 0, "bytes": 0}
    assert f.exists() and len(core.index.overlay_latest(vid)) == 1
    assert not any(e["event"] == "index.pruned" for e in core.audit.read(50))     # nothing to log when there was nothing to do


def test_runs_in_the_background_one_at_a_time_same_as_backup_tidying(core):
    machine_id = machine(core)
    core._put_overlay(machine_id, "/docs/d.txt", b"x")
    core.index.overlay_status(core.index.overlay_latest(machine_id)[0]["id"], "applied")
    assert core._prune_mu.acquire(blocking=False)
    try:
        core._prune_overlays_in_background()                          # one is "running": this does nothing and does not wait
        assert core.index.overlay_latest(machine_id) != []
    finally:
        core._prune_mu.release()
    core._prune_overlays_in_background()
    for _ in range(100):
        if core._prune_mu.acquire(blocking=False):
            core._prune_mu.release()
            break
        time.sleep(0.05)
    assert core.index.overlay_latest(machine_id) == []
