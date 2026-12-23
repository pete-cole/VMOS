"""The file index (vmos/index.py) stats() and prune_overlay() -- the two pieces behind the Performance page's "what the file index holds" line
and the scheduled job that keeps the overlay table (queued file-edits waiting to be written into a machine's disk) from growing forever."""
from vmos import index

KEY = b"k" * 32


def make(tmp_path, name="i.bin"):
    return index.Index(tmp_path / name, KEY)


def test_stats_counts_every_table_and_the_dbs_own_byte_size(tmp_path):
    i = make(tmp_path)
    s = i.stats()
    assert set(s["tables"]) == {"vms", "files", "fts", "favorites", "overlay", "keywraps", "templates"}
    assert all(n == 0 for n in s["tables"].values())
    assert s["db_bytes"] > 0                                   # SQLite's own page_size * page_count: never zero, even for a fresh db
    assert s["overlay_prunable"] == 0 and s["overlay_prunable_bytes"] == 0


def test_an_older_edit_of_the_same_file_is_prunable_once_a_newer_one_exists(tmp_path):
    i = make(tmp_path)
    i.add_overlay("vm1", "/docs/a.txt", "blob-v1", 100)
    i.add_overlay("vm1", "/docs/a.txt", "blob-v2", 150)         # supersedes v1; both still "pending" -- version alone makes v1 prunable
    s = i.stats()
    assert s["overlay_prunable"] == 1 and s["overlay_prunable_bytes"] == 100
    removed = i.prune_overlay()
    assert removed == [("vm1", "blob-v1", 100)]
    assert [o["blob"] for o in i.overlay_latest("vm1")] == ["blob-v2"]     # the still-needed row is untouched
    assert i.stats()["overlay_prunable"] == 0
    assert i.prune_overlay() == []                              # idempotent: nothing left to remove


def test_an_applied_edit_is_prunable_even_as_the_latest_version(tmp_path):
    i = make(tmp_path)
    ver, rowid = i.add_overlay("vm1", "/docs/b.txt", "blob-b", 200)
    i.overlay_status(rowid, "applied")                          # written into the machine's disk: nothing pending needs it any more
    assert i.stats()["overlay_prunable"] == 1
    removed = i.prune_overlay()
    assert removed == [("vm1", "blob-b", 200)]
    assert i.overlay_latest("vm1") == []


def test_a_pending_conflict_or_error_latest_row_is_left_alone(tmp_path):
    """These still need the person's attention (core.py's own pending-edits count tracks them) -- pruning must never silently drop one."""
    i = make(tmp_path)
    for path, status in (("/a", "pending"), ("/b", "conflict"), ("/c", "error"), ("/d", "unmapped")):
        ver, rowid = i.add_overlay("vm1", path, f"blob-{path[1:]}", 10)
        if status != "pending":
            i.overlay_status(rowid, status)
    assert i.stats()["overlay_prunable"] == 0
    assert i.prune_overlay() == []
    assert len(i.overlay_latest("vm1")) == 4


def test_prune_only_touches_the_path_it_supersedes_not_other_files_or_machines(tmp_path):
    i = make(tmp_path)
    i.add_overlay("vm1", "/docs/a.txt", "blob-v1", 100)
    i.add_overlay("vm1", "/docs/a.txt", "blob-v2", 150)
    i.add_overlay("vm1", "/docs/other.txt", "blob-other", 50)
    i.add_overlay("vm2", "/docs/a.txt", "blob-vm2", 75)
    removed = i.prune_overlay()
    assert removed == [("vm1", "blob-v1", 100)]
    remaining = {(o["vm_id"], o["path"], o["blob"]) for vid in ("vm1", "vm2") for o in i.overlay_latest(vid)}
    assert remaining == {("vm1", "/docs/a.txt", "blob-v2"), ("vm1", "/docs/other.txt", "blob-other"), ("vm2", "/docs/a.txt", "blob-vm2")}
