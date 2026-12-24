"""The file index (vmos/index.py) stats() and prune_overlay() -- the two pieces behind the Performance page's "what the file index holds" line
and the scheduled job that keeps the overlay table (queued file-edits waiting to be written into a machine's disk) from growing forever -- and
cleanup_findfiles(), the Jobs page's separate "Clean up the Find files index" housekeeping (orphaned rows and duplicate search entries)."""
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


# ---- cleanup_findfiles(): the Find files index's own housekeeping, distinct from prune_overlay() above (which is only ever about file edits
# waiting to be written) -- rows left behind by a machine no longer in vms at all, and any duplicate search-index row. --------------------

def test_cleanup_findfiles_does_nothing_when_the_index_is_clean(tmp_path):
    i = make(tmp_path)
    i.add_vm("vm1", "Accounts desk", 10 << 30, 2048, 2)
    i.replace_files("vm1", [("/docs/a.txt", 10, 0, "", "hello")])
    i.add_favorite("file", "vm1", "/docs/a.txt", "A doc")
    assert i.cleanup_findfiles() == {"files": 0, "fts": 0, "favorites": 0, "keywraps": 0, "templates": 0, "duplicate_fts": 0}
    assert i.file("vm1", "/docs/a.txt") is not None                # untouched
    assert i.favorites() and i.favorites()[0]["path"] == "/docs/a.txt"


def test_cleanup_findfiles_removes_rows_whose_machine_no_longer_exists(tmp_path):
    i = make(tmp_path)
    i.add_vm("vm1", "Accounts desk", 10 << 30, 2048, 2)
    i.replace_files("vm1", [("/docs/a.txt", 10, 0, "", "hello")])          # a real machine: left alone
    i.replace_files("ghost", [("/docs/gone.txt", 5, 0, "", "bye")])        # no matching vms row at all
    i.add_favorite("file", "ghost", "/docs/gone.txt", "Stale favorite")
    i.x("INSERT INTO keywraps(vm_id,subject,blob,created) VALUES(?,?,?,?)", "ghost", "recovery", "blob", 0)
    i.x("INSERT INTO templates(vm_id,label,note,created) VALUES(?,?,?,?)", "ghost", "Old template", "", 0)

    removed = i.cleanup_findfiles()
    assert removed == {"files": 1, "fts": 1, "favorites": 1, "keywraps": 1, "templates": 1, "duplicate_fts": 0}
    assert i.file("ghost", "/docs/gone.txt") is None
    assert i.search("bye") == []
    assert i.favorites() == []
    assert i.q("SELECT * FROM keywraps WHERE vm_id='ghost'") == []
    assert i.q("SELECT * FROM templates WHERE vm_id='ghost'") == []
    assert i.file("vm1", "/docs/a.txt") is not None                # the real machine's own rows are untouched
    assert i.cleanup_findfiles() == {"files": 0, "fts": 0, "favorites": 0, "keywraps": 0, "templates": 0, "duplicate_fts": 0}   # idempotent


def test_cleanup_findfiles_collapses_duplicate_search_rows_to_one(tmp_path):
    i = make(tmp_path)
    i.add_vm("vm1", "Accounts desk", 10 << 30, 2048, 2)
    i.replace_files("vm1", [("/docs/a.txt", 10, 0, "", "first")])
    i.x("INSERT INTO fts VALUES(?,?,?)", "vm1", "/docs/a.txt", "first")     # a second fts row for the exact same (vm_id, path)

    removed = i.cleanup_findfiles()
    assert removed["duplicate_fts"] == 1
    assert len(i.q("SELECT rowid FROM fts WHERE vm_id='vm1' AND path='/docs/a.txt'")) == 1
    assert i.file("vm1", "/docs/a.txt") is not None                        # the files row itself was never doubled
