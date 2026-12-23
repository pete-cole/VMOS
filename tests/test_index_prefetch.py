import subprocess, shutil, pytest
from vmos.index import Index
from vmos.blockstore import DiskStore
from vmos import prefetch


def test_index_encrypted_and_search(tmp_path):
    k = b"k" * 32
    ix = Index(tmp_path / "i.enc", k)
    ix.add_vm("vm1", "Finance", 1, 1, 1); ix.add_vm("vm2", "Dev", 1, 1, 1)
    ix.replace_files("vm1", [("/docs/Q3_Financial_Report.pdf", 10, 1.0, "0:1", "Executive Summary: Q3 net revenue increased by 14%")])
    ix.replace_files("vm2", [("/src/main.py", 5, 1.0, "0:2", "print('hello')")])
    ix.save()
    assert b"Financial" not in (tmp_path / "i.enc").read_bytes()
    ix2 = Index(tmp_path / "i.enc", k)
    hit = ix2.search("Q3_Financial_Report.pdf")[0]
    assert hit["vm_name"] == "Finance" and ix2.search("revenue")[0]["vm_id"] == "vm1" and ix2.search("rev")  # prefix
    assert ix2.search('") OR 1=1 --') == [] and ix2.search("zzzz") == []
    with pytest.raises(Exception): Index(tmp_path / "i.enc", b"x" * 32)


@pytest.mark.skipif(not prefetch.available() or not shutil.which("mkfs.ext4"), reason="needs pytsk3 + mkfs.ext4")
def test_prefetch_reads_ext4_without_booting(tmp_path, vault):
    src = tmp_path / "root"; (src / "docs").mkdir(parents=True)
    (src / "docs" / "Q3_Financial_Report.txt").write_text("Executive Summary: Q3 net revenue increased by 14% year-over-year")
    (src / "notes.md").write_text("# marmalade recipe")
    img = tmp_path / "g.img"
    subprocess.run(["truncate", "-s", "16M", img], check=True)
    subprocess.run(["mkfs.ext4", "-q", "-U", "11111111-2222-3333-4444-555555555555", "-d", str(src), str(img)], check=True)
    st = DiskStore.create(tmp_path / "vm", "vm9", 16 << 20, vault.subkey("disk:vm9", 64), vault.subkey("mac:vm9"), vault.subkey("meta:vm9"), vault.admin_pub)
    with open(img, "rb") as f:
        off = 0
        while chunk := f.read(1 << 20):
            st.write(off, chunk); off += len(chunk)
    scanned = list(prefetch.scan(st)); files = {e[0]: (e[3], e[4]) for e in scanned}
    assert all(e[5] == '11111111222233334444555555555555' and e[6] == e[0] for e in scanned)   # UUID + fs-relative path
    assert "/docs/Q3_Financial_Report.txt" in files and "/notes.md" in files
    assert "net revenue" in files["/docs/Q3_Financial_Report.txt"][1]
    assert prefetch.read_file(st, files["/notes.md"][0]) == b"# marmalade recipe"
    b = prefetch.Buffers(); bid = b.open("vm9", "/notes.md", b"x", 1); b.close(bid)
    with pytest.raises(KeyError): b.get(bid)


@pytest.mark.skipif(not prefetch.available() or not shutil.which("mkfs.ext4"), reason="needs pytsk3 + mkfs.ext4")
def test_find_looks_for_files_and_folders_by_name(tmp_path, vault):
    """find() is the lighter, filename-only search VM Backups' cross-backup search uses -- no text extraction, just names, bounded by a limit
    and a time budget so an interactive search of a big disk cannot run away."""
    src = tmp_path / "root"; (src / "Invoices" / "2026").mkdir(parents=True)
    (src / "Invoices" / "2026" / "march_invoice.pdf").write_text("x")
    (src / "Invoices" / "receipt.txt").write_text("y")
    (src / "notes.md").write_text("z")
    img = tmp_path / "g2.img"
    subprocess.run(["truncate", "-s", "16M", img], check=True)
    subprocess.run(["mkfs.ext4", "-q", "-d", str(src), str(img)], check=True)
    st = DiskStore.create(tmp_path / "vmf", "vmf", 16 << 20, vault.subkey("disk:vmf", 64), vault.subkey("mac:vmf"), vault.subkey("meta:vmf"), vault.admin_pub)
    with open(img, "rb") as f:
        off = 0
        while chunk := f.read(1 << 20):
            st.write(off, chunk); off += len(chunk)
    vols = prefetch.volumes(st)
    assert vols
    vol = vols[0]["id"]

    hit = prefetch.find(st, vol, "invoice")
    paths = {m["path"] for m in hit["matches"]}
    assert "/Invoices" in paths                                    # a folder whose name matches is a hit too
    assert "/Invoices/2026/march_invoice.pdf" in paths
    assert "/Invoices/receipt.txt" not in paths                     # "receipt.txt" does not contain "invoice"
    assert not hit["truncated"]

    # case-insensitive, and a limit that is hit stops early and says so
    assert {m["path"] for m in prefetch.find(st, vol, "INVOICE")["matches"]} == paths
    small = prefetch.find(st, vol, "o", limit=1)
    assert len(small["matches"]) == 1 and small["truncated"] is True

    with pytest.raises(prefetch.DiskError):
        prefetch.find(st, vol, "   ")


@pytest.mark.skipif(not prefetch.available() or not shutil.which("mkfs.ext4"), reason="needs pytsk3 + mkfs.ext4")
def test_find_also_searches_a_windows_disks_own_folders(tmp_path, vault):
    """scan() (the live-machine search index) skips a Windows disk's own Windows/Program Files/ProgramData folders to keep its in-memory index
    small -- but find() (cross-backup, file-level-restore search) must not: someone recovering a file is exactly as likely to be looking for a
    system file like notepad.exe, deep in Windows\\System32, as for one of their own documents. _windows_root() only looks at top-level folder
    NAMES, so an ordinary ext4 image with folders literally named Windows/Program Files/Users is enough to trigger the same "this is a Windows
    disk" detection find() itself checks -- no real NTFS volume needed for this one."""
    src = tmp_path / "root"
    (src / "Windows" / "System32").mkdir(parents=True)
    (src / "Windows" / "System32" / "notepad.exe").write_text("x")
    (src / "Program Files" / "Vendor").mkdir(parents=True)
    (src / "Users" / "pete").mkdir(parents=True)
    (src / "Users" / "pete" / "notes.txt").write_text("y")
    img = tmp_path / "g3.img"
    subprocess.run(["truncate", "-s", "16M", img], check=True)
    subprocess.run(["mkfs.ext4", "-q", "-d", str(src), str(img)], check=True)
    st = DiskStore.create(tmp_path / "vmw", "vmw", 16 << 20, vault.subkey("disk:vmw", 64), vault.subkey("mac:vmw"), vault.subkey("meta:vmw"), vault.admin_pub)
    with open(img, "rb") as f:
        off = 0
        while chunk := f.read(1 << 20):
            st.write(off, chunk); off += len(chunk)
    vols = prefetch.volumes(st)
    assert vols and vols[0]["system"] == "windows"                 # confirms this is detected as a Windows disk -- the same gate find() checks
    vol = vols[0]["id"]

    hit = prefetch.find(st, vol, "notepad")
    assert {m["path"] for m in hit["matches"]} == {"/Windows/System32/notepad.exe"}
    assert not hit["truncated"]
    assert {m["path"] for m in prefetch.find(st, vol, "notes")["matches"]} == {"/Users/pete/notes.txt"}  # an ordinary folder is still found too


# ---------------------------------------------------------------------------------------------------------------------- the index lives in memory: keep it small
def _ntfs_store(tmp_path, vault, files):
    """A real NTFS volume (made with libguestfs) copied into a DiskStore. files: {path: bytes}"""
    import os
    img = tmp_path / "n.img"
    subprocess.run(["truncate", "-s", "96M", img], check=True)
    cmds = "run\npart-disk /dev/sda gpt\nmkfs ntfs /dev/sda1\nmount /dev/sda1 /\n"
    for i, (path, data) in enumerate(files.items()):
        (tmp_path / f"f{i}").write_bytes(data)
        cmds += f"mkdir-p {path.rsplit('/', 1)[0] or '/'}\nupload {tmp_path}/f{i} {path}\n"
    (tmp_path / "g.gfs").write_text(cmds)
    r = subprocess.run(["guestfish", "-a", str(img), "-f", str(tmp_path / "g.gfs")], capture_output=True, text=True, env=dict(os.environ, LIBGUESTFS_BACKEND="direct"), timeout=180)
    if r.returncode != 0:
        pytest.skip("this host's libguestfs cannot make an NTFS volume: " + r.stderr[-200:])
    st = DiskStore.create(tmp_path / "vmn", "vmn", 96 << 20, vault.subkey("disk:vmn", 64), vault.subkey("mac:vmn"), vault.subkey("meta:vmn"), vault.admin_pub)
    with open(img, "rb") as f:
        off = 0
        while chunk := f.read(1 << 20):
            st.write(off, chunk)
            off += len(chunk)
    return st


@pytest.mark.skipif(not prefetch.available() or not shutil.which("guestfish"), reason="needs pytsk3 + libguestfs")
def test_a_windows_disks_own_folders_are_not_indexed_and_the_text_kept_is_capped(tmp_path, vault):
    st = _ntfs_store(tmp_path, vault, {"/Windows/System32/big.log": b"system noise " * 1000, "/Program Files/App/readme.txt": b"vendor text",
                                        "/ProgramData/x.xml": b"<a>machine data</a>", "/Users/pete/notes.txt": b"marmalade " * 60000, "/Users/pete/short.txt": b"short note"})
    got = {e[0]: e for e in prefetch.scan(st) if not e[0].startswith("/$")}                                                          # (NTFS's own bookkeeping files are not the point)
    assert sorted(got) == ["/Users/pete/notes.txt", "/Users/pete/short.txt"], sorted(got)                                         # Windows, Program Files, ProgramData: left out
    assert 0 < len(got["/Users/pete/notes.txt"][4]) <= prefetch.MAX_TEXT_FILE and got["/Users/pete/short.txt"][4] == "short note"  # 600 KB of text: cut at the cap


@pytest.mark.skipif(not prefetch.available() or not shutil.which("guestfish"), reason="needs pytsk3 + libguestfs")
def test_only_a_windows_system_disk_gets_its_system_folders_left_out(tmp_path, vault):
    st = _ntfs_store(tmp_path, vault, {"/Recovery/doc.txt": b"my own recovery plan", "/Windows/notes.txt": b"my own folder named windows"})
    assert sorted(e[0] for e in prefetch.scan(st) if not e[0].startswith("/$")) == ["/Recovery/doc.txt", "/Windows/notes.txt"]                                    # no Program Files or Users next to it: not a system disk


def test_an_index_with_a_system_disk_from_an_older_version_is_trimmed_when_it_is_opened(tmp_path):
    k = b"k" * 32
    ix = Index(tmp_path / "i.enc", k)
    ix.add_vm("w", "Server", 1, 1, 1)
    rows = [("/p2/Windows/System32/a.log", 5, 1.0, "0:1", "noise noise", "f", "/Windows/System32/a.log"), ("/p2/Program Files/x/r.txt", 5, 1.0, "0:2", "vendor", "f", "/Program Files/x/r.txt"),
            ("/p2/Users/pete/n.txt", 5, 1.0, "0:3", "marmalade", "f", "/Users/pete/n.txt")]
    ix.replace_files("w", rows)
    ix.add_vm("l", "Linux", 1, 1, 1)
    ix.replace_files("l", [("/usr/share/Windows/x.txt", 5, 1.0, "0:4", "keep me", "u", "/usr/share/Windows/x.txt")])
    ix.save()
    ix2 = Index(tmp_path / "i.enc", k)
    assert [r["path"] for r in ix2.q("SELECT path FROM files WHERE vm_id='w'")] == ["/p2/Users/pete/n.txt"]
    assert ix2.search("noise") == [] and ix2.search("vendor") == [] and ix2.search("marmalade") and ix2.search("keep")
    assert [r["path"] for r in Index(tmp_path / "i.enc", k).q("SELECT path FROM files WHERE vm_id='w'")] == ["/p2/Users/pete/n.txt"]   # and it was saved that way


def test_the_index_gives_back_the_memory_of_rows_it_no_longer_has(tmp_path):
    ix = Index(tmp_path / "i.enc", b"k" * 32)
    ix.add_vm("v", "V", 1, 1, 1)
    ix.replace_files("v", [(f"/d/{i}.txt", 1, 1.0, f"0:{i}", ("lorem ipsum " + str(i) + " ") * 9000, "", "") for i in range(500)])      # about 50 MB of text
    pages = ix.q("PRAGMA page_count")[0]["page_count"]
    assert pages * 4096 > 40 << 20
    ix.replace_files("v", [("/d/a.txt", 1, 1.0, "0:1", "tiny", "", "")])
    assert ix.q("PRAGMA page_count")[0]["page_count"] * 4096 < 4 << 20 and ix.q("PRAGMA freelist_count")[0]["freelist_count"] == 0


def test_the_automatic_saves_do_not_push_out_the_restore_point_made_before_an_update(tmp_path, vault):
    st = DiskStore.create(tmp_path / "vm", "vm1", 1 << 20, vault.subkey("disk:vm1", 64), vault.subkey("mac:vm1"), vault.subkey("meta:vm1"), vault.admin_pub, max_snaps=3)
    pre = st.take_snapshot("pre-patch")
    st.take_snapshot("auto")
    st.take_snapshot("auto")
    assert st.take_snapshot("auto") is None and [s["kind"] for s in st.snaps] == ["pre-patch", "auto", "auto"]                       # full: the automatic save waits
    assert st.take_snapshot("manual")["kind"] == "manual" and [s["kind"] for s in st.snaps] == ["auto", "auto", "manual"]            # a person's own restore point still rotates it, as before
    st.take_snapshot("pre-patch")
    st.snaps[0]["created"] -= 4 * 86400                                                                                             # an old restore point does not block the saves forever
    st.take_snapshot("auto")
    assert [s["kind"] for s in st.snaps][-2:] == ["pre-patch", "auto"] and pre["id"] not in [s["id"] for s in st.snaps]
