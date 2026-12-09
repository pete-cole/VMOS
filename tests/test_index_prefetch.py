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
