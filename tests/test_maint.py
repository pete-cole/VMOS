"""Changing a switched-off machine from the host, with real libguestfs (skipped where it is not installed): files written into its disk, a command run inside
its file system, and the proof that VMOS's own disk reader then sees the change. The machine here is a tiny Linux root (busybox) on ext4, and an NTFS volume."""
import hashlib
import os
import shutil
import subprocess
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

import hivekit
from conftest import ADM, VOL
from vmos.blockstore import DiskStore
from vmos.maint import Maintenance, MaintError
from vmos.nbd import NbdServer
from vmos.vuln import inventory as I, offline

M = Maintenance(SimpleNamespace(cfg=SimpleNamespace(qemu_bin="qemu-system-x86_64", ram_dir=Path("/tmp")), runtime=None))
NEEDS = "needs libguestfs (libguestfs-tools, python3-guestfs), mke2fs and a static busybox"


class Rt:
    active = None


class FakeCore:
    """The few parts of VMOS that maintenance touches: where a machine's files are, its disk store, the disk server."""

    def __init__(self, cfg, vault, tmp):
        self.cfg, self.vault, self.tmp, self.runtime = cfg, vault, tmp, Rt()
        self.mu = threading.RLock()
        self.stores = {}
        self.nbd = NbdServer(tmp / "nbd.sock")
        self.nbd.start()

    def is_running(self, vid):
        return bool(vid) and self.runtime.active == vid

    def _vmdir(self, vid):
        d = self.tmp / "vms" / vid
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _store(self, vid):
        return self.stores[vid]

    def _not_handing_over(self, vid):                  # nobody is being assigned this machine in these tests
        return None

    def add(self, vid, img, size):
        st = DiskStore.create(self._vmdir(vid), vid, size, self.vault.subkey(f"disk:{vid}", 64), self.vault.subkey(f"mac:{vid}"), self.vault.subkey(f"meta:{vid}"), self.vault.admin_pub)
        with open(img, "rb") as f:
            off = 0
            while c := f.read(1 << 20):
                st.write(off, c)
                off += len(c)
        st.flush()
        self.stores[vid] = st
        return st


STATUS = "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.2-0ubuntu1.10\n\nPackage: curl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 7.81.0-1ubuntu1.10\n"
FAKE_APT = """#!/bin/sh
echo "apt-get $@" >> /var/log/fake-apt.log
case "$*" in
  *update*) echo "Hit:1 http://archive.example jammy InRelease" ;;
  *) echo "Setting up openssl (3.0.2-0ubuntu1.18) ..."; sed -i 's/3.0.2-0ubuntu1.10/3.0.2-0ubuntu1.18/' /var/lib/dpkg/status ;;
esac
"""


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    if M.problem() or not shutil.which("mke2fs") or not os.path.exists("/bin/busybox"):
        pytest.skip(NEEDS)
    tmp = tmp_path_factory.mktemp("maint")
    os.environ.update(VMOS_KDF_T="1", VMOS_KDF_M="1024", VMOS_KDF_P="1")
    from vmos.config import Config
    from vmos.vault import Vault
    cfg = Config(maint=True, guestfs_dir=Path(os.environ.get("TEST_GUESTFS", "/nonexistent")), vault_dir=tmp / "vault", run_dir=tmp / "run", ram_dir=tmp / "ram", backup_dir=tmp / "bk", images_dir=tmp / "im", cache_dir=tmp / "cache", catalog_extra=tmp / "none.json", net_mode="none", kdf_t=1)
    v = Vault(cfg)
    v.init(VOL, ADM)
    core = FakeCore(cfg, v, tmp)
    root = tmp / "root"
    for d in ("bin", "usr/bin", "etc", "usr/lib", "var/lib/dpkg", "var/log", "sbin", "lib", "root", "home/pat"):
        (root / d).mkdir(parents=True)
    shutil.copy("/bin/busybox", root / "bin" / "busybox")
    for a in ("sh", "cat", "sed", "echo", "mkdir", "ls", "cp", "rm", "grep"):
        (root / "bin" / a).symlink_to("busybox")
    (root / "usr/lib/os-release").write_text('ID=ubuntu\nVERSION_ID="22.04"\nPRETTY_NAME="Ubuntu 22.04"\n')
    (root / "etc/os-release").symlink_to("../usr/lib/os-release")
    (root / "etc/fstab").write_text("/dev/sda / ext4 defaults 0 1\n")
    (root / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/sh\n")
    (root / "etc/hostname").write_text("g\n")
    (root / "etc/resolv.conf").write_text("")
    (root / "var/lib/dpkg/status").write_text(STATUS)
    (root / "usr/bin/apt-get").write_text(FAKE_APT)
    (root / "usr/bin/apt-get").chmod(0o755)
    (root / "home/pat/notes.txt").write_text("original notes\n")
    img = tmp / "linux.img"
    subprocess.run(["truncate", "-s", "64M", img], check=True)
    subprocess.run(["mke2fs", "-q", "-t", "ext4", "-U", "11111111-2222-3333-4444-555555555555", "-d", str(root), str(img)], check=True)
    core.add("lin", img, 64 << 20)
    m = Maintenance(core)
    yield SimpleNamespace(core=core, m=m, tmp=tmp)
    core.nbd.stop()


def test_paths_that_climb_out_of_their_folder_are_refused_as_given_not_tidied_first():
    from vmos.maint_worker import clean_rel
    for bad in ("home/../../etc/passwd", "../x", "a/b/../../../c", "a\\..\\..\\b", "..", "x/..", "a/\0b", "vmos-transfers/pc/../../../etc/shadow"):
        assert clean_rel(bad) is None, bad
    assert clean_rel("home/pat/notes.txt") == "/home/pat/notes.txt"
    assert clean_rel("/home//pat/./notes.txt") == "/home/pat/notes.txt"
    assert clean_rel("Users\\pat\\Documents\\a.txt") == "/Users/pat/Documents/a.txt"
    assert clean_rel("a..b/c...d") == "/a..b/c...d"                                                                    # dots inside a name are just a name
    assert clean_rel("") == "/"


def item(i, rel, data, **kw):
    return {"id": i, "kind": kw.pop("kind", "edit"), "fsid": kw.pop("fsid", "11111111222233334444555555555555"), "rel": rel, "data": data, "sha": hashlib.sha256(data).hexdigest(), "base_sha": kw.pop("base_sha", ""), "version": 2} | kw


def read(world, path):
    return offline.filesystems(world.core.stores["lin"])[0].read(path)


def test_files_are_written_into_a_switched_off_machine_with_the_same_checks_the_helper_made(world):
    sha = lambda b: hashlib.sha256(b).hexdigest()
    items = [
        item(1, "home/pat/notes.txt", b"edited notes\n", base_sha=sha(b"original notes\n")),                      # the usual edit: replaces the file
        item(2, "vmos-transfers/other/report.txt", b"from another machine\n", kind="inbox", fsid=""),               # a transferred file: a new folder and file on the machine's disk
        item(3, "var/lib/dpkg/status", b"tampered\n", base_sha=sha(b"what the editor saw earlier\n")),            # the machine's file is not what the edit started from
        item(4, "home/pat/notes.txt", b"x", fsid="deadbeefdeadbeefdeadbeefdeadbeef"),                              # a file system the machine does not have
        item(5, "home/../../etc/passwd", b"no", base_sha=""),                                                       # a path that climbs out
    ]
    seen = []
    res = {r["id"]: r for r in world.m.write_files("lin", items, on_event=seen.append)}
    assert res[1]["status"] == "applied" and res[1]["detail"] == "replaced"
    assert res[2]["status"] == "applied" and res[2]["detail"] == "created"
    assert res[3]["status"] == "conflict" and "vmos-conflict" in res[3]["detail"]
    assert res[4]["status"] == "unmapped"
    assert res[5]["status"] == "error" and "usable path" in res[5]["detail"]                                         # a path that climbs is refused, not tidied into /etc/passwd
    assert any(e.get("event") == "launched" for e in seen)
    # the proof: VMOS's own reader (not libguestfs) sees the new contents on the encrypted disk
    assert read(world, "/home/pat/notes.txt") == b"edited notes\n"
    assert read(world, "/vmos-transfers/other/report.txt") == b"from another machine\n"
    assert read(world, "/var/lib/dpkg/status") == STATUS.encode()                                                    # the conflicting edit did not overwrite the machine's file
    assert b"tampered" in read(world, "/var/lib/dpkg/status.vmos-conflict-v2")                                       # it was kept beside it
    assert read(world, "/etc/passwd") == b"root:x:0:0:root:/root:/bin/sh\n"


def test_writing_the_same_contents_again_changes_nothing_and_says_so(world):
    first = world.m.write_files("lin", [item(1, "home/pat/same.txt", b"same contents\n")])
    assert first[0]["status"] == "applied" and first[0]["detail"] == "created"
    r = world.m.write_files("lin", [item(1, "home/pat/same.txt", b"same contents\n")])
    assert r[0]["status"] == "applied" and r[0]["detail"] == "already up to date"


def test_the_machines_own_package_manager_runs_inside_its_file_system_and_the_result_is_read_back_from_the_disk(world):
    before = I.clean_report(offline.read_machine(world.core.stores["lin"]), now=1.0)
    assert {i["n"]: i["v"] for i in before["items"]}["openssl"] == "3.0.2-0ubuntu1.10"
    lines = []
    cmds = world.m.apt_commands(["openssl"])
    rc, out = world.m.run_commands("lin", cmds, on_line=lines.append, network=False)
    assert rc == 0, out
    assert any("Running:" in l and "apt-get update" in l for l in lines) and any("Running:" in l and "apt-get install -y -q --only-upgrade" in l for l in lines), out   # progress comes through line by line
    after = I.clean_report(offline.read_machine(world.core.stores["lin"]), now=2.0)
    assert {i["n"]: i["v"] for i in after["items"]}["openssl"] == "3.0.2-0ubuntu1.18"
    assert b"apt-get install -y -q --only-upgrade" in read(world, "/var/log/fake-apt.log")                           # exactly the flags the helper used


def test_a_failing_command_inside_the_machine_is_reported_with_what_the_machine_said(world):
    rc, out = world.m.run_commands("lin", ["echo oops-from-inside-the-machine; exit 7"], network=False)
    assert rc != 0 and "oops-from-inside-the-machine" in out


def test_a_machine_that_is_awake_or_frozen_is_never_touched(world):
    world.core.runtime.active = "lin"
    try:
        with pytest.raises(MaintError, match="switched off completely"):
            world.m.write_files("lin", [item(1, "a", b"x")])
        with pytest.raises(MaintError, match="switched off completely"):
            world.m.run_commands("lin", ["true"])
    finally:
        world.core.runtime.active = None
    (world.core._vmdir("lin") / "ram.state.enc").write_bytes(b"x")
    try:
        with pytest.raises(MaintError, match="frozen"):
            world.m.write_files("lin", [item(1, "a", b"x")])
    finally:
        (world.core._vmdir("lin") / "ram.state.enc").unlink()
    assert not world.core.nbd.exports                                                                                  # nothing is left on the disk server afterwards


def test_package_names_that_are_not_package_names_are_refused_before_anything_runs(world):
    for bad in (["openssl; rm -rf /"], ["a b"], ["--purge"], ["$(id)"], []):
        with pytest.raises(MaintError):
            world.m.apt_commands(bad)


def test_an_appliance_the_service_cannot_read_is_explained_with_the_command_that_fixes_it(world, tmp_path):
    fake = SimpleNamespace(cfg=SimpleNamespace(qemu_bin="qemu-system-x86_64", ram_dir=tmp_path, guestfs_dir=tmp_path / "none"), runtime=None)
    m = Maintenance(fake, which=lambda x: "/usr/bin/" + x)
    m._py = "/usr/bin/python3"
    m.appliance = lambda: ""
    assert "libguestfs-make-fixed-appliance /var/lib/vmos/guestfs-appliance" in m.problem()
    d = tmp_path / "app"
    d.mkdir()
    for f in ("kernel", "initrd", "root"):
        (d / f).write_bytes(b"x")
    m2 = Maintenance(SimpleNamespace(cfg=SimpleNamespace(qemu_bin="q", ram_dir=tmp_path, guestfs_dir=d), runtime=None))
    assert m2.appliance() == str(d) and m2._env(str(tmp_path))["LIBGUESTFS_PATH"] == str(d)                       # a ready-made appliance is used as is: nothing is built per run


def test_a_tool_that_is_missing_is_explained(world):
    m = Maintenance(world.core, which=lambda x: None)
    assert "libguestfs" in m.problem()
    with pytest.raises(MaintError, match="libguestfs"):
        m.write_files("lin", [item(1, "a", b"x")])


# ---- Windows: an NTFS volume ---------------------------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def ntfs(world):
    tmp = world.tmp
    img = tmp / "win.img"
    subprocess.run(["truncate", "-s", "96M", img], check=True)
    hive = tmp / "SOFTWARE"
    hive.write_bytes(hivekit.build({"Microsoft": {"Windows NT": {"CurrentVersion": {"@values": {"ProductName": "Windows 10 Pro", "CurrentBuildNumber": "19045", "UBR": 3930}}},
                                                  "Windows": {"CurrentVersion": {"Uninstall": {"Git": {"@values": {"DisplayName": "Git", "DisplayVersion": "2.40.0"}}}}}}}))
    script = tmp / "win.gfs"
    script.write_text(f"run\npart-disk /dev/sda gpt\nmkfs ntfs /dev/sda1\nmount /dev/sda1 /\nmkdir-p /Windows/System32/config\nupload {hive} /Windows/System32/config/SOFTWARE\n"
                      "mkdir-p /Users/pat/Documents\nwrite /Users/pat/Documents/todo.txt \"buy milk\"\n")
    r = subprocess.run(["guestfish", "-a", str(img), "-f", str(script)], capture_output=True, text=True, env=dict(os.environ, LIBGUESTFS_BACKEND="direct"), timeout=180)
    if r.returncode != 0:
        pytest.skip("this host's libguestfs cannot make an NTFS volume: " + r.stderr[-200:])
    world.core.add("win", img, 96 << 20)
    return world


def test_a_windows_disk_is_read_and_a_file_is_written_into_its_ntfs_volume(ntfs):
    rep = I.clean_report(offline.read_machine(ntfs.core.stores["win"]), now=1.0)
    assert rep["os"]["name"] == "Windows 10 Pro" and rep["os"]["build"] == 19045 and rep["os"]["ubr"] == 3930
    assert {(i["n"], i["v"]) for i in rep["items"] if i["k"] == "win"} == {("Git", "2.40.0")}
    fs = offline.filesystems(ntfs.core.stores["win"])
    ntfs_fs = next(f for f in fs if f.exists(offline.HIVE))
    assert ntfs_fs.read("/users/PAT/documents/TODO.TXT") == b"buy milk"                                                 # names match without regard to case, as on Windows
    fsid = bytes(ntfs_fs.fs.info.fs_id[:ntfs_fs.fs.info.fs_id_used]).hex()
    r = ntfs.m.write_files("win", [item(1, "Users/pat/Documents/todo.txt", b"buy milk and eggs", fsid=fsid, base_sha=hashlib.sha256(b"buy milk").hexdigest()),
                                   item(2, "VMOS-Inbox/hello.txt", b"hi", kind="inbox", fsid="")])
    assert [x["status"] for x in r] == ["applied", "applied"], r
    again = offline.filesystems(ntfs.core.stores["win"])
    f = next(f for f in again if f.exists(offline.HIVE))
    assert f.read("/Users/pat/Documents/todo.txt") == b"buy milk and eggs" and f.read("/VMOS-Inbox/hello.txt") == b"hi"


def test_a_missing_tool_is_looked_for_again_soon_so_installing_it_needs_no_restart(tmp_path):
    answers = {"rc": 1}
    runs = []

    def fake_run(argv, **kw):
        runs.append(argv)
        return SimpleNamespace(returncode=answers["rc"])
    m = Maintenance(SimpleNamespace(cfg=SimpleNamespace(qemu_bin="q", ram_dir=tmp_path, guestfs_dir=tmp_path), runtime=None), which=lambda x: "/usr/bin/" + x, run=fake_run)
    assert m.python() is None
    n = len(runs)
    assert m.python() is None and len(runs) == n                                                                    # not asked again straight away
    answers["rc"] = 0
    m._py_at -= 31                                                                                                  # half a minute later
    assert m.python() in m_candidates()
    assert m.python() and len(runs) > n


def m_candidates():
    from vmos.maint import PY_CANDIDATES
    return [p for p in PY_CANDIDATES if os.path.exists(p)]
