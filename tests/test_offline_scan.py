"""Reading what is installed on a machine from its disk, with no helper inside it: Debian-family packages from dpkg's database, Windows software from
the SOFTWARE registry file. The hive reader is also built from odd shapes on purpose (see hivekit.py)."""
import shutil
import subprocess

import pytest

import hivekit
from vmos import prefetch
from vmos.blockstore import DiskStore
from vmos.vuln import inventory as I, offline
from vmos.vuln.hive import Hive, HiveError, OfflineReg

needs_tsk = pytest.mark.skipif(not prefetch.available(), reason="needs pytsk3")


# ---- the registry reader ------------------------------------------------------------------------------------------------------------
def hive_of(tree, **kw):
    read, size = hivekit.reader(hivekit.build(tree, **kw))
    return Hive(read, size)


def test_keys_values_and_every_kind_of_key_list_are_read():
    many = {f"Item{i:04d}": {"@values": {"DisplayName": f"App {i}", "DisplayVersion": f"1.{i}"}} for i in range(1300)}      # enough keys to need an index of lists
    tree = {"Microsoft": {"Windows NT": {"CurrentVersion": {"@values": {"ProductName": "Windows 11 Pro", "CurrentBuildNumber": "22631", "UBR": 4460, "Blob": b"\x01\x02\x03\x04\x05", "Tiny": b"ab", "Many": ["a", "b"]}}},
                        "Windows": {"CurrentVersion": {"Uninstall": many}}}}
    for kinds in (("lh",), ("lf",), ("li",), ("lh", "lf", "li")):
        b = hivekit.Builder()
        b.depth_kinds = kinds
        read, size = hivekit.reader(b.build(tree))
        h = Hive(read, size)
        reg = OfflineReg(h)
        nt = reg.values(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
        assert nt["ProductName"] == "Windows 11 Pro" and nt["UBR"] == 4460 and nt["Blob"] == b"\x01\x02\x03\x04\x05" and nt["Tiny"] == b"ab" and nt["Many"] == ["a", "b"]
        subs = reg.subkeys(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")
        assert len(subs) == 1300 and subs[0] == "Item0000" and subs[-1] == "Item1299"
        assert reg.values(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Item0777")["DisplayVersion"] == "1.777"


def test_names_are_matched_without_regard_to_case_and_unicode_names_are_read():
    h = hive_of({"Software": {"Café 中文": {"@values": {"Näme": "v"}}}, "WOW6432Node": {"x": {}}})
    assert h.open("software\\CAFÉ 中文").values() == {"Näme": "v"}
    assert h.open("wow6432node\\X") is not None and h.open("nothing\\here") is None


def test_a_value_too_big_for_one_cell_is_put_back_together_from_its_segments():
    big = bytes(range(256)) * 200                                                     # 51,200 bytes: four segments
    h = hive_of({"K": {"@values": {"Big": big, "After": "still readable"}}})
    v = h.open("K").values()
    assert v["Big"] == big and v["After"] == "still readable"


def test_a_value_can_be_empty_and_the_default_value_has_an_empty_name():
    h = hive_of({"K": {"@values": {"": "default text", "Empty": b""}}})
    assert h.open("K").values() == {"": "default text", "Empty": b""}


def test_a_file_that_is_not_a_hive_or_is_cut_short_is_refused_not_guessed_at():
    with pytest.raises(HiveError):
        Hive(*hivekit.reader(b"MZ" + b"\0" * 8000))
    blob = hivekit.build({"A": {"B": {"@values": {"x": "y"}}}})
    h = Hive(*hivekit.reader(blob[:len(blob) - 4096]))                                   # the end of the file is missing
    with pytest.raises(HiveError):
        h.open("A\\B").values()


def test_a_cycle_of_pointers_or_a_wild_pointer_cannot_hang_or_crash_the_reader():
    blob = bytearray(hivekit.build({"A": {"@values": {"x": "y"}}}))
    blob[0x24:0x28] = (0x7FFFFFF0).to_bytes(4, "little")                                 # the root key points far outside the file
    with pytest.raises(HiveError):
        Hive(*hivekit.reader(bytes(blob))).root()


def test_a_hive_with_changes_still_in_its_log_is_flagged():
    assert hive_of({"A": {}}, dirty=True).dirty is True and hive_of({"A": {}}).dirty is False


# ---- Windows, from a SOFTWARE hive in a file system ----------------------------------------------------------------------------------
class FakeFiles:
    """Enough of a file system for the Windows reader: one registry file and the .NET folders."""

    def __init__(self, blob, dirs=None):
        self.blob, self.dirs = blob, dirs or {}

    def reader(self, path):
        return hivekit.reader(self.blob) if path == offline.HIVE and self.blob is not None else None

    def listdir(self, path):
        return self.dirs.get(path)


WIN = {"Microsoft": {
    "Windows NT": {"CurrentVersion": {"@values": {"ProductName": "Windows 10 Pro", "CurrentBuildNumber": "22631", "UBR": 4460, "EditionID": "Professional", "InstallationType": "Client"}}},
    "Windows": {"CurrentVersion": {
        "Uninstall": {
            "Git": {"@values": {"DisplayName": "Git", "DisplayVersion": "2.43.0", "Publisher": "The Git Development Community"}},
            "Hidden": {"@values": {"DisplayName": "Internal", "DisplayVersion": "1.0", "SystemComponent": 1}},
            "NoVersion": {"@values": {"DisplayName": "Mystery"}},
            "KBUpdate": {"@values": {"DisplayName": "Update for Windows (KB5034441)", "DisplayVersion": "1.0"}}},
        "Component Based Servicing": {"Packages": {"Package_for_KB5034123~31bf3856ad364e35~amd64~~10.0.1.2": {}, "Package_for_RollupFix~31bf3856ad364e35~amd64~~22621.4460.1.5": {}}}}},
    "NET Framework Setup": {"NDP": {"v4": {"Full": {"@values": {"Release": 533320}}}}},
    "InetStp": {"@values": {"MajorVersion": 10, "MinorVersion": 0}}},
    "WOW6432Node": {"Microsoft": {"Windows": {"CurrentVersion": {"Uninstall": {"Putty": {"@values": {"DisplayName": "PuTTY release 0.80", "DisplayVersion": "0.80.0.0"}}}}}}}}


def test_a_windows_report_lists_software_build_updates_and_dotnet_without_anything_running():
    f = FakeFiles(hivekit.build(WIN), {"/Program Files/dotnet/shared/Microsoft.NETCore.App": ["8.0.1", "6.0.26"]})
    raw = offline.windows_report(f)
    rep = I.clean_report(raw, now=1.0)
    names = {(i["k"], i["n"], i["v"]) for i in rep["items"]}
    assert ("win", "Git", "2.43.0") in names and ("win", "PuTTY release 0.80", "0.80.0.0") in names             # both the 64-bit and the 32-bit lists
    assert not any(n[1] in ("Internal", "Mystery") or "KB5034441" in n[1] for n in names)                       # system parts, no version, updates: left out
    assert ("dotnet", ".NET Runtime", "8.0.1") in names and ("dotnetfx", ".NET Framework", "4.8.1") in names and any(i["k"] == "feature" for i in rep["items"])
    assert rep["os"]["family"] == "windows" and rep["os"]["name"] == "Windows 11 Pro" and rep["os"]["build"] == 22631 and rep["os"]["ubr"] == 4460
    assert rep["hotfixes"] == ["5034123"]
    assert rep["source"] == "disk" and rep["agent"]["v"] == 0 and rep["pending_known"] is False and rep["pending"] == [] and rep["note"] == ""


def test_a_windows_registry_with_unwritten_changes_says_so():
    raw = offline.windows_report(FakeFiles(hivekit.build(WIN, dirty=True)))
    assert "not written" in raw["note"]


def test_a_registry_that_is_not_windows_is_refused_with_a_reason():
    with pytest.raises(offline.Unreadable, match="does not describe a Windows"):
        offline.windows_report(FakeFiles(hivekit.build({"Other": {}})))
    with pytest.raises(offline.Unreadable, match="no Windows registry"):
        offline.windows_report(FakeFiles(None))


# ---- Linux, from dpkg's database -----------------------------------------------------------------------------------------------------
STATUS = """Package: openssl
Status: install ok installed
Priority: optional
Architecture: amd64
Version: 3.0.2-0ubuntu1.10
Description: Secure Sockets Layer toolkit
 a continuation line: with a colon

Package: libssl3
Status: install ok installed
Architecture: amd64
Source: openssl (3.0.2-0ubuntu1.9)
Version: 3.0.2-0ubuntu1.10

Package: removed-leftover
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0

Package: held-one
Status: hold ok installed
Architecture: all
Version: 2.0

Package: half
Status: install ok half-installed
Architecture: amd64
Version: 9.9

Package: linux-image-5.15.0-91-generic
Status: install ok installed
Architecture: amd64
Version: 5.15.0-91.101

Package: linux-image-5.15.0-97-generic
Status: install ok installed
Architecture: amd64
Version: 5.15.0-97.107
"""


def test_only_fully_installed_packages_are_listed_and_the_source_package_and_version_are_kept():
    items = {i["n"]: i for i in offline.parse_dpkg_status(STATUS)}
    assert set(items) == {"openssl", "libssl3", "held-one", "linux-image-5.15.0-91-generic", "linux-image-5.15.0-97-generic"}
    assert items["libssl3"]["s"] == "openssl" and items["libssl3"]["sv"] == "3.0.2-0ubuntu1.9"           # built from openssl, at the version in the Source line
    assert items["openssl"]["s"] == "openssl" and items["openssl"]["sv"] == "3.0.2-0ubuntu1.10"
    assert items["held-one"]["a"] == "all"                                                                # a package on hold is still installed, and can still be weak


def test_the_newest_installed_kernel_stands_in_for_the_running_one_and_older_ones_are_not_counted():
    items = offline.parse_dpkg_status(STATUS)
    assert offline.newest_kernel(items) == "5.15.0-97-generic"


def ext4_store(vault, tmp_path, tree, size=32 << 20):
    root = tmp_path / "root"
    for rel, content in tree.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, tuple):                                   # ("link", target)
            p.symlink_to(content[1])
        else:
            p.write_text(content)
    img = tmp_path / "g.img"
    subprocess.run(["truncate", "-s", str(size), img], check=True)
    subprocess.run(["mke2fs", "-q", "-t", "ext4", "-d", str(root), str(img)], check=True)
    st = DiskStore.create(tmp_path / "vm", "vmx", size, vault.subkey("disk:vmx", 64), vault.subkey("mac:vmx"), vault.subkey("meta:vmx"), vault.admin_pub)
    with open(img, "rb") as f:
        off = 0
        while chunk := f.read(1 << 20):
            st.write(off, chunk)
            off += len(chunk)
    return st


needs_ext4 = pytest.mark.skipif(not prefetch.available() or not shutil.which("mke2fs"), reason="needs pytsk3 and mke2fs")


@needs_tsk
@needs_ext4
def test_an_ubuntu_disk_is_read_through_its_symbolic_links_without_booting_it(vault, tmp_path):
    st = ext4_store(vault, tmp_path, {"usr/lib/os-release": 'ID=ubuntu\nVERSION_ID="22.04"\nVERSION_CODENAME=jammy\nPRETTY_NAME="Ubuntu 22.04.3 LTS"\n', "etc/os-release": ("link", "../usr/lib/os-release"),
                                      "var/lib/dpkg/status": STATUS})
    rep = I.clean_report(offline.read_machine(st), now=1.0)
    assert rep["os"]["id"] == "ubuntu" and rep["os"]["version"] == "22.04" and rep["os"]["codename"] == "jammy" and rep["os"]["name"] == "Ubuntu 22.04.3 LTS"
    assert rep["source"] == "disk" and rep["agent"]["v"] == 0 and rep["pending_known"] is False
    by = {i["n"]: i for i in rep["items"]}
    assert by["openssl"]["v"] == "3.0.2-0ubuntu1.10"
    assert by["linux-image-5.15.0-91-generic"].get("i") == 1 and not by["linux-image-5.15.0-97-generic"].get("i")       # the older kernel is listed but flagged
    assert I.osv_ecosystem(rep["os"]) == "Ubuntu:22.04:LTS"


@needs_tsk
@needs_ext4
def test_symbolic_links_in_the_middle_of_a_path_and_loops_are_handled(vault, tmp_path):
    st = ext4_store(vault, tmp_path, {"usr/lib/os-release": "ID=debian\nVERSION_ID=12\n", "var/lib/dpkg/status": "Package: a\nStatus: install ok installed\nVersion: 1\nArchitecture: all\n",
                                      "lib": ("link", "usr/lib"), "loop1": ("link", "loop2"), "loop2": ("link", "loop1")})
    f = offline.filesystems(st)[0]
    assert f.read("/lib/os-release") == b"ID=debian\nVERSION_ID=12\n"                    # /lib is a link to usr/lib
    assert f.read("/loop1") is None and f.exists("/nope") is False                        # a loop of links ends, it does not hang
    assert offline.read_machine(st)["os"]["id"] == "debian"


@needs_tsk
@needs_ext4
def test_a_disk_with_nothing_installed_on_it_yet_says_so(vault, tmp_path):
    st = ext4_store(vault, tmp_path, {"hello.txt": "just a data disk"})
    with pytest.raises(offline.Unreadable, match="does not look like an installed system"):
        offline.read_machine(st)


@needs_tsk
def test_a_disk_nobody_can_open_is_explained(vault, tmp_path):
    st = DiskStore.create(tmp_path / "vm", "vmz", 4 << 20, vault.subkey("disk:vmz", 64), vault.subkey("mac:vmz"), vault.subkey("meta:vmz"), vault.admin_pub)
    with pytest.raises(offline.Unreadable, match="could be opened from outside"):
        offline.read_machine(st)


@needs_tsk
@needs_ext4
def test_a_linux_that_does_not_use_apt_is_explained_not_misread(vault, tmp_path):
    st = ext4_store(vault, tmp_path, {"usr/lib/os-release": "ID=fedora\n", "var/lib/rpm/rpmdb.sqlite": "x"})
    with pytest.raises(offline.Unreadable, match="not one that keeps its package list in an apt database"):
        offline.read_machine(st)
