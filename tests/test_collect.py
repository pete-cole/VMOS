"""The readers that VMOS's security scanner uses on a machine's package list and Windows registry (vmos/vuln/collect.py).

They take their command runner, file reader and registry as arguments, so they are tested here with stand-ins; the Linux reader is also run once for real against this machine's own package list.
"""
import json
import os
import shutil
import sys
import time

import pytest

from vmos.vuln import collect as ga
from vmos.vuln import inventory as I


# ------------------------------------------------------------------------------------------------------------- running programs
def test_programs_run_without_a_shell_and_their_output_is_streamed():
    seen = []
    rc, out = ga.run_cmd([sys.executable, "-c", "import sys; print(sys.argv[1]); print('two')", "$(echo hi); echo pwned"], on_line=seen.append)
    assert rc == 0 and out.splitlines() == ["$(echo hi); echo pwned", "two"] and seen == out.splitlines()


def test_a_program_that_is_missing_that_fails_or_that_runs_too_long_is_reported_not_raised():
    assert ga.run_cmd(["/nonexistent/program"])[0] == -1
    assert ga.run_cmd([sys.executable, "-c", "import sys; print('x'); sys.exit(3)"]) == (3, "x")
    t = time.time()
    assert ga.run_cmd([sys.executable, "-c", "import time; time.sleep(30)"], timeout=1)[0] == -2 and time.time() - t < 10
    rc, out = ga.run_cmd([sys.executable, "-c", "import sys; print(repr(sys.stdin.read()))"])
    assert out == "''"                                                                                       # nothing can wait for keyboard input
    rc, out = ga.run_cmd([sys.executable, "-c", "print('\\n'.join(map(str, range(1000))))"], keep=5)
    assert out.splitlines() == ["995", "996", "997", "998", "999"]


# ------------------------------------------------------------------------------------------------------------ Linux survey
DPKG_OUT = "\n".join([
    "openssl\t3.0.2-0ubuntu1.12\tamd64\topenssl\t3.0.2-0ubuntu1.12\tii ",
    "libssl3\t3.0.2-0ubuntu1.12\tamd64\topenssl\t3.0.2-0ubuntu1.12\tii ",
    "libc6\t2.35-0ubuntu3.4\tamd64\tglibc\t2.35-0ubuntu3.4\tii ",
    "libc6\t2.35-0ubuntu3.4\ti386\tglibc\t2.35-0ubuntu3.4\tii ",
    "oldthing\t1.0\tall\toldthing\t1.0\trc ",
    "half\t1.0\tall\thalf\t1.0\tiU ",
    "nosrc\t2.0\tall\t\t\tii ",
    "bash\t5.1-6ubuntu1.1+b1\tamd64\tbash\t5.1-6ubuntu1.1\tii ",
    "short line",
    "linux-image-5.15.0-91-generic\t5.15.0-91.101\tamd64\tlinux-signed\t5.15.0-91.101\tii ",
    "linux-image-5.15.0-92-generic\t5.15.0-92.102\tamd64\tlinux-signed\t5.15.0-92.102\tii ",
    "linux-modules-5.15.0-91-generic\t5.15.0-91.101\tamd64\tlinux\t5.15.0-91.101\tii ",
    "linux-headers-5.15.0-91\t5.15.0-91.101\tall\tlinux\t5.15.0-91.101\tii ",
    "linux-headers-5.15.0-91-generic\t5.15.0-91.101\tamd64\tlinux\t5.15.0-91.101\tii ",
    "linux-image-generic\t5.15.0.92.90\tamd64\tlinux-meta\t5.15.0.92.90\tii ",
    "linux-tools-common\t5.15.0-91.101\tall\tlinux\t5.15.0-91.101\tii ", ""])


def fake_runner(table):
    calls = []

    def run(argv, **kw):
        calls.append((list(argv), kw))
        for prefix, ans in table:
            if list(argv[:len(prefix)]) == prefix:
                return ans(argv, kw) if callable(ans) else ans
        return -1, "could not start"
    run.calls = calls
    return run


def test_dpkg_output_becomes_items_keeping_only_fully_installed_packages_and_their_source():
    items = {(i["n"], i["a"]): i for i in ga.parse_dpkg(DPKG_OUT)}
    assert ("oldthing", "all") not in items and ("half", "all") not in items and ("short line", "") not in items
    assert items[("openssl", "amd64")] | {} == {"k": "deb", "n": "openssl", "v": "3.0.2-0ubuntu1.12", "a": "amd64", "s": "openssl", "sv": "3.0.2-0ubuntu1.12"}
    assert items[("libssl3", "amd64")]["s"] == "openssl" and items[("nosrc", "all")]["s"] == "nosrc" and items[("nosrc", "all")]["sv"] == "2.0"
    assert items[("bash", "amd64")]["v"] == "5.1-6ubuntu1.1+b1" and items[("bash", "amd64")]["sv"] == "5.1-6ubuntu1.1"            # the source version has no binary-rebuild suffix
    assert ("libc6", "amd64") in items and ("libc6", "i386") in items


def test_older_kernels_are_flagged_and_the_newest_installed_one_is_found():
    items = ga.parse_dpkg(DPKG_OUT)
    newest = ga.mark_kernels(items, "5.15.0-91-generic")
    flag = {i["n"]: bool(i.get("i")) for i in items if i["n"].startswith("linux-")}
    assert newest == "5.15.0-92-generic"
    assert flag == {"linux-image-5.15.0-91-generic": False, "linux-image-5.15.0-92-generic": True, "linux-modules-5.15.0-91-generic": False, "linux-headers-5.15.0-91": False,
                    "linux-headers-5.15.0-91-generic": False, "linux-image-generic": False, "linux-tools-common": False}
    items = ga.parse_dpkg(DPKG_OUT)
    ga.mark_kernels(items, "5.15.0-92-generic")
    assert {i["n"] for i in items if i.get("i")} == {"linux-image-5.15.0-91-generic", "linux-modules-5.15.0-91-generic", "linux-headers-5.15.0-91", "linux-headers-5.15.0-91-generic"}
    assert ga.mark_kernels(ga.parse_dpkg(DPKG_OUT), "") == ""
    assert not ga.kernel_active("5.15.0-9", "5.15.0-91-generic") and ga.kernel_active("5.15.0-91", "5.15.0-91-generic") and ga.kernel_active("5.15.0-91-generic", "5.15.0-91-generic")


def test_a_linux_report_is_complete_and_passes_the_hosts_checks():
    files = {"/etc/os-release": 'PRETTY_NAME="Ubuntu 22.04.3 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\nVERSION_CODENAME=jammy\nID=ubuntu\n', "/var/run/reboot-required.pkgs": "linux-image-5.15.0-92-generic\nlibc6\n"}
    run = fake_runner([(["dpkg-query"], (0, DPKG_OUT))])
    rep = ga.linux_inventory(run=run, read=lambda p, n=0: files.get(p, ""), running="5.15.0-91-generic", exists=lambda p: p == "/var/run/reboot-required")
    assert rep["os"] == {"family": "linux", "id": "ubuntu", "name": "Ubuntu 22.04.3 LTS", "version": "22.04", "codename": "jammy", "arch": rep["os"]["arch"], "kernel": "5.15.0-91-generic"}
    assert rep["reboot_required"] and rep["reboot_reasons"] == ["linux-image-5.15.0-92-generic", "libc6"] and rep["kernel"] == {"running": "5.15.0-91-generic", "newest": "5.15.0-92-generic"}
    clean = I.clean_report(rep)
    assert clean["dropped"] == 0 and clean["os"]["id"] == "ubuntu" and sum(1 for i in clean["items"] if i.get("i")) == 1 and I.osv_ecosystem(clean["os"]) == "Ubuntu:22.04:LTS"


def test_other_package_systems_and_machines_with_neither_are_handled():
    rpm = "openssl-libs\t3.0.7-27.el9\tx86_64\topenssl-3.0.7-27.el9.src.rpm\ngpg-pubkey\t1\tnoarch\t(none)\nbash\t5.1.8-9.el9\tx86_64\t\n"
    rep = ga.linux_inventory(run=fake_runner([(["dpkg-query"], (-1, "no")), (["rpm"], (0, rpm))]), read=lambda p, n=0: "ID=rocky\nVERSION_ID=9.3\n", running="5.14.0", exists=lambda p: False)
    assert [(i["k"], i["n"], i["s"]) for i in rep["items"]] == [("rpm", "openssl-libs", "openssl"), ("rpm", "bash", "bash")] and rep["os"]["name"] == "Linux" and not rep["reboot_required"]
    with pytest.raises(RuntimeError, match="package"):
        ga.linux_inventory(run=fake_runner([]), read=lambda p, n=0: "", running="x", exists=lambda p: False)


@pytest.mark.skipif(not shutil.which("dpkg-query"), reason="needs dpkg")
def test_the_real_package_list_of_this_machine_is_read_and_accepted():
    rep = ga.linux_inventory()
    clean = I.clean_report(rep)
    assert len(clean["items"]) > 50 and clean["dropped"] == 0 and clean["os"]["family"] == "linux" and clean["os"]["kernel"] and all(i["k"] == "deb" for i in clean["items"])
    real = {i["n"] for i in clean["items"]}
    assert "dpkg" in real and ga.run_cmd(["dpkg-query", "-W", "-f", "${Package}\n", "dpkg"])[1] == "dpkg"


def test_a_kernel_update_also_asks_for_the_package_that_brings_the_new_kernel():
    inst = [{"n": n} for n in ("linux-image-generic", "linux-image-5.15.0-91-generic", "linux-generic", "linux-headers-generic", "openssl")]
    both = ga.with_kernel_meta(["linux-image-5.15.0-91-generic", "openssl"], inst, "5.15.0-91-generic")
    assert both == ["linux-generic", "linux-headers-generic", "linux-image-5.15.0-91-generic", "linux-image-generic", "openssl"]      # sorted; the ordinary package stays in the list
    got = ga.with_kernel_meta(["linux-image-5.15.0-91-generic"], inst, "5.15.0-91-generic")
    assert "linux-image-generic" in got and "linux-generic" in got and "linux-headers-generic" in got and "openssl" not in got
    assert ga.with_kernel_meta(["openssl"], inst, "5.15.0-91-generic") == ["openssl"]


# ---------------------------------------------------------------------------------------------------------- Windows survey
class FakeReg:
    def __init__(self, tree):
        self.t = tree

    def subkeys(self, path, view=64):
        return sorted({k[len(path) + 1:].split("\\")[0] for k in self.t if k.startswith(path + "\\")}) if any(k.startswith(path + "\\") or k == path for k in self.t) else None

    def values(self, path, view=64):
        return self.t.get(path)


U, WU = ga.UNINSTALL, ga.WOW_UNINSTALL
WIN_TREE = {
    ga.NT: {"ProductName": "Windows Server 2019 Standard", "CurrentBuildNumber": "17763", "UBR": 5122, "EditionID": "ServerStandard", "InstallationType": "Server"},
    U + "\\{A}": {"DisplayName": "Google Chrome", "DisplayVersion": "120.0.6099.130", "Publisher": "Google LLC"},
    U + "\\{B}": {"DisplayName": "Hidden Component", "DisplayVersion": "1.0", "SystemComponent": 1},
    U + "\\{C}": {"DisplayName": "Security Update for Windows", "DisplayVersion": "1.0"},
    U + "\\{D}": {"DisplayName": "Child Thing", "DisplayVersion": "1.0", "ParentKeyName": "OperatingSystem"},
    U + "\\{E}": {"DisplayName": "KB5034127", "DisplayVersion": "1"}, U + "\\{F}": {"DisplayName": "No Version"}, U + "\\{G}": {"DisplayName": "Patch", "DisplayVersion": "1", "ReleaseType": "Update"},
    WU + "\\{H}": {"DisplayName": "7-Zip 23.01", "DisplayVersion": "23.01", "Publisher": "Igor Pavlov"},
    r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full": {"Release": 528449}, r"SOFTWARE\Microsoft\InetStp": {"MajorVersion": 10, "MinorVersion": 0},
    ga.CBS + r"\RebootPending": {}, ga.CBS + r"\Packages\Package_for_KB5034127~31bf3856ad364e35~amd64~~10.0.1.0": {}}
PS_PENDING = {"ok": True, "updates": [{"kb": "5044277", "title": "2026-12 Cumulative Update", "cves": ["CVE-2024-0004"], "sev": "Critical", "reboot": True, "size": 1234}, {"kb": "KB5044278,5044279", "title": "Second", "cves": "CVE-2024-0005", "sev": "", "reboot": False, "size": 5}]}


def fake_ps(hot="KB5034127\nKB5000001\n", scan=PS_PENDING):
    def ps(script, timeout=1800, on_line=None):
        if script == ga.PS_HOTFIX:
            return 0, hot
        if script == ga.PS_SCAN:
            return (0, "noise\nRESULT|" + json.dumps(scan)) if scan is not None else (1, "boom")
        raise AssertionError("unexpected script")
    return ps


def win_report(**kw):
    sh = lambda n: os.path.join(r"C:\Program Files", "dotnet", "shared", n)                                  # joined the way the running system joins paths
    dirs = {sh("Microsoft.NETCore.App"): ["8.0.1", "6.0.25"], sh("Microsoft.AspNetCore.App"): ["8.0.1"]}
    return ga.windows_inventory(reg=kw.pop("reg", FakeReg(WIN_TREE)), ps=kw.pop("ps", fake_ps()), listdir=lambda d: dirs.get(d) if d in dirs else (_ for _ in ()).throw(OSError()),
                                env=lambda k: {"ProgramFiles": r"C:\Program Files", "ProgramFiles(x86)": r"C:\Program Files (x86)"}.get(k))


def test_a_windows_report_has_the_os_build_programs_runtimes_features_updates_and_restart_state():
    rep = win_report()
    assert rep["os"]["build"] == 17763 and rep["os"]["ubr"] == 5122 and rep["os"]["server"] and not rep["os"]["core"] and rep["os"]["edition"] == "ServerStandard"
    names = {(i["k"], i["n"], i["v"]) for i in rep["items"]}
    assert ("win", "Google Chrome", "120.0.6099.130") in names and ("win", "7-Zip 23.01", "23.01") in names and ("dotnetfx", ".NET Framework", "4.8") in names and ("feature", "Internet Information Services (IIS)", "10.0") in names
    assert {("dotnet", ".NET Runtime", "8.0.1"), ("dotnet", ".NET Runtime", "6.0.25"), ("dotnet", "ASP.NET Core Runtime", "8.0.1")} <= names
    assert not [n for n in names if n[1] in ("Hidden Component", "Security Update for Windows", "Child Thing", "KB5034127", "No Version", "Patch")]
    assert rep["hotfixes"] == ["5000001", "5034127"] and rep["pending_known"] and [(u["kb"], u["cves"]) for u in rep["pending"]] == [("5044277", ["CVE-2024-0004"]), ("5044278", ["CVE-2024-0005"])]
    assert rep["reboot_required"] and rep["reboot_reasons"] == ["an installation is waiting for a restart"]
    clean = I.clean_report(rep)
    assert clean["dropped"] == 0 and len(clean["pending"]) == 2 and clean["os"]["build"] == 17763


def test_windows_11_is_called_by_its_name_and_missing_information_is_said_not_guessed():
    tree = dict(WIN_TREE, **{ga.NT: {"ProductName": "Windows 10 Pro", "CurrentBuild": "22631", "InstallationType": "Client"}})
    del tree[ga.CBS + r"\RebootPending"]
    rep = win_report(reg=FakeReg(tree), ps=fake_ps(hot="", scan=None))
    assert rep["os"]["name"] == "Windows 11 Pro" and not rep["os"]["server"] and rep["os"]["ubr"] == 0 and not rep["pending_known"] and rep["pending"] == [] and not rep["reboot_required"]
    assert rep["hotfixes"] == ["5034127"]                                                                    # the servicing stack's own list is the fallback for the hotfix list


def test_small_windows_helpers():
    assert [ga.netfx_version(r) for r in (533320, 528449, 528040, 461808, 378389, 100, None)] == ["4.8.1", "4.8", "4.8", "4.7.2", "4.5", "", ""]
    assert ga.marked("a\nRESULT|{\"a\": 1}\nRESULT|{\"a\": 2}\n") == {"a": 2} and ga.marked("RESULT|nope") is None and ga.marked("RESULT|[1]") is None and ga.marked("") is None
    assert ga.as_list(None) == [] and ga.as_list("x") == ["x"] and ga.as_list([1]) == [1]
