"""Guest helper version 2 (scan / patch / restart) and the host's side of those requests.

The real guest agent runs in a thread over a socketpair (the stand-in for the virtio-serial port) with a Survey that does not change anything;
the collectors and patchers are tested separately with injected command runners (the Linux package list is also read from this machine's real dpkg).
"""
import gzip
import hashlib
import json
import os
import shutil
import socket
import struct
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "agent"))
import vmos_agent as ga

from vmos import agent as host
from vmos.agent import AgentError, AgentLink
from vmos.vuln import inventory as I


# -------------------------------------------------------------------------------------------------------- plan checks
@pytest.mark.parametrize("bad", [{"debs": ["bad;rm"]}, {"debs": ["-rf"]}, {"debs": ["UPPER"]}, {"debs": ["a b"]}, {"debs": ["$(id)"]}, {"debs": [""]}, {"debs": [5]}, {"debs": "openssl"}, {"debs": ["x" * 101]},
                                 {"kbs": ["KB5044277"]}, {"kbs": ["12345"]}, {"kbs": ["123456789"]}, {"kbs": [5044277]}, {"kbs": ["5044277;calc"]}, {"debs": [], "kbs": []}, {}, [], "x", None,
                                 {"debs": [f"p{i}" for i in range(201)]}])
def test_a_plan_with_anything_odd_in_it_is_refused_whole(bad):
    with pytest.raises(ValueError):
        ga.plan_clean(bad)


def test_a_good_plan_is_normalised_and_restart_must_be_a_real_yes():
    assert ga.plan_clean({"debs": ["openssl", "libssl3", "openssl"], "kbs": ["5044277"], "restart": True}) == {"debs": ["libssl3", "openssl"], "kbs": ["5044277"], "restart": True, "refresh": True}
    assert ga.plan_clean({"debs": ["a"], "restart": "yes", "refresh": False}) == {"debs": ["a"], "kbs": [], "restart": False, "refresh": False}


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
    assert rep["reboot_required"] and rep["reboot_reasons"] == ["linux-image-5.15.0-92-generic", "libc6"] and rep["kernel"] == {"running": "5.15.0-91-generic", "newest": "5.15.0-92-generic"} and rep["agent_v"] == ga.VERSION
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


def patch_env(run, **kw):
    inv = {"items": [{"n": "openssl"}, {"n": "linux-image-generic"}, {"n": "linux-image-5.15.0-91-generic"}], "kernel": {"running": "5.15.0-91-generic", "newest": ""}}
    return dict(run=run, inventory=lambda: inv, free=lambda p: 10 << 30, euid=lambda: 0, **kw)


APT_OK = "Reading package lists...\nSetting up libssl3:amd64 (3.0.2-0ubuntu1.18) ...\nSetting up openssl (3.0.2-0ubuntu1.18) ...\nProcessing triggers for libc-bin (2.35) ..."


def test_linux_patching_refreshes_installs_only_upgrades_and_keeps_names_apart_from_options():
    said = []
    run = fake_runner([(["apt-get", "update"], (0, "Hit:1 http://archive.ubuntu.com jammy InRelease")), (["apt-get", "install"], (0, APT_OK))])
    res = ga.linux_patch(ga.plan_clean({"debs": ["openssl", "linux-image-5.15.0-91-generic"]}), lambda t, p=None: said.append(t), **patch_env(run))
    (u, _), (i, kw) = run.calls
    assert u[:3] == ["apt-get", "update", "-q"] and i[:5] == ["apt-get", "install", "-y", "-q", "--only-upgrade"] and i[i.index("--") + 1:] == ["linux-image-5.15.0-91-generic", "linux-image-generic", "openssl"]
    assert kw["env"]["DEBIAN_FRONTEND"] == "noninteractive" and kw["env"]["NEEDRESTART_SUSPEND"] == "1" and "DPkg::Lock::Timeout=120" in i
    assert res["ok"] and res["error"] == "" and res["installed"] == [{"n": "libssl3:amd64", "v": "3.0.2-0ubuntu1.18"}, {"n": "openssl", "v": "3.0.2-0ubuntu1.18"}] and [s["ok"] for s in res["steps"]] == [True, True] and said


def test_linux_patching_does_not_start_when_it_cannot_succeed_and_explains_failures():
    plan = ga.plan_clean({"debs": ["openssl"]})
    run = fake_runner([])
    with pytest.raises(RuntimeError, match="root"):
        ga.linux_patch(plan, lambda *a: None, **dict(patch_env(run), euid=lambda: 1000))
    with pytest.raises(RuntimeError, match="disk space"):
        ga.linux_patch(plan, lambda *a: None, **dict(patch_env(run), free=lambda p: 10 << 20))
    assert run.calls == []                                                                                   # nothing was run
    net = fake_runner([(["apt-get", "update"], (100, "Err:1 http://x Temporary failure resolving 'x'")), (["apt-get", "install"], (100, "E: Failed to fetch http://x  Temporary failure resolving 'x'"))])
    r = ga.linux_patch(plan, lambda *a: None, **patch_env(net))
    assert not r["ok"] and "Internet" in r["error"] and [s["ok"] for s in r["steps"]] == [False, False]      # a failed refresh does not stop the attempt
    r = ga.linux_patch(plan, lambda *a: None, **patch_env(fake_runner([(["apt-get", "update"], (0, "")), (["apt-get", "install"], (100, "E: dpkg was interrupted"))])))
    assert not r["ok"] and r["error"] == "The package manager reported a problem."
    r = ga.linux_patch(plan, lambda *a: None, **patch_env(fake_runner([(["apt-get", "update"], (0, "")), (["apt-get", "install"], (-2, ""))])))
    assert r["error"] == "The package manager did not finish in time."
    r = ga.linux_patch(dict(plan, refresh=False), lambda *a: None, **patch_env(fake_runner([(["apt-get", "install"], (0, APT_OK))])))
    assert r["ok"] and len(r["steps"]) == 1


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


def test_the_windows_update_script_gets_update_numbers_and_nothing_else():
    said, seen = [], []

    def ps(script, timeout=0, on_line=None):
        seen.append(script)
        for ln in ("PROGRESS|Looking for the updates", "PROGRESS|Installing", "noise"):
            on_line(ln)
        return 0, "PROGRESS|Installing\nRESULT|" + json.dumps({"ok": True, "code": 2, "found": 2, "reboot": True, "results": {"title": "KB5044277", "code": 2}})
    res = ga.windows_patch(ga.plan_clean({"kbs": ["5044278", "5044277"]}), lambda t, p=None: said.append(t), ps=ps, free=lambda p: 50 << 30)
    line = [l for l in seen[0].splitlines() if l.startswith("$want")][0]
    assert line == "$want = @('5044277','5044278')" and "__KBS__" not in seen[0] and said[-2:] == ["Looking for the updates", "Installing"]
    assert res["ok"] and res["reboot_required"] and res["installed"] == [{"title": "KB5044277", "code": 2, "ok": True}] and res["requested"] == ["5044277", "5044278"]
    with pytest.raises(RuntimeError, match="disk space"):
        ga.windows_patch(ga.plan_clean({"kbs": ["5044277"]}), lambda *a: None, ps=ps, free=lambda p: 1 << 30)
    with pytest.raises(ValueError):
        ga.windows_patch(ga.plan_clean({"debs": ["openssl"]}), lambda *a: None, ps=ps, free=lambda p: 50 << 30)
    bad = ga.windows_patch(ga.plan_clean({"kbs": ["5044277"]}), lambda *a: None, ps=lambda s, **k: (0, "garbage"), free=lambda p: 50 << 30)
    assert not bad["ok"] and "did not give an answer" in bad["error"]
    late = ga.windows_patch(ga.plan_clean({"kbs": ["5044277"]}), lambda *a: None, ps=lambda s, **k: (-2, ""), free=lambda p: 50 << 30)
    assert "did not finish in time" in late["error"]
    fail = ga.windows_patch(ga.plan_clean({"kbs": ["5044277"]}), lambda *a: None, ps=lambda s, **k: (1, 'RESULT|{"ok": false, "error": "0x80240022"}'), free=lambda p: 50 << 30)
    assert not fail["ok"] and fail["error"] == "0x80240022"


def test_small_windows_helpers():
    assert [ga.netfx_version(r) for r in (533320, 528449, 528040, 461808, 378389, 100, None)] == ["4.8.1", "4.8", "4.8", "4.7.2", "4.5", "", ""]
    assert ga.marked("a\nRESULT|{\"a\": 1}\nRESULT|{\"a\": 2}\n") == {"a": 2} and ga.marked("RESULT|nope") is None and ga.marked("RESULT|[1]") is None and ga.marked("") is None
    assert ga.as_list(None) == [] and ga.as_list("x") == ["x"] and ga.as_list([1]) == [1]


# ----------------------------------------------------------------------------------------------- the channel, both ends
def send_frame(sock, obj):
    data = json.dumps(obj).encode()
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_frame(sock, timeout=5):
    sock.settimeout(timeout)
    n = struct.unpack(">I", _readn(sock, 4))[0]
    return json.loads(_readn(sock, n))


def _readn(sock, n):
    b = b""
    while len(b) < n:
        c = sock.recv(n - len(b))
        if not c:
            raise EOFError
        b += c
    return b


class NoProvider:
    def pending(self): return []
    def data(self, row): return b""
    def mark(self, *a): pass
    def accept_file(self, name, data): return "no"
    def hello(self, info): pass


class FakeSurvey:
    def __init__(self):
        self.gate, self.rebooted, self.plans, self.fail = None, threading.Event(), [], None
        self.report = {"os": {"family": "linux", "id": "ubuntu", "version": "22.04"}, "items": [{"k": "deb", "n": "openssl", "v": "3.0.2-0ubuntu1.12"}]}
    def scan(self, say):
        say("reading", 10)
        if self.gate: self.gate.wait(10)
        if self.fail: raise RuntimeError(self.fail)
        return self.report
    def patch(self, plan, say):
        self.plans.append(plan); say("installing\x00 now", 50)
        return {"ok": self.fail is None, "installed": [], "steps": []}
    def reboot(self): self.rebooted.set()


@pytest.fixture
def pair(tmp_path):
    """The real guest agent (with a FakeSurvey) and the real host link, connected."""
    h, g = socket.socketpair()
    survey = FakeSurvey()
    agent = ga.Agent(ga.Chan(sock=g), str(tmp_path / "c.json"), str(tmp_path / "in"), str(tmp_path / "out"), roots_fn=lambda: {}, survey=survey)
    agent.reboot_delay = 0.05
    threading.Thread(target=lambda: _quiet(agent.run), daemon=True).start()
    link = AgentLink(h, NoProvider(), "vm1").start()
    end = time.time() + 5
    while not link.connected and time.time() < end:
        time.sleep(0.02)
    assert link.connected
    yield link, survey, agent
    link.close(); g.close()


def _quiet(fn):
    try:
        fn()
    except (OSError, EOFError, ga.ProtocolError):
        pass


def test_the_helper_says_what_it_can_do_and_a_scan_comes_back_with_progress(pair):
    link, survey, _ = pair
    assert link.info["v"] == 3 and link.info["caps"] == ["scan", "patch", "restart", "drop"]
    said = []
    res = link.request("scan", on_progress=lambda t, p: said.append((t, p)))
    assert res == survey.report and ("reading", 10) in said


def test_a_large_answer_travels_in_pieces_and_arrives_intact(pair):
    link, survey, _ = pair
    survey.report = {"os": {"family": "linux", "id": "ubuntu", "version": "22.04"}, "items": [{"k": "deb", "n": f"p{i}", "v": os.urandom(24).hex()} for i in range(40000)]}
    assert len(gzip.compress(json.dumps(survey.report).encode())) > 3 * ga.CHUNK
    assert link.request("scan") == survey.report


def test_a_patch_request_reaches_the_helper_checked_and_a_restart_follows_only_after_a_good_patch(pair):
    link, survey, _ = pair
    assert link.request("patch", {"plan": {"debs": ["openssl"], "restart": True}})["ok"]
    assert survey.rebooted.wait(3) and survey.plans == [{"debs": ["openssl"], "kbs": [], "restart": True, "refresh": True}]
    survey.rebooted.clear(); survey.fail = "x"
    assert not link.request("patch", {"plan": {"debs": ["openssl"], "restart": True}})["ok"]
    time.sleep(0.4)
    assert not survey.rebooted.is_set()                                                                      # a failed patch does not restart the machine
    assert link.request("restart")["ok"] and survey.rebooted.wait(3)


def test_the_helper_refuses_a_bad_plan_even_if_the_host_were_to_send_one(pair):
    link, survey, _ = pair
    for plan in ({"debs": ["bad;name"]}, {"debs": []}, None, {"kbs": ["KB1"]}):
        with pytest.raises(AgentError, match="refused"):
            link.request("patch", {"plan": plan})
    assert survey.plans == []
    survey.fail = "disk is gone"
    with pytest.raises(AgentError, match="RuntimeError: disk is gone"):
        link.request("scan")
    assert link.connected                                                                                    # a failed job does not take the link down


def test_only_one_job_runs_at_a_time_on_either_end(pair):
    link, survey, agent = pair
    survey.gate = threading.Event()
    out = []
    t = threading.Thread(target=lambda: out.append(link.request("scan")), daemon=True); t.start()
    end = time.time() + 3
    while not link.calls and time.time() < end:
        time.sleep(0.02)
    with pytest.raises(AgentError, match="busy"):
        link.request("scan")                                                                                 # the host does not even send a second one
    end = time.time() + 3
    while not agent.job_lock.locked() and time.time() < end:
        time.sleep(0.02)
    assert agent.job_lock.locked()                                                                           # the guest is busy with the first
    survey.gate.set(); t.join(5)
    assert out == [survey.report]
    assert agent.job_lock.acquire(blocking=False)                                                            # and the guest let go afterwards
    agent.job_lock.release()


def test_the_guest_itself_says_busy_to_a_second_request(tmp_path):
    h, g = socket.socketpair()
    survey = FakeSurvey(); survey.gate = threading.Event()
    agent = ga.Agent(ga.Chan(sock=g), str(tmp_path / "c.json"), str(tmp_path / "in"), str(tmp_path / "out"), roots_fn=lambda: {}, survey=survey)
    threading.Thread(target=lambda: _quiet(agent.run), daemon=True).start()
    try:
        assert recv_frame(h)["t"] == "hello"
        send_frame(h, {"t": "scan_req", "id": 1}); send_frame(h, {"t": "scan_req", "id": 2})
        seen = []
        while not any(m["t"] == "rpc_err" for m in seen):
            seen.append(recv_frame(h))
        err = [m for m in seen if m["t"] == "rpc_err"][0]
        assert err["id"] == 2 and "busy" in err["error"]
        send_frame(h, {"t": "scan_req", "id": True}); send_frame(h, {"t": "scan_req", "id": "7"}); send_frame(h, {"t": "scan_req"})        # ids must be real integers: ignored
        survey.gate.set()
        while True:
            m = recv_frame(h)
            if m["t"] == "rpc_end":
                assert m["id"] == 1
                break
    finally:
        h.close(); g.close()


def test_the_helper_is_free_again_before_the_host_can_see_that_a_job_ended(pair):
    """The host asks for the next thing the instant it has the last message, so the helper must have let go of the job *before* sending it."""
    link, survey, agent = pair
    seen = []
    real = agent.ch.send

    def spy(obj):
        if obj.get("t") in ("rpc_end", "rpc_err"):
            seen.append((obj["t"], agent.job_lock.locked()))
        return real(obj)
    agent.ch.send = spy
    link.request("scan")
    survey.fail = "disk on fire"
    with pytest.raises(AgentError, match="disk on fire"):
        link.request("scan")
    assert seen == [("rpc_end", False), ("rpc_err", False)]


def test_a_long_run_of_requests_back_to_back_is_never_told_the_helper_is_busy(pair):
    link, survey, agent = pair
    for i in range(80):
        link.request("scan" if i % 2 else "patch", {"plan": {"debs": ["openssl"], "kbs": [], "restart": False, "refresh": True}} if i % 2 == 0 else None)


def test_the_host_asks_again_when_the_helper_was_a_moment_slower_to_finish_than_it_was_to_ask(liar):
    req, t, out = liar.ask()
    liar.say(t="rpc_err", id=req["id"], error="busy: the helper is already doing something else")
    again = recv_frame(liar.g)                                                                               # the same question, asked a moment later
    assert again["t"] == "scan_req" and again["id"] != req["id"]
    liar.answer(again["id"], gzip.compress(b'{"ok": true}'))
    assert verdict(t, out) == {"ok": True}


def test_other_helper_errors_are_not_asked_again(liar):
    req, t, out = liar.ask()
    liar.say(t="rpc_err", id=req["id"], error="RuntimeError: broken")
    assert isinstance(verdict(t, out), AgentError) and "broken" in str(out[0])
    liar.g.settimeout(0.6)
    with pytest.raises(OSError):
        recv_frame(liar.g, timeout=0.6)                                                                      # nothing more was sent


# ------------------------------------------------------------------------------ a hostile or broken guest, host side
class Liar:
    """A guest that speaks the protocol by hand, to say things the real helper never would."""
    def __init__(self, hello=True, v=2, caps=("scan", "patch", "restart"), session="s1"):
        self.h, self.g = socket.socketpair()
        self.link = AgentLink(self.h, NoProvider(), "vm1").start()
        recv_frame(self.g)                                                    # hello_req
        if hello:
            self.say(t="hello", v=v, os="linux", host="x", session=session, caps=list(caps))
            recv_frame(self.g)                                                # hello_ack
            end = time.time() + 3
            while not self.link.connected and time.time() < end:
                time.sleep(0.02)

    def say(self, **m):
        send_frame(self.g, m)

    def ask(self, kind="scan", **kw):
        out = []
        t = threading.Thread(target=lambda: out.append(_try(lambda: self.link.request(kind, **kw))), daemon=True); t.start()
        req = recv_frame(self.g)
        while req["t"] == "hello_ack":                                        # the link answers every hello of ours first
            req = recv_frame(self.g)
        return req, t, out

    def answer(self, rid, payload, kind="scan", chunk=1000, sha=None, size=None):
        self.say(t="rpc_begin", id=rid, kind=kind, size=len(payload) if size is None else size, sha256=sha or hashlib.sha256(payload).hexdigest())
        import base64
        for off in range(0, len(payload), chunk):
            self.say(t="rpc_chunk", id=rid, off=off, b64=base64.b64encode(payload[off:off + chunk]).decode())
        self.say(t="rpc_end", id=rid)

    def close(self):
        self.link.close(); self.g.close()


def _try(fn):
    try:
        return fn()
    except AgentError as e:
        return e


@pytest.fixture
def liar():
    x = Liar()
    yield x
    x.close()


def verdict(t, out, wait=5):
    t.join(wait)
    assert out, "the request never finished"
    return out[0]


def test_a_well_formed_answer_from_the_hand_driven_guest_is_accepted(liar):
    req, t, out = liar.ask()
    assert req["t"] == "scan_req"
    liar.answer(req["id"], gzip.compress(b'{"ok": true}'))
    assert verdict(t, out) == {"ok": True}


@pytest.mark.parametrize("name,mutate", [
    ("wrong checksum", lambda lq, rid, p: lq.answer(rid, p, sha="0" * 64)),
    ("wrong kind", lambda lq, rid, p: lq.answer(rid, p, kind="patch")),
    ("claims to be huge", lambda lq, rid, p: lq.answer(rid, p, size=host.MAX_RPC + 1)),
    ("claims to be empty", lambda lq, rid, p: lq.answer(rid, p, size=0)),
    ("size does not match what is sent", lambda lq, rid, p: lq.answer(rid, p, size=len(p) + 5)),
    ("bad checksum text", lambda lq, rid, p: lq.answer(rid, p, sha="XYZ")),
    ("not gzip", lambda lq, rid, p: lq.answer(rid, b"plain text, not compressed")),
    ("gzip cut short", lambda lq, rid, p: lq.answer(rid, gzip.compress(b'{"a": "' + b"x" * 5000 + b'"}')[:-20])),
    ("not an object", lambda lq, rid, p: lq.answer(rid, gzip.compress(b"[1,2,3]"))),
    ("not json", lambda lq, rid, p: lq.answer(rid, gzip.compress(b"{nope"))),
    ("unpacks to far too much", lambda lq, rid, p: lq.answer(rid, gzip.compress(b'{"a":"' + b"0" * (host.MAX_RPC_RAW + 10) + b'"}', 9))),
])
def test_an_answer_that_is_wrong_in_any_way_is_refused_with_a_message(liar, name, mutate):
    req, t, out = liar.ask()
    mutate(liar, req["id"], gzip.compress(b'{"ok": true}'))
    assert isinstance(verdict(t, out), AgentError), name
    assert liar.link.connected                                                                               # and the link is still usable for the next request


def test_chunks_out_of_order_or_beyond_the_declared_size_are_refused(liar):
    import base64
    req, t, out = liar.ask()
    p = gzip.compress(b'{"ok": true}' * 100)
    liar.say(t="rpc_begin", id=req["id"], kind="scan", size=len(p), sha256=hashlib.sha256(p).hexdigest())
    liar.say(t="rpc_chunk", id=req["id"], off=5, b64=base64.b64encode(p[:10]).decode())
    assert "damaged" in str(verdict(t, out))
    req, t, out = liar.ask()
    liar.say(t="rpc_begin", id=req["id"], kind="scan", size=10, sha256="a" * 64)
    liar.say(t="rpc_chunk", id=req["id"], off=0, b64=base64.b64encode(b"x" * 11).decode())
    assert "damaged" in str(verdict(t, out))
    req, t, out = liar.ask()
    liar.say(t="rpc_begin", id=req["id"], kind="scan", size=10, sha256="a" * 64)
    liar.say(t="rpc_chunk", id=req["id"], off=0, b64="!!notbase64!!")
    assert "damaged" in str(verdict(t, out))


def test_frames_nobody_asked_for_count_against_the_guest_and_too_many_end_the_link(liar):
    for _ in range(3):
        liar.say(t="rpc_begin", id=777, kind="scan", size=5, sha256="a" * 64)
        liar.say(t="rpc_end", id=777)
    time.sleep(0.2)
    assert liar.link.violations >= 6 and liar.link.connected
    for _ in range(10):
        liar.say(t="rpc_end", id=777)
    end = time.time() + 3
    while liar.link.connected and time.time() < end:
        time.sleep(0.05)
    assert not liar.link.connected


def test_a_straggler_after_a_request_has_ended_is_not_held_against_the_guest(liar):
    req, t, out = liar.ask()
    liar.say(t="progress", id=req["id"], text="halfway")
    liar.answer(req["id"], gzip.compress(b'{"ok": true}'))
    assert verdict(t, out) == {"ok": True}
    before = liar.link.violations
    liar.say(t="progress", id=req["id"], text="late heartbeat"); liar.say(t="rpc_err", id=req["id"], error="late")
    time.sleep(0.3)
    assert liar.link.violations == before


def test_progress_text_is_cleaned_and_a_guest_error_message_cannot_smuggle_control_characters(liar):
    got = []
    req, t, out = liar.ask(on_progress=lambda s, p: got.append((s, p)))
    liar.say(t="progress", id=req["id"], text="a\x1b[31mred\x00\nline" + "x" * 500, pct=50)
    liar.say(t="progress", id=req["id"], text="b", pct=999); liar.say(t="progress", id=req["id"], text="c", pct=True); liar.say(t="progress", id=req["id"], text=42)
    liar.say(t="rpc_err", id=req["id"], error="\x1b[2Jbad\nthing")
    e = verdict(t, out)
    assert str(e) == "[2Jbad thing" and got[0][1] == 50 and len(got[0][0]) == 200 and "\x1b" not in got[0][0] and got[1] == ("b", None) and got[2] == ("c", None)


def test_a_guest_that_goes_quiet_closes_or_restarts_during_a_job_ends_the_wait_with_a_message():
    x = Liar()
    try:
        req, t, out = x.ask(idle=0.8)
        assert "went quiet" in str(verdict(t, out, 10))
    finally:
        x.close()
    x = Liar()
    try:
        req, t, out = x.ask()
        x.g.close()
        assert "closed" in str(verdict(t, out))
    finally:
        x.close()
    x = Liar()
    try:
        req, t, out = x.ask()
        x.say(t="hello", v=2, os="linux", host="x", session="another", caps=["scan"])
        assert "restarted" in str(verdict(t, out))
        req, t, out = x.ask()
        x.say(t="hello", v=2, os="linux", host="x", session="another", caps=["scan"])            # the same agent saying hello again is not a restart
        x.answer(req["id"], gzip.compress(b'{"ok": 1}'))
        assert verdict(t, out) == {"ok": 1}
    finally:
        x.close()
    x = Liar()
    try:
        req, t, out = x.ask(timeout=0.5, idle=60)
        assert "in time" in str(verdict(t, out, 10))
    finally:
        x.close()


def test_old_helpers_and_unconnected_machines_get_a_clear_message_and_nothing_is_sent():
    x = Liar(v=1, caps=())
    try:
        with pytest.raises(AgentError, match="too old"):
            x.link.request("scan")
        with pytest.raises(AgentError, match="not something"):
            x.link.request("format-disk")
        x.g.settimeout(0.3)
        with pytest.raises((socket.timeout, TimeoutError)):
            recv_frame(x.g, 0.3)
    finally:
        x.close()
    y = Liar(hello=False)
    try:
        with pytest.raises(AgentError, match="not connected"):
            y.link.request("scan")
    finally:
        y.close()
    z = Liar(caps=("scan", "bogus", 5, None))
    try:
        assert z.link.info["caps"] == ["scan"]
    finally:
        z.close()
