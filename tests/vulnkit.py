"""Shared pieces for the vulnerability tests: a fake Internet, small realistic feed answers and sample machine reports."""
import json
import time
import re

from vmos.vuln.net import FeedError


class FakeHttp:
    """Answers by URL. routes: list of (substring, answer); an answer is a value, an exception to raise, or a function of (url, body)."""
    def __init__(self, routes=(), pace=None):
        self.routes, self.calls, self.pace = list(routes), [], pace if pace is not None else {}

    def _answer(self, url, body=None, headers=None):
        self.calls.append((url, body, headers))
        for sub, ans in self.routes:
            if sub in url:
                if isinstance(ans, Exception):
                    raise ans
                return ans(url, body) if callable(ans) else ans
        raise FeedError(f"no route for {url}")

    def get_json(self, url, headers=None, max_bytes=0):
        return self._answer(url, None, headers)

    def post_json(self, url, body, headers=None, max_bytes=0):
        return self._answer(url, body, headers)

    def get(self, url, headers=None, max_bytes=0):
        return json.dumps(self._answer(url, None, headers)).encode()

    def count(self, sub):
        return sum(1 for u, *_ in self.calls if sub in u)


KEV = {"title": "CISA Catalog of Known Exploited Vulnerabilities", "catalogVersion": "2026.12.09", "dateReleased": "2026-12-09T20:16:27.4496Z", "count": 2, "vulnerabilities": [
    {"cveID": "CVE-2024-0001", "vendorProject": "OpenSSL", "product": "OpenSSL", "vulnerabilityName": "OpenSSL Buffer Overflow", "dateAdded": "2026-12-09", "shortDescription": "OpenSSL contains an overflow.", "requiredAction": "Apply updates.", "dueDate": "2026-12-23", "knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": ["CWE-120"]},
    {"cveID": "CVE-2024-0004", "vendorProject": "Microsoft", "product": "Windows", "vulnerabilityName": "Windows IIS Remote Code Execution", "dateAdded": "2026-12-01", "shortDescription": "IIS contains an RCE.", "requiredAction": "Apply updates.", "dueDate": "2026-12-22", "knownRansomwareCampaignUse": "Known", "notes": "", "cwes": []}]}

OSV_QUERY_HIT = {"results": [{"vulns": [{"id": "USN-9000-1", "modified": "2026-12-09T08:00:00Z"}, {"id": "UBUNTU-CVE-2024-0002", "modified": "2026-12-09T08:00:00Z"}]}, {"vulns": []}]}
def osv_answer(url, body):
    """OSV answers a batch by position, so build the answer from what was asked."""
    hit = {"openssl": [{"id": "USN-9000-1", "modified": "2026-12-09T08:00:00Z"}], "curl": [{"id": "UBUNTU-CVE-2024-0002", "modified": "2026-12-09T08:00:00Z"}]}
    return {"results": [{"vulns": hit.get(q["package"]["name"], [])} for q in body["queries"]]}


OSV_USN = {"id": "USN-9000-1", "summary": "OpenSSL vulnerabilities", "details": "Several problems were found in OpenSSL.", "aliases": ["CVE-2024-0001"], "modified": "2026-12-09T08:00:00Z", "published": "2026-12-09T00:00:00Z",
           "severity": [{"type": "Ubuntu", "score": "high"}],
           "affected": [{"package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "openssl"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.2-0ubuntu1.18"}]}], "versions": ["3.0.2-0ubuntu1.12", "3.0.2-0ubuntu1.15"]},
                        {"package": {"ecosystem": "Ubuntu:20.04:LTS", "name": "openssl"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1.1f-1ubuntu2.22"}]}]}],
           "references": [{"type": "ADVISORY", "url": "https://ubuntu.com/security/notices/USN-9000-1"}]}
OSV_CVE = {"id": "UBUNTU-CVE-2024-0002", "summary": "curl: header leak", "details": "curl leaks a header.", "aliases": ["CVE-2024-0002"], "modified": "2026-12-09T08:00:00Z", "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
           "affected": [{"package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "curl"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}

NVD_CHROME = {"resultsPerPage": 2, "startIndex": 0, "totalResults": 2, "format": "NVD_CVE", "version": "2.0", "timestamp": "2026-12-09T10:00:00.000", "vulnerabilities": [
    {"cve": {"id": "CVE-2024-0003", "sourceIdentifier": "chrome-cve-admin@google.com", "published": "2026-12-08T10:00:00.000", "lastModified": "2026-12-09T09:00:00.000", "vulnStatus": "Analyzed",
             "descriptions": [{"lang": "en", "value": "Use after free in Chrome before 121.0.6167.85 allows a remote attacker to exploit heap corruption. Second sentence."}],
             "metrics": {"cvssMetricV31": [{"cvssData": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", "baseScore": 8.8, "baseSeverity": "HIGH"}}]},
             "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", "versionEndExcluding": "121.0.6167.85", "matchCriteriaId": "X"},
                                                                                       {"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome_other:*:*:*:*:*:*:*:*", "versionEndExcluding": "9.9", "matchCriteriaId": "Y"}]}]}],
             "references": [{"url": "https://chromereleases.googleblog.com/x", "source": "a", "tags": ["Vendor Advisory"]}, {"url": "http://insecure.example/x", "source": "b"}]}},
    {"cve": {"id": "CVE-2024-0099", "published": "2026-12-01T00:00:00.000", "lastModified": "2026-12-01T00:00:00.000", "vulnStatus": "Rejected", "descriptions": [{"lang": "en", "value": "** REJECT **"}]}}]}

MSRC_INDEX = {"@odata.context": "https://api.msrc.microsoft.com/cvrf/v3.0/$metadata#updates", "value": [
    {"ID": "2026-Dec", "Alias": "2026-Dec", "DocumentTitle": "December 2026 Security Updates", "Severity": None, "InitialReleaseDate": "2026-12-09T08:00:00Z", "CurrentReleaseDate": "2026-12-09T08:00:00Z", "CvrfUrl": "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec"},
    {"ID": "2026-Nov", "Alias": "2026-Nov", "DocumentTitle": "November 2026 Security Updates", "InitialReleaseDate": "2026-11-10T08:00:00Z", "CurrentReleaseDate": "2026-11-10T08:00:00Z", "CvrfUrl": "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Nov"}]}
MSRC_DOC = {"DocumentTitle": {"Value": "December 2026 Security Updates"}, "DocumentTracking": {"Identification": {"ID": {"Value": "2026-Dec"}}, "InitialReleaseDate": "2026-12-09T08:00:00", "CurrentReleaseDate": "2026-12-09T08:00:00"},
            "ProductTree": {"FullProductName": [{"ProductID": "11571", "Value": "Windows Server 2019"}, {"ProductID": "11572", "Value": "Windows Server 2019 (Server Core installation)"}, {"ProductID": "11600", "Value": "Windows 10 Version 1809 for x64-based Systems"},
                                                 {"ProductID": "12001", "Value": ".NET 8.0 installed on Windows"}, {"ProductID": "12002", "Value": "Microsoft .NET Framework 4.8 on Windows Server 2019"}, {"ProductID": "13000", "Value": "Microsoft Office 2019"}]},
            "Vulnerability": [
                {"CVE": "CVE-2024-0004", "Title": {"Value": "Windows Internet Information Services (IIS) Remote Code Execution Vulnerability"}, "Notes": [{"Title": "Description", "Type": 1, "Ordinal": "1", "Value": "<p>An IIS flaw.</p>"}],
                 "Threats": [{"Type": 0, "Description": {"Value": "Remote Code Execution"}, "ProductID": ["11571"]}, {"Type": 3, "Description": {"Value": "Critical"}, "ProductID": ["11571"]}],
                 "CVSSScoreSets": [{"BaseScore": 9.8, "TemporalScore": 8.5, "Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "ProductID": ["11571"]}],
                 "ProductStatuses": [{"Type": 3, "ProductID": ["11571", "11572", "11600"]}],
                 "Remediations": [{"Type": 2, "Description": {"Value": "5044277"}, "URL": "https://catalog.update.microsoft.com/", "Supercedence": "5043064", "RestartRequired": {"Value": "Yes"}, "ProductID": ["11571", "11572"], "FixedBuild": "10.0.17763.6532", "SubType": "Security Update"},
                                  {"Type": 2, "Description": {"Value": "5044278"}, "ProductID": ["11600"], "FixedBuild": "10.0.17763.6532", "SubType": "Security Update"}]},
                {"CVE": "CVE-2024-0005", "Title": {"Value": ".NET Denial of Service Vulnerability"}, "Notes": [], "Threats": [{"Type": 3, "Description": {"Value": "Important"}, "ProductID": ["12001"]}], "CVSSScoreSets": [{"BaseScore": 7.5, "Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
                 "Remediations": [{"Type": 2, "Description": {"Value": "Release notes"}, "ProductID": ["12001"], "FixedBuild": "8.0.11"}, {"Type": 2, "Description": {"Value": "5044999"}, "ProductID": ["12002"], "FixedBuild": ""}]},
                {"CVE": "CVE-2024-0006", "Title": {"Value": "Office thing"}, "Remediations": [{"Type": 2, "Description": {"Value": "5000000"}, "ProductID": ["13000"]}]}]}

EPSS = {"status": "OK", "status-code": 200, "version": "1.0", "total": 2, "offset": 0, "limit": 100, "data": [{"cve": "CVE-2024-0001", "epss": "0.91234", "percentile": "0.99001", "date": "2026-12-09"}, {"cve": "CVE-2024-0003", "epss": "0.0004", "percentile": "0.07", "date": "2026-12-09"}]}


def linux_report(items=None, version="22.04", kernel="5.15.0-91-generic"):
    return {"os": {"family": "linux", "id": "ubuntu", "name": f"Ubuntu {version} LTS", "version": version, "codename": "jammy", "arch": "x86_64", "kernel": kernel},
            "items": items if items is not None else [
                {"k": "deb", "n": "openssl", "v": "3.0.2-0ubuntu1.12", "s": "openssl", "sv": "3.0.2-0ubuntu1.12", "a": "amd64"},
                {"k": "deb", "n": "libssl3", "v": "3.0.2-0ubuntu1.12", "s": "openssl", "sv": "3.0.2-0ubuntu1.12", "a": "amd64"},
                {"k": "deb", "n": "curl", "v": "7.81.0-1ubuntu1.14", "s": "curl", "sv": "7.81.0-1ubuntu1.14", "a": "amd64"},
                {"k": "deb", "n": "bash", "v": "5.1-6ubuntu1.1", "s": "bash", "sv": "5.1-6ubuntu1.1", "a": "amd64"}],
            "hotfixes": [], "reboot_required": False, "agent_v": 2}


def windows_report(ubr=5122, chrome="120.0.6099.130", iis=True, pending=None, net="8.0.1"):
    items = [{"k": "win", "n": "Google Chrome", "v": chrome, "p": "Google LLC"}, {"k": "win", "n": "7-Zip 23.01 (x64 edition)", "v": "23.01", "p": "Igor Pavlov"}, {"k": "win", "n": "Some Unknown Tool", "v": "1.0"},
             {"k": "dotnet", "n": ".NET Runtime", "v": net}, {"k": "dotnetfx", "n": ".NET Framework", "v": "4.8.1", "r": 533320}]
    if iis:
        items.append({"k": "feature", "n": "Internet Information Services (IIS)", "v": "10.0"})
    return {"os": {"family": "windows", "id": "windows", "name": "Windows Server 2019 Standard", "version": "10.0", "build": 17763, "ubr": ubr, "arch": "x86_64", "server": True, "core": False},
            "items": items, "hotfixes": ["KB5034127"], "pending": pending or [], "pending_known": True, "reboot_required": False, "agent_v": 2}


# ------------------------------------------------------------------------------------------------------------ pretend machines
import os as _os
import socket as _socket
import sys as _sys
import threading as _threading
import time as _time
from pathlib import Path as _Path

_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent / "agent"))
import vmos_agent as ga                                                       # noqa: E402  (the real guest helper)
from vmos.crypto import StreamEnc                                             # noqa: E402

OS_RELEASE = 'PRETTY_NAME="Ubuntu 22.04.3 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\nVERSION_CODENAME=jammy\nID=ubuntu\n'


class SimBase(ga.Survey):
    """What every pretend machine shares: it runs the REAL helper code (collectors, patch logic, protocol), and only the operating system under it is made up."""
    def __init__(self):
        super().__init__(run=self.run)
        self.agent, self.session, self.log, self.gate, self.fail_scan = None, "", [], None, ""
        self.offline = self.fail_install = False
        self.restarts = 0

    def run(self, argv, **kw):
        raise NotImplementedError

    def boot(self):
        pass

    def restart_soon(self):
        self.restarts += 1

        def go():
            _time.sleep(0.15)
            self.boot()
            if self.agent:
                self.agent.session = self.session = _os.urandom(8).hex()
                self.agent.hello()
        _threading.Thread(target=go, daemon=True).start()

    def reboot(self):
        self.run(["shutdown", "-r", "now"])

    def wait_gate(self):
        if self.gate:
            self.gate.wait(20)
        if self.fail_scan:
            raise RuntimeError(self.fail_scan)


class SimLinux(SimBase):
    def __init__(self, pkgs=None, repo=None, kernel="5.15.0-91-generic"):
        super().__init__()
        self.pkgs = {n: dict(v) for n, v in (pkgs or self.default_pkgs()).items()}
        self.repo = repo if repo is not None else self.default_repo()
        self.kernel, self.reboot_flag = kernel, False

    @staticmethod
    def default_pkgs():
        p = lambda v, s=None, a="amd64": {"v": v, "s": s, "sv": v, "a": a}
        return {"openssl": p("3.0.2-0ubuntu1.12", "openssl"), "libssl3": p("3.0.2-0ubuntu1.12", "openssl"), "curl": p("7.81.0-1ubuntu1.14", "curl"), "bash": p("5.1-6ubuntu1.1", "bash"),
                "linux-image-generic": p("5.15.0.91.89", "linux-meta"), "linux-image-5.15.0-91-generic": p("5.15.0-91.101", "linux"), "linux-generic": p("5.15.0.91.89", "linux-meta")}

    @staticmethod
    def default_repo():
        p = lambda v, s=None: {"v": v, "s": s, "sv": v, "a": "amd64"}
        return {"openssl": p("3.0.2-0ubuntu1.18", "openssl"), "libssl3": p("3.0.2-0ubuntu1.18", "openssl"), "linux-image-generic": p("5.15.0.92.90", "linux-meta"), "linux-generic": p("5.15.0.92.90", "linux-meta"),
                "linux-image-5.15.0-92-generic": p("5.15.0-92.102", "linux")}

    def boot(self):
        imgs = sorted(n for n in self.pkgs if n.startswith("linux-image-") and n[12:13].isdigit())
        self.kernel = imgs[-1][len("linux-image-"):] if imgs else self.kernel
        self.reboot_flag = False

    def read(self, path, n=0):
        return OS_RELEASE if path == "/etc/os-release" else "linux-image-generic\n" if path == "/var/run/reboot-required.pkgs" else ""

    def scan(self, say):
        say("reading", 10)
        self.wait_gate()
        return ga.linux_inventory(run=self.run, read=self.read, running=self.kernel, exists=lambda p: self.reboot_flag and p == "/var/run/reboot-required")

    def patch(self, plan, say):
        return ga.linux_patch(plan, say, run=self.run, inventory=lambda: self.scan(lambda *a: None), free=lambda p: 50 << 30, euid=lambda: 0)

    def run(self, argv, **kw):
        self.log.append(list(argv))
        if argv[0] == "dpkg-query":
            return 0, "\n".join(f"{n}\t{p['v']}\t{p['a']}\t{p['s'] or n}\t{p['sv']}\tii " for n, p in sorted(self.pkgs.items()))
        if argv[:2] == ["apt-get", "update"]:
            return (100, "Err:1 http://archive.ubuntu.com jammy InRelease\n  Temporary failure resolving 'archive.ubuntu.com'") if self.offline else (0, "Hit:1 http://archive.ubuntu.com jammy InRelease")
        if argv[:2] == ["apt-get", "install"]:
            if self.offline:
                return 100, "E: Failed to fetch http://archive.ubuntu.com/x  Temporary failure resolving 'archive.ubuntu.com'"
            if self.fail_install:
                return 100, "E: dpkg was interrupted, you must manually run 'dpkg --configure -a'"
            names, out = argv[argv.index("--") + 1:], []
            for n in names:
                if n in self.pkgs and n in self.repo:
                    new = dict(self.repo[n])
                    self.pkgs[n] = new
                    out.append(f"Setting up {n} ({new['v']}) ...")
                    if n == "linux-image-generic" and "linux-image-5.15.0-92-generic" in self.repo:
                        self.pkgs["linux-image-5.15.0-92-generic"] = dict(self.repo["linux-image-5.15.0-92-generic"])
                        out.append("Setting up linux-image-5.15.0-92-generic (5.15.0-92.102) ...")
                        self.reboot_flag = True
            return 0, "\n".join(out)
        if argv[:2] == ["shutdown", "-r"]:
            self.restart_soon()
            return 0, ""
        return -1, "could not start"


class SimWindows(SimBase):
    def __init__(self, ubr=5122, fix=6532, kb="5044277", chrome="120.0.6099.130"):
        super().__init__()
        self.ubr, self.next_ubr, self.fix, self.kb, self.chrome = ubr, ubr, fix, kb, chrome
        self.pending = [{"kb": kb, "title": "2026-12 Cumulative Update for Windows Server 2019", "cves": ["CVE-2024-0004"], "sev": "Critical", "reboot": True, "size": 1}]
        self.hot, self.reboot_flag, self.no_install = ["5034127"], False, False
        self.extra_apps = {}

    def boot(self):
        self.ubr, self.reboot_flag = self.next_ubr, False

    def tree(self):
        t = {ga.NT: {"ProductName": "Windows Server 2019 Standard", "CurrentBuildNumber": "17763", "UBR": self.ubr, "EditionID": "ServerStandard", "InstallationType": "Server"},
             ga.UNINSTALL + "\\{A}": {"DisplayName": "Google Chrome", "DisplayVersion": self.chrome, "Publisher": "Google LLC"},
             r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full": {"Release": 528449}, r"SOFTWARE\Microsoft\InetStp": {"MajorVersion": 10, "MinorVersion": 0}}
        for i, (n, v) in enumerate(sorted(self.extra_apps.items())):
            t[ga.UNINSTALL + "\\{X%d}" % i] = {"DisplayName": n, "DisplayVersion": v, "Publisher": "Acme"}
        if self.reboot_flag:
            t[ga.CBS + r"\RebootPending"] = {}
        return t

    def reg(self):
        tree = self.tree()

        class R:
            def values(s, path, view=64): return tree.get(path)
            def subkeys(s, path, view=64): return sorted({k[len(path) + 1:].split("\\")[0] for k in tree if k.startswith(path + "\\")}) or None
        return R()

    def ps(self, script, timeout=0, on_line=None):
        self.log.append(script[:40])
        if script == ga.PS_HOTFIX:
            return 0, "\n".join("KB" + k for k in self.hot)
        if script == ga.PS_SCAN:
            return 0, "RESULT|" + json.dumps({"ok": True, "updates": self.pending})
        want = re.search(r"\$want = @\((.*)\)", script).group(1)
        kbs = re.findall(r"'(\d+)'", want)
        if self.offline:
            return 1, "RESULT|" + json.dumps({"ok": False, "error": "0x80072EE2 The operation timed out"})
        got = [u for u in self.pending if u["kb"] in kbs]
        if self.no_install:
            return 0, "RESULT|" + json.dumps({"ok": True, "code": 2, "found": len(got), "reboot": False, "results": [{"title": u["title"], "code": 2, "hresult": 0} for u in got]})
        for u in got:
            self.pending.remove(u)
            self.hot.append(u["kb"])
            self.next_ubr, self.reboot_flag = self.fix, True
        if on_line:
            on_line("PROGRESS|Installing")
        return 0, "PROGRESS|Installing\nRESULT|" + json.dumps({"ok": True, "code": 2, "found": len(got), "reboot": True, "results": [{"title": u["title"], "code": 2, "hresult": 0} for u in got]})

    def scan(self, say):
        say("reading", 10)
        self.wait_gate()
        return ga.windows_inventory(reg=self.reg(), ps=self.ps, listdir=lambda d: (_ for _ in ()).throw(OSError()), env=lambda k: None)

    def patch(self, plan, say):
        return ga.windows_patch(plan, say, ps=self.ps, free=lambda p: 1 << 40)

    def run(self, argv, **kw):
        if argv[0] == "shutdown":
            self.restart_soon()
            return 0, ""
        return -1, "no"


class SimRuntime:
    """Fake hypervisor: each machine's 'guest' runs the REAL helper in a thread, over a socketpair, with a pretend operating system under it."""
    def __init__(self, cfg, tmp):
        self.cfg, self.tmp, self.machines, self.vm, self.sock, self.guest, self._down = cfg, tmp, {}, None, None, None, False
        self.starts, self.exit_code, self.last_exit = [], 0, None

    @property
    def active(self):
        return self.vm

    def start(self, vm, sock, ram_state=None, key=None, vnc_display=0, **kw):
        vid = vm["id"]
        m = self.machines[vid]
        (self.cfg.ram_dir / vid / "outbox").mkdir(parents=True, exist_ok=True)
        resumed = ram_state is not None
        if not resumed:
            m.boot()
        self.starts.append((vid, "resume" if resumed else "boot"))
        self.sock, self.guest = _socket.socketpair()
        agent = ga.Agent(ga.Chan(sock=self.guest), str(self.tmp / f"agent-{vid}.json"), str(self.tmp / f"inbox-{vid}"), str(self.tmp / f"outbox-{vid}"), roots_fn=lambda: {}, survey=m)
        agent.reboot_delay = 0.05
        if resumed and m.session:
            agent.session = m.session                                         # the same process, thawed
        m.session, m.agent = agent.session, agent

        def run():
            try:
                agent.run()
            except (OSError, EOFError, ga.ProtocolError):
                pass
        _threading.Thread(target=run, daemon=True).start()
        self.vm, self._down = vid, False
        return {"vnc": "127.0.0.1:5900", "vnc_password": "x", "resumed": resumed}

    def connect_agent(self):
        return self.sock

    def _close(self):
        for s in (self.sock, self.guest):
            try:
                s.close()
            except Exception:
                pass
        self.vm = None

    def freeze(self, out, key):
        out.write_bytes(b"VMOSRAM1" + StreamEnc(key).seal(b"ram"))
        self._close()

    def stop(self):
        self._close()

    kill = stop

    def request_powerdown(self):
        self._down = True

    def exited(self):
        if self._down:
            self.last_exit = {"vm": self.vm, "code": self.exit_code}
        return self.vm if self._down else None


# -------------------------------------------------------------------------------------------------------- a feed world you can change
def feeds():
    """A fake Internet whose answers can be changed between checks: http.st['hits'] says which packages OSV has records for."""
    st = {"hits": {"openssl": ["USN-9000-1"], "curl": ["UBUNTU-CVE-2024-0002"]}, "records": {"USN-9000-1": OSV_USN, "UBUNTU-CVE-2024-0002": OSV_CVE}, "kev": KEV, "down": set()}

    def osv_q(url, body):
        if "osv" in st["down"]:
            raise FeedError("The server answered 503.")
        return {"results": [{"vulns": [{"id": i, "modified": st["records"][i].get("modified", "m")} for i in st["hits"].get(q["package"]["name"], [])]} for q in body["queries"]]}

    def osv_v(url, body):
        rid = url.rsplit("/", 1)[1]
        if rid not in st["records"]:
            raise FeedError("The server answered 404.")
        return st["records"][rid]

    def down(name, val):
        def f(url, body):
            if name in st["down"]:
                raise FeedError("The server answered 503.")
            return val() if callable(val) else val
        return f
    routes = [("querybatch", osv_q), ("api.osv.dev/v1/vulns/", osv_v), ("cves/2.0", down("nvd", NVD_CHROME)), ("cvrf/v3.0/updates", down("msrc", MSRC_INDEX)), ("cvrf/2026-", down("msrc", MSRC_DOC)),
              ("known_exploited", down("kev", lambda: st["kev"])), ("epss", down("epss", EPSS))]
    http = FakeHttp(routes)
    http.st = st
    return http


def usn(rid, cve, pkg, fixed, published="2026-12-09T06:00:00Z", sev="high"):
    return {"id": rid, "summary": f"{pkg} vulnerability", "details": f"Problems in {pkg}.", "aliases": [cve], "modified": published, "published": published, "severity": [{"type": "Ubuntu", "score": sev}],
            "affected": [{"package": {"ecosystem": "Ubuntu:22.04:LTS", "name": pkg}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}


class Clock:
    """Now, but starting where the test says and movable: so 'the next morning' is one call."""
    def __init__(self, start):
        self.t0, self.m0, self.off = start, _time.monotonic(), 0.0

    def __call__(self):
        return self.t0 + (_time.monotonic() - self.m0) + self.off

    def advance(self, s):
        self.off += s

    def set(self, ts):
        self.off = ts - (self.t0 + (_time.monotonic() - self.m0))


# --------------------------------------------------------------------------------------------------------------- the laboratory
import datetime as _dt
H = {"X-VMOS": "1"}
NOON = _dt.datetime(2026, 12, 9, 12, 0, 0).timestamp()
ADM_PW, VOL_PW = "Admin-Pass-2026!y", "Volume-Pass-2026!x"


class Outbox:
    """Stands in for the e-mail and web hook: remembers what would have been sent."""
    def __init__(self):
        self.sent = []

    def deliver(self, settings, note):
        self.sent.append(note)
        return {"email": {"ok": True, "message": "ok"}} if (settings.get("email") or {}).get("on") else {}

    def email(self, cfg, subject, body):
        self.sent.append({"subject": subject, "body": body})
        return True, "Sent."

    def hook(self, cfg, payload):
        self.sent.append(payload)
        return True, "The web hook answered 200."


class Lab:
    def __init__(self, cfg, tmp):
        self.rt = SimRuntime(cfg, tmp)
        self.core = __import__('vmos.core', fromlist=['VMOS']).VMOS(cfg, runtime=self.rt)
        self.app = __import__('vmos.api', fromlist=['create_app']).create_app(cfg, self.core)
        self.cl = __import__('fastapi.testclient', fromlist=['TestClient']).TestClient(self.app)
        self.cl.post("/api/init", json={"volume_password": VOL_PW, "admin_password": ADM_PW}, headers=H)
        self.clock = Clock(NOON)
        self.http = feeds()
        self.out = Outbox()
        s = self.svc = self.core.vuln
        s.http, s.now, s.notifier = self.http, self.clock, self.out
        s.started = self.clock() - 1000
        s.sleep = lambda x: time.sleep(min(x, 0.01))
        s.wait = dict(boot_first=6, boot=6, resume=6, scan=20, patch=30, back=12, settle=6, stable=0.3)
        s.host_inventory = lambda: linux_report()

    def machine(self, name, sim, owner=None):
        vid = self.core.create_vm(name, 0.01, 512, 1, owner=owner)["id"]
        self.rt.machines[vid] = sim
        return vid

    def open(self, vid, wait=True):
        self.core.open_vm(vid)
        if wait:
            end = time.time() + 6
            while not (self.core.agent and self.core.agent.connected) and time.time() < end:
                time.sleep(0.02)
            assert self.core.agent and self.core.agent.connected

    def wait(self, timeout=30):
        end = time.time() + timeout
        while time.time() < end:
            j = self.svc.job
            if j and j["state"] != "running":
                return j
            time.sleep(0.02)
        raise AssertionError("the job did not finish: " + str(self.svc.job_view()))

    def run(self, start, timeout=30):
        start()
        return self.wait(timeout)

    def state(self, vid):
        return self.core.index.vm(vid)["state"]


