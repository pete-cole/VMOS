"""OS catalog parsers + download -> verify -> seal -> delete-ISO -> remove-disc flow (against a local mock server)."""
import hashlib, http.server, json, os, shutil, threading, time
import pytest
from fastapi.testclient import TestClient
from conftest import VOL, ADM
from vmos import catalog as C
from vmos.api import create_app
from vmos.catalog import NetError
from vmos.core import VMOS
from test_api_e2e import FakeRuntime

H = {"X-VMOS": "1"}
S256 = "a" * 64


# ---- fixtures: the formats the vendors publish ----------------------------------------------------------------------------
UBUNTU_INDEX = '<a href="?C=N">Name</a><a href="/">Parent</a><a href="24.04.2/">24.04.2/</a><a href="22.04/">22.04/</a><a href="noble/">noble/</a><a href="25.04/">25.04/</a>'
UBUNTU_SUMS = f"{S256} *ubuntu-24.04.2-live-server-amd64.iso\n{'b'*64} *ubuntu-24.04.2-desktop-amd64.iso\n{'c'*64} *ubuntu-24.04.2-live-server-arm64.iso\n"
ROCKY_SUMS = (f"# Rocky-9.5-x86_64-dvd.iso: 1 bytes\nSHA256 (Rocky-9.5-x86_64-dvd.iso) = {S256}\nSHA256 (Rocky-9.5-x86_64-minimal.iso) = {'d'*64}\n"
              f"SHA256 (Rocky-9-latest-x86_64-minimal.iso) = {'d'*64}\nSHA256 (Rocky-9.5-x86_64-boot.iso) = {'e'*64}\n")
ALPINE = """---
-
  branch: v3.22
  version: 3.22.0
  flavor: alpine-virt
  file: alpine-virt-3.22.0-x86_64.iso
  size: 61865984
  sha256: %s
-
  version: 3.22.0
  flavor: alpine-netboot
  file: alpine-netboot-3.22.0-x86_64.tar.gz
  sha256: ff
-
  version: 3.22.0
  flavor: alpine-standard
  file: alpine-standard-3.22.0-x86_64.iso
  sha256: %s
""" % (S256, "9" * 64)
FEDORA = json.dumps([
    {"version": "42", "arch": "x86_64", "variant": "Server", "subvariant": "Server", "sha256": S256, "size": "2000",
     "link": "https://download.fedoraproject.org/pub/fedora/linux/releases/42/Server/x86_64/iso/Fedora-Server-dvd-x86_64-42-1.1.iso"},
    {"version": "42", "arch": "aarch64", "variant": "Server", "subvariant": "Server", "link": "https://x/a.iso", "sha256": S256},
    {"version": "42", "arch": "x86_64", "variant": "Cloud", "subvariant": "Cloud_Base", "link": "https://x/a.qcow2", "sha256": S256},
    {"version": "42", "arch": "x86_64", "variant": "Workstation", "subvariant": "Workstation", "sha256": "f" * 64,
     "link": "https://download.fedoraproject.org/pub/fedora/linux/releases/42/Workstation/x86_64/iso/Fedora-Workstation-Live-x86_64-42-1.1.iso"}])


def test_parse_sums_gnu_and_bsd():
    assert C.parse_sums(UBUNTU_SUMS)["ubuntu-24.04.2-live-server-amd64.iso"] == S256
    r = C.parse_sums(ROCKY_SUMS)
    assert r["Rocky-9.5-x86_64-dvd.iso"] == S256 and len(r) == 4


def feed(monkeypatch, pages):
    def get(url, max_bytes=0):
        for k, v in pages.items():
            if url == k:
                return v
        raise NetError(f"404 {url}")
    monkeypatch.setattr(C, "get_text", get)


def test_ubuntu(monkeypatch):
    feed(monkeypatch, {"https://releases.ubuntu.com/": UBUNTU_INDEX, "https://releases.ubuntu.com/24.04.2/SHA256SUMS": UBUNTU_SUMS})
    out = C.src_ubuntu()                            # 22.04 and 25.04 listed but unreachable -> skipped, not fatal
    assert {(e["version"], e["edition"]) for e in out} == {("24.04.2 LTS", "Server"), ("24.04.2 LTS", "Desktop")}
    assert out[0]["url"].startswith("https://releases.ubuntu.com/24.04.2/ubuntu-24.04.2") and len(out[0]["sha256"]) == 64


def test_rocky_prefers_dated_over_latest(monkeypatch):
    feed(monkeypatch, {"https://download.rockylinux.org/pub/rocky/": '<a href="9/">9/</a><a href="SIG/">SIG/</a><a href="9.5/">9.5/</a>',
                       "https://download.rockylinux.org/pub/rocky/9/isos/x86_64/CHECKSUM": ROCKY_SUMS})
    out = C.src_rocky()
    assert sorted(e["edition"] for e in out) == ["Full installer (DVD)", "Minimal", "Network installer (boot)"]
    assert all("latest" not in e["version"] for e in out)


def test_alpine_and_fedora(monkeypatch):
    feed(monkeypatch, {"https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/latest-releases.yaml": ALPINE, "https://fedoraproject.org/releases.json": FEDORA})
    a = C.src_alpine()
    assert sorted(e["edition"] for e in a) == ["Standard", "Virtual (smallest)"] and a[0]["size"] in (0, 61865984)
    f = C.src_fedora()
    assert sorted(e["edition"] for e in f) == ["Server (DVD)", "Workstation (Live)"]


def test_debian_arch_kali_mint(monkeypatch):
    feed(monkeypatch, {
        "https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/SHA256SUMS": f"{S256}  debian-12.11.0-amd64-netinst.iso\n{S256}  debian-12.11.0-amd64-DVD-1.iso\n{S256}  debian-edu-12.11.0-amd64-netinst.iso\n",
        "https://cdimage.debian.org/debian-cd/current-live/amd64/iso-hybrid/SHA256SUMS": f"{S256}  debian-live-12.11.0-amd64-gnome.iso\n{S256}  debian-live-12.11.0-amd64-standard.iso\n",
        "https://geo.mirror.pkgbuild.com/iso/latest/sha256sums.txt": f"{S256}  archlinux-2025.06.01-x86_64.iso\n{S256}  archlinux-x86_64.iso\n",
        "https://cdimage.kali.org/current/SHA256SUMS": f"{S256}  kali-linux-2025.2-installer-amd64.iso\n{S256}  kali-linux-2025.2-live-amd64.iso\n{S256}  kali-linux-2025.2-installer-purple-amd64.iso\n",
        "https://mirrors.edge.kernel.org/linuxmint/stable/": '<a href="22.1/">22.1/</a><a href="21.3/">21.3/</a><a href="old/">old/</a>',
        "https://mirrors.edge.kernel.org/linuxmint/stable/22.1/sha256sum.txt": f"{S256} *linuxmint-22.1-cinnamon-64bit.iso\n{S256} *linuxmint-22.1-xfce-64bit.iso\n"})
    assert len(C.src_debian()) == 4 and len(C.src_arch()) == 1 and len(C.src_kali()) == 2
    assert sorted(e["edition"] for e in C.src_mint()) == ["Cinnamon", "Xfce"]


def test_windows_is_guided():
    w = C.src_windows()
    assert all(e["profile"] == "compat" for e in w) and any("TPM" in e["notes"] for e in w)
    guided = {e["version"] for e in w if e["guided"]}
    assert guided == {"Windows 11", "Windows 10"}                                    # Microsoft gives no permanent link for these
    direct = {e["version"]: e for e in w if not e["guided"]}
    assert direct["Windows Server 2022"]["url"] == "https://go.microsoft.com/fwlink/p/?LinkID=2195280&clcid=0x409&culture=en-us&country=US"
    assert direct["Windows Server 2025"]["url"] == "https://go.microsoft.com/fwlink/?linkid=2345730&clcid=0x409&culture=en-us&country=us"


def test_refuses_http_and_private_addresses():
    for bad in ("http://example.com/x.iso", "https://127.0.0.1/x.iso", "https://localhost/x.iso", "file:///etc/passwd", "https://10.0.0.5/a"):
        with pytest.raises(NetError):
            C.check_url(bad)


def test_one_failing_source_does_not_hide_the_others(tmp_path, monkeypatch):
    def boom(): raise NetError("down")
    fams = [(f[0], f[1], f[2], f[3], (boom if f[0] == "ubuntu" else (lambda i=f[0]: [C.entry(i, "1", "x", f"https://h/{i}.iso")])), f[5]) for f in C.FAMILIES]
    monkeypatch.setattr(C, "FAMILIES", fams)
    cat = C.Catalog(tmp_path / "c.json")
    cat.scan(True)
    for _ in range(100):
        if not cat.scanning:
            break
        time.sleep(0.05)
    s = {f["id"]: f for f in cat.snapshot()["families"]}
    assert s["ubuntu"]["status"] == "error" and "down" in s["ubuntu"]["error"] and s["debian"]["status"] == "ok"
    assert C.Catalog(tmp_path / "c.json").snapshot()["entries"].get("debian")          # cached to disk, reloads


# ---- full flow against a local server ---------------------------------------------------------------------------------------
ISO = bytearray(os.urandom(3 << 20)); ISO[0x8001:0x8006] = b"CD001"; ISO = bytes(ISO)          # looks like a real disc image (ISO 9660 marker)


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = ISO if self.path in ("/good.iso", "/slow.iso") else b"nope" if self.path == "/bad.iso" else b"<!DOCTYPE html><html>expired</html>" + b" " * (2 << 20) if self.path == "/page.iso" else os.urandom(2 << 20) if self.path == "/random.iso" else b"CD001" if self.path == "/tiny.iso" else None
        if body is None:
            self.send_response(404); self.end_headers(); return
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        for i in range(0, len(body), 1 << 18):
            self.wfile.write(body[i:i + (1 << 18)]); time.sleep(0.1 if self.path == "/slow.iso" else 0.005)

    def log_message(self, *a): pass


@pytest.fixture
def srv(monkeypatch):
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    monkeypatch.setattr(C, "check_url", lambda url: None)                       # the real check refuses 127.0.0.1 (tested above)
    yield f"http://127.0.0.1:{s.server_address[1]}"
    s.shutdown()


@pytest.fixture
def app(cfg):
    core = VMOS(cfg, runtime=FakeRuntime(cfg))
    cl = TestClient(create_app(cfg, core))
    assert cl.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H).status_code == 200
    return cl, core


def wait(core, jid, until=("done", "error", "cancelled")):
    for _ in range(300):
        j = next(j for j in core.downloads.list() if j["id"] == jid)
        if j["state"] in until:
            return j
        time.sleep(0.05)
    raise AssertionError(j)


def start(core, url, sha, **kw):
    e = {"id": "t", "family": "ubuntu", "version": "24.04 LTS", "edition": "Server", "url": url, "sha256": sha, "size": 0, "guided": False}
    return core.downloads.start(e, "Test box", 8, 1024, 1, "virtio", **kw)["id"]


def test_download_seal_delete_iso_then_remove_disc(app, srv, cfg):
    cl, core = app
    j = wait(core, start(core, srv + "/good.iso", hashlib.sha256(ISO).hexdigest()))
    assert j["state"] == "done" and j["vm_id"] and j["checked"] is True
    assert [p for p in cfg.images_dir.iterdir()] == []                           # plain ISO and part-file are gone
    vm = core.index.vm(j["vm_id"])
    assert vm["has_cdrom"] == 1 and vm["name"] == "Test box"
    assert (core._vmdir(vm["id"]) / "cdrom" / "disk.xts").exists()
    assert ISO[:64] not in (core._vmdir(vm["id"]) / "cdrom" / "disk.xts").read_bytes()    # sealed, not stored in clear
    # booted machine: disc removal is deferred until it powers off
    core.open_vm(vm["id"])
    r = cl.post(f"/api/vms/{vm['id']}/install-done", json={}, headers=H).json()
    assert r == {"ejected": False, "pending": True}
    core.stop_active()
    vm = core.index.vm(vm["id"])
    assert vm["has_cdrom"] == 0 and not (core._vmdir(vm["id"]) / "cdrom").exists()
    assert core.index.kv_get(f"install:{vm['id']}") is None
    core.open_vm(vm["id"]); core.stop_active()                                    # still boots without the disc
    assert cl.post(f"/api/vms/{vm['id']}/install-done", json={}, headers=H).json() == {"ejected": False, "pending": False}


def test_checksum_mismatch_is_rejected_and_cleaned(app, srv, cfg):
    cl, core = app
    j = wait(core, start(core, srv + "/good.iso", "0" * 64))
    assert j["state"] == "error" and "checksum" in j["error"]
    assert list(cfg.images_dir.iterdir()) == [] and core.index.vms() == []


def test_http_error_and_cancel(app, srv, cfg):
    cl, core = app
    j = wait(core, start(core, srv + "/missing.iso", ""))
    assert j["state"] == "error"
    jid = start(core, srv + "/good.iso", "")
    core.downloads.cancel_job(jid)
    j = wait(core, jid)
    assert j["state"] in ("cancelled", "done")
    if j["state"] == "cancelled":
        assert list(cfg.images_dir.iterdir()) == []


def test_keep_iso_option_leaves_it_in_the_library(app, srv, cfg):
    cl, core = app
    j = wait(core, start(core, srv + "/good.iso", "", keep_iso=True))
    assert j["state"] == "done" and not j["vm_id"] and [p.suffix for p in cfg.images_dir.iterdir()] == [".iso"]


def test_guided_windows_link_must_be_microsoft(app, srv):
    cl, core = app
    w = C.src_windows()[0]
    w["family_label"] = "Windows"
    for bad in (None, "https://evil.example.com/win.iso", "https://microsoft.com.evil.example.com/x.iso", "http://software.download.prss.microsoft.com/x.iso"):
        with pytest.raises(NetError):
            core.downloads._check_guided(w, bad)
    assert core.downloads._check_guided(w, "https://software.download.prss.microsoft.com/dbazure/Win11.iso?t=1")


def test_api_roundtrip(app, srv, monkeypatch):
    cl, core = app
    monkeypatch.setattr(core.catalog, "scan", lambda force=False: False)
    core.catalog.entries["ubuntu"] = [C.entry("ubuntu", "24.04 LTS", "Server", srv + "/good.iso", hashlib.sha256(ISO).hexdigest())]
    snap = cl.get("/api/catalog").json()
    assert {"families", "entries", "scanning"} <= snap.keys() and snap["entries"]["ubuntu"][0]["edition"] == "Server"
    eid = snap["entries"]["ubuntu"][0]["id"]
    r = cl.post("/api/downloads", json={"entry_id": eid, "name": "Via API", "size_gb": 8, "mem_mb": 1024, "cpus": 1, "profile": "virtio"}, headers=H)
    assert r.status_code == 200, r.text
    jid = r.json()["id"]
    assert wait(core, jid)["state"] == "done"
    assert cl.get("/api/downloads").json()["jobs"][0]["id"] == jid
    assert cl.delete(f"/api/downloads/{jid}", headers=H).status_code == 200 and cl.get("/api/downloads").json()["jobs"] == []
    assert cl.post("/api/downloads", json={"entry_id": "nope", "name": "x"}, headers=H).status_code == 400
    assert cl.post("/api/downloads", json={"entry_id": eid, "name": "x"}).status_code == 403       # CSRF header required


# ---- Windows 11 helper disc --------------------------------------------------------------------------------------------------
def test_win11_answer_file_and_disc():
    import io, xml.dom.minidom, pycdlib
    from vmos import unattend as U
    doc = xml.dom.minidom.parseString(U.answer_file())
    paths = [n.firstChild.data for n in doc.getElementsByTagName("Path")]
    assert len(paths) == 4 and all(p.startswith("reg add HKLM\\SYSTEM\\Setup\\LabConfig /v Bypass") and p.endswith("/t REG_DWORD /d 1 /f") for p in paths)
    assert {p.split("/v ")[1].split(" ")[0] for p in paths} == {"BypassTPMCheck", "BypassSecureBootCheck", "BypassRAMCheck", "BypassCPUCheck"}
    iso, out = pycdlib.PyCdlib(), io.BytesIO()
    iso.open_fp(io.BytesIO(U.build_iso())); iso.get_file_from_iso_fp(out, joliet_path="/autounattend.xml"); iso.close()
    assert out.getvalue() == U.answer_file()


def test_runtime_attaches_helper_disc_only_when_present(cfg):
    from vmos.runtime import build_cmd
    vm = {"id": "v1", "mem": 1024, "cpus": 1, "profile": "compat", "has_cdrom": 1}
    base = build_cmd(cfg, vm, "/s", "/q", 0, "/r")
    assert "export=cdrom" in " ".join(base) and "export=unattend" not in " ".join(base)
    withh = " ".join(build_cmd(cfg, {**vm, "unattend": True}, "/s", "/q", 0, "/r"))
    assert "export=unattend,read-only=on" in withh and "drive=cd1" in withh and "bootindex=2" in withh


def test_win11_flow_attaches_then_removes_helper(app, srv, cfg, monkeypatch):
    cl, core = app
    monkeypatch.setattr(core.downloads, "_check_guided", lambda e, u: u)
    w = C.src_windows()[0]
    assert w["win11"] and not C.src_windows()[1].get("win11")
    w["url"] = "https://x/guided"
    jid = core.downloads.start(w, "Win box", 64, 4096, 2, "compat", url=srv + "/good.iso", win11_helper=True)["id"]
    j = wait(core, jid)
    assert j["state"] == "done", j
    vid = j["vm_id"]
    assert core.index.kv_get(f"unattend:{vid}") == "1" and (core._vmdir(vid) / "unattend" / "disk.xts").exists()
    core.open_vm(vid)
    assert set(core.nbd.exports) == {"disk0", "cdrom", "unattend"} and core.nbd.exports["unattend"].ro
    core.stop_active()
    assert cl.post(f"/api/vms/{vid}/install-done", json={}, headers=H).json() == {"ejected": True, "pending": False}
    assert not (core._vmdir(vid) / "unattend").exists() and not (core._vmdir(vid) / "cdrom").exists() and core.index.kv_get(f"unattend:{vid}") is None
    core.open_vm(vid)
    assert set(core.nbd.exports) == {"disk0"}
    core.stop_active()
    # the flag is ignored for anything that isn't the Windows 11 entry
    j2 = wait(core, core.downloads.start(C.src_windows()[1], "Win10", 64, 4096, 2, "compat", url=srv + "/good.iso", win11_helper=True)["id"])
    assert j2["state"] == "done" and core.index.kv_get(f"unattend:{j2['vm_id']}") is None


def test_windows_helper_disc_carries_agent_and_installers(app, srv, cfg, monkeypatch):
    import io, pycdlib
    from vmos import fetcher
    from vmos import unattend as U
    cl, core = app
    monkeypatch.setattr(core.downloads, "_check_guided", lambda e, u: u)
    monkeypatch.setattr(fetcher, "VENDOR", {"python-3.12.10-amd64.exe": srv + "/good.iso", "virtio-win-gt-x64.msi": srv + "/good.iso"})
    w10 = C.src_windows()[1]
    j = wait(core, core.downloads.start(w10, "Win10 box", 64, 4096, 2, "compat", url=srv + "/good.iso", windows_helper=True)["id"])
    assert j["state"] == "done", j
    vid = j["vm_id"]
    st = core._store(vid, "unattend")
    iso = pycdlib.PyCdlib(); iso.open_fp(io.BytesIO(st.read(0, st.size)))
    def get(p):
        o = io.BytesIO(); iso.get_file_from_iso_fp(o, joliet_path=p); return o.getvalue()
    xml = get("/autounattend.xml").decode()
    assert "FirstLogonCommands" in xml and "VMOS_SETUP" in xml and "LabConfig" not in xml        # Windows 10: helper only, no Windows 11 bypass
    assert b"VMOS guest agent" in get("/agent/vmos_agent.py")[:300]
    assert b"VMOS_SETUP" in get("/setup/windows-first-logon.ps1") and len(get("/vendor/python-3.12.10-amd64.exe")) == len(ISO)
    # Windows 11 with both options: bypass + helper in one answer file
    w11 = C.src_windows()[0]
    j2 = wait(core, core.downloads.start(w11, "Win11 box", 64, 4096, 2, "compat", url=srv + "/good.iso", win11_helper=True, windows_helper=True)["id"])
    st2 = core._store(j2["vm_id"], "unattend"); i2 = pycdlib.PyCdlib(); i2.open_fp(io.BytesIO(st2.read(0, st2.size)))
    o = io.BytesIO(); i2.get_file_from_iso_fp(o, joliet_path="/autounattend.xml")
    assert b"BypassTPMCheck" in o.getvalue() and b"FirstLogonCommands" in o.getvalue()
    # a custom (non-Windows) entry never gets a helper disc even if the flag is sent
    e = {"id": "t", "family": "ubuntu", "version": "1", "edition": "x", "url": srv + "/good.iso", "sha256": "", "size": 0, "guided": False}
    j3 = wait(core, core.downloads.start(e, "Linux", 8, 1024, 1, "virtio", windows_helper=True, win11_helper=True)["id"])
    assert core.index.kv_get(f"unattend:{j3['vm_id']}") is None


def test_first_logon_script_is_consistent_with_the_answer_file():
    from pathlib import Path
    ps = (Path(__file__).parent.parent / "agent" / "windows-first-logon.ps1").read_text()
    from vmos import unattend as U
    assert "VMOS_SETUP" in ps and "windows-first-logon.ps1" in U.LOGON and "/q" in ps and "install-windows.ps1" in ps


# ---- scanning behaviour: no source waits behind another, slow ones time out, refresh keeps old results ---------------------------
def _wait_scan(cat):
    for _ in range(300):
        if not cat.scanning:
            return
        time.sleep(0.05)
    raise AssertionError("scan did not finish")


def _fams(monkeypatch, behaviour):
    fams = [(f[0], f[1], f[2], f[3], behaviour.get(f[0], f[4] if f[5] else (lambda i=f[0]: [C.entry(i, "1", "x", f"https://h/{i}.iso")])), f[5]) for f in C.FAMILIES]
    monkeypatch.setattr(C, "FAMILIES", fams)


def test_windows_is_ready_instantly_and_never_scans(tmp_path, monkeypatch):
    cat = C.Catalog(tmp_path / "c.json")
    s = {f["id"]: f for f in cat.snapshot()["families"]}
    assert s["windows"]["status"] == "ok" and s["windows"]["count"] == 4 and s["ubuntu"]["status"] == "idle"
    cat.scan(True)
    assert cat.snapshot()["families"][[f["id"] for f in cat.snapshot()["families"]].index("windows")]["status"] == "ok"      # never flips to "loading"
    _wait_scan(cat)


def test_a_slow_source_times_out_without_holding_up_the_rest(tmp_path, monkeypatch):
    monkeypatch.setattr(C, "SOURCE_DEADLINE", 0.3)
    _fams(monkeypatch, {"opensuse": lambda: time.sleep(5) or []})
    cat = C.Catalog(tmp_path / "c.json")
    t0 = time.time(); cat.scan(True); _wait_scan(cat)
    assert time.time() - t0 < 3
    s = {f["id"]: f for f in cat.snapshot()["families"]}
    assert s["opensuse"]["status"] == "error" and "did not answer" in s["opensuse"]["error"]
    assert s["ubuntu"]["status"] == "ok" and s["windows"]["status"] == "ok"


def test_failed_refresh_keeps_the_old_list(tmp_path, monkeypatch):
    _fams(monkeypatch, {})
    cat = C.Catalog(tmp_path / "c.json"); cat.scan(True); _wait_scan(cat)
    assert cat.snapshot()["entries"]["ubuntu"]
    def boom(): raise NetError("mirror down")
    _fams(monkeypatch, {"ubuntu": boom})
    cat.scan(True)
    s = {f["id"]: f for f in cat.snapshot()["families"]}["ubuntu"]
    assert s["status"] == "ok" and s["refreshing"] is True                                  # still usable while refreshing
    _wait_scan(cat)
    s = {f["id"]: f for f in cat.snapshot()["families"]}["ubuntu"]
    assert s["status"] == "ok" and not s["refreshing"] and "mirror down" in s["note"] and cat.snapshot()["entries"]["ubuntu"]


def test_server_evaluation_downloads_directly_with_helper_and_follows_redirect(app, srv, cfg, monkeypatch):
    """The fwlink is a redirect; the download must follow it, and the Windows helper applies to these entries too."""
    cl, core = app
    from vmos import fetcher
    monkeypatch.setattr(fetcher, "VENDOR", {"python-3.12.10-amd64.exe": srv + "/good.iso", "virtio-win-gt-x64.msi": srv + "/good.iso"})
    class Redir(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302); self.send_header("Location", srv + "/good.iso"); self.end_headers()
        def log_message(self, *a): pass
    r = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Redir); threading.Thread(target=r.serve_forever, daemon=True).start()
    e = next(x for x in C.src_windows() if x["version"] == "Windows Server 2022")
    e = {**e, "url": f"http://127.0.0.1:{r.server_address[1]}/fwlink"}
    j = wait(core, core.downloads.start(e, "Server", 64, 4096, 2, "compat", windows_helper=True)["id"])
    r.shutdown()
    assert j["state"] == "done", j
    assert core.index.kv_get(f"unattend:{j['vm_id']}") == "1" and core.index.vm(j["vm_id"])["has_cdrom"] == 1


# ---- every drive needs its own SATA port (this was a real start-up failure on Windows machines) ----------------------------------------
import re as _re, shutil as _sh, subprocess as _sp


def _cmd(cfg, profile, cd, helper):
    from vmos.runtime import build_cmd
    return build_cmd(cfg, {"id": "v1", "mem": 256, "cpus": 1, "profile": profile, "has_cdrom": cd, "unattend": helper}, "/s", "/q", 0, "/r")


@pytest.mark.parametrize("profile", ["virtio", "compat"])
@pytest.mark.parametrize("cd,helper", [(0, 0), (1, 0), (1, 1)])
def test_no_two_drives_share_a_sata_port(cfg, profile, cd, helper):
    cmd = _cmd(cfg, profile, cd, helper)
    ports = [m.group(1) for a in cmd if (m := _re.search(r"ide-(?:hd|cd),.*bus=(ide\.\d)", a))]
    assert len(ports) == len(set(ports)) == (1 if profile == "compat" else 0) + cd + helper
    if profile == "virtio" and cd:
        assert "ide-cd,drive=cd0,bus=ide.0,bootindex=2" in cmd                     # unchanged for existing machines


@pytest.mark.skipif(not _sh.which("qemu-system-x86_64"), reason="needs QEMU")
@pytest.mark.parametrize("profile", ["virtio", "compat"])
def test_real_qemu_accepts_every_drive_layout(cfg, profile):
    """Take the drive arguments from the real command line (vault-backed disks swapped for empty ones) and let real QEMU initialise them."""
    cmd = _cmd(cfg, profile, 1, 1)
    keep = []
    for flag, val in zip(cmd[1::2], cmd[2::2]):                          # cmd[0] is the binary; the rest are mostly "-flag value" pairs
        if flag == "-blockdev" and _re.search(r"node-name=(d0|cd0|cd1)\b", val):
            keep += [flag, _re.sub(r"driver=nbd,(node-name=\w+),.*", r"driver=null-co,\1,size=1048576", val)]
        elif flag == "-device" and _re.search(r"drive=(d0|cd0|cd1)\b", val):
            keep += [flag, val]
    assert keep.count("-device") == 3
    p = _sp.run(["timeout", "4", cmd[0], "-machine", "q35", "-accel", "tcg", "-display", "none", "-S", "-nodefaults", "-monitor", "none", "-m", "128"] + keep,
                capture_output=True, text=True)
    assert "Can't create IDE unit" not in p.stderr and p.returncode == 124, p.stderr          # 124 = still running when the timer stopped it


def test_downloads_that_are_not_disc_images_are_refused(app, srv, cfg):
    cl, core = app
    for path, word in (("/page.iso", "web page"), ("/tiny.iso", "too small"), ("/random.iso", "not a disc image")):
        j = wait(core, start(core, srv + path, ""))
        assert j["state"] == "error" and word in j["error"], (path, j)
    assert list(cfg.images_dir.iterdir()) == [] and core.index.vms() == []
    ok = wait(core, start(core, srv + "/good.iso", hashlib.sha256(ISO).hexdigest()))
    assert ok["state"] == "done" and ok["sha256"] == hashlib.sha256(ISO).hexdigest() and ok["got"] == len(ISO)


def test_disc_problem_and_names(tmp_path):
    from vmos import fetcher
    bad = tmp_path / "a.iso"; bad.write_bytes(b"<html>expired</html>" + b" " * (2 << 20))
    tiny = tmp_path / "b.iso"; tiny.write_bytes(b"x" * 5000)
    nosig = tmp_path / "c.iso"; nosig.write_bytes(b"\0" * (3 << 20))
    ok = tmp_path / "d.iso"; buf = bytearray(3 << 20); buf[0x8001:0x8006] = b"CD001"; ok.write_bytes(bytes(buf))
    assert "web page" in fetcher.disc_problem(bad)
    assert "small" in fetcher.disc_problem(tiny)
    assert "signature" in fetcher.disc_problem(nosig)
    assert fetcher.disc_problem(ok) == ""
    assert fetcher._lead({"family": "windows", "version": "Windows Server 2022"}) == ""
    assert fetcher._lead({"family": "ubuntu", "version": "24.04"}) == "Ubuntu "


def test_vendor_failure_is_not_fatal(tmp_path, monkeypatch):
    import threading
    from vmos import fetcher
    from vmos.catalog import NetError
    class C: pass
    d = fetcher.Downloads.__new__(fetcher.Downloads)
    d.core = C(); d.core.cfg = C(); d.core.cfg.cache_dir = tmp_path
    def boom(name, url, dest, ev): raise NetError("Only https:// links are allowed.")
    monkeypatch.setattr(fetcher.Downloads, "_fetch_vendor", staticmethod(boom))
    files, missing = d._helper_files(threading.Event())
    assert len(missing) == 2 and "Only https" in missing[0]
    assert "/agent/vmos_agent.py" in files and not any(k.startswith("/vendor/") for k in files)


def test_disc_layout_and_sealed_copy(tmp_path):
    import io, pycdlib
    from vmos import fetcher, selftest
    iso = pycdlib.PyCdlib(); iso.new(interchange_level=3, joliet=3, udf="2.60", vol_ident="T")
    b = selftest.BOOT_SECTOR.ljust(2048, b"\0")
    iso.add_fp(io.BytesIO(b), len(b), "/BOOT.IMG;1", joliet_path="/boot.img", udf_path="/boot.img")
    iso.add_eltorito("/BOOT.IMG;1", "/BOOT.CAT;1", media_name="noemul", boot_load_size=1, platform_id=0)
    p = tmp_path / "t.iso"; iso.write(str(p)); iso.close()
    lay = fetcher.disc_layout(p)
    assert lay["bios"] and lay["boot_at_17"] and not lay["uefi"]
    assert fetcher.disc_warning(p) == ""
    plain = tmp_path / "p.iso"; plain.write_bytes(open(p, "rb").read())
    raw = bytearray(plain.read_bytes()); raw[17 * 2048] = 2; plain.write_bytes(bytes(raw))   # boot record no longer at sector 17
    assert fetcher.firmware_for(p) == "bios" and fetcher.firmware_for(plain) == "uefi"      # UDF disc with no BIOS boot record: only UEFI can start it
    nob = tmp_path / "n.iso"; raw[18 * 2048 + 1:18 * 2048 + 6] = b"XXXXX"   # no UDF either
    nob.write_bytes(bytes(raw))
    assert fetcher.firmware_for(nob) == "bios"


def test_language_pack_disc_is_not_an_installer(tmp_path):
    import io, pycdlib
    from vmos import fetcher
    def make(label):
        iso = pycdlib.PyCdlib(); iso.new(interchange_level=3, udf="2.60", vol_ident=label)
        iso.write(str(tmp_path / f"{label}.iso")); iso.close()
        p = tmp_path / f"{label}.iso"; os.truncate(p, 3 << 20); return p
    fod = make("SERVER_FOD_LP_X64FRE_MULTI_DV9")
    good = make("SSS_X64FREE_EN-US_DV9")
    assert fetcher.disc_label(fod) == "SERVER_FOD_LP_X64FRE_MULTI_DV9"
    assert "Language Pack" in fetcher.not_installer(fod) and "Language Pack" in fetcher.disc_problem(fod)
    assert fetcher.not_installer(good) == "" and fetcher.disc_problem(good) == ""


# ---- scheduling: queue, shared disk space, fair bandwidth ----------------------------------------------------------------------
def test_fair_caps_leave_room_for_a_slow_download():
    from vmos.fetcher import fair_caps
    MB = 1_000_000
    assert fair_caps({"a": 11 * MB}, 11 * MB) == {"a": None}                              # alone: no limit
    c = fair_caps({"win": 11 * MB, "mint": 0.16 * MB}, 11 * MB)
    assert c["win"] == pytest.approx(8.25 * MB)                                           # held back to leave a quarter of the line free
    assert c["mint"] >= 11 * MB * 0.5 - 1                                                 # the slow one is never limited below its fair share
    c = fair_caps({"a": 5 * MB, "b": 5 * MB}, 10 * MB)                                    # two equal downloads: each keeps its half
    assert c["a"] == c["b"] == pytest.approx(5 * MB)
    c = fair_caps({"a": 9 * MB, "b": 9 * MB, "c": 1 * MB}, 10 * MB, hard=6 * MB)          # an owner-set total cap wins over what the line showed
    assert all(v <= 6 * MB for v in c.values()) and c["a"] >= 2 * MB
    assert fair_caps({}, 5) == {} and fair_caps({"a": 1}, 0) == {"a": None}
    assert fair_caps({"a": 1 * MB}, 0, hard=2 * MB) == {"a": 2 * MB}


def test_extra_downloads_queue_in_order_and_can_be_cancelled(app, srv, cfg):
    cl, core = app
    cfg.max_downloads = 1
    ids = [start(core, srv + "/slow.iso", "") for _ in range(3)]
    time.sleep(0.4)
    st = {j["id"]: j for j in core.downloads.list()}
    assert st[ids[0]]["state"] in ("preparing", "downloading") and st[ids[1]]["state"] == "queued" and st[ids[2]]["state"] == "queued"
    assert (st[ids[1]]["queue_pos"], st[ids[2]]["queue_pos"]) == (1, 2)
    core.downloads.cancel_job(ids[1])                                                    # cancelling a waiting one just removes it from the line
    seen_parallel = False
    for _ in range(400):
        js = {j["id"]: j for j in core.downloads.list()}
        seen_parallel |= sum(1 for j in js.values() if j["state"] == "downloading") > 1
        if js[ids[0]]["state"] == "done" and js[ids[2]]["state"] in ("done", "error"):
            break
        time.sleep(0.05)
    js = {j["id"]: j for j in core.downloads.list()}
    assert js[ids[0]]["state"] == "done" and js[ids[1]]["state"] == "cancelled" and js[ids[2]]["state"] == "done"
    assert not seen_parallel


def test_jobs_share_free_disk_space_instead_of_both_being_promised_it(app, srv, cfg, monkeypatch):
    from collections import namedtuple
    from vmos import fetcher
    cl, core = app
    cfg.max_downloads = 2
    free = {"gib": 1.5}
    U = namedtuple("U", "total used free")
    real = shutil.disk_usage
    monkeypatch.setattr(fetcher.shutil, "disk_usage", lambda p: U(1 << 40, 0, int(free["gib"] * (1 << 30))) if str(p).startswith(str(cfg.images_dir)) else real(p))
    a, b = start(core, srv + "/slow.iso", ""), start(core, srv + "/slow.iso", "")
    waited = False
    for _ in range(600):
        js = {j["id"]: j for j in core.downloads.list()}
        waited |= "waiting" in (js[a]["state"], js[b]["state"])          # whichever reserved second has to wait
        if js[a]["state"] in ("done", "error") and js[b]["state"] in ("done", "error"):
            break
        time.sleep(0.05)
    assert waited and js[a]["state"] == "done" and js[b]["state"] == "done"               # one waited for the other rather than failing
    free["gib"] = 0.4
    c = wait(core, start(core, srv + "/good.iso", ""))
    assert c["state"] == "error" and "Not enough free space" in c["error"]               # but one that can never fit still says so


def test_owner_set_speed_cap_really_slows_the_download(app, srv, cfg):
    cl, core = app
    t0 = time.time()
    assert wait(core, start(core, srv + "/good.iso", ""))["state"] == "done"
    free_run = time.time() - t0
    cfg.dl_mbit = 16                                                                     # 2 MB/s for everything together; the file is 3 MiB
    t0 = time.time()
    assert wait(core, start(core, srv + "/good.iso", ""))["state"] == "done"
    assert time.time() - t0 >= 1.2 and time.time() - t0 > free_run + 0.8
