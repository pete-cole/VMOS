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
    assert all(e["guided"] and e["profile"] == "compat" for e in w) and any("TPM" in e["notes"] for e in w)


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
ISO = os.urandom(3 << 20)


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = ISO if self.path == "/good.iso" else b"nope" if self.path == "/bad.iso" else None
        if body is None:
            self.send_response(404); self.end_headers(); return
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        for i in range(0, len(body), 1 << 18):
            self.wfile.write(body[i:i + (1 << 18)]); time.sleep(0.005)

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
