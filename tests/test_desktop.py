"""The Yado One apps for Windows and Ubuntu: what the server makes, how it signs, what it will give to whom, and the program's own trust rules (run with Node)."""
import base64
import datetime as dt
import hashlib
import ipaddress
import json
import os
import shutil
import stat
import subprocess
import zipfile
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from vmos import desktop as D
from vmos import desktopbuild as B
from vmos.api import create_app
from vmos.core import VMOS

H = {"X-VMOS": "1"}
NODE = shutil.which("node") or ("/opt/node22/bin/node" if os.path.exists("/opt/node22/bin/node") else None)
APP = Path(B.__file__).with_name("desktopapp") / "app"


def make_tls(folder: Path, sans=("ubuntu.mshome.net",), ips=("192.168.1.20", "100.64.0.5", "127.0.0.1")):
    """A small authority and a server certificate it made, laid out as /etc/vmos/tls is."""
    folder.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Yado One test authority")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key()).serial_number(1).not_valid_before(now - dt.timedelta(days=1))
          .not_valid_after(now + dt.timedelta(days=3650)).add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    alt = [x509.DNSName(n) for n in sans] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "server")])).issuer_name(ca_name).public_key(key.public_key()).serial_number(2)
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=300)).add_extension(x509.SubjectAlternativeName(alt), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True).sign(ca_key, hashes.SHA256()))
    (folder / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (folder / "cert.pem").write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    return folder / "cert.pem", ca, leaf


def stub_runner(plat, full, out, work):
    out.write_bytes(("installer for " + plat + json.dumps(full["servers"])).encode() * 50)


@pytest.fixture
def made(cfg, tmp_path, monkeypatch):
    """An open vault whose server has a certificate and has 'made' both apps (the real signing and manifest, a pretend builder)."""
    tls, ca, leaf = make_tls(tmp_path / "tls")
    monkeypatch.setenv("VMOS_TLS_CERT", str(tls))
    cfg.desktop_dir = tmp_path / "desktop"
    core = VMOS(cfg)
    cl = TestClient(create_app(cfg, core))
    assert cl.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H).status_code == 200
    dk = D.Desktop(core, runner=stub_runner)
    conf, h = dk.wanted()
    (cfg.desktop_dir / "build").mkdir(parents=True, exist_ok=True)
    dk._build(conf, h)
    return cl, core, dk, tls, ca, leaf


# ---- the program's own rules ----------------------------------------------------------------------------------------------------

@pytest.mark.skipif(not NODE or not shutil.which("openssl"), reason="needs node and openssl")
def test_the_apps_trust_rules_pass_their_own_tests():
    p = subprocess.run([NODE, "--test", str(APP / "test" / "guard.test.js")], capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stdout[-1500:] + p.stderr[-500:]


# ---- making them ----------------------------------------------------------------------------------------------------------------

def fake_electron(path: Path, win=False, extra=()):
    exe = "electron.exe" if win else "electron"
    with zipfile.ZipFile(path, "w") as z:
        def add(name, data, mode=0o644):
            i = zipfile.ZipInfo(name); i.external_attr = (stat.S_IFREG | mode) << 16; z.writestr(i, data)
        add(exe, b"MZ" + b"\0" * 64 + B.SENTINEL + bytes([1, 9]) + b"101100011" + b"\0tail", 0o755)
        add("chrome-sandbox", b"sandbox", 0o755)
        add("resources.pak", b"pak")
        add("locales/en-US.pak", b"en"); add("locales/de.pak", b"de"); add("locales/ru.pak", b"ru")
        add("resources/default_app.asar", b"asar")
        add("LICENSE", b"MIT")
        for n, d in extra:
            add(n, d)


def test_electrons_risky_switches_are_turned_off_in_the_program_file(tmp_path):
    fake_electron(tmp_path / "e.zip")
    st = B.stage("linux", tmp_path / "e.zip", {"v": 1, "version": "1.0.0"}, tmp_path / "stage")
    assert B.read_fuses(st / "yado") == "010000001"        # run-as-node, node options, node inspect and file-page extras off; cookie encryption on
    with pytest.raises(B.BuildError):
        bad = tmp_path / "bad"; bad.write_bytes(b"no switches here")
        B.flip_fuses(bad)


def test_the_runtime_zip_may_not_reach_outside_its_folder_or_hold_links(tmp_path):
    z = tmp_path / "evil.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("../escape.txt", "x")
    with pytest.raises(B.BuildError):
        B.extract(z, tmp_path / "out")
    z2 = tmp_path / "link.zip"
    with zipfile.ZipFile(z2, "w") as f:
        i = zipfile.ZipInfo("l"); i.external_attr = (stat.S_IFLNK | 0o777) << 16; f.writestr(i, "/etc/passwd")
    with pytest.raises(B.BuildError):
        B.extract(z2, tmp_path / "out2")
    assert not (tmp_path / "escape.txt").exists()


def test_staging_puts_the_app_and_the_servers_own_settings_into_electron(tmp_path):
    fake_electron(tmp_path / "w.zip", win=True)
    cfg = {"v": 1, "servers": ["https://a.example:8443"], "version": "1.0.0", "serial": 7}
    st = B.stage("win", tmp_path / "w.zip", cfg, tmp_path / "s")
    assert (st / "Yado.exe").exists() and not (st / "electron.exe").exists()
    app = st / "resources" / "app"
    assert json.loads((app / "yado-server.json").read_text())["serial"] == 7
    assert {p.name for p in app.iterdir()} >= {"main.js", "guard.js", "updater.js", "preload.js", "start.html", "package.json", "yado-server.json"}
    assert not (app / "test").exists()
    assert [p.name for p in (st / "locales").iterdir()] == ["en-US.pak"] and not (st / "resources" / "default_app.asar").exists()
    assert json.loads((app / "package.json").read_text())["version"] == "1.0.0"


@pytest.mark.skipif(not shutil.which("dpkg-deb"), reason="needs dpkg-deb")
def test_the_ubuntu_package_has_the_right_shape(tmp_path):
    fake_electron(tmp_path / "l.zip")
    st = B.stage("linux", tmp_path / "l.zip", {"v": 1, "version": "1.0.0"}, tmp_path / "stage")
    deb = B.build_linux(st, tmp_path / "yado.deb", "1.0.0-77", tmp_path)
    f = lambda k: subprocess.run(["dpkg-deb", "--field", str(deb), k], capture_output=True, text=True).stdout.strip()
    assert f("Package") == "yado" and f("Version") == "1.0.0-77" and f("Architecture") == "amd64" and "python3-cryptography" in f("Depends") and "pkexec" in f("Depends")
    ls = subprocess.run(["dpkg-deb", "-c", str(deb)], capture_output=True, text=True).stdout
    assert "-rwsr-xr-x root/root" in ls and "./opt/Yado/chrome-sandbox" in ls                      # the sandbox helper belongs to root and is set-uid
    assert "./usr/bin/yado -> /opt/Yado/yado" in ls and "./usr/lib/yado/yado-update" in ls and "one.yado.update.policy" in ls
    assert "-rwxr-xr-x root/root" in ls and "./opt/Yado/resources/app/yado-server.json" in ls


@pytest.mark.skipif(not shutil.which("makensis"), reason="needs makensis")
def test_the_windows_installer_compiles_for_the_person_who_runs_it(tmp_path):
    fake_electron(tmp_path / "w.zip", win=True)
    st = B.stage("win", tmp_path / "w.zip", {"v": 1, "version": "1.0.0"}, tmp_path / "s")
    exe = B.build_windows(st, tmp_path / "Yado-One-Setup.exe", "1.0.0")
    assert exe.read_bytes()[:2] == b"MZ" and exe.stat().st_size > 30000
    nsi = (Path(B.__file__).with_name("desktopapp") / "win" / "installer.nsi").read_text()
    assert "RequestExecutionLevel user" in nsi and "Uninstall Yado.exe" in nsi and "HKCU" in nsi and "HKLM" not in nsi       # no administrator, nothing machine-wide, removable


# ---- the server: signing, and what it gives out ---------------------------------------------------------------------------------

def test_what_goes_into_an_app_is_this_servers_own_address_authority_and_key(made):
    cl, core, dk, tls, ca, leaf = made
    cfg = dk.config()
    assert cfg["servers"] == ["https://ubuntu.mshome.net:8443", "https://192.168.1.20:8443"]            # not loopback, not the phone network
    assert cfg["trust"]["kind"] == "ca" and "BEGIN CERTIFICATE" in cfg["trust"]["ca"]
    assert cfg["trust"]["fp"] == hashlib.sha256(ca.public_bytes(serialization.Encoding.DER)).hexdigest()
    assert cfg["sign"] == dk.sign_key() and len(base64.b64decode(cfg["sign"])) == 32
    assert "PRIVATE" not in json.dumps(cfg)


def test_the_update_notice_is_signed_and_the_apps_own_checker_accepts_it(made):
    cl, core, dk, *_ = made
    env = cl.get("/desktop/api/latest?platform=win").json()
    body = base64.b64decode(env["p"])
    ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(dk.sign_key())).verify(base64.b64decode(env["s"]), body)
    n = json.loads(body)
    m = D.read_manifest(dk.dir)
    assert n["platform"] == "win" and n["serial"] == m["serial"] and n["sha256"] == m["platforms"]["win"]["sha256"] and n["size"] == m["platforms"]["win"]["size"]
    if NODE:
        js = f"const g=require({json.dumps(str(APP / 'guard.js'))});const n=g.openNotice(JSON.parse(process.argv[1]),process.argv[2]);console.log(n.serial,n.platform)"
        ok = subprocess.run([NODE, "-e", js, json.dumps(env), dk.sign_key()], capture_output=True, text=True)
        assert ok.stdout.split() == [str(n["serial"]), "win"], ok.stderr
        env["p"] = base64.b64encode(body.replace(b'"win"', b'"mac"')).decode()                          # anything changed after signing is refused
        assert subprocess.run([NODE, "-e", js, json.dumps(env), dk.sign_key()], capture_output=True, text=True).returncode != 0


def test_the_pages_are_open_work_while_locked_and_hold_no_secret(made):
    cl, core, dk, *_ = made
    cl.cookies.clear()
    core.lock()
    cl.cookies.clear()
    i = cl.get("/desktop/info", headers={"host": "ubuntu.mshome.net:8443"}).json()
    assert i["https"] and i["platforms"]["win"]["ready"] and i["platforms"]["linux"]["ready"]
    assert i["platforms"]["linux"]["command"].startswith("curl -fsSk --pinnedpubkey 'sha256//") and "https://ubuntu.mshome.net:8443/desktop/install.sh | sudo sh" in i["platforms"]["linux"]["command"]
    w = cl.get("/desktop/download/win")
    assert w.status_code == 200 and "Yado-One-Setup.exe" in w.headers["content-disposition"] and w.content.startswith(b"installer for win")
    assert cl.get("/desktop/download/deb").content.startswith(b"installer for linux") and cl.get("/desktop/download/mac").status_code == 404
    everything = i.__repr__() + w.text + cl.get("/desktop/api/latest?platform=linux").text
    assert "PRIVATE KEY" not in everything and "signer" not in everything


def test_the_ubuntu_command_pins_the_servers_key_and_never_echoes_a_foreign_host(made):
    cl, core, dk, tls, ca, leaf = made
    cl.cookies.clear()
    pin = base64.b64encode(hashlib.sha256(leaf.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
    sh = cl.get("/desktop/install.sh", headers={"host": "ubuntu.mshome.net:8443"})
    assert sh.status_code == 200 and f"PIN='sha256//{pin}'" in sh.text and "SERVER='https://ubuntu.mshome.net:8443'" in sh.text
    sha = D.read_manifest(dk.dir)["platforms"]["linux"]["sha256"]
    assert f"SHA='{sha}'" in sh.text and "sha256sum -c" in sh.text and "apt-get install -y" in sh.text
    evil = cl.get("/desktop/install.sh", headers={"host": "evil.example:8443"})
    assert "evil.example" not in evil.text and "https://ubuntu.mshome.net:8443" in evil.text         # an address the certificate is not for is replaced, not repeated
    assert "evil.example" not in cl.get("/desktop/info", headers={"host": "evil.example"}).text
    assert "bad host" not in cl.get("/desktop/info", headers={"host": "x;rm -rf /"}).text and "rm -rf" not in cl.get("/desktop/info", headers={"host": "x;rm -rf /"}).text


def test_a_changed_or_missing_file_is_never_offered(made):
    cl, core, dk, *_ = made
    p = dk.dir / "build" / "Yado-One-Setup.exe"
    p.write_bytes(p.read_bytes() + b"tampered")                                                       # the size no longer matches what was signed
    assert cl.get("/desktop/download/win").status_code == 404 and cl.get("/desktop/api/latest?platform=win").status_code == 404
    assert cl.get("/desktop/info").json()["platforms"].get("win") is None and cl.get("/desktop/info").json()["platforms"]["linux"]["ready"]


def test_nothing_is_made_again_until_something_it_is_made_from_changes(made, monkeypatch):
    cl, core, dk, tls, ca, leaf = made
    clock = [1_000_000.0]
    dk.now = lambda: clock[0]
    calls = []
    dk.runner = lambda *a: (calls.append(a[0]), stub_runner(*a))
    dk.tick()
    assert not calls and not dk.busy                                                                  # same certificate, same program: nothing to do
    make_tls(tls.parent, sans=("ubuntu.mshome.net", "yado.lan"))                                      # the server's certificate now names one more address
    clock[0] += D.CHECK_S + 1
    import threading
    dk.tick()
    for t in threading.enumerate():
        if t.name == "desktop-build":
            t.join(30)
    assert sorted(calls) == ["linux", "win"] and "yado.lan" in json.dumps(dk.config()["servers"])


def test_without_https_there_is_nothing_to_make_and_it_says_so(cfg, tmp_path, monkeypatch):
    monkeypatch.delenv("VMOS_TLS_CERT", raising=False)
    cfg.desktop_dir = tmp_path / "desktop"
    core = VMOS(cfg)
    cl = TestClient(create_app(cfg, core))
    assert cl.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H).status_code == 200
    dk = D.Desktop(core, runner=stub_runner)
    with pytest.raises(D.DesktopError):
        dk.wanted()
    dk.tick()
    cl.cookies.clear()
    i = cl.get("/desktop/info").json()
    assert i["https"] is False and i["platforms"] == {}


def test_the_apps_update_helper_refuses_what_the_server_did_not_sign(tmp_path):
    """The Ubuntu update helper runs as root: its certificate and notice checks are the ones that matter, so they are exercised directly."""
    import importlib.machinery, importlib.util
    path = Path(B.__file__).with_name("desktopapp") / "linux" / "yado-update"
    loader = importlib.machinery.SourceFileLoader("yado_update", str(path))
    spec = importlib.util.spec_from_loader("yado_update", loader)
    U = importlib.util.module_from_spec(spec); loader.exec_module(U)
    tls, ca, leaf = make_tls(tmp_path / "tls", sans=("ubuntu.mshome.net",), ips=("192.168.1.20",))
    trust = {"kind": "ca", "ca": ca.public_bytes(serialization.Encoding.PEM).decode(), "fp": "0" * 64}
    der = leaf.public_bytes(serialization.Encoding.DER)
    U.check_cert(der, "ubuntu.mshome.net", trust)
    U.check_cert(der, "192.168.1.20", trust)
    for host in ("evil.example", "192.168.1.21"):
        with pytest.raises(ValueError):
            U.check_cert(der, host, trust)
    other_tls, other_ca, other_leaf = make_tls(tmp_path / "tls2")
    with pytest.raises(Exception):
        U.check_cert(other_leaf.public_bytes(serialization.Encoding.DER), "ubuntu.mshome.net", trust)       # a certificate from some other authority
    with pytest.raises(ValueError):
        U.check_cert(der, "ubuntu.mshome.net", {"kind": "leaf", "fp": "1" * 64})
    key = ed25519.Ed25519PrivateKey.generate()
    pub = base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
    good = {"v": 1, "serial": 5, "platform": "linux", "sha256": "a" * 64, "size": 9}
    body = json.dumps(good).encode()
    env = {"p": base64.b64encode(body).decode(), "s": base64.b64encode(key.sign(body)).decode()}
    assert U.open_notice(env, pub)["serial"] == 5
    with pytest.raises(Exception):
        U.open_notice({"p": env["p"], "s": base64.b64encode(ed25519.Ed25519PrivateKey.generate().sign(body)).decode()}, pub)
    win = json.dumps({**good, "platform": "win"}).encode()
    with pytest.raises(ValueError):
        U.open_notice({"p": base64.b64encode(win).decode(), "s": base64.b64encode(key.sign(win)).decode()}, pub)       # a notice for another system
