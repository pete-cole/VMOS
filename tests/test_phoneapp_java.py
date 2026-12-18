"""The Android app's own network code (android/src: Http, Client, Addr, Diag), compiled and run on a desktop JDK against a real VMOS server over real TLS with a
self-signed certificate. Only the signing key differs from the phone: a software P-256 key instead of the Android Keystore. Skipped where there is no JDK or no org.json."""
import io
import json
import shutil
import socket
import subprocess
import threading
import time
import zipfile
from pathlib import Path

import pytest
import requests
import uvicorn

from conftest import ADM, VOL
from test_phoneapp import PHONE_IP, FakeTs
from vmos.api import create_app
from vmos.core import VMOS

ROOT = Path(__file__).resolve().parent.parent
JSON_JARS = ["/usr/share/java/com.android.json.jar", "/usr/share/java/org.json.jar", "/usr/share/java/json.jar"]
JARS = [j for j in JSON_JARS if Path(j).exists()]
pytestmark = pytest.mark.skipif(not (shutil.which("javac") and shutil.which("java") and JARS), reason="needs a JDK and an org.json jar")
H = {"X-VMOS": "1"}


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture
def live(cfg, tmp_path):
    cfg.port = free_port()
    core = VMOS(cfg)
    app = create_app(cfg, core)
    key = tmp_path / "tls.key"
    # a certificate and key for the server itself (make_cert keeps its key to itself, so make a pair here)
    import datetime as dt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "vmos")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + dt.timedelta(days=30)).add_extension(x509.SubjectAlternativeName([x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))]), False)
            .sign(k, hashes.SHA256()))
    (tmp_path / "tls.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=cfg.port, log_level="warning", ssl_certfile=str(tmp_path / "tls.pem"), ssl_keyfile=str(key)))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    end = time.time() + 20
    while not srv.started and time.time() < end:
        time.sleep(0.05)
    assert srv.started
    s = requests.Session()
    s.verify = False
    s.trust_env = False                                                            # no proxy, no company CA bundle: this is a local server
    requests.packages.urllib3.disable_warnings()
    base = f"https://127.0.0.1:{cfg.port}"
    assert s.post(base + "/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H).status_code == 200
    core.phone.tls_path = str(tmp_path / "tls.pem")
    core.phone.ts = FakeTs()
    core.phone.publish = lambda: core.fw.republish()
    core.phone.servers = lambda prefer="": [{"url": base, "kind": "lan"}]
    yield s, base, core, tmp_path
    srv.should_exit = True
    t.join(10)
    app.state.portal.stop()
    if core.vault.unlocked:
        core.lock()


def test_the_apps_network_code_pairs_and_signs_in_against_a_real_server(live):
    s, base, core, tmp = live
    assert s.post(base + "/api/app/enable", json={"on": True, "admin_password": ADM}, headers=H).status_code == 200
    inv = s.post(base + "/api/app/invite", json={"label": "Desktop", "host": "127.0.0.1", "admin_password": ADM}, headers=H).json()
    token = inv["url"].rsplit("/", 1)[1]
    assert inv["url"] == f"{base}/app/i/{token}"
    apk = s.get(f"{base}/app/i/{token}/VMOS.apk")
    assert apk.status_code == 200
    cfgfile = tmp / "vmos-enroll.json"
    cfgfile.write_bytes(zipfile.ZipFile(io.BytesIO(apk.content)).read("assets/vmos-enroll.json"))

    build = tmp / "classes"
    build.mkdir()
    cp = ":".join(JARS)
    srcs = [str(ROOT / "android/src/org/vmos/admin" / f) for f in ("Diag.java", "Http.java", "Addr.java", "Client.java", "UpdateInfo.java")] + [str(ROOT / "android/test/DesktopTest.java")]
    r = subprocess.run(["javac", "-cp", cp, "-d", str(build)] + srcs, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    r = subprocess.run(["java", "-cp", f"{build}:{cp}", "org.vmos.admin.DesktopTest", str(cfgfile), PHONE_IP], capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    got = dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line and not line.startswith("Picked up"))

    assert got["wrong_pin_reached"] == "false"                                    # a different certificate: nothing is sent
    assert got["nolock_ok"] == "false" and got["nolock_reached"] == "true" and got["nolock_code"] == "no-lock"   # no screen lock on the phone: refused, with the reason
    assert "fingerprint" in got["nolock_error"]
    assert got["enroll_ok"] == "true", got.get("enroll_error")                     # ...and the same code still worked afterwards: it was not used up
    assert got["enroll_base"] == base                                              # the first address (nothing there) was skipped
    assert got["enroll_state"] == "ready"
    assert got["reuse_ok"] == "false" and "already been used" in got["reuse_error"]
    assert got["session_ok"] == "true", got.get("session_error")
    assert got["session_state"] == "ready" and got["token"]
    assert got["session_secure"] == "false"                                       # the sign-in carries the screenshot setting, off unless the administrator turned it on
    assert got["thief_ok"] == "false" and "could not prove" in got["thief_error"]
    assert got["locked_ok"] == "false" and got["locked_need_auth"] == "true" and got["locked_reached"] == "false"   # a locked key: the app asks for the fingerprint, the server hears nothing
    assert got["unlocked_ok"] == "true"
    assert (got["addr_tailnet"], got["addr_not_tailnet_a"], got["addr_not_tailnet_b"], got["addr_not_tailnet_c"]) == ("true", "false", "false", "false")
    for k in ("pub_none_by_default", "pub_exact", "pub_not_with_port", "pub_not_subdomain", "pub_not_user_info", "pub_not_plain_http", "pub_not_with_path", "pub_not_the_server_address",
              "pub_ip_refused", "pub_odd_names_refused", "pub_cleared_by_a_bad_name"):
        assert got[k] == "true", k                                                # the one public name is trusted by its exact spelling and nothing near it
    assert got["diag_has_log"] == "true" and got["diag_leaks_key"] == "false"
    # the daily update check: the app's own code asks, fetches the file the server made for this phone, and checks it is what was announced
    assert got["update_ok"] == "true", got.get("update_error")
    assert got["update_parsed"] == "true" and int(got["update_code"]) >= 5
    assert got["update_sha_match"] == "true" and got["update_size_match"] == "true"
    assert got["update_wrong_pass_refused"] == "true" and got["update_cap_enforced"] == "true"
    assert got["update_header_smuggling_refused"] == "true" and got["update_without_pass_ok"] == "false" and got["update_current_none"] == "true"
    for k in ("update_odd_path_refused", "update_odd_hash_refused", "update_huge_refused", "update_not_newer_refused", "update_notes_plain", "due_never_asked", "due_not_yet", "due_after_a_day", "due_clock_set_back"):
        assert got[k] == "true", k

    # what the server now holds: one phone, bound to the address the app said and the Tailscale list confirmed, and the firewall plan that follows
    dev = core.phone.overview()["devices"]
    assert len(dev) == 1 and dev[0]["ip"] == PHONE_IP and dev[0]["id"] == got["device"]
    assert core.fw.state()["phone"]["devices"] == [{"id": got["device"], "ip": PHONE_IP}]
    # the pass the app got opens the console page from the home network, as the WebView would
    assert s.get(base + "/api/system/info", cookies={"vmos_dev": got["token"]}).status_code == 200
