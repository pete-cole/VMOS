"""The phone app, from both ends: the administrator's APP page (switch, Tailscale, QR code, phones) and a pretend phone that does exactly what the Android app does
(makes a key, enrolls with the QR code, signs the server's challenge, carries the pass). The tests prove that only that phone, only from its own Tailscale address,
can reach VMOS over Tailscale, and that the firewall is told the same thing."""
import base64
import datetime as dt
import json
import re
import shutil
import subprocess
import zipfile

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from conftest import ADM, VOL
from vmos.api import create_app
from vmos.core import VMOS
from vmos.phoneapp.tailscale import Tailscale

H = {"X-VMOS": "1"}
PHONE_IP, PHONE_NODE = "100.101.102.103", "pixel-8"
SERVER_IP = "100.64.0.1"


def tailscale_json(peers=None, state="Running"):
    peers = peers if peers is not None else [{"HostName": PHONE_NODE, "DNSName": PHONE_NODE + ".tail1234.ts.net.", "TailscaleIPs": [PHONE_IP, "fd7a:115c:a1e0::1"], "OS": "android", "Online": True, "UserID": 7}]
    return json.dumps({"BackendState": state, "AuthURL": "", "Self": {"HostName": "vmos", "DNSName": "vmos.tail1234.ts.net.", "TailscaleIPs": [SERVER_IP], "UserID": 7},
                       "CurrentTailnet": {"Name": "pete.example"}, "User": {"7": {"LoginName": "pete@example.com"}},
                       "Peer": {f"k{i}": p for i, p in enumerate(peers)}})


class FakeTs(Tailscale):
    """The real parser, with a pretend `tailscale` command."""

    def __init__(self, peers=None, state="Running"):
        self.peers, self.state, self.calls = peers, state, []
        super().__init__(run=self._run, spawn=self._spawn, which=lambda _: "/usr/bin/tailscale", user="vmos")

    def _run(self, argv, timeout=10):
        self.calls.append(argv)
        if argv[:3] == ["tailscale", "status", "--json"]:
            return 0, tailscale_json(self.peers, self.state), ""
        bad = next((a[11:] for a in argv if a.startswith("--auth-key=tskey-bad")), "")
        if bad:
            return 1, "", f"invalid key {bad}"             # a real tailscale may echo what it was given
        return 0, "", ""

    def _spawn(self, argv):
        self.calls.append(argv)
        raise OSError("not in tests")


def make_cert(path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "vmos")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + dt.timedelta(days=30)).sign(key, hashes.SHA256())
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


class Phone:
    """What the Android app does: a key that stays in the phone, the QR code's one-time code, and a signature over the server's number."""

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.pub = base64.b64encode(self.key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
        self.device = ""

    def sign(self, text):
        return base64.b64encode(self.key.sign(text.encode(), ec.ECDSA(hashes.SHA256()))).decode()

    def enroll(self, c, cfg, tailnet=(PHONE_IP,), auth=True):
        body = {"v": 1, "invite": cfg["invite"], "install": cfg["install"], "pub": self.pub, "name": "Pixel 8", "tailnet": list(tailnet), "hw": True}
        if auth is not None:
            body["auth"] = auth                                            # the app says whether its key is locked behind the fingerprint / screen lock
        return c.post("/app/api/enroll", json=body, headers=H)

    def login(self, c, tailnet=(PHONE_IP,), sig=None):
        n = c.post("/app/api/challenge", json={"device": self.device}, headers=H)
        if n.status_code != 200:
            return n
        nonce = n.json()["nonce"]
        return c.post("/app/api/session", json={"device": self.device, "nonce": nonce, "sig": sig or self.sign(f"vmos-app-session\n{self.device}\n{nonce}"), "tailnet": list(tailnet)}, headers=H)


@pytest.fixture
def web(cfg, tmp_path):
    core = VMOS(cfg)
    app = create_app(cfg, core)
    c = TestClient(app)
    assert c.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H).status_code == 200
    make_cert(tmp_path / "tls.pem")
    core.phone.tls_path = str(tmp_path / "tls.pem")
    core.phone.ts = FakeTs()
    core.phone.publish = lambda: core.fw.republish()          # in the tests the firewall is asked at once, not from a background thread
    core.phone.servers = lambda prefer="": ([{"url": f"https://{SERVER_IP}:8443", "kind": "tailnet"}] + ([{"url": f"https://{prefer or '192.168.1.20'}:8443", "kind": "lan"}]))
    yield c, core, app
    app.state.portal.stop()
    if core.vault.unlocked:
        core.lock()


def call(c, url, method="POST", **body):
    body.setdefault("admin_password", ADM)
    return c.request(method, url, json=body, headers=H)


def ok(r):
    assert r.status_code == 200, r.text
    return r.json()


def pair(c, core, label="Pete's phone"):
    ok(call(c, "/api/app/enable", on=True))
    inv = ok(call(c, "/api/app/invite", label=label, host="192.168.1.20"))
    token = inv["url"].rsplit("/", 1)[1]
    r = c.get(f"/app/i/{token}/VMOS.apk")
    assert r.status_code == 200
    z = zipfile.ZipFile(__import__("io").BytesIO(r.content))
    cfg = json.loads(z.read("assets/vmos-enroll.json"))
    p = Phone()
    e = ok(p.enroll(c, cfg))
    p.device = e["device"]
    return p, cfg, token, e


# ---- the page: admin only, off by default ---------------------------------------------------------------------------------------------
def test_page_is_for_a_signed_in_administrator_only(web):
    c, core, app = web
    anon = TestClient(app)
    for m, u in (("GET", "/api/app"), ("POST", "/api/app/enable"), ("POST", "/api/app/invite"), ("POST", "/api/app/tailscale/login")):
        assert anon.request(m, u, json={"on": True}, headers=H).status_code == 401, u
    ov = ok(c.get("/api/app", headers=H))
    assert ov["enabled"] is False and ov["https"]["ok"] and ov["firewall"]["plan"]["devices"] == []
    assert ov["tailscale"]["state"] == "running" and ov["tailscale"]["me"]["ip4"] == SERVER_IP
    assert "install.sh --lan" in ov["listen"]["note"] and "install.sh --lan" in ov["tailscale"]["installer_cmd"]                 # the installer is the way to fix it, not hand-editing files
    assert ov["listen"]["ok"] is False and "VMOS_HOST=0.0.0.0" in ov["listen"]["note"]             # the tests run on 127.0.0.1: a phone could not arrive
    core.cfg.host = "0.0.0.0"
    assert ok(c.get("/api/app", headers=H))["listen"] == {"host": "0.0.0.0", "ok": True, "note": ""}


def test_switch_needs_the_admin_password_and_gates_the_qr(web):
    c, core, _ = web
    r = c.post("/api/app/enable", json={"on": True, "admin_password": "nope-nope-nope"}, headers=H)
    assert r.status_code == 401 and core.phone.st["enabled"] is False
    r = call(c, "/api/app/invite", label="x")
    assert r.status_code == 409 and r.json()["code"] == "disabled"
    assert ok(call(c, "/api/app/enable", on=True))["enabled"] is True
    assert "qr" in ok(call(c, "/api/app/invite", label="x"))


def test_qr_needs_https_and_a_safe_address(web):
    c, core, _ = web
    ok(call(c, "/api/app/enable", on=True))
    core.phone.tls_path = ""
    r = call(c, "/api/app/invite", label="x", host="192.168.1.20")
    assert r.status_code == 409 and r.json()["code"] == "no-https"
    core.phone.tls_path = core.phone.tls_path or ""
    r = call(c, "/api/app/invite", label="x", host="evil host/../")
    assert r.status_code in (400, 409)


def test_fingerprint_lock_is_on_by_default_and_a_phone_without_one_is_refused(web):
    c, core, _ = web
    ok(call(c, "/api/app/enable", on=True))
    assert ok(c.get("/api/app", headers=H))["require_auth"] is True
    inv = ok(call(c, "/api/app/invite", label="No lock", host="192.168.1.20"))
    token = inv["url"].rsplit("/", 1)[1]
    cfg = json.loads(zipfile.ZipFile(__import__("io").BytesIO(c.get(f"/app/i/{token}/VMOS.apk").content)).read("assets/vmos-enroll.json"))
    assert cfg["auth"] is True                                                  # this copy of the app will lock its key
    p = Phone()
    for auth in (False, None, "yes"):                                          # says no, says nothing, or says something odd: refused each time
        r = p.enroll(c, cfg, auth=auth)
        assert r.status_code == 403 and r.json()["code"] == "no-lock", auth
        assert "fingerprint" in r.json()["error"]
    assert core.phone.overview()["devices"] == []
    e = ok(p.enroll(c, cfg, auth=True))                                         # the code was not used up: after setting a lock, the same app pairs
    dev = core.phone.overview()["devices"][0]
    assert dev["id"] == e["device"] and dev["auth"] is True and dev["hw"] is True


def test_fingerprint_lock_can_be_switched_off_by_an_administrator_only(web):
    c, core, app = web
    ok(call(c, "/api/app/enable", on=True))
    assert TestClient(app).post("/api/app/security", json={"require_auth": False}, headers=H).status_code == 401
    r = c.post("/api/app/security", json={"require_auth": False, "admin_password": "nope-nope-nope"}, headers=H)
    assert r.status_code == 401 and core.phone.st["require_auth"] is True
    assert ok(call(c, "/api/app/security", require_auth=False)) == {"require_auth": False}
    inv = ok(call(c, "/api/app/invite", label="Plain", host="192.168.1.20"))
    token = inv["url"].rsplit("/", 1)[1]
    cfg = json.loads(zipfile.ZipFile(__import__("io").BytesIO(c.get(f"/app/i/{token}/VMOS.apk").content)).read("assets/vmos-enroll.json"))
    assert cfg["auth"] is False
    p = Phone()
    ok(p.enroll(c, cfg, auth=False))
    assert core.phone.overview()["devices"][0]["auth"] is False                # shown as unlocked on the page
    assert ok(call(c, "/api/app/security", require_auth=True)) == {"require_auth": True}
    assert core.phone.overview()["require_auth"] is True
    ev = [e["event"] for e in core.audit.read(50) if e["event"].startswith("phone.fingerprint")]
    assert ev.count("phone.fingerprint") == 2                                    # each change is on the record


def test_screenshots_are_allowed_by_default_and_the_administrator_can_block_them(web):
    c, core, app = web
    ok(call(c, "/api/app/enable", on=True))
    assert ok(c.get("/api/app", headers=H))["block_screenshots"] is False        # the app does not hide itself unless asked to
    inv = ok(call(c, "/api/app/invite", label="a", host="192.168.1.20"))
    cfg = json.loads(zipfile.ZipFile(__import__("io").BytesIO(c.get(f"/app/i/{inv['url'].rsplit('/', 1)[1]}/VMOS.apk").content)).read("assets/vmos-enroll.json"))
    assert cfg["secure"] is False and cfg["auth"] is True                        # the fingerprint lock and the screenshot block are separate things
    p = Phone()
    e = ok(p.enroll(c, cfg))
    p.device = e["device"]
    assert e["secure"] is False and ok(p.login(c))["secure"] is False
    assert TestClient(app).post("/api/app/screenshots", json={"block": True}, headers=H).status_code == 401
    assert c.post("/api/app/screenshots", json={"block": True, "admin_password": "nope-nope-nope"}, headers=H).status_code == 401 and core.phone.st["block_screenshots"] is False
    assert ok(call(c, "/api/app/screenshots", block=True)) == {"block_screenshots": True}
    assert ok(p.login(c))["secure"] is True                                      # an installed app hears it at its next sign-in, with no new install
    inv2 = ok(call(c, "/api/app/invite", label="b", host="192.168.1.20"))
    cfg2 = json.loads(zipfile.ZipFile(__import__("io").BytesIO(c.get(f"/app/i/{inv2['url'].rsplit('/', 1)[1]}/VMOS.apk").content)).read("assets/vmos-enroll.json"))
    assert cfg2["secure"] is True
    assert ok(call(c, "/api/app/screenshots", block=False)) == {"block_screenshots": False} and ok(p.login(c))["secure"] is False
    assert [e["event"] for e in core.audit.read(80) if e["event"] == "phone.screenshots"] == ["phone.screenshots", "phone.screenshots"]


def test_qr_code_is_one_use_and_expires(web):
    c, core, _ = web
    p, cfg, token, e = pair(c, core)
    assert e["state"] == "ready" and e["bound"] is True
    assert p.enroll(c, cfg).status_code == 410                                  # used
    inv2 = ok(call(c, "/api/app/invite", label="second"))
    t2 = inv2["url"].rsplit("/", 1)[1]
    assert c.get(f"/app/i/{t2}").status_code == 200                              # landing page names the phone, offers the file
    assert "VMOS.apk" in c.get(f"/app/i/{t2}").text
    core.phone.now = lambda: __import__("time").time() + 16 * 60
    assert c.get(f"/app/i/{t2}").status_code == 410
    assert c.get(f"/app/i/{t2}/VMOS.apk").status_code == 410
    core.phone.now = __import__("time").time
    assert c.get("/app/i/not-a-real-code").status_code == 404


def test_invite_secret_is_not_stored(web):
    c, core, _ = web
    ok(call(c, "/api/app/enable", on=True))
    inv = ok(call(c, "/api/app/invite", label="x", host="192.168.1.20"))
    token = inv["url"].rsplit("/", 1)[1]
    assert token not in json.dumps(core.phone.st)
    assert inv["url"].startswith("https://192.168.1.20:8443/app/i/") and inv["qr"].startswith("data:image/")
    for f in (core.cfg.vault_dir / "phoneapp").glob("*"):
        assert token.encode() not in f.read_bytes()


# ---- the app file ---------------------------------------------------------------------------------------------------------------------
def test_apk_is_signed_by_this_server_and_carries_only_its_own_code(web, tmp_path):
    c, core, _ = web
    ok(call(c, "/api/app/enable", on=True))
    a = ok(call(c, "/api/app/invite", label="A", host="192.168.1.20"))
    b = ok(call(c, "/api/app/invite", label="B", host="192.168.1.20"))
    ra, rb = (c.get(f"/app/i/{x['url'].rsplit('/', 1)[1]}/VMOS.apk") for x in (a, b))
    assert ra.headers["content-type"] == "application/vnd.android.package-archive" and ra.content != rb.content
    ca, cb = (json.loads(zipfile.ZipFile(__import__("io").BytesIO(r.content)).read("assets/vmos-enroll.json")) for r in (ra, rb))
    assert ca["invite"] != cb["invite"] and ca["install"] != cb["install"]
    assert ca["fp"] == core.phone.https()["fingerprint"] and ca["servers"][0]["kind"] == "tailnet"
    if shutil.which("apksigner"):
        f = tmp_path / "a.apk"
        f.write_bytes(ra.content)
        r = subprocess.run(["apksigner", "verify", "-v", "--print-certs", str(f)], capture_output=True, text=True)
        assert r.returncode == 0 and "Verified using v2 scheme (APK Signature Scheme v2): true" in r.stdout, r.stdout + r.stderr
        f2 = tmp_path / "b.apk"
        f2.write_bytes(rb.content)
        r2 = subprocess.run(["apksigner", "verify", "--print-certs", str(f2)], capture_output=True, text=True)
        sha = lambda t: re.search(r"SHA-256 digest: (\w+)", t).group(1)
        assert sha(r.stdout) == sha(r2.stdout)                           # one signer for every copy from this server, so a phone can update the app later


# ---- the phone ------------------------------------------------------------------------------------------------------------------------
def test_enrol_binds_the_phone_to_its_tailscale_address_and_the_firewall_follows(web):
    c, core, _ = web
    p, cfg, token, e = pair(c, core)
    ov = ok(c.get("/api/app", headers=H))
    d = ov["devices"][0]
    assert d["ip"] == PHONE_IP and d["state"] == "ready" and "inbound and outbound" not in d["rule"] and PHONE_IP in d["rule"] and "8443" in d["rule"]
    assert ov["firewall"]["plan"] == {"if": "tailscale0", "port": 8443, "devices": [{"id": p.device, "ip": PHONE_IP}], "enrolling": []}
    assert core.fw.state()["phone"]["devices"][0]["ip"] == PHONE_IP


def test_phone_signs_in_and_only_it_can(web):
    c, core, _ = web
    p, cfg, token, e = pair(c, core)
    r = ok(p.login(c))
    assert r["ok"] and r["token"] and r["state"] == "ready"
    stranger = Phone()
    stranger.device = p.device                                                  # knows the id, has not the key
    bad = stranger.login(c)
    assert bad.status_code == 403 and bad.json()["code"] == "bad-signature"
    assert p.login(c).status_code == 200                                         # the real phone is not locked out by a stranger's one miss
    n = ok(c.post("/app/api/challenge", json={"device": p.device}, headers=H))["nonce"]
    sig = p.sign(f"vmos-app-session\n{p.device}\n{n}")
    body = {"device": p.device, "nonce": n, "sig": sig, "tailnet": [PHONE_IP]}
    assert c.post("/app/api/session", json=body, headers=H).status_code == 200
    again = c.post("/app/api/session", json=body, headers=H)                      # a recorded answer is useless the second time
    assert again.status_code == 403 and again.json()["code"] == "expired-nonce"
    assert c.post("/app/api/challenge", json={"device": "p_00000000"}, headers=H).json()["code"] == "unknown-device"


def test_wrong_answers_are_rationed(web):
    c, core, _ = web
    p, cfg, token, e = pair(c, core)
    s = Phone()
    s.device = p.device
    codes = [s.login(c).status_code for _ in range(7)]
    assert codes[:5] == [403] * 5 and set(codes[5:]) == {429}


def test_over_tailscale_only_the_signed_in_phone_gets_in(web):
    c, core, app = web
    p, cfg, token, e = pair(c, core)
    ts_phone = TestClient(app, client=(PHONE_IP, 40000))
    other = TestClient(app, client=("100.100.100.100", 40000))
    lan = TestClient(app, client=("192.168.1.77", 40000))
    for who in (ts_phone, other):
        r = who.get("/api/system/info")
        assert r.status_code == 403 and r.json()["code"] == "no-pass"           # no pass, no page: not even the sign-in screen
        assert who.get("/").status_code == 403 and who.get("/static/js/main.js").status_code == 403
    assert lan.get("/api/system/info").status_code == 200                        # the home network is untouched
    r = ok(p.login(ts_phone))
    tok = r["token"]
    assert ts_phone.get("/api/system/info", cookies={"vmos_dev": tok}).status_code == 200
    assert ts_phone.get("/", cookies={"vmos_dev": tok}).status_code == 200
    stolen = other.get("/api/system/info", cookies={"vmos_dev": tok})            # the pass copied to another device on the tailnet
    assert stolen.status_code == 403
    assert TestClient(app, client=("100.100.100.100", 40000)).post("/app/api/challenge", json={"device": p.device}, headers=H).status_code == 200      # the app's own doors stay open (they check for themselves)
    wrong_ip = other.post("/app/api/session", json={"device": p.device, "nonce": "x", "sig": "x"}, headers=H)
    assert wrong_ip.status_code == 403 and wrong_ip.json()["code"] == "expired-nonce"
    n = ok(other.post("/app/api/challenge", json={"device": p.device}, headers=H))["nonce"]
    r2 = other.post("/app/api/session", json={"device": p.device, "nonce": n, "sig": p.sign(f"vmos-app-session\n{p.device}\n{n}"), "tailnet": [PHONE_IP]}, headers=H)
    assert r2.status_code == 403 and r2.json()["code"] == "wrong-address"        # even with the right key, from an address that is not the phone's


def test_ipv6_form_of_a_tailnet_address_is_judged_the_same(web):
    c, core, app = web
    p, cfg, token, e = pair(c, core)
    mapped = TestClient(app, client=("::ffff:100.100.100.100", 40000))
    assert mapped.get("/api/system/info").status_code == 403
    assert TestClient(app, client=("fd7a:115c:a1e0::5", 40000)).get("/api/system/info").status_code == 403


def test_console_websockets_need_the_pass_too(web):
    c, core, app = web
    p, cfg, token, e = pair(c, core)
    w = TestClient(app, client=("100.100.100.100", 40000))
    for url in ("/api/console/ws", "/api/portal/console/ws"):
        with pytest.raises(WebSocketDisconnect) as x:
            with w.websocket_connect(url):
                pass
        assert x.value.code == 4403


def test_switching_off_cuts_everyone_and_empties_the_firewall(web):
    c, core, app = web
    p, cfg, token, e = pair(c, core)
    ts_phone = TestClient(app, client=(PHONE_IP, 40000))
    tok = ok(p.login(ts_phone))["token"]
    assert ts_phone.get("/api/system/info", cookies={"vmos_dev": tok}).status_code == 200
    ok(call(c, "/api/app/enable", on=False))
    assert core.fw.state()["phone"] == {"if": "tailscale0", "port": 8443, "devices": [], "enrolling": []}
    assert ts_phone.get("/api/system/info", cookies={"vmos_dev": tok}).status_code == 403
    assert p.login(ts_phone).status_code == 403
    ok(call(c, "/api/app/enable", on=True))
    assert core.fw.state()["phone"]["devices"][0]["ip"] == PHONE_IP              # the phone stays paired; it has to sign in again
    assert ts_phone.get("/api/system/info", cookies={"vmos_dev": tok}).status_code == 403
    tok2 = ok(p.login(ts_phone))["token"]
    assert ts_phone.get("/api/system/info", cookies={"vmos_dev": tok2}).status_code == 200


def test_removing_a_phone_closes_the_door_for_good(web):
    c, core, app = web
    p, cfg, token, e = pair(c, core)
    ts_phone = TestClient(app, client=(PHONE_IP, 40000))
    tok = ok(p.login(ts_phone))["token"]
    ok(call(c, f"/api/app/device/{p.device}/remove"))
    assert core.fw.state()["phone"]["devices"] == []
    assert ts_phone.get("/api/system/info", cookies={"vmos_dev": tok}).status_code == 403
    r = p.login(ts_phone)
    assert r.status_code == 403 and r.json()["code"] == "revoked"
    assert ok(c.get("/api/app", headers=H))["devices"] == []


def test_two_phones_are_kept_apart(web):
    c, core, app = web
    p1, *_ = pair(c, core, "one")
    core.phone.ts = FakeTs(peers=[{"HostName": "a", "DNSName": "a.ts.net.", "TailscaleIPs": [PHONE_IP], "OS": "android", "Online": True, "UserID": 7},
                                  {"HostName": "b", "DNSName": "b.ts.net.", "TailscaleIPs": ["100.101.102.104"], "OS": "android", "Online": True, "UserID": 7}])
    inv = ok(call(c, "/api/app/invite", label="two", host="192.168.1.20"))
    cfg = json.loads(zipfile.ZipFile(__import__("io").BytesIO(c.get(f"/app/i/{inv['url'].rsplit('/', 1)[1]}/VMOS.apk").content)).read("assets/vmos-enroll.json"))
    p2 = Phone()
    e = ok(p2.enroll(c, cfg, tailnet=("100.101.102.104",)))
    p2.device = e["device"]
    ips = {d["ip"] for d in core.fw.state()["phone"]["devices"]}
    assert ips == {PHONE_IP, "100.101.102.104"}
    t2 = ok(p2.login(TestClient(app, client=("100.101.102.104", 1)), tailnet=("100.101.102.104",)))["token"]
    assert TestClient(app, client=(PHONE_IP, 1)).get("/api/system/info", cookies={"vmos_dev": t2}).status_code == 403      # phone two's pass does not work from phone one


def test_phone_found_on_tailscale_later_is_bound_by_the_timer(web):
    c, core, app = web
    core.phone.ts = FakeTs(peers=[])
    ok(call(c, "/api/app/enable", on=True))
    inv = ok(call(c, "/api/app/invite", label="x", host="192.168.1.20"))
    cfg = json.loads(zipfile.ZipFile(__import__("io").BytesIO(c.get(f"/app/i/{inv['url'].rsplit('/', 1)[1]}/VMOS.apk").content)).read("assets/vmos-enroll.json"))
    p = Phone()
    e = ok(p.enroll(c, cfg, tailnet=()))
    p.device = e["device"]
    assert e["state"] == "waiting-tailnet" and core.fw.state()["phone"]["devices"] == []
    d = ok(c.get("/api/app", headers=H))["devices"][0]
    assert d["state"] == "waiting" and d["choices"] == []
    core.phone.ts = FakeTs()                                                      # the phone's Tailscale comes up
    core.phone._bound_at = 0
    core.phone.tick()
    assert core.fw.state()["phone"]["devices"][0]["ip"] == PHONE_IP


def test_admin_can_choose_the_address_when_it_cannot_be_told(web):
    c, core, app = web
    peers = [{"HostName": "tablet", "DNSName": "t.ts.net.", "TailscaleIPs": ["100.90.0.1"], "OS": "ios", "Online": True, "UserID": 7},
             {"HostName": "phone", "DNSName": "p.ts.net.", "TailscaleIPs": ["100.90.0.2"], "OS": "ios", "Online": True, "UserID": 7}]
    core.phone.ts = FakeTs(peers=peers)
    p, cfg, token, e = pair(c, core)
    assert e["state"] == "waiting-tailnet"
    d = ok(c.get("/api/app", headers=H))["devices"][0]
    assert {x["ip"] for x in d["choices"]} == {"100.90.0.1", "100.90.0.2"}
    assert call(c, f"/api/app/device/{p.device}/bind", ip="100.77.7.7").status_code == 409
    ok(call(c, f"/api/app/device/{p.device}/bind", ip="100.90.0.2"))
    assert core.fw.state()["phone"]["devices"][0]["ip"] == "100.90.0.2"


def test_a_device_on_someone_elses_tailscale_account_is_not_accepted(web):
    c, core, app = web
    core.phone.ts = FakeTs(peers=[{"HostName": "x", "DNSName": "x.ts.net.", "TailscaleIPs": [PHONE_IP], "OS": "android", "Online": True, "UserID": 99}])
    p, cfg, token, e = pair(c, core)
    assert e["state"] == "waiting-tailnet" and core.fw.state()["phone"]["devices"] == []
    assert "different Tailscale account" in ok(c.get("/api/app", headers=H))["devices"][0]["note"]


def test_locked_vault_shuts_the_phone_door(web):
    c, core, app = web
    p, cfg, token, e = pair(c, core)
    core.lock()
    assert core.phone is None
    assert c.post("/app/api/challenge", json={"device": p.device}, headers=H).status_code == 423
    w = TestClient(app, client=(PHONE_IP, 1))
    assert w.get("/api/system/info").status_code == 403


# ---- Tailscale ------------------------------------------------------------------------------------------------------------------------
def test_tailscale_actions_need_the_admin_password_and_never_keep_a_key(web):
    c, core, _ = web
    ts = core.phone.ts
    assert c.post("/api/app/tailscale/key", json={"key": "tskey-auth-abcdefghijk", "admin_password": "wrong-wrong"}, headers=H).status_code == 401
    assert not any("--auth-key" in " ".join(a) for a in ts.calls)
    assert call(c, "/api/app/tailscale/key", key="hello").json()["ok"] is False        # not a key
    r = ok(call(c, "/api/app/tailscale/key", key="tskey-auth-abcdefghijk"))
    assert r["ok"] is True
    up = next(a for a in ts.calls if "--auth-key=tskey-auth-abcdefghijk" in a)
    assert "--accept-dns=false" in up and "--operator=vmos" in up
    bad = ok(call(c, "/api/app/tailscale/key", key="tskey-bad-12345678"))
    assert bad["ok"] is False and "12345678" not in bad["error"]
    assert "tskey-auth-abcdefghijk" not in json.dumps(core.phone.st) and "tskey-auth-abcdefghijk" not in (core.cfg.vault_dir / "audit.log").read_bytes().decode("latin1")
    ok(call(c, "/api/app/tailscale/logout"))
    assert ["tailscale", "logout"] in ts.calls


def test_tailscale_sign_in_link_comes_from_tailscale_itself(web):
    c, core, _ = web
    ts = core.phone.ts
    ts.state = "NeedsLogin"
    ov = ok(c.get("/api/app", headers=H))["tailscale"]
    assert ov["state"] == "needs-login" and ov["auth_url"] == ""
    ts._out, ts._began, ts._proc = "To authenticate, visit:\n\n\thttps://login.tailscale.com/a/0123456789ab\n", ts.now(), object()
    assert ok(c.get("/api/app", headers=H))["tailscale"]["auth_url"] == "https://login.tailscale.com/a/0123456789ab"


def test_tailscale_missing_or_refused_is_explained(web):
    c, core, _ = web
    ts = core.phone.ts
    ts.which = lambda _: None
    t = ok(c.get("/api/app", headers=H))["tailscale"]
    assert t["state"] == "missing" and "install.sh" in t["install_cmd"]
    ts.which = lambda _: "/usr/bin/tailscale"
    ts._run = lambda argv, timeout=10: (1, "", "Access denied: status access denied")
    ts.run = ts._run
    t = ok(c.get("/api/app", headers=H))["tailscale"]
    assert t["state"] == "no-access" and t["operator_cmd"] == "sudo tailscale set --operator=vmos"


# ---- the firewall's side --------------------------------------------------------------------------------------------------------------
def test_firewall_digest_notices_a_phone_change(web):
    c, core, _ = web
    fw = core.fw
    before = fw._dg({"nft": "", "zones": [], "dns": [], "names": None, "limits": None, "filter": [], "threat": None, "vpn": None})
    pair(c, core)
    after = fw._dg({"nft": "", "zones": [], "dns": [], "names": None, "limits": None, "filter": [], "threat": None, "vpn": None})
    assert before != after


def test_no_phone_service_means_a_closed_door_not_an_absent_one(web):
    c, core, _ = web
    pair(c, core)
    phone, core.phone = core.phone, None
    try:
        assert core.fw.state()["phone"] == {"if": "tailscale0", "port": 8443, "devices": [], "enrolling": []}
    finally:
        core.phone = phone


# ---- the QR code: scan it with Tailscale on, and the phone downloads the app ------------------------------------------------------------------
def peers_json(*extra):
    base = {"DNSName": "x.tail1234.ts.net.", "Online": True, "UserID": 7}
    return [{**base, "HostName": n, "TailscaleIPs": [ip], "OS": os_, **({"UserID": u} if u else {})} for n, ip, os_, u in extra]


def test_qr_code_is_the_download_itself_and_uses_the_tailscale_address(web, monkeypatch):
    c, core, _ = web
    seen = []
    monkeypatch.setattr("vmos.fw.vpn.qr_data_uri", lambda t: seen.append(t) or "data:image/png;base64,QR")
    ok(call(c, "/api/app/enable", on=True))
    inv = ok(call(c, "/api/app/invite", label="Pete's phone"))                    # no address chosen
    token = inv["url"].rsplit("/", 1)[1]
    assert inv["tailscale"] is True and inv["host"] == SERVER_IP
    assert inv["apk_url"] == f"https://{SERVER_IP}:8443/app/i/{token}/VMOS.apk" and seen == [inv["apk_url"]]      # what the camera reads is the app file, not a page about it
    assert inv["url"] == f"https://{SERVER_IP}:8443/app/i/{token}"               # the page with instructions is still there, as a link
    lan = ok(call(c, "/api/app/invite", label="At home", host="192.168.1.20"))   # a home address can still be chosen
    assert lan["tailscale"] is False and lan["apk_url"].startswith("https://192.168.1.20:8443/app/i/")
    own = ok(call(c, "/api/app/invite", label="Typed", host=SERVER_IP))          # the Tailscale address typed in by hand is the same thing
    assert own["tailscale"] is True


def test_the_app_built_for_a_tailscale_qr_code_looks_for_the_server_on_tailscale_first():
    from vmos.phoneapp.service import PhoneApp
    svc = PhoneApp.__new__(PhoneApp)
    svc.c = type("C", (), {"cfg": type("G", (), {"port": 8443})()})()
    svc.st = {"public_host": ""}
    svc._ts = lambda fresh=False: {"state": "running", "me": {"ip4": SERVER_IP}}
    got = svc.servers(SERVER_IP)
    assert got[0] == {"url": f"https://{SERVER_IP}:8443", "kind": "tailnet"}
    assert sum(1 for x in got if SERVER_IP in x["url"]) == 1                      # not listed again as a home address


def test_while_a_qr_code_waits_only_the_administrators_own_android_phones_may_reach_the_install_page(web):
    c, core, app = web
    core.phone.ts = FakeTs(peers=peers_json(("pixel", PHONE_IP, "android", None), ("iphone", "100.101.102.110", "iOS", None), ("stranger", "100.101.102.111", "android", 9), ("laptop", "100.101.102.112", "linux", None)))
    ok(call(c, "/api/app/enable", on=True))
    assert core.fw.state()["phone"]["enrolling"] == []                           # no QR code yet: the door stays shut
    inv = ok(call(c, "/api/app/invite", label="Pete's phone"))
    assert core.fw.state()["phone"]["enrolling"] == [PHONE_IP]                   # the phone on the same Tailscale account, and only it
    ov = ok(c.get("/api/app", headers=H))
    assert ov["enrolling"] == [{"ip": PHONE_IP, "name": "pixel", "online": True}]
    from vmos.fw import phone as P
    text = P.ruleset(core.fw.state()["phone"])
    assert f"elements = {{ {PHONE_IP} }}" in text and "100.101.102.110" not in text and "100.101.102.111" not in text
    ok(call(c, f"/api/app/invite/{inv['id']}/cancel"))
    assert core.fw.state()["phone"]["enrolling"] == [] and "elements" not in P.ruleset(core.fw.state()["phone"])        # cancelled: shut again


def test_the_install_window_closes_when_the_code_is_used_expires_or_the_switch_goes_off(web):
    c, core, _ = web
    ok(call(c, "/api/app/enable", on=True))
    ok(call(c, "/api/app/invite", label="a", host="192.168.1.20"))
    assert core.fw.state()["phone"]["enrolling"] == [PHONE_IP]
    core.phone.now = lambda: __import__("time").time() + 16 * 60                  # the code ran out
    assert core.fw.state()["phone"]["enrolling"] == []
    core.phone.now = __import__("time").time
    p, cfg, token, e = pair(c, core, "b")                                          # used: the phone is paired, so it has its own rule and the window is not needed
    plan = core.fw.state()["phone"]
    assert plan["enrolling"] == [] and plan["devices"] == [{"id": p.device, "ip": PHONE_IP}]
    ok(call(c, "/api/app/invite", label="c", host="192.168.1.20"))
    assert core.fw.state()["phone"]["enrolling"] == []                             # the paired phone is not listed twice
    ok(call(c, "/api/app/enable", on=False))
    assert core.fw.state()["phone"] == {"if": "tailscale0", "port": 8443, "devices": [], "enrolling": []}


def test_a_phone_that_joins_tailscale_after_the_qr_code_was_made_is_let_in_within_seconds(web):
    c, core, _ = web
    core.phone.ts = FakeTs(peers=[])
    ok(call(c, "/api/app/enable", on=True))
    ok(call(c, "/api/app/invite", label="a"))
    assert core.fw.state()["phone"]["enrolling"] == []
    core.phone.ts = FakeTs()                                                      # the phone switches Tailscale on
    core.phone._tsc = (0, None)
    core.phone.tick()
    assert core.fw.state()["phone"]["enrolling"] == [PHONE_IP]
    core.phone.ts = FakeTs(peers=[])
    core.phone._tsc = (0, None)
    core.phone.tick()
    assert core.fw.state()["phone"]["enrolling"] == []


def test_the_whole_install_over_tailscale_download_then_pair_then_sign_in(web):
    c, core, app = web
    ok(call(c, "/api/app/enable", on=True))
    inv = ok(call(c, "/api/app/invite", label="Pete's phone"))
    ts_phone = TestClient(app, client=(PHONE_IP, 40000))
    other = TestClient(app, client=("100.100.100.100", 40000))
    r = ts_phone.get(urlpath(inv["apk_url"]))                                     # the phone's browser, over Tailscale, with no pass
    assert r.status_code == 200 and r.headers["content-type"] == "application/vnd.android.package-archive" and "attachment" in r.headers["content-disposition"]
    cfg = json.loads(zipfile.ZipFile(__import__("io").BytesIO(r.content)).read("assets/vmos-enroll.json"))
    assert cfg["servers"][0] == {"url": f"https://{SERVER_IP}:8443", "kind": "tailnet"}
    assert ts_phone.get("/api/system/info").status_code == 403                    # but the console itself is still shut
    p = Phone()
    e = ok(p.enroll(ts_phone, cfg, tailnet=()))                                   # even when the app could not read its own address, the address it arrived from is enough
    p.device = e["device"]
    assert e["bound"] is True and e["state"] == "ready"
    assert core.fw.state()["phone"]["devices"] == [{"id": p.device, "ip": PHONE_IP}]
    tok = ok(p.login(ts_phone))["token"]
    assert ts_phone.get("/api/system/info", cookies={"vmos_dev": tok}).status_code == 200
    assert other.get("/api/system/info", cookies={"vmos_dev": tok}).status_code == 403


def urlpath(u):
    return "/" + u.split("/", 3)[3]


def test_the_shipped_app_can_show_the_page_in_full_screen_and_says_which_version_it_is():
    """The page's Full screen button needs the app to allow it (a web view otherwise ignores it). The app in the repository is the one every QR code hands out."""
    from pathlib import Path
    apk = zipfile.ZipFile(Path(__file__).resolve().parents[1] / "vmos" / "phoneapp" / "vmos-admin-template.apk")
    dex = apk.read("classes.dex")
    assert b"onShowCustomView" in dex and b"onHideCustomView" in dex
    assert b"VMOSPhone" in dex and b"getPrimaryClip" in dex             # the page's Paste key reads the phone's clipboard through the app
    manifest = (Path(__file__).resolve().parents[1] / "android" / "AndroidManifest.xml").read_text()
    assert 'android:versionCode="10"' in manifest and 'android:versionName="1.9"' in manifest
    src = (Path(__file__).resolve().parents[1] / "android" / "src" / "org" / "vmos" / "admin" / "MainActivity.java").read_text()
    assert src.count("endFull()") >= 5                                  # back, locking, the connection panel and the page's own exit all let go of it


# ---- the public address: the phone app through a Cloudflare tunnel ----------------------------------------------------------------------
def real_servers(core):
    del core.phone.servers                                      # the fixture stands in for the address list; these tests need the real one


def test_public_address_is_set_by_an_administrator_and_must_be_a_plain_name(web):
    c, core, _ = web
    assert c.post("/api/app/public", json={"host": "yado.one", "admin_password": "wrong"}, headers=H).status_code in (400, 401, 403)
    assert ok(c.get("/api/app"))["public_host"] == ""
    assert ok(call(c, "/api/app/public", host="  Yado.One "))["public_host"] == "yado.one"
    assert ok(c.get("/api/app"))["public_host"] == "yado.one"
    assert ok(call(c, "/api/app/public", host="https://yado.one/"))["public_host"] == "yado.one"
    for bad in ("192.168.1.20", "100.101.102.103", "yado.one:8443", "yado.one/app", "localhost", "my pc.example.com", "box.local", "ubuntu.mshome.net", "a..b.com"):
        r = call(c, "/api/app/public", host=bad)
        assert r.status_code == 400 and r.json()["code"] == "bad-host", bad
    assert ok(c.get("/api/app"))["public_host"] == "yado.one"           # a refused name changes nothing
    assert ok(call(c, "/api/app/public", host=""))["public_host"] == ""   # empty takes it away
    assert ok(c.get("/api/app"))["public_host"] == ""


def test_with_a_public_address_the_qr_code_has_no_port_and_the_app_is_told_to_trust_that_one_name(web):
    c, core, _ = web
    real_servers(core)
    ok(call(c, "/api/app/enable", on=True))
    ok(call(c, "/api/app/public", host="yado.one"))
    inv = ok(call(c, "/api/app/invite", label="Away", host=""))               # nothing chosen: the public address is the default
    token = inv["url"].rsplit("/", 1)[1]
    assert inv["url"] == f"https://yado.one/app/i/{token}" and inv["apk_url"] == inv["url"] + "/VMOS.apk" and inv["public"] is True
    r = c.get(f"/app/i/{token}/VMOS.apk")
    cfg = json.loads(zipfile.ZipFile(__import__("io").BytesIO(r.content)).read("assets/vmos-enroll.json"))
    assert cfg["public"] == "yado.one"
    assert cfg["servers"][-1] == {"url": "https://yado.one", "kind": "public"}   # last: a phone at home or on Tailscale never goes the long way round
    assert not any("yado.one:" in x["url"] for x in cfg["servers"])               # never the public name with a port
    p = Phone()
    e = ok(p.enroll(c, cfg))
    assert e["public"] == "yado.one" and e["servers"][-1] == {"url": "https://yado.one", "kind": "public"}
    p.device = e["device"]
    s = ok(p.login(c))
    assert s["public"] == "yado.one" and s["servers"][-1]["kind"] == "public"
    # a different address typed in by the administrator still works the old way: its own port, and not marked public
    inv2 = ok(call(c, "/api/app/invite", label="Home", host="192.168.1.20"))
    assert inv2["url"].startswith("https://192.168.1.20:") and inv2["public"] is False
    # the overview offers the name, and taking it away puts the old way back
    ok(call(c, "/api/app/public", host=""))
    inv3 = ok(call(c, "/api/app/invite", label="Again", host="192.168.1.20"))
    cfg3 = json.loads(zipfile.ZipFile(__import__("io").BytesIO(c.get(f"/app/i/{inv3['url'].rsplit('/', 1)[1]}/VMOS.apk").content)).read("assets/vmos-enroll.json"))
    assert cfg3["public"] == "" and not any(x["kind"] == "public" for x in cfg3["servers"])


def test_the_address_list_ends_with_the_public_name_unless_it_is_left_out(web):
    c, core, _ = web
    real_servers(core)
    ok(call(c, "/api/app/public", host="yado.one"))
    assert core.phone.servers()[-1] == {"url": "https://yado.one", "kind": "public"}
    assert core.phone.servers("yado.one")[-1] == {"url": "https://yado.one", "kind": "public"}      # asked for by name: still no port, and only once
    assert [x["kind"] for x in core.phone.servers("yado.one")].count("public") == 1
    assert not any(x["kind"] == "public" for x in core.phone.servers(public=False))                # the VPN app never gets it


def test_phone_doors_count_a_tunnel_visitor_by_the_public_address_cloudflare_saw(web):
    c, core, app = web
    ok(call(c, "/api/app/enable", on=True))
    t = TestClient(app, client=("127.0.0.1", 50000))                             # as cloudflared on this server reaches Yado One
    def hit(ip=None):
        return t.get("/app/i/nothing-here", headers={"cf-connecting-ip": ip} if ip else {}).status_code
    assert [hit("8.8.8.8") for _ in range(30)] == [404] * 30
    assert hit("8.8.8.8") == 429                                                 # that visitor has used up their tries ...
    assert hit("1.1.1.1") == 404                                                 # ... and nobody else is affected
    assert [hit("10.0.0.5") for _ in range(30)] == [404] * 30                    # a private address is not taken: counted with the local address, not as someone new
    assert hit("10.0.0.6") == 429
    far = TestClient(app, client=("203.0.113.9", 50000))                         # from anywhere else the header means nothing, so it cannot be used to dodge the limit
    codes = [far.get("/app/i/nothing-here", headers={"cf-connecting-ip": f"8.8.4.{i}"}).status_code for i in range(31)]
    assert codes.count(429) >= 1



# ---- TOTP-only app sign-in: the paired phone signs in to the console with its authenticator code alone --------------------------
def test_app_signs_in_with_the_authenticator_code_alone(web):
    from vmos import totp
    c, core, app = web
    p, cfg, token, e = pair(c, core)
    s = ok(p.login(c))                                                           # the phone holds a pass (it signed in over its connection)
    passc = {"vmos_dev": s["token"]}
    # before two-factor is enrolled there is no code-only sign-in: the app shows the ordinary volume-password screen
    assert c.get("/api/system/info", cookies=passc, headers=H).json()["app_device"] is False
    secret = ok(c.post("/api/dev/totp/new", json={"admin_password": ADM}, headers=H))["secret"]
    ok(c.post("/api/dev/totp/enroll", json={"admin_password": ADM, "secret": secret, "code": totp.code_now(secret)}, headers=H))
    # now the console recognises the paired app and offers code-only sign-in
    assert c.get("/api/system/info", cookies=passc, headers=H).json()["app_device"] is True
    fresh = TestClient(app)                                                      # a browser with no console session yet (what the app's web view starts as)
    assert fresh.get("/api/status", headers=H).json()["unlocked"] is False
    # the code alone, without the paired phone's pass, gets in nowhere
    assert TestClient(app).post("/api/app/unlock", json={"code": totp.code_now(secret)}, headers=H).status_code in (401, 403)
    # the paired pass but a wrong code: refused
    assert fresh.post("/api/app/unlock", json={"code": "000000"}, cookies=passc, headers=H).status_code in (400, 401, 403)
    assert fresh.get("/api/status", headers=H).json()["unlocked"] is False
    # the paired pass and the real code: signed in, and the minted console session is live
    r = fresh.post("/api/app/unlock", json={"code": totp.code_now(secret)}, cookies=passc, headers=H)
    assert r.status_code == 200, r.text
    assert fresh.get("/api/status", headers=H).json()["unlocked"] is True


def test_app_code_sign_in_locks_out_after_repeated_wrong_codes(web):
    from vmos import totp
    c, core, app = web
    p, cfg, token, e = pair(c, core)
    passc = {"vmos_dev": ok(p.login(c))["token"]}
    secret = ok(c.post("/api/dev/totp/new", json={"admin_password": ADM}, headers=H))["secret"]
    ok(c.post("/api/dev/totp/enroll", json={"admin_password": ADM, "secret": secret, "code": totp.code_now(secret)}, headers=H))
    fresh = TestClient(app)
    codes = [fresh.post("/api/app/unlock", json={"code": "000000"}, cookies=passc, headers=H).status_code for _ in range(5)]
    assert all(x in (400, 401, 403) for x in codes)
    assert fresh.post("/api/app/unlock", json={"code": "000000"}, cookies=passc, headers=H).status_code == 429   # locked out
    # and even the correct code is held off while the lock-out stands
    assert fresh.post("/api/app/unlock", json={"code": totp.code_now(secret)}, cookies=passc, headers=H).status_code == 429


def test_app_unlock_refused_while_the_vault_is_sealed(web):
    from vmos import totp
    c, core, app = web
    p, cfg, token, e = pair(c, core)
    passc = {"vmos_dev": ok(p.login(c))["token"]}
    secret = ok(c.post("/api/dev/totp/new", json={"admin_password": ADM}, headers=H))["secret"]
    ok(c.post("/api/dev/totp/enroll", json={"admin_password": ADM, "secret": secret, "code": totp.code_now(secret)}, headers=H))
    core.lock()                                                                  # a sealed vault cannot be opened with the code alone: the volume password is needed
    assert TestClient(app).post("/api/app/unlock", json={"code": totp.code_now(secret)}, cookies=passc, headers=H).status_code in (400, 401, 403, 404, 423)


# ---- the fingerprint the app was opened with, in place of the code ---------------------------------------------------------------
def two_factor(c):
    from vmos import totp
    secret = ok(c.post("/api/dev/totp/new", json={"admin_password": ADM}, headers=H))["secret"]
    ok(c.post("/api/dev/totp/enroll", json={"admin_password": ADM, "secret": secret, "code": totp.code_now(secret)}, headers=H))


def finger(app, token):
    b = TestClient(app)
    r = b.post("/api/app/unlock", json={"finger": True}, cookies={"vmos_dev": token} if token else {}, headers=H)
    return r, b.get("/api/status", headers=H).json()["unlocked"]


def test_app_signs_in_with_the_fingerprint_it_was_opened_with_once_per_pass(web):
    c, core, app = web
    p, *_ = pair(c, core)
    two_factor(c)
    tok = ok(p.login(c))["token"]
    assert c.get("/api/system/info", cookies={"vmos_dev": tok}, headers=H).json()["app_finger"] is True
    r, signed_in = finger(app, tok)
    assert r.status_code == 200 and signed_in
    r, signed_in = finger(app, tok)                                              # signed out again: the same pass does not do it twice
    assert r.status_code == 403 and r.json()["code"] == "finger-old" and not signed_in
    assert finger(app, ok(p.login(c))["token"])[1]                               # the app was opened again with the fingerprint


def test_fingerprint_sign_in_is_refused_without_a_new_pass_from_a_locked_phone(web):
    c, core, app = web
    p, *_ = pair(c, core)
    two_factor(c)
    for t in ("", "made-up"):
        r, signed_in = finger(app, t)
        assert r.status_code == 403 and not signed_in
    tok, real = ok(p.login(c))["token"], core.phone.now
    core.phone.now = lambda: real() + 181                                        # the app has been lying open
    r, signed_in = finger(app, tok)
    core.phone.now = real
    assert r.status_code == 403 and r.json()["code"] == "finger-old" and not signed_in
    core.phone.st["devices"][p.device]["auth"] = False                           # paired while the fingerprint lock was off: its pass proves no person
    tok = ok(p.login(c))["token"]
    assert c.get("/api/system/info", cookies={"vmos_dev": tok}, headers=H).json()["app_finger"] is False
    r, signed_in = finger(app, tok)
    assert r.status_code == 403 and not signed_in
    core.phone.st["devices"][p.device]["auth"] = True
    tok = ok(p.login(c))["token"]
    ok(call(c, f"/api/app/device/{p.device}/remove"))                            # a phone that was removed
    assert not finger(app, tok)[1]


def test_fingerprint_does_not_open_a_sealed_vault(web):
    c, core, app = web
    p, *_ = pair(c, core)
    two_factor(c)
    tok = ok(p.login(c))["token"]
    core.lock()
    assert finger(app, tok)[0].status_code in (400, 401, 403, 404, 423) and not core.vault.unlocked
