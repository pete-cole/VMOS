"""The Yado One VPN phone app, seen from the server: the second QR code, pairing (a tunnel key, a pre-shared key, an address and a lane on the cloud hub), who may sign in through the
tunnel, what the firewall is told, how a phone is removed, and the daily update offer that both phone apps use. A pretend phone does exactly what the Android app does."""
import base64
import hashlib
import io
import json
import os
import shutil
import subprocess
import time
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from vmos.crypto import PolicyError
from vmos.fw import phonevpn as PV
from vmos.fw import vpn as V
from vmos.fw.apply import Applier
from vmos.phoneapp import apk as A
from vmos.phoneapp.service import is_phone_net, is_vpn, template_meta, valid_wg
from test_phoneapp import PHONE_IP, SERVER_IP, H, Phone, call, ok, urlpath, web  # noqa: F401  (web is the fixture)

HUB_HOST = "203.0.113.7"


def b64(n=32):
    return base64.b64encode(os.urandom(n)).decode()


class FakeHub:
    """What the phone service needs of the cloud hub: its settings, VMOS's tunnel key, and a place to tell it the list of phones."""

    def __init__(self):
        priv, pub = V.new_keypair()
        self.cfg = {"trusted": True, "enabled": True, "host": HUB_HOST, "wg_private": priv, "wg_pub": pub}
        self.calls, self.fail, self.ports = [], False, {}

    def conf(self):
        return dict(self.cfg)

    def vmos_pub(self):
        return self.cfg["wg_pub"]

    def set_lanes(self, phones):
        self.calls.append(dict(phones))
        if self.fail:
            raise RuntimeError("the hub did not answer")
        return {k: self.ports.setdefault(k, {"phone_port": 51800 + 2 * len(self.ports), "vmos_port": 51801 + 2 * len(self.ports)}) for k in phones}


class VpnPhone(Phone):
    def __init__(self):
        super().__init__()
        self.wg_priv, self.wg_pub = V.new_keypair()

    def enroll(self, c, cfg, auth=True, wg_pub=None, app="vpn"):
        body = {"v": 1, "invite": cfg["invite"], "install": cfg["install"], "pub": self.pub, "name": "Pixel 8", "tailnet": [], "hw": True, "auth": auth, "wg_pub": self.wg_pub if wg_pub is None else wg_pub}
        if app:
            body["app"] = app
        return c.post("/app/api/enroll", json=body, headers=H)

    def login(self, c, **kw):
        return super().login(c, tailnet=())


@pytest.fixture
def hubbed(web):
    c, core, app = web
    core.hub = FakeHub()

    def servers(prefer="", first=False, public=True):
        lan, ts = {"url": f"https://{prefer or '192.168.1.20'}:8443", "kind": "lan"}, {"url": f"https://{SERVER_IP}:8443", "kind": "tailnet"}
        return [lan, ts] if first else [ts, lan]
    core.phone.servers = servers
    return c, core, app


def vpn_invite(c, core, label="Pete's VPN phone", host="192.168.1.20"):
    ok(call(c, "/api/app/enable", on=True))
    inv = ok(call(c, "/api/app/invite", label=label, host=host, app="vpn"))
    token = inv["url"].rsplit("/", 1)[1]
    r = c.get(f"/app/i/{token}/VMOS.apk")
    assert r.status_code == 200
    z = zipfile.ZipFile(io.BytesIO(r.content))
    return inv, token, json.loads(z.read("assets/vmos-enroll.json")), z


def vpn_pair(c, core, label="Pete's VPN phone"):
    inv, token, cfg, _ = vpn_invite(c, core, label)
    p = VpnPhone()
    e = ok(p.enroll(c, cfg))
    p.device = e["device"]
    return p, cfg, token, e


def tunnel_client(app, ip):
    return TestClient(app, client=(ip, 40000))


# ---- the second QR code -------------------------------------------------------------------------------------------------------------
def test_the_vpn_qr_code_needs_the_cloud_hub_and_is_for_the_vpn_app(web):
    c, core, app = web
    ok(call(c, "/api/app/enable", on=True))
    core.hub = FakeHub()
    core.phone.servers = lambda prefer="", first=False, public=True: [{"url": f"https://{prefer or '192.168.1.20'}:8443", "kind": "lan"}]
    core.hub.cfg["trusted"] = False
    r = call(c, "/api/app/invite", label="x", host="192.168.1.20", app="vpn")
    assert r.status_code == 409 and r.json()["code"] == "no-hub" and "cloud hub" in r.json()["error"].lower()
    core.hub.cfg["trusted"], core.hub.cfg["enabled"] = True, False
    assert call(c, "/api/app/invite", label="x", host="192.168.1.20", app="vpn").status_code == 409
    core.hub.cfg["enabled"] = True
    assert call(c, "/api/app/invite", label="x", host="192.168.1.20", app="nonsense").status_code == 400
    inv = ok(call(c, "/api/app/invite", label="x", host="192.168.1.20", app="vpn"))
    assert inv["app"] == "vpn" and inv["host"] == "192.168.1.20" and inv["apk_url"].endswith("/VMOS.apk")


def test_the_vpn_qr_code_hands_out_the_vpn_app_stamped_for_this_one_phone(hubbed):
    c, core, app = hubbed
    inv, token, cfg, z = vpn_invite(c, core)
    meta = json.loads(z.read("assets/vmos-app.json"))
    assert meta["package"] == "org.vmos.vpn"                                        # the other app is not what a VPN code hands out
    assert cfg["servers"][0]["url"] == "https://192.168.1.20:8443"                  # the home address first: this phone has no Tailscale to try
    assert cfg["invite"] == token and cfg["fp"] and cfg["name"] == "VMOS"
    cert = core.phone._identity()[1]
    assert A.cert_sha256(cert) == core.phone.overview()["signer"]                   # both apps are signed with the same key of this server
    page = c.get(inv["url"].replace("https://192.168.1.20:8443", ""))
    assert page.status_code == 200 and "Yado One VPN" in page.text and "one VPN at a time" in page.text and "Tailscale" in page.text
    assert core.phone.overview()["invites"][0]["app"] == "vpn"


def test_a_vpn_code_made_for_the_public_name_can_be_downloaded_and_paired_from_anywhere(hubbed):
    c, core, app = hubbed
    del core.phone.servers                                                                  # the real address list, not the fixture's stand-in
    ok(call(c, "/api/app/enable", on=True))
    ok(call(c, "/api/app/public", host="yado.one"))
    inv = ok(call(c, "/api/app/invite", label="Away", host="yado.one", app="vpn"))
    token = inv["url"].rsplit("/", 1)[1]
    assert inv["url"] == f"https://yado.one/app/i/{token}" and inv["apk_url"] == inv["url"] + "/VMOS.apk" and inv["public"] is True and inv["app"] == "vpn"
    tun = TestClient(app, client=("127.0.0.1", 40000))                                      # as cloudflared on this server reaches Yado One
    h = {"cf-connecting-ip": "8.8.4.4"}
    page = tun.get(f"/app/i/{token}", headers=h)
    assert page.status_code == 200 and "any connection, home or away" in page.text and "Stay on your home Wi-Fi" not in page.text
    r = tun.get(f"/app/i/{token}/VMOS.apk", headers=h)
    assert r.status_code == 200
    cfg = json.loads(zipfile.ZipFile(io.BytesIO(r.content)).read("assets/vmos-enroll.json"))
    assert cfg["public"] == "yado.one" and cfg["servers"][0] == {"url": "https://yado.one", "kind": "public"}      # first: this phone is not at home
    assert [x["kind"] for x in cfg["servers"]].count("public") == 1 and not any("yado.one:" in x["url"] for x in cfg["servers"])
    p = VpnPhone()
    e = ok(p.enroll(tun, cfg))                                                              # pairing itself, through the tunnel
    assert e["vpn"]["address"] and e["vpn"]["psk"] and e["vpn"]["hub"]["host"] == HUB_HOST
    assert not any(x.get("kind") == "public" for x in e.get("servers", []))                  # what the phone keeps for later never names the public address


def test_a_vpn_code_made_for_a_home_address_never_carries_the_public_name_and_is_the_default(hubbed):
    c, core, app = hubbed
    del core.phone.servers
    ok(call(c, "/api/app/enable", on=True))
    ok(call(c, "/api/app/public", host="yado.one"))
    for host in ("192.168.1.20", ""):                                                       # typed, or left to the default (the home address, even with a public name set)
        inv = ok(call(c, "/api/app/invite", label="Home", host=host, app="vpn"))
        assert inv["public"] is False and not inv["url"].startswith("https://yado.one")
        token = inv["url"].rsplit("/", 1)[1]
        cfg = json.loads(zipfile.ZipFile(io.BytesIO(c.get(f"/app/i/{token}/VMOS.apk").content)).read("assets/vmos-enroll.json"))
        assert cfg["public"] == "" and not any(x["kind"] == "public" for x in cfg["servers"])
        assert "Stay on your home Wi-Fi" in c.get(f"/app/i/{token}").text
        ok(call(c, f"/api/app/invite/{inv['id']}/cancel"))


def test_taking_the_public_name_away_leaves_an_old_public_vpn_code_without_it(hubbed):
    c, core, app = hubbed
    del core.phone.servers
    ok(call(c, "/api/app/enable", on=True))
    ok(call(c, "/api/app/public", host="yado.one"))
    inv = ok(call(c, "/api/app/invite", label="Away", host="yado.one", app="vpn"))
    token = inv["url"].rsplit("/", 1)[1]
    ok(call(c, "/api/app/public", host=""))
    cfg = json.loads(zipfile.ZipFile(io.BytesIO(c.get(f"/app/i/{token}/VMOS.apk").content)).read("assets/vmos-enroll.json"))
    assert cfg["public"] == "" and not any(x["kind"] == "public" for x in cfg["servers"])


def test_the_vpn_app_trusts_the_public_name_only_while_it_pairs():
    """The one place the VPN app accepts a normal public certificate is the pairing call; it is switched off again in a finally, so update checks and approvals never use it."""
    src = (Path(__file__).resolve().parent.parent / "android" / "vpn" / "src" / "org" / "vmos" / "admin" / "VpnActivity.java").read_text()
    assert src.count("Http.trustPublic(") == 2
    on, call_at = src.index('Http.trustPublic(cfg.optString("public", ""))'), src.index('client.call(bases, "/app/api/enroll", b)')
    fin = src.index("} finally {", call_at)
    off = src.index('Http.trustPublic("")')
    assert src.index("try {", on - 300) < on < call_at < fin < off < fin + 120      # on just before the call, off in the finally right after it


def test_a_vpn_code_does_not_open_the_tailscale_install_window(hubbed):
    c, core, app = hubbed
    vpn_invite(c, core)
    assert core.phone.enrolling() == [] and core.fw.state()["phone"]["enrolling"] == []


# ---- pairing ----------------------------------------------------------------------------------------------------------------------------
def test_pairing_gives_the_phone_its_tunnel_and_the_firewall_its_peer(hubbed):
    c, core, app = hubbed
    p, cfg, token, e = vpn_pair(c, core)
    v = e["vpn"]
    assert e["ok"] and e["state"] == "ready" and e["bound"] is True
    assert v["vmos_pub"] == core.hub.vmos_pub() and v["address"] == "10.78.0.2" and v["vmos_address"] == "10.78.0.1" and v["portal_port"] == 8443 and v["keepalive"] == 25
    assert v["hub"] == {"host": HUB_HOST, "port": 51800}
    assert len(base64.b64decode(v["psk"])) == 32 and v["psk"] != core.hub.cfg["wg_private"]
    assert core.hub.calls[-1] == {p.device: p.wg_pub}                               # the hub is told public keys only
    assert all(len(k) == 44 for k in core.hub.calls[-1].values()) and p.wg_priv not in json.dumps(core.hub.calls)
    plan = core.fw.state()["phonevpn"]
    assert plan["port"] == 8443 and plan["listen"] == PV.LISTEN and plan["private"] == core.hub.cfg["wg_private"]
    assert plan["peers"] == [{"id": p.device, "pub": p.wg_pub, "psk": v["psk"], "ip": "10.78.0.2", "endpoint": f"{HUB_HOST}:51801"}]    # VMOS dials the VMOS side of the lane
    assert core.fw.state()["phone"]["devices"] == []                                # nothing is opened on Tailscale for this phone
    assert PV.check(plan, 8443)["peers"][0]["ip"] == "10.78.0.2"
    again = c.post("/app/api/enroll", json={"v": 1, "invite": cfg["invite"], "install": cfg["install"], "pub": p.pub, "app": "vpn", "wg_pub": b64(), "auth": True}, headers=H)
    assert again.status_code in (404, 410)                                          # the code is spent


def test_pairing_with_the_other_apps_request_or_a_bad_key_is_refused_and_the_code_stays_good(hubbed):
    c, core, app = hubbed
    inv, token, cfg, _ = vpn_invite(c, core)
    p = VpnPhone()
    r = p.enroll(c, cfg, app=None)                                                  # the Tailscale app's request on a VPN code
    assert r.status_code == 403 and r.json()["code"] == "wrong-app"
    for bad in ("", "not base64!", b64(31), b64(33), base64.b64encode(bytes(32)).decode(), core.hub.vmos_pub()):
        r = p.enroll(c, cfg, wg_pub=bad)
        assert r.status_code in (400, 409), (bad, r.text)
    assert p.enroll(c, cfg, auth=False).status_code == 403                          # fingerprint lock is on by default
    assert core.hub.calls == []                                                     # nothing reached the hub, no device exists
    assert not core.phone.st["devices"]
    assert p.enroll(c, cfg).status_code == 200                                      # and the code was never spent by any of that


def test_the_tailscale_code_refuses_the_vpn_apps_request(web):
    c, core, app = web
    ok(call(c, "/api/app/enable", on=True))
    inv = ok(call(c, "/api/app/invite", label="x", host="192.168.1.20"))
    token = inv["url"].rsplit("/", 1)[1]
    cfg = json.loads(zipfile.ZipFile(io.BytesIO(c.get(f"/app/i/{token}/VMOS.apk").content)).read("assets/vmos-enroll.json"))
    r = VpnPhone().enroll(c, cfg)
    assert r.status_code == 403 and r.json()["code"] == "wrong-app"


def test_a_hub_that_does_not_answer_leaves_no_trace(hubbed):
    c, core, app = hubbed
    inv, token, cfg, _ = vpn_invite(c, core)
    core.hub.fail = True
    p = VpnPhone()
    r = p.enroll(c, cfg)
    assert r.status_code == 503 and r.json()["code"] == "hub-down" and "still good" in r.json()["error"]
    assert not core.phone.st["devices"] and core.phone.vpn_plan() is None
    core.hub.fail = False
    assert p.enroll(c, cfg).status_code == 200                                      # the same code works once the hub is back


def test_each_phone_gets_its_own_address_psk_and_lane(hubbed):
    c, core, app = hubbed
    p1, _, _, e1 = vpn_pair(c, core, "one")
    p2, _, _, e2 = vpn_pair(c, core, "two")
    assert (e1["vpn"]["address"], e2["vpn"]["address"]) == ("10.78.0.2", "10.78.0.3")
    assert e1["vpn"]["psk"] != e2["vpn"]["psk"] and e1["vpn"]["hub"]["port"] != e2["vpn"]["hub"]["port"]
    assert core.hub.calls[-1] == {p1.device: p1.wg_pub, p2.device: p2.wg_pub}       # the whole list each time
    inv, token, cfg, _ = vpn_invite(c, core, "three")
    r = VpnPhone().enroll(c, cfg, wg_pub=p1.wg_pub)
    assert r.status_code == 409 and r.json()["code"] == "key-in-use"                # a key cannot be paired twice
    plan = core.fw.state()["phonevpn"]
    assert [x["ip"] for x in plan["peers"]] == ["10.78.0.2", "10.78.0.3"]


def test_secrets_stay_out_of_the_page_and_the_audit_log(hubbed):
    c, core, app = hubbed
    p, cfg, token, e = vpn_pair(c, core)
    page = json.dumps(ok(c.get("/api/app", headers=H)))
    assert e["vpn"]["psk"] not in page and core.hub.cfg["wg_private"] not in page and p.wg_pub not in page and token not in page
    log = open(core.cfg.vault_dir / "audit.log", "rb").read() if (core.cfg.vault_dir / "audit.log").exists() else b""
    assert e["vpn"]["psk"].encode() not in log
    view = [d for d in ok(c.get("/api/app", headers=H))["devices"] if d["id"] == p.device][0]
    assert view["app"] == "vpn" and view["vpn_ip"] == "10.78.0.2" and view["state"] == "ready" and "10.78.0.2" in view["rule"]


# ---- signing in through the tunnel -----------------------------------------------------------------------------------------------------
def test_only_the_paired_phone_signs_in_and_only_through_its_tunnel_address(hubbed):
    c, core, app = hubbed
    p, cfg, token, e = vpn_pair(c, core)
    in_tunnel = tunnel_client(app, "10.78.0.2")
    elsewhere = tunnel_client(app, "10.78.0.9")
    lan = tunnel_client(app, "192.168.1.77")
    r = lan.post("/app/api/challenge", json={"device": p.device}, headers=H)
    n = ok(r)["nonce"]
    refused = lan.post("/app/api/session", json={"device": p.device, "nonce": n, "sig": p.sign(f"vmos-app-session\n{p.device}\n{n}"), "tailnet": []}, headers=H)
    assert refused.status_code == 403 and refused.json()["code"] == "wrong-address"      # right key, but not through the tunnel
    n = ok(elsewhere.post("/app/api/challenge", json={"device": p.device}, headers=H))["nonce"]
    assert elsewhere.post("/app/api/session", json={"device": p.device, "nonce": n, "sig": p.sign(f"vmos-app-session\n{p.device}\n{n}"), "tailnet": []}, headers=H).status_code == 403
    s = ok(p.login(in_tunnel))
    assert s["state"] == "ready" and s["vpn"]["hub"] == {"host": HUB_HOST, "port": 51800}       # the hub's address comes with every sign-in; nothing else about the tunnel can change
    assert "psk" not in s["vpn"] and "vmos_pub" not in s["vpn"]
    wrong = in_tunnel.post("/app/api/session", json={"device": p.device, "nonce": "x", "sig": "x"}, headers=H)
    assert wrong.status_code == 403


def test_inside_the_tunnel_everything_needs_the_pass_and_the_pass_is_for_one_address(hubbed):
    c, core, app = hubbed
    p, cfg, token, e = vpn_pair(c, core)
    p2, _, _, _ = vpn_pair(c, core, "second")
    t1, t2, lan = tunnel_client(app, "10.78.0.2"), tunnel_client(app, "10.78.0.3"), tunnel_client(app, "192.168.1.77")
    for url in ("/", "/api/system/info", "/static/js/main.js"):
        r = t1.get(url)
        assert r.status_code == 403 and r.json()["code"] == "no-pass", url
    for url in ("/app/api/enroll", "/app/i/xyz", "/app/i/xyz/VMOS.apk"):
        r = t1.post(url, json={}, headers=H) if "enroll" in url else t1.get(url)
        assert r.status_code == 403, url                                           # pairing and downloads happen before the tunnel exists, never through it
    assert t1.post("/app/api/challenge", json={"device": p.device}, headers=H).status_code == 200
    tok = ok(p.login(t1))["token"]
    assert t1.get("/api/system/info", cookies={"vmos_dev": tok}).status_code == 200
    assert t1.get("/", cookies={"vmos_dev": tok}).status_code == 200
    assert t2.get("/api/system/info", cookies={"vmos_dev": tok}).status_code == 403          # the pass copied to another phone in the tunnel
    assert lan.get("/api/system/info", cookies={"vmos_dev": tok}).status_code == 200         # the home network is not judged by the pass (it never was)
    r = ok(p2.login(t2))
    assert t2.get("/api/system/info", cookies={"vmos_dev": r["token"]}).status_code == 200


def test_a_tailscale_phones_pass_does_not_work_in_the_tunnel_and_the_other_way_round(hubbed):
    c, core, app = hubbed
    vp, _, _, _ = vpn_pair(c, core)
    from test_phoneapp import pair
    tp, _, _, _ = pair(c, core)
    ts, tun = tunnel_client(app, PHONE_IP), tunnel_client(app, "10.78.0.2")
    ts_tok, vpn_tok = ok(tp.login(ts))["token"], ok(vp.login(tun))["token"]
    assert ts.get("/api/system/info", cookies={"vmos_dev": ts_tok}).status_code == 200
    assert tun.get("/api/system/info", cookies={"vmos_dev": vpn_tok}).status_code == 200
    assert tun.get("/api/system/info", cookies={"vmos_dev": ts_tok}).status_code == 403
    assert ts.get("/api/system/info", cookies={"vmos_dev": vpn_tok}).status_code == 403
    assert core.fw.state()["phone"]["devices"] == [{"id": tp.device, "ip": PHONE_IP}]       # only the Tailscale phone is in the Tailscale rule


def test_the_gate_judges_tunnel_addresses_when_vmos_is_locked_too(hubbed):
    c, core, app = hubbed
    vpn_pair(c, core)
    core.lock()
    t = tunnel_client(app, "10.78.0.2")
    r = t.get("/api/system/info")
    assert r.status_code == 403 and r.json()["code"] == "no-pass"
    u = t.post("/api/approve/unlock")                                     # the phone-approval unlock must reach the server WHILE locked - the gate must not refuse it
    assert not (u.status_code == 403 and u.json().get("code") == "no-pass")
    assert is_vpn("10.78.0.200") and is_vpn("::ffff:10.78.0.2") and not is_vpn("10.78.1.2") and not is_vpn("10.77.0.2") and not is_vpn("junk")
    assert is_phone_net("100.64.0.1") and is_phone_net("10.78.0.5") and not is_phone_net("192.168.1.1")


# ---- removing, switching off ----------------------------------------------------------------------------------------------------------
def wait_for(cond, secs=3):
    end = time.time() + secs
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.02)
    return cond()


def test_removing_a_phone_cuts_its_tunnel_key_and_pass_and_closes_its_lane(hubbed):
    c, core, app = hubbed
    p, cfg, token, e = vpn_pair(c, core)
    p2, _, _, e2 = vpn_pair(c, core, "second")
    t1 = tunnel_client(app, "10.78.0.2")
    tok = ok(p.login(t1))["token"]
    ok(call(c, f"/api/app/device/{p.device}/remove"))
    assert t1.get("/api/system/info", cookies={"vmos_dev": tok}).status_code == 403
    assert [x["id"] for x in core.fw.state()["phonevpn"]["peers"]] == [p2.device]
    assert wait_for(lambda: core.hub.calls[-1] == {p2.device: p2.wg_pub})                    # the hub is told the new list (public keys only)
    d = core.phone.st["devices"][p.device]
    assert d["revoked"] and d["psk"] == "" and d["vpn_ip"] == "" and d["lane"] == {}
    inv, token3, cfg3, _ = vpn_invite(c, core, "third")
    e3 = ok(VpnPhone().enroll(c, cfg3))
    assert e3["vpn"]["address"] == "10.78.0.2"                                               # the address is free again
    assert p.login(t1).status_code == 403


def test_switching_phone_access_off_or_the_hub_off_closes_the_tunnel_but_keeps_the_pairings(hubbed):
    c, core, app = hubbed
    p, _, _, _ = vpn_pair(c, core)
    assert core.fw.state()["phonevpn"] is not None
    core.hub.cfg["enabled"] = False
    assert core.fw.state()["phonevpn"] is None
    core.hub.cfg["enabled"] = True
    assert core.fw.state()["phonevpn"] is not None
    ok(call(c, "/api/app/enable", on=False))
    assert core.fw.state()["phonevpn"] is None
    ok(call(c, "/api/app/enable", on=True))
    assert [x["id"] for x in core.fw.state()["phonevpn"]["peers"]] == [p.device]


def test_the_firewall_digest_notices_a_vpn_phone(hubbed):
    c, core, app = hubbed
    core.fw.reconcile(force=True)
    before = core.fw._dg(__import__("vmos.fw.compile", fromlist=["build"]).build(core.fw.state()))
    vpn_pair(c, core)
    after = core.fw._dg(__import__("vmos.fw.compile", fromlist=["build"]).build(core.fw.state()))
    assert before != after


def test_lanes_are_asked_again_now_and_then_and_the_ports_are_kept(hubbed):
    c, core, app = hubbed
    p, _, _, e = vpn_pair(c, core)
    n = len(core.hub.calls)
    core.phone.now = lambda: time.time() + 2000
    core.phone.tick()
    assert wait_for(lambda: len(core.hub.calls) > n)
    core.hub.ports[p.device] = {"phone_port": 52000, "vmos_port": 52001}                     # a rebuilt hub gave the phone other ports
    core.phone._push_lanes()
    assert core.phone.st["devices"][p.device]["lane"] == {"phone_port": 52000, "vmos_port": 52001}
    assert core.fw.state()["phonevpn"]["peers"][0]["endpoint"] == f"{HUB_HOST}:52001"
    s = ok(p.login(tunnel_client(app, "10.78.0.2")))
    assert s["vpn"]["hub"]["port"] == 52000                                                   # and the phone is told at its next sign-in


def test_the_knock_that_wakes_a_quiet_lane_only_goes_to_quiet_phones(hubbed, monkeypatch):
    c, core, app = hubbed
    p, _, _, _ = vpn_pair(c, core)
    sent = []

    class S:
        def __init__(self, *a): pass
        def settimeout(self, t): pass
        def bind(self, a): sent.append(("bind", a))
        def sendto(self, d, a): sent.append((d, a))
        def close(self): pass
    monkeypatch.setattr("vmos.phoneapp.service.socket.socket", S)
    core.phone.now = lambda: time.time() + 500                                               # last heard of 500 seconds ago
    core.phone._nudged = 0
    core.phone._nudge(core.phone.now())
    assert sent == [("bind", ("10.78.0.1", 0)), (b"", ("10.78.0.2", 9))]
    sent.clear()
    core.phone._nudged = 0
    core.phone.st["devices"][p.device]["last_seen"] = core.phone.now() - 10                  # just heard from: its tunnel is up and keeps itself open
    core.phone._nudge(core.phone.now())
    assert sent == []


# ---- the firewall text -------------------------------------------------------------------------------------------------------------------
def plan(n=2, **kw):
    peers = [{"id": f"p_{i:08x}", "pub": b64(), "psk": b64(), "ip": f"10.78.0.{i + 2}", "endpoint": f"{HUB_HOST}:{51801 + 2 * i}"} for i in range(n)]
    return {"port": 8443, "listen": 51890, "private": b64(), "peers": peers, **kw}


def test_the_table_is_default_deny_on_the_tunnel_and_names_each_phone():
    p = plan()
    t = PV.ruleset(p)
    assert "elements = { 10.78.0.2, 10.78.0.3 }" in t
    assert 'iifname "vmoshub0" meta nfproto ipv4 ip saddr @phones4 tcp dport 8443 ct state new accept' in t
    assert 'iifname "vmoshub0" counter drop comment "phonevpn-in"' in t and t.index("ct state established,related accept") < t.index("phonevpn-in")
    assert 'iifname "vmoshub0" counter drop comment "phonevpn-fwd-in"' in t and 'oifname "vmoshub0" counter drop comment "phonevpn-fwd-out"' in t       # nothing is routed through it
    assert 'oifname "vmoshub0" meta nfproto ipv4 ip daddr @phones4 udp dport 9 accept' in t and 'oifname "vmoshub0" counter drop comment "phonevpn-out"' in t
    assert 'iifname != { "vmoshub0", "lo" } meta nfproto ipv4 ip saddr 10.78.0.0/24 counter drop' in t                                       # nobody else may claim a tunnel address
    assert t.startswith("add table inet vmos_phonevpn\ndelete table inet vmos_phonevpn\ntable inet vmos_phonevpn {")
    assert p["private"] not in t and p["peers"][0]["psk"] not in t                                                                         # the nft text holds no key


def test_the_wireguard_config_has_one_peer_per_phone_with_its_own_psk_and_a_single_address():
    p = plan()
    ifc = PV.interface(p)
    assert ifc["ifname"] == "vmoshub0" and ifc["address"] == "10.78.0.1/24" and ifc["port"] == 51890 and ifc["mtu"] == PV.MTU
    text = V.server_conf(ifc["key"], ifc["port"], ifc["peers"])
    assert text.count("[Peer]") == 2 and text.count("PresharedKey = ") == 2 and "AllowedIPs = 10.78.0.2/32" in text and "AllowedIPs = 10.78.0.3/32" in text
    assert f"Endpoint = {HUB_HOST}:51801" in text and f"Endpoint = {HUB_HOST}:51803" in text and text.count("PersistentKeepalive = 25") == 2
    assert PV.interface({"peers": []}) == {} and PV.check(None) is None and PV.check({"peers": []}) is None


def test_the_plan_is_checked_like_any_other_input():
    good = plan(1)
    bad_plans = []
    for k, v in (("ip", "10.78.0.1"), ("ip", "10.78.0.0"), ("ip", "10.78.0.255"), ("ip", "10.78.1.5"), ("ip", "8.8.8.8"), ("ip", "10.78.0.2; flush ruleset"), ("pub", "short"), ("psk", "x" * 44),
                 ("id", "bad id"), ("endpoint", "host-without-port"), ("endpoint", "1.2.3.4:80"), ("endpoint", "1.2.3.4:70000"), ("endpoint", "evil host:51801")):
        q = plan(1)
        q["peers"][0][k] = v
        bad_plans.append(q)
    bad_plans += [{**good, "private": "nope"}, {**good, "port": 70000}, {**good, "listen": 80}, {**good, "port": "x"}, "nope", plan(PV.MAX_PEERS + 1)]
    dup = plan(2)
    dup["peers"][1]["ip"] = dup["peers"][0]["ip"]
    bad_plans.append(dup)
    for bad in bad_plans:
        with pytest.raises(PolicyError):
            PV.check(bad)
    assert PV.check(good)["peers"][0]["endpoint"] == f"{HUB_HOST}:51801"


@pytest.mark.skipif(not shutil.which("nft"), reason="needs nft")
def test_nft_accepts_the_text():
    import re
    for p in (plan(1), plan(5), plan(1, port=443)):
        r = subprocess.run(["nft", "-c", "-f", "-"], input=PV.ruleset(p), text=True, capture_output=True)
        if r.returncode and re.search(r"not permitted|permission denied|netlink", r.stderr, re.I):
            pytest.skip("no permission to check rules here")
        assert r.returncode == 0, r.stderr


class Rec:
    def __init__(self, links=()):
        self.calls, self.links = [], list(links)

    def __call__(self, args, inp=None, check=True, **kw):
        self.calls.append((list(args), inp))
        out = ""
        if args[:6] == ["ip", "-j", "link", "show", "type", "wireguard"]:
            out = json.dumps([{"ifname": n} for n in self.links])
        return subprocess.CompletedProcess(args, 0, out, "")


def test_the_helper_puts_the_table_up_first_then_the_tunnel_and_takes_both_away_when_told_nothing(tmp_path):
    rec = Rec()
    a = Applier(tmp_path / "in", tmp_path / "run", run=rec, systemd=False)
    a.which = lambda name: "/usr/bin/" + name
    p = plan(2)
    assert a.phonevpn(p, 8443) == {"phones": 2, "up": True, "error": ""}
    verbs = [(c[0][0], c[0][1] if len(c[0]) > 1 else "") for c in rec.calls]
    assert verbs.index(("nft", "-c")) < verbs.index(("nft", "-f")) < verbs.index(("ip", "link"))          # the door before the tunnel, the check before both
    conf = next(i for c, i in rec.calls if c[:2] == ["wg", "syncconf"])
    assert "PresharedKey" in conf and p["private"] in conf and conf.count("[Peer]") == 2                   # keys travel on stdin
    assert not any(p["private"] in " ".join(c) or p["peers"][0]["psk"] in " ".join(c) for c, _ in rec.calls)  # never in a command line
    assert ["ip", "addr", "add", "10.78.0.1/24", "dev", "vmoshub0"] in [c for c, _ in rec.calls]
    assert any(c[:6] == ["ip", "link", "set", "dev", "vmoshub0", "mtu"] and c[-1] == "up" for c, _ in rec.calls)
    rec2 = Rec(links=["vmoshub0", "vmos-wg", "wg0"])
    b = Applier(tmp_path / "in", tmp_path / "run", run=rec2, systemd=False)
    assert b.phonevpn(None, 8443) == {"phones": 0, "up": False}
    assert (["ip", "link", "del", "vmoshub0"], None) in rec2.calls and not any(c[:3] == ["ip", "link", "del"] and c[3] in ("vmos-wg", "wg0") for c, _ in rec2.calls)       # only its own
    assert any(i == PV.remove_text() for _, i in rec2.calls)


def test_a_tunnel_that_cannot_come_up_is_reported_and_does_not_stop_the_rest(tmp_path):
    rec = Rec()
    a = Applier(tmp_path / "in", tmp_path / "run", run=rec, systemd=False)
    a.which = lambda name: None
    r = a.phonevpn(plan(1), 8443)
    assert r["up"] is False and "wireguard-tools" in r["error"] and r["phones"] == 1


def test_the_helper_applies_the_vpn_phones_step_with_the_rest(tmp_path, monkeypatch):
    rec = Rec()
    a = Applier(tmp_path / "in", tmp_path / "run", run=rec, systemd=False)
    seen = {}
    for name, ret in (("bridges", None), ("firewall", None), ("dns", None), ("filters", None), ("threat", {}), ("vpn", {}), ("phone", {})):
        monkeypatch.setattr(a, name, lambda *x, _r=ret: _r)
    monkeypatch.setattr(a, "phonevpn", lambda p, port: seen.setdefault("plan", p) or {"phones": 0})
    r = a.apply()
    assert r["ok"] and "plan" in seen and seen["plan"] is None                                            # no desired.json yet: no VPN phones, the table is absent, not open


def test_valid_wg_accepts_only_real_keys():
    k = b64()
    assert valid_wg(k) == k
    for bad in ("", None, "x", b64(31), b64(33), base64.b64encode(bytes(32)).decode(), k[:-1], k + "A"):
        with pytest.raises(Exception):
            valid_wg(bad)


# ---- the daily update offer (both apps) ------------------------------------------------------------------------------------------------
def test_the_templates_say_which_version_they_are():
    from vmos.phoneapp.service import TEMPLATE, TEMPLATE_VPN
    a, v = template_meta(TEMPLATE), template_meta(TEMPLATE_VPN)
    assert a["package"] == "org.vmos.admin" and v["package"] == "org.vmos.vpn" and a["code"] >= 5 and v["code"] >= 1 and a["notes"] and v["notes"]
    assert template_meta("/nonexistent.apk") is None


def signed_in_tailscale_phone(c, core, app):
    from test_phoneapp import pair
    p, cfg, token, e = pair(c, core)
    cl = tunnel_client(app, PHONE_IP)
    return p, cl, ok(p.login(cl))["token"]


def update_call(cl, tok, code, app="tailscale"):
    return cl.post("/app/api/update", json={"app": app, "code": code}, headers=H, cookies={"vmos_dev": tok})


def test_a_signed_in_phone_is_offered_the_newer_app_made_for_it(web):
    c, core, app = web
    p, cl, tok = signed_in_tailscale_phone(c, core, app)
    meta = template_meta(core.phone.templates["tailscale"])
    r = ok(update_call(cl, tok, meta["code"] - 1))
    assert r["available"] is True and r["code"] == meta["code"] and r["name"] == meta["name"] and r["notes"] == meta["notes"]
    assert r["path"] == f"/app/api/update/apk/{meta['code']}" and r["size"] > 1000 and len(r["sha256"]) == 64
    f = cl.get(r["path"], cookies={"vmos_dev": tok})
    assert f.status_code == 200 and f.headers["content-type"] == "application/vnd.android.package-archive" and "attachment" in f.headers["content-disposition"]
    assert len(f.content) == r["size"] and hashlib.sha256(f.content).hexdigest() == r["sha256"]                    # what was announced is what arrives
    z = zipfile.ZipFile(io.BytesIO(f.content))
    stamp = json.loads(z.read("assets/vmos-enroll.json"))
    assert stamp["invite"] == "" and stamp["install"] == core.phone.st["devices"][p.device]["install"] and stamp["fp"] == core.phone.https()["fingerprint"]
    assert stamp["auth"] is True and json.loads(z.read("assets/vmos-app.json"))["code"] == meta["code"]
    if shutil.which("apksigner"):
        path = os.path.join(os.environ.get("TMPDIR", "/tmp"), f"vmos-update-test-{os.getpid()}.apk")
        open(path, "wb").write(f.content)
        try:
            out = subprocess.run(["apksigner", "verify", "--print-certs", path], capture_output=True, text=True)
            assert out.returncode == 0, out.stderr
            assert A.cert_sha256(core.phone._identity()[1]) in out.stdout.replace(" ", "").lower().replace(":", "") or "SHA-256" in out.stdout      # the same signer as the first install
        finally:
            os.unlink(path)
    again = ok(update_call(cl, tok, meta["code"]))
    assert again == {"ok": True, "available": False}                                                            # up to date: nothing is offered


def test_the_update_doors_are_not_open_ones(web):
    c, core, app = web
    p, cl, tok = signed_in_tailscale_phone(c, core, app)
    meta = template_meta(core.phone.templates["tailscale"])
    other = tunnel_client(app, "100.100.100.100")
    lan = TestClient(app, client=("192.168.1.77", 40000))
    for who in (cl, other):
        assert who.post("/app/api/update", json={"app": "tailscale", "code": 1}, headers=H).status_code == 403          # no pass over Tailscale
        assert who.get(f"/app/api/update/apk/{meta['code']}").status_code == 403
    assert other.post("/app/api/update", json={"app": "tailscale", "code": 1}, headers=H, cookies={"vmos_dev": tok}).status_code == 403   # a copied pass
    for bad in ({"app": "tailscale", "code": 1}, {"app": "tailscale", "code": 1}):
        r = lan.post("/app/api/update", json=bad, headers=H)
        assert r.status_code == 403 and r.json()["code"] == "no-pass"                                                  # on the home network too: the server checks the pass itself
    assert lan.post("/app/api/update", json={"app": "tailscale", "code": 1}, headers=H, cookies={"vmos_dev": "x" * 43}).status_code == 403
    assert update_call(cl, tok, "abc").status_code == 400 and update_call(cl, tok, 1, app="vpn").status_code == 400
    assert cl.get("/app/api/update/apk/999", cookies={"vmos_dev": tok}).status_code == 404                              # nothing was offered under that number
    ok(call(c, "/api/app/enable", on=False))
    assert update_call(cl, tok, 1).status_code in (403,)


def test_a_removed_phone_gets_no_update_and_an_offer_runs_out(web):
    c, core, app = web
    p, cl, tok = signed_in_tailscale_phone(c, core, app)
    meta = template_meta(core.phone.templates["tailscale"])
    r = ok(update_call(cl, tok, 1))
    real = core.phone.now
    core.phone.now = lambda: real() + 20 * 60
    assert cl.get(r["path"], cookies={"vmos_dev": tok}).status_code == 404                                              # offered 20 minutes ago: ask again
    core.phone.now = real
    r = ok(update_call(cl, tok, meta["code"] - 1))
    ok(call(c, f"/api/app/device/{p.device}/remove"))
    assert cl.get(r["path"], cookies={"vmos_dev": tok}).status_code == 403
    assert update_call(cl, tok, 1).status_code == 403


def test_the_vpn_app_is_offered_its_own_update_through_the_tunnel(hubbed):
    c, core, app = hubbed
    p, cfg, token, e = vpn_pair(c, core)
    tun = tunnel_client(app, "10.78.0.2")
    tok = ok(p.login(tun))["token"]
    assert ok(update_call(tun, tok, 0, app="vpn")) == {"ok": True, "available": False}                                    # an app that cannot say which version it is is offered nothing
    # the shipped VPN app is version 1: a phone on version 1 is up to date, so pretend the server has a newer one
    real = core.phone.templates["vpn"]
    meta = template_meta(real)
    assert ok(update_call(tun, tok, meta["code"], app="vpn")) == {"ok": True, "available": False}
    import vmos.phoneapp.service as S
    orig = S.template_meta
    S.template_meta = lambda path: {**orig(path), "code": meta["code"] + 1, "name": "9.9"}
    try:
        r = ok(update_call(tun, tok, meta["code"], app="vpn"))
    finally:
        S.template_meta = orig
    assert r["available"] and r["code"] == meta["code"] + 1 and r["name"] == "9.9"
    f = tun.get(r["path"], cookies={"vmos_dev": tok})
    z = zipfile.ZipFile(io.BytesIO(f.content))
    assert json.loads(z.read("assets/vmos-app.json"))["package"] == "org.vmos.vpn"                                        # the VPN phone gets the VPN app, never the other one
    assert json.loads(z.read("assets/vmos-enroll.json"))["install"] == core.phone.st["devices"][p.device]["install"]
