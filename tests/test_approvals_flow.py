"""Phone approval from end to end, with the real VMOS service and API, the real hub relay on real UDP sockets, and a pretend phone that does what the Android app does (same sealed
messages, same doors). What is not here: a real phone, a real fingerprint, a real Android."""
import base64
import json
import os
import time

import pytest

pytestmark = pytest.mark.skip(reason="Phone approval (fingerprint / number-match) is retired in favour of TOTP two-factor; see test_totp_2fa.py. These tests and the approval code are removed in a later pass.")
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from test_hub_relay import Rig, VMOS_PUB, got
from test_phoneapp import H, call, ok, web  # noqa: F401  (web is the fixture)
from test_phonevpn import hubbed, tunnel_client, vpn_pair  # noqa: F401  (hubbed is the fixture)
from vmos import approvals as AP
from vmos import sealed as S


def wait_for(fn, seconds=5.0, every=0.05):
    end = time.time() + seconds
    last = None
    while time.time() < end:
        last = fn()
        if last:
            return last
        time.sleep(every)
    return last


class PhoneSim:
    """The app's side: its key pair for this pairing, its two secrets, and a socket that talks to the hub's mailbox on its lane."""

    def __init__(self, rig, cl, tok):
        self.rig, self.cl, self.tok = rig, cl, tok
        self.pp, self.PP = S.new_pair()
        self.s_vol, self.s_adm = os.urandom(32), os.urandom(32)
        self.sock = rig.sock()
        self.VP = None

    def enable(self):
        r = self.cl.post("/app/api/approvals/enable", json={"chan_pub": S.b64(self.PP), "s_vol": S.b64(self.s_vol), "s_adm": S.b64(self.s_adm)}, headers=H, cookies={"vmos_dev": self.tok})
        if r.status_code == 200:
            self.VP = S.unb64(r.json()["vmos_pub"], 32)
        return r

    def to_hub(self, typ, body=b""):
        self.sock.sendto(self.rig.P.mb_pack(typ, body, VMOS_PUB), ("127.0.0.1", self.rig.phone_port()))

    def hello(self):
        """What the listener does every 25 seconds: say hello (twice, the hub wants a cookie), and take what is waiting."""
        P = self.rig.P
        got(self.sock, 8)                                                                    # whatever the hub said since last time (its "delivered" notes)
        self.to_hub(P.MB_HELLO)
        d = self.sock.recvfrom(2048)[0]
        typ, body = P.mb_unpack(d, None)
        assert typ == P.MB_COOKIE
        self.to_hub(P.MB_HELLO, body)
        out = []
        for d, _ in got(self.sock, 8):
            typ, body = P.mb_unpack(d, None)
            if typ == P.MB_MSG:
                out.append(body)
        return out

    def requests(self):
        out = []
        for m in self.hello():
            try:
                out.append(S.open_request(m, self.pp, self.PP, self.VP) + (m,))
            except S.SealError:
                pass
        return out

    def answer(self, req, pick=None, approve=True, secret=None):
        rid, RE, plain, raw = req
        if not approve:
            body = {"ok": False, "why": "denied"}
        elif pick is not None and pick != plain["code"]:
            body = {"ok": False, "why": "wrong"}
        else:
            body = {"ok": True, "s": S.b64(secret if secret is not None else (self.s_vol if plain["p"] == "unlock" else self.s_adm))}
        P = self.rig.P
        self.to_hub(P.MB_MSG, S.seal_reply(rid, body, self.pp, self.PP, self.VP, RE))
        self.to_hub(P.MB_DROP, P.mb_tag(raw))


@pytest.fixture
def world(hubbed, tmp_path):
    c, core, app = hubbed
    rig = Rig(tmp_path)
    p, cfg, token, e = vpn_pair(c, core)
    dev = core.phone.st["devices"][p.device]
    rig.lanes(("a", base64.b64decode(dev["wg_pub"]), VMOS_PUB))
    lane = {"phone_port": rig.phone_port(), "vmos_port": rig.vmos_port()}
    core.hub.ports[p.device] = lane
    dev["lane"] = dict(lane)
    core.hub.cfg["host"] = "127.0.0.1"
    core.hub.st = {"version": "1.1"}
    cl = tunnel_client(app, dev["vpn_ip"])
    tok = ok(p.login(cl))["token"]
    sim = PhoneSim(rig, cl, tok)

    class W:
        pass
    w = W()
    w.c, w.core, w.app, w.rig, w.p, w.dev, w.cl, w.sim = c, core, app, rig, p, dev, cl, sim
    yield w
    core.approvals.stop()
    rig.close()


def switch_on(w):
    ok(call(w.c, f"/api/app/device/{w.p.device}/approvals/arm", admin_password=ADM))
    r = w.sim.enable()
    assert r.status_code == 200, r.text
    wait_for(lambda: w.core.approvals.peer.get(w.p.device, {}).get("ok_at"))                 # VMOS has said hello to the hub and is listening
    return r.json()


def lock_up(w, who=None):
    who = who or w.c
    ok(call(who, "/api/lock"))
    w.c.cookies.clear()
    assert not w.core.vault.unlocked


def audit_events(core):
    return [e["event"] if "event" in e else e.get("e") for e in core.audit.read(500)]


def unlock_request(w, client=None):
    client = client or TestClient(w.app)
    r = client.post("/api/approve/unlock", headers=H)
    return client, r


def poll(client, url, until=("approved", "denied", "expired", "failed", "done", "cancelled"), seconds=5):
    box = {}

    def look():
        r = client.get(url)
        box["r"] = r
        return r.status_code != 200 or r.json()["state"] in until
    wait_for(look, seconds)
    return box["r"]


# ---- switching a phone on ---------------------------------------------------------------------------------------------------------------------
def test_switching_on_needs_the_admin_password_and_then_the_app_within_five_minutes(world):
    w = world
    r = w.sim.enable()
    assert r.status_code == 403 and r.json()["code"] == "not-armed"                                   # the app cannot switch itself on
    assert call(w.c, f"/api/app/device/{w.p.device}/approvals/arm", admin_password="not the password").status_code == 401
    assert call(w.c, f"/api/app/device/{w.p.device}/approvals/arm", admin_password="").status_code == 401                   # an open admin window is not enough: the real password
    out = ok(call(w.c, f"/api/app/device/{w.p.device}/approvals/arm", admin_password=ADM))
    assert out["expires_in"] == 300
    view = next(d for d in ok(call(w.c, "/api/app", method="GET"))["devices"] if d["id"] == w.p.device)
    assert view["approvals"]["armed"] is True and view["approvals"]["on"] is False
    w.core.approvals.armed[w.p.device]["exp"] = time.time() - 1                                         # five minutes pass
    assert w.sim.enable().status_code == 403


def test_switching_on_keeps_the_phones_secrets_out_of_vmos(world):
    w = world
    ans = switch_on(w)
    assert ans["name"] and ans["hub_host"] == "127.0.0.1"
    assert w.core.vault.phone_slots() == [w.p.device]
    saved = (w.core.cfg.vault_dir / "approvals.json").read_text()
    header = (w.core.cfg.vault_dir / "header.json").read_text()
    for secret in (w.sim.s_vol, w.sim.s_adm):
        assert secret.hex() not in saved + header and S.b64(secret) not in saved + header
    assert (os.stat(w.core.cfg.vault_dir / "approvals.json").st_mode & 0o777) == 0o600
    conf = json.loads(saved)["phones"][w.p.device]
    assert conf["PP"] == S.b64(w.sim.PP) and S.unb64(conf["VP"], 32) == w.sim.VP and conf["port"] == w.rig.vmos_port()
    assert "phone.approvals-on" in audit_events(w.core)
    view = next(d for d in ok(call(w.c, "/api/app", method="GET"))["devices"] if d["id"] == w.p.device)
    assert view["approvals"] == {"on": True, "armed": False, "why_not": "", "note": ""}


def test_it_cannot_be_switched_on_for_the_other_app_or_without_a_signed_in_phone(world):
    w = world
    ok(call(w.c, f"/api/app/device/{w.p.device}/approvals/arm", admin_password=ADM))
    body = {"chan_pub": S.b64(w.sim.PP), "s_vol": S.b64(w.sim.s_vol), "s_adm": S.b64(w.sim.s_adm)}
    assert w.cl.post("/app/api/approvals/enable", json=body, headers=H).status_code == 403                  # no pass
    elsewhere = tunnel_client(w.app, "10.78.0.99")
    assert elsewhere.post("/app/api/approvals/enable", json=body, headers=H, cookies={"vmos_dev": w.sim.tok}).status_code == 403
    for bad in ({**body, "chan_pub": "AAAA"}, {**body, "s_vol": S.b64(b"x" * 31)}, {**body, "s_adm": body["s_vol"]}, {**body, "chan_pub": S.b64(b"\0" * 32)}, {}):
        assert w.cl.post("/app/api/approvals/enable", json=bad, headers=H, cookies={"vmos_dev": w.sim.tok}).status_code == 400
    assert w.core.vault.phone_slots() == [] and not w.core.approvals.conf["phones"]                      # none of that left anything behind


def test_it_needs_the_hub_to_be_ready_and_new_enough(world):
    w = world
    w.core.hub.st = {"version": "1.0"}
    r = call(w.c, f"/api/app/device/{w.p.device}/approvals/arm", admin_password=ADM)
    assert r.status_code == 409 and "1.1" in r.json()["error"] and "Update" in r.json()["error"]
    w.core.hub.st = {"version": "1.1"}
    w.core.hub.cfg["enabled"] = False
    assert call(w.c, f"/api/app/device/{w.p.device}/approvals/arm", admin_password=ADM).status_code == 409
    view = next(d for d in ok(call(w.c, "/api/app", method="GET"))["devices"] if d["id"] == w.p.device)
    assert "not switched on" in view["approvals"]["why_not"]


def test_a_hub_whose_version_is_not_known_yet_does_not_pass_as_new_enough(world):
    """Right after VMOS starts nothing has read the hub's version. A hub that was never updated must not be switched on by accident."""
    w = world
    w.core.hub.st = {"version": ""}
    r = call(w.c, f"/api/app/device/{w.p.device}/approvals/arm", admin_password=ADM)
    assert r.status_code == 409 and "not read the cloud hub's version" in r.json()["error"] and "Test the hub now" in r.json()["error"]
    view = next(d for d in ok(call(w.c, "/api/app", method="GET"))["devices"] if d["id"] == w.p.device)
    assert "not read the cloud hub's version" in view["approvals"]["why_not"]
    w.core.hub.st = {"version": "1.1"}
    ok(call(w.c, f"/api/app/device/{w.p.device}/approvals/arm", admin_password=ADM))                 # known and new enough: fine


def test_a_version_nobody_has_read_yet_is_read_when_the_administrator_switches_the_phone_on(world):
    """Yado One forgets the hub's version whenever it restarts (each update does), so the switch used to stay grey until somebody pressed Test the hub now."""
    w = world
    hub = w.core.hub
    arm = lambda: call(w.c, f"/api/app/device/{w.p.device}/approvals/arm", admin_password=ADM)          # noqa: E731
    hub.st = {"version": ""}
    asked = []

    def learn():
        asked.append(1)
        hub.st = {"version": "1.1"}
        return "1.1"
    hub.learn_version = learn
    ok(arm())                                                                           # asked the hub, learnt "1.1", went on
    assert asked == [1]
    hub.st = {"version": ""}                                                            # a hub that cannot be asked: nothing is guessed
    hub.learn_version = lambda: ""
    r = arm()
    assert r.status_code == 409 and "not read the cloud hub's version" in r.json()["error"]
    hub.st = {"version": "", "state": "down", "error": "The hub did not answer in time."}
    r = arm()
    assert r.status_code == 409 and "cannot reach the cloud hub" in r.json()["error"] and "did not answer in time" in r.json()["error"]
    hub.st = {"version": "1.0"}                                                         # read, and too old: still refused, as before
    hub.learn_version = lambda: "1.0"
    r = arm()
    assert r.status_code == 409 and "runs version 1.0" in r.json()["error"]


def test_a_hub_that_does_not_answer_is_explained_on_the_app_page_and_on_the_unlock_page(world):
    w = world
    switch_on(w)
    ap, did = w.core.approvals, w.p.device
    ap.t0 = ap.mono() - 300
    assert ap.mailbox_note(did) == ""                                                                      # the hub answers VMOS's hellos
    ap.peer[did]["ok_at"] = 0.0                                                                            # ... until it does not (an old hub drops what it does not know)
    note = ap.mailbox_note(did)
    assert "phone mailbox" in note and "1.1" in note and "passwords still work" in note
    w.core.hub.st = {"version": "1.0"}
    ap.peer[did]["ok_at"] = 0.0
    assert "runs version 1.0" in ap.mailbox_note(did) and "Update the hub" in ap.mailbox_note(did)
    view = next(d for d in ok(call(w.c, "/api/app", method="GET"))["devices"] if d["id"] == did)
    assert view["approvals"]["on"] and "runs version 1.0" in view["approvals"]["note"]
    ap.t0 = ap.mono()                                                                                      # the first minute after a start is not judged
    ap.peer[did]["ok_at"] = 0.0
    assert ap.mailbox_note(did) == ""
    assert "runs version 1.0" in ap.hub_hint() and "Sign in with the password" in ap.hub_hint()
    lock_up(w)
    client, r = unlock_request(w)
    tok = r.json()["token"]
    ap.reqs[tok]["acked"], ap.reqs[tok]["sent_at"] = False, ap.mono() - 20                                 # the hub never confirmed the message
    hint = client.get(f"/api/approve/unlock/{tok}").json()["hint"]                                         # (locking makes VMOS forget what it knew of the hub)
    assert "phone mailbox" in hint and "not been updated to version 1.1" in hint and "Sign in with the password" in hint


def test_switching_off_in_vmos_or_in_the_app_removes_the_vault_copies(world):
    w = world
    switch_on(w)
    ok(call(w.c, f"/api/app/device/{w.p.device}/approvals/off"))
    assert w.core.vault.phone_slots() == [] and not w.core.approvals.available() and json.loads((w.core.cfg.vault_dir / "approvals.json").read_text())["phones"] == {}
    assert "phone.approvals-off" in audit_events(w.core)
    switch_on(w)
    st = w.cl.post("/app/api/approvals/state", headers=H, cookies={"vmos_dev": w.sim.tok}).json()
    assert st["on"] is True
    assert w.cl.post("/app/api/approvals/disable", headers=H, cookies={"vmos_dev": w.sim.tok}).json() == {"ok": True}
    assert w.core.vault.phone_slots() == []
    with pytest.raises(Exception):
        w.core.vault.unlock_phone(w.p.device, w.sim.s_vol) if not w.core.vault.unlocked else (_ for _ in ()).throw(RuntimeError("open"))


def test_removing_the_phone_removes_its_way_into_the_vault(world):
    w = world
    switch_on(w)
    ok(call(w.c, f"/api/app/device/{w.p.device}/remove", admin_password=ADM))
    assert w.core.vault.phone_slots() == [] and not w.core.approvals.is_on(w.p.device)
    assert not (w.core.cfg.vault_dir / "approvals.json").read_text().count(w.p.device)


# ---- unlocking the vault ------------------------------------------------------------------------------------------------------------------------
def test_the_sign_in_page_is_told_when_a_phone_can_approve(world):
    w = world
    anon = TestClient(w.app)
    assert anon.get("/api/system/info").json()["phone_approval"] is False
    switch_on(w)
    assert anon.get("/api/system/info").json()["phone_approval"] is True
    lock_up(w)
    assert anon.get("/api/system/info").json()["phone_approval"] is True                                  # it is read from a file, not from the vault


def test_a_fingerprint_on_the_phone_unlocks_the_vault_and_signs_the_browser_in(world):
    w = world
    switch_on(w)
    mk = w.core.vault.mk
    lock_up(w)
    client, r = unlock_request(w)
    assert r.status_code == 200
    v = r.json()
    assert v["state"] == "waiting" and len(v["code"]) == 2 and v["phones"] == [w.dev["name"]] and v["expires_in"] > 100 and v["token"] and "p" not in v
    reqs = wait_for(w.sim.requests)
    assert len(reqs) == 1
    rid, RE, plain, raw = reqs[0]
    assert plain["p"] == "unlock" and plain["code"] == v["code"] and v["code"] in plain["choices"] and len(set(plain["choices"])) == 3 and plain["ip"]
    assert client.get("/api/status").json()["unlocked"] is False
    w.sim.answer(reqs[0], pick=v["code"])
    done = poll(client, f"/api/approve/unlock/{v['token']}")
    assert done.status_code == 200 and done.json()["state"] == "done" and done.json()["unlocked"] is True
    assert w.core.vault.unlocked and w.core.vault.mk == mk
    assert client.get("/api/status").json()["unlocked"] is True and client.get("/api/vms").status_code == 200       # the browser has its session cookie
    ev = [e for e in w.core.audit.read(50) if e.get("event") == "vault.unlock"]
    assert ev and ev[-1].get("via") == "phone" and ev[-1].get("phone") == w.p.device
    thief = TestClient(w.app)
    again = thief.get(f"/api/approve/unlock/{v['token']}")                                                # a request signs in once: asking again gets no cookie
    assert again.json()["state"] == "done" and thief.get("/api/status").json()["unlocked"] is False


def test_the_request_the_hub_carries_is_unreadable_and_the_token_is_not_the_request_id(world):
    w = world
    switch_on(w)
    lock_up(w)
    client, r = unlock_request(w)
    v = r.json()
    raw = w.sim.hello()
    assert raw
    flat = b"".join(raw)
    assert v["code"].encode() not in flat and b"unlock" not in flat and v["token"].encode() not in flat
    assert S.request_id.__doc__ is not None
    rid = raw[0][3:19]
    assert client.get(f"/api/approve/unlock/{rid.hex()}").status_code == 404                              # what the hub can see opens nothing
    assert client.get(f"/api/approve/unlock/{S.b64(rid)}").status_code == 404


def test_the_wrong_number_the_denial_and_silence_all_leave_the_vault_locked(world):
    w = world
    switch_on(w)
    lock_up(w)
    for how, state in (("wrong", "denied"), ("no", "denied")):
        client, r = unlock_request(w)
        v = r.json()
        req = wait_for(w.sim.requests)[0]
        if how == "wrong":
            other = next(c for c in req[2]["choices"] if c != v["code"])
            w.sim.answer(req, pick=other)
        else:
            w.sim.answer(req, approve=False)
        done = poll(client, f"/api/approve/unlock/{v['token']}")
        assert done.json()["state"] == state and done.json()["why"]
        assert not w.core.vault.unlocked
        time.sleep(AP.TTL and 4.1)                                                                        # (the pause between requests)
    client, r = unlock_request(w)
    w.core.approvals.reqs[r.json()["token"]]["exp"] = time.time() - 1                                     # nobody answers
    assert client.get(f"/api/approve/unlock/{r.json()['token']}").json()["state"] == "expired" and not w.core.vault.unlocked


def test_an_answer_that_arrives_after_the_time_is_up_is_not_taken(world):
    """The housekeeping that marks a request as expired runs every few seconds; an answer in between must not slip through."""
    w = world
    switch_on(w)
    lock_up(w)
    client, r = unlock_request(w)
    v = r.json()
    req = wait_for(w.sim.requests)[0]
    rid, RE, plain, raw = req
    ap = w.core.approvals
    ap.reqs[v["token"]]["exp"] = ap.now() - 1                                                              # the time is up (and the housekeeping has not noticed yet)
    msg = S.seal_reply(rid, {"ok": True, "s": S.b64(w.sim.s_vol)}, w.sim.pp, w.sim.PP, w.sim.VP, RE)
    ap.on_reply(w.p.device, msg)
    assert ap.reqs[v["token"]]["state"] != "approved" and ap.reqs[v["token"]]["secret"] is None
    assert client.get(f"/api/approve/unlock/{v['token']}").json()["state"] in ("expired", "waiting") and not w.core.vault.unlocked


def test_a_secret_that_does_not_open_the_vault_does_not_either(world):
    w = world
    switch_on(w)
    lock_up(w)
    client, r = unlock_request(w)
    v = r.json()
    req = wait_for(w.sim.requests)[0]
    w.sim.answer(req, pick=v["code"], secret=os.urandom(32))                                              # a phone that holds the wrong secret (or a stolen request)
    done = poll(client, f"/api/approve/unlock/{v['token']}")
    assert done.json()["state"] == "failed" and not w.core.vault.unlocked and client.get("/api/status").json()["unlocked"] is False


def test_a_reply_from_somebody_else_changes_nothing(world):
    w = world
    switch_on(w)
    lock_up(w)
    client, r = unlock_request(w)
    v = r.json()
    req = wait_for(w.sim.requests)[0]
    rid, RE, plain, raw = req
    stranger, STRANGER = S.new_pair()
    w.sim.to_hub(w.rig.P.MB_MSG, S.seal_reply(rid, {"ok": True, "s": S.b64(w.sim.s_vol)}, stranger, STRANGER, w.sim.VP, RE))   # knows the request id and RE, not the phone's key
    w.sim.to_hub(w.rig.P.MB_MSG, os.urandom(120))
    w.sim.to_hub(w.rig.P.MB_MSG, b"A1\x02" + os.urandom(100))
    time.sleep(0.5)
    assert client.get(f"/api/approve/unlock/{v['token']}").json()["state"] == "waiting" and not w.core.vault.unlocked
    w.sim.answer(req, pick=v["code"])                                                                      # the real phone still can
    assert poll(client, f"/api/approve/unlock/{v['token']}").json()["state"] == "done"


def test_a_recorded_reply_cannot_be_played_into_a_later_request(world):
    w = world
    switch_on(w)
    lock_up(w)
    client, r = unlock_request(w)
    v = r.json()
    req = wait_for(w.sim.requests)[0]
    rid, RE, plain, raw = req
    reply = S.seal_reply(rid, {"ok": True, "s": S.b64(w.sim.s_vol)}, w.sim.pp, w.sim.PP, w.sim.VP, RE)
    w.sim.to_hub(w.rig.P.MB_MSG, reply)
    assert poll(client, f"/api/approve/unlock/{v['token']}").json()["state"] == "done"
    lock_up(w, client)
    time.sleep(4.1)
    client2, r2 = unlock_request(w)
    w.sim.to_hub(w.rig.P.MB_MSG, reply)                                                                    # the same bytes again, for the new request
    time.sleep(0.5)
    assert client2.get(f"/api/approve/unlock/{r2.json()['token']}").json()["state"] == "waiting" and not w.core.vault.unlocked


def test_another_browser_signing_in_to_an_open_vault_is_checked_the_same_way(world):
    w = world
    switch_on(w)
    other = TestClient(w.app)
    assert other.get("/api/status").json()["unlocked"] is False
    client, r = unlock_request(w, other)
    req = wait_for(w.sim.requests)[0]
    w.sim.answer(req, pick=r.json()["code"])
    assert poll(client, f"/api/approve/unlock/{r.json()['token']}").json()["state"] == "done"
    assert other.get("/api/vms").status_code == 200
    time.sleep(4.1)
    client3, r3 = unlock_request(w)
    req3 = wait_for(w.sim.requests)[0]
    w.sim.answer(req3, pick=r3.json()["code"], secret=os.urandom(32))
    assert poll(client3, f"/api/approve/unlock/{r3.json()['token']}").json()["state"] == "failed"
    assert client3.get("/api/vms").status_code == 401                                                       # no cookie


def test_requests_are_limited_so_a_prompt_cannot_be_flooded(world):
    w = world
    switch_on(w)
    lock_up(w)
    client, r = unlock_request(w)
    assert r.status_code == 200
    r2 = client.post("/api/approve/unlock", headers=H)
    assert r2.status_code == 429 and "password" in r2.json()["error"]
    w.core.approvals.starts = [time.monotonic() - 30 + i for i in range(12)]
    assert client.post("/api/approve/unlock", headers=H).status_code == 429


def test_without_a_phone_the_doors_say_so(world):
    w = world
    anon = TestClient(w.app)
    r = anon.post("/api/approve/unlock", headers=H)
    assert r.status_code == 409 and r.json()["code"] == "none"
    assert anon.get("/api/approve/unlock/abc").status_code == 409


def test_a_request_can_be_cancelled_and_then_a_late_answer_does_nothing(world):
    w = world
    switch_on(w)
    lock_up(w)
    client, r = unlock_request(w)
    v = r.json()
    req = wait_for(w.sim.requests)[0]
    assert client.post(f"/api/approve/{v['token']}/cancel", headers=H).json() == {"ok": True}
    w.sim.answer(req, pick=v["code"])
    time.sleep(0.5)
    assert client.get(f"/api/approve/unlock/{v['token']}").json()["state"] == "cancelled" and not w.core.vault.unlocked


def test_the_password_still_works_while_a_request_is_waiting(world):
    w = world
    switch_on(w)
    lock_up(w)
    client, r = unlock_request(w)
    assert client.post("/api/unlock", json={"volume_password": VOL}, headers=H).status_code == 200
    assert w.core.vault.unlocked and client.get("/api/vms").status_code == 200


def test_vmos_restarting_keeps_the_phone_paired_for_approvals(world):
    w = world
    switch_on(w)
    lock_up(w)
    fresh = AP.Approvals(w.core)
    assert fresh.available() and fresh.names() == [w.dev["name"]] and w.core.vault.phone_slots() == [w.p.device]
    fresh.stop()


def test_nothing_unlocks_in_the_preview_site(world):
    w = world
    switch_on(w)
    w.core.cfg.staging = True
    assert w.core.approvals.available() is False
    w.core.cfg.staging = False


# ---- admin windows -----------------------------------------------------------------------------------------------------------------------------
def test_a_fingerprint_opens_an_admin_window_for_that_console_only(world):
    w = world
    switch_on(w)
    assert ok(call(w.c, "/api/window", method="GET"))["admin"]["open"] is False
    r = call(w.c, "/api/approve/window", kind="admin", minutes=30)
    assert r.status_code == 200
    v = r.json()
    assert v["state"] == "waiting" and v["minutes"] == 30
    reqs = wait_for(w.sim.requests)
    plain = reqs[0][2]
    assert plain["p"] == "admin" and plain["min"] == 30
    w.sim.answer(reqs[0], pick=v["code"])
    done = poll(w.c, f"/api/approve/window/{v['token']}")
    j = done.json()
    assert j["state"] == "done" and j["window"]["admin"]["open"] and j["window"]["admin"]["minutes"] == 30
    assert ok(call(w.c, "/api/window", method="GET"))["admin"]["open"]
    assert call(w.c, "/api/app/enable", on=True).status_code == 200                                         # an operation that is given no password uses the window
    ev = [e for e in w.core.audit.read(80) if e.get("event") == "admin.ok" and e.get("action") == "window.admin"]
    assert ev and ev[-1].get("via") == "phone" and ev[-1].get("phone") == w.p.device and ev[-1].get("minutes") == 30
    other = TestClient(w.app)
    assert other.post("/api/unlock", json={"volume_password": VOL}, headers=H).status_code == 200
    assert ok(other.get("/api/window"))["admin"]["open"] is False                                                    # no other console gets it


def test_the_window_choices_are_the_normal_ones_and_need_a_signed_in_console(world):
    w = world
    switch_on(w)
    for m in (15, 30, 60, 1440):
        assert call(w.c, "/api/approve/window", kind="admin", minutes=m).status_code == 200
        time.sleep(4.1)
    assert call(w.c, "/api/approve/window", kind="admin", minutes=7).status_code == 400
    assert call(w.c, "/api/approve/window", kind="root", minutes=15).status_code == 422
    assert TestClient(w.app).post("/api/approve/window", json={"kind": "admin", "minutes": 15}, headers=H).status_code == 401


def test_another_console_cannot_collect_a_window_that_was_asked_for(world):
    w = world
    switch_on(w)
    v = call(w.c, "/api/approve/window", kind="admin", minutes=15).json()
    req = wait_for(w.sim.requests)[0]
    w.sim.answer(req, pick=v["code"])
    other = TestClient(w.app)
    assert other.post("/api/unlock", json={"volume_password": VOL}, headers=H).status_code == 200
    assert other.get(f"/api/approve/window/{v['token']}").status_code == 404
    assert poll(w.c, f"/api/approve/window/{v['token']}").json()["state"] == "done"


def test_an_admin_window_needs_the_admin_secret_not_the_volume_secret(world):
    w = world
    switch_on(w)
    v = call(w.c, "/api/approve/window", kind="admin", minutes=15).json()
    req = wait_for(w.sim.requests)[0]
    w.sim.answer(req, pick=v["code"], secret=w.sim.s_vol)                                                   # the wrong one of the phone's two secrets
    j = poll(w.c, f"/api/approve/window/{v['token']}").json()
    assert j["state"] == "failed" and ok(call(w.c, "/api/window", method="GET"))["admin"]["open"] is False


def test_a_fingerprint_can_also_open_a_lock_window(world):
    w = world
    switch_on(w)
    v = call(w.c, "/api/approve/window", kind="lock", minutes=60).json()
    req = wait_for(w.sim.requests)[0]
    assert req[2]["p"] == "lock"
    w.sim.answer(req, pick=v["code"])
    j = poll(w.c, f"/api/approve/window/{v['token']}").json()
    assert j["state"] == "done" and j["window"]["lock"]["open"]


def test_an_unlock_secret_cannot_be_used_for_an_admin_window_and_back(world):
    """The phone releases only the secret that belongs to what the request asked for, and VMOS opens only the matching copy."""
    w = world
    switch_on(w)
    lock_up(w)
    client, r = unlock_request(w)
    req = wait_for(w.sim.requests)[0]
    w.sim.answer(req, pick=r.json()["code"], secret=w.sim.s_adm)
    assert poll(client, f"/api/approve/unlock/{r.json()['token']}").json()["state"] == "failed" and not w.core.vault.unlocked


# ---- the Developers page -----------------------------------------------------------------------------------------------------------------------
def tell_caps(w, caps=("dev",)):
    """What the app does in its state call: say which kinds of request this version can answer."""
    return w.cl.post("/app/api/approvals/state", json={"caps": list(caps)}, headers=H, cookies={"vmos_dev": w.sim.tok})


def gate(w):
    return ok(call(w.c, "/api/dev/gate", method="GET"))


def test_the_developers_page_opens_with_the_phone_only_for_an_app_that_knows_how(world):
    w = world
    switch_on(w)
    assert gate(w)["phone"] is False and gate(w)["open"] is False                                         # the app has not said it can answer this
    r = w.c.post("/api/approve/dev", headers=H)
    assert r.status_code == 409 and r.json()["code"] == "old-app" and "does not know how" in r.json()["error"]
    assert w.sim.requests() == []                                                                          # nothing was sent to a phone that would drop it
    st = tell_caps(w).json()                                                                               # an older app sends no caps at all and stays as it was
    assert st["ok"] and gate(w)["phone"] is True
    saved = json.loads((w.core.cfg.vault_dir / "approvals.json").read_text())["phones"][w.p.device]
    assert saved["caps"] == ["dev"]
    tell_caps(w, ("dev", "rm -rf", 5))                                                                     # only what VMOS knows is kept
    assert json.loads((w.core.cfg.vault_dir / "approvals.json").read_text())["phones"][w.p.device]["caps"] == ["dev"]


def test_a_fingerprint_on_the_phone_opens_the_developers_page_and_a_no_does_not(world):
    w = world
    switch_on(w)
    tell_caps(w)
    assert gate(w)["open"] is False
    for how in ("wrong", "no"):
        r = w.c.post("/api/approve/dev", headers=H)
        assert r.status_code == 200, r.text
        v = r.json()
        req = wait_for(w.sim.requests)[0]
        assert req[2]["p"] == "dev" and req[2]["min"] == 0 and req[2]["code"] == v["code"]
        if how == "wrong":
            w.sim.answer(req, pick=next(c for c in req[2]["choices"] if c != v["code"]))
        else:
            w.sim.answer(req, approve=False)
        done = poll(w.c, f"/api/approve/dev/{v['token']}")
        assert done.json()["state"] == "denied" and gate(w)["open"] is False
        time.sleep(4.1)
    r = w.c.post("/api/approve/dev", headers=H)
    v = r.json()
    req = wait_for(w.sim.requests)[0]
    w.sim.answer(req)                                                                                      # the right number and the admin secret
    done = poll(w.c, f"/api/approve/dev/{v['token']}")
    assert done.json()["state"] == "done", done.text
    assert gate(w)["open"] is True
    assert ok(call(w.c, "/api/dev/state", method="GET"))["staging"] is not None                           # the page's own doors are open to this console now
    ev = [e for e in w.core.audit.read(500) if e.get("action") == "dev.enter"]
    assert ev and ev[-1].get("via") == "phone" and ev[-1].get("phone") == w.p.device                       # written down, and by which phone
    again = w.c.get(f"/api/approve/dev/{v['token']}")
    assert again.status_code == 200 and again.json()["state"] == "done"                                    # a finished request is only a record: nothing more can be taken from it
    assert w.core.approvals.reqs[v["token"]]["secret"] is None


def test_a_fingerprint_opens_the_databases_page_and_a_request_made_for_another_page_cannot_be_used_for_it(world):
    w = world
    switch_on(w)
    tell_caps(w)
    dbgate = lambda: ok(call(w.c, "/api/db/gate", method="GET"))                                          # noqa: E731
    assert dbgate()["phone"] is True and dbgate()["open"] is False
    r = w.c.post("/api/approve/dev", headers=H)                                                            # a request made for the Developers page ...
    v = r.json()
    w.sim.answer(wait_for(w.sim.requests)[0])
    assert w.c.get(f"/api/approve/db/{v['token']}").status_code == 404                                     # ... cannot be collected as the Databases page
    assert dbgate()["open"] is False
    time.sleep(4.1)
    r = w.c.post("/api/approve/db", headers=H)
    assert r.status_code == 200, r.text
    v = r.json()
    req = wait_for(w.sim.requests)[0]
    assert req[2]["p"] == "dev" and req[2]["code"] == v["code"]
    w.sim.answer(req)
    done = poll(w.c, f"/api/approve/db/{v['token']}")
    assert done.json()["state"] == "done", done.text
    assert dbgate()["open"] is True and w.c.get("/api/db/status", headers=H).status_code == 200
    ev = [e for e in w.core.audit.read(500) if e.get("action") == "database.enter"]
    assert ev and ev[-1].get("via") == "phone" and ev[-1].get("phone") == w.p.device
    other = TestClient(w.app)
    assert other.post("/api/unlock", json={"volume_password": VOL}, headers=H).status_code == 200
    assert other.get(f"/api/approve/db/{v['token']}").status_code == 404                                    # another console cannot collect it either
    assert call(other, "/api/db/gate", method="GET").json()["open"] is False


def test_the_volume_secret_does_not_open_the_developers_page_and_another_console_cannot_collect(world):
    w = world
    switch_on(w)
    tell_caps(w)
    r = w.c.post("/api/approve/dev", headers=H)
    v = r.json()
    req = wait_for(w.sim.requests)[0]
    w.sim.answer(req, secret=w.sim.s_vol)                                                                  # the wrong one of the two secrets
    done = poll(w.c, f"/api/approve/dev/{v['token']}")
    assert done.json()["state"] == "failed" and gate(w)["open"] is False
    time.sleep(4.1)
    r = w.c.post("/api/approve/dev", headers=H)
    v = r.json()
    req = wait_for(w.sim.requests)[0]
    w.sim.answer(req)
    other = TestClient(w.app)
    assert other.post("/api/unlock", json={"volume_password": VOL}, headers=H).status_code == 200          # somebody else, signed in to the same VMOS
    assert other.get(f"/api/approve/dev/{v['token']}").status_code == 404                                  # cannot pick up this console's approval
    assert call(other, "/api/dev/gate", method="GET").json()["open"] is False
    assert poll(w.c, f"/api/approve/dev/{v['token']}").json()["state"] == "done"


# ---- telling a phone that a newer app is ready -------------------------------------------------------------------------------------------------
def fake_app(tmp_path, code, name="9.9"):
    """A phone app file like the one this server offers: all that matters here is the version note inside it."""
    import zipfile
    p = tmp_path / f"app-{code}.apk"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("assets/vmos-app.json", json.dumps({"package": "org.vmos.vpn", "code": code, "name": name, "notes": ""}))
    return p


def tell_app(w, caps=("dev", "upd"), ver=5, name="1.4"):
    return w.cl.post("/app/api/approvals/state", json={"caps": list(caps), "ver": ver, "ver_name": name}, headers=H, cookies={"vmos_dev": w.sim.tok})


def tick(w):
    ap = w.core.approvals
    ap._upd_at = 0.0
    ap.peer.setdefault(w.p.device, {"cookie": b"", "hello_at": 0.0, "ok_at": 0.0})["ok_at"] = ap.mono()          # the hub is answering
    ap._update_tick()


def notices(w):
    return [r for r in w.sim.requests() if r[2].get("p") == "update"]


def row(w):
    return next(d for d in ok(call(w.c, "/api/app", method="GET"))["devices"] if d["id"] == w.p.device)


def test_a_phone_that_can_be_told_is_told_of_a_newer_app_and_not_again_once_it_has_heard(world, tmp_path):
    w = world
    switch_on(w)
    ap = w.core.approvals
    ap.template_path = fake_app(tmp_path, 9)
    assert tell_app(w).json()["ok"]
    assert row(w)["appver"]["state"] == "ready" and row(w)["appver"]["ver"] == 5 and row(w)["appver"]["ver_name"] == "1.4" and row(w)["appver"]["latest_name"] == "9.9"
    tick(w)
    got = wait_for(lambda: notices(w))
    assert got, "the phone was never told"
    rid, RE, plain, raw = got[0]
    assert plain["v"] == 9 and plain["name"] == "9.9" and plain["ttl"] == 150 and set(plain) == {"p", "v", "name", "ttl", "t"}               # a version and a name: no address, nothing to follow
    w.sim.to_hub(w.rig.P.MB_MSG, S.seal_reply(rid, {"ok": True, "ver": 5}, w.sim.pp, w.sim.PP, w.sim.VP, RE))                                # "heard it, I run code 5"
    w.sim.to_hub(w.rig.P.MB_DROP, w.rig.P.mb_tag(raw))
    assert wait_for(lambda: json.loads((w.core.cfg.vault_dir / "approvals.json").read_text())["phones"][w.p.device].get("upd_acked") == 9)
    assert row(w)["appver"]["state"] == "told"
    ap.notice_state[w.p.device]["last"] -= 400                                                                                       # (five minutes pass)
    tick(w)
    time.sleep(1.5)
    assert notices(w) == []                                                                                                           # it has heard: not told again
    ap.template_path = fake_app(tmp_path, 10, "10.0")                                                                                 # a newer app is put on the server
    tick(w)
    got = wait_for(lambda: notices(w))
    assert got and got[0][2]["v"] == 10                                                                                               # and it is told about that one


def test_a_notice_nobody_answered_is_sent_again_after_five_minutes_and_not_before(world, tmp_path):
    w = world
    switch_on(w)
    ap = w.core.approvals
    ap.template_path = fake_app(tmp_path, 9)
    tell_app(w)
    tick(w)
    first = wait_for(lambda: notices(w))
    assert first
    w.sim.to_hub(w.rig.P.MB_DROP, w.rig.P.mb_tag(first[0][3]))                                                                        # the app has taken it off the hub (it does not answer)
    tick(w)
    time.sleep(1.5)
    assert notices(w) == []                                                                                                           # not before
    ap.notice_state[w.p.device]["last"] -= 301
    tick(w)
    second = wait_for(lambda: notices(w))
    assert second and second[0][0] != first[0][0]                                                                                     # after: a new notice with its own id
    w.sim.to_hub(w.rig.P.MB_DROP, w.rig.P.mb_tag(second[0][3]))
    ap.notice_state[w.p.device].update(first=ap.mono() - 86401, last=-1e9)                                                          # a day of trying
    tick(w)
    time.sleep(1.5)
    assert notices(w) == []                                                                                                           # then it is left to the app's own daily check


def test_an_app_that_cannot_be_told_or_is_up_to_date_is_not_sent_a_notice(world, tmp_path):
    w = world
    switch_on(w)
    ap = w.core.approvals
    ap.template_path = fake_app(tmp_path, 9)
    tell_app(w, caps=("dev",), ver=4, name="1.3")                                                                                     # knows "dev", not "upd"
    tick(w)
    time.sleep(1.5)
    assert notices(w) == []
    assert row(w)["appver"]["state"] == "too-old" and row(w)["appver"]["can_notice"] is False
    r = call(w.c, f"/api/app/device/{w.p.device}/update-notice")
    assert r.status_code == 409 and r.json()["code"] == "old-app" and "once a day" in r.json()["error"]
    tell_app(w, ver=9, name="9.9")                                                                                                    # now it can be told, and runs the newest
    tick(w)
    time.sleep(1.5)
    assert notices(w) == [] and row(w)["appver"]["state"] == "current"
    r = call(w.c, f"/api/app/device/{w.p.device}/update-notice")
    assert r.status_code == 409 and r.json()["code"] == "current"


def test_the_button_tells_the_phone_again_even_after_it_has_heard(world, tmp_path):
    w = world
    switch_on(w)
    ap = w.core.approvals
    ap.template_path = fake_app(tmp_path, 9)
    tell_app(w)
    tick(w)
    first = wait_for(lambda: notices(w))
    rid, RE, plain, raw = first[0]
    w.sim.to_hub(w.rig.P.MB_MSG, S.seal_reply(rid, {"ok": True, "ver": 5}, w.sim.pp, w.sim.PP, w.sim.VP, RE))
    w.sim.to_hub(w.rig.P.MB_DROP, w.rig.P.mb_tag(raw))
    assert wait_for(lambda: row(w)["appver"]["state"] == "told")
    assert row(w)["appver"]["can_notice"] is True
    ok(call(w.c, f"/api/app/device/{w.p.device}/update-notice"))
    again = wait_for(lambda: [n for n in notices(w) if n[0] != rid])
    assert again and again[0][2]["v"] == 9                                                                                              # a new notice, with its own id
    assert row(w)["appver"]["state"] == "ready"                                                                                       # not "told" until the phone says so again
    assert "phone.update-notice" in audit_events(w.core)


def test_an_answer_to_a_notice_only_counts_from_the_phone_it_was_sent_to(world, tmp_path):
    w = world
    switch_on(w)
    ap = w.core.approvals
    ap.template_path = fake_app(tmp_path, 9)
    tell_app(w)
    tick(w)
    rid, RE, plain, raw = wait_for(lambda: notices(w))[0]
    stranger_pp, stranger_PP = S.new_pair()
    w.sim.to_hub(w.rig.P.MB_MSG, S.seal_reply(rid, {"ok": True, "ver": 99}, stranger_pp, stranger_PP, w.sim.VP, RE))                  # sealed by a key that is not this phone's
    w.sim.to_hub(w.rig.P.MB_MSG, S.seal_reply(os.urandom(16), {"ok": True, "ver": 99}, w.sim.pp, w.sim.PP, w.sim.VP, RE))              # an answer to a notice that was never sent
    w.sim.to_hub(w.rig.P.MB_MSG, S.seal_reply(rid, {"ok": False, "why": "denied"}, w.sim.pp, w.sim.PP, w.sim.VP, RE))                  # not an "I heard"
    time.sleep(2)
    conf = json.loads((w.core.cfg.vault_dir / "approvals.json").read_text())["phones"][w.p.device]
    assert conf.get("upd_acked") is None and conf["ver"] == 5


def test_the_apps_version_is_learnt_from_its_daily_check_too_and_switching_off_forgets_the_notice(world, tmp_path):
    w = world
    r = w.cl.post("/app/api/update", json={"app": "vpn", "code": 3}, headers=H, cookies={"vmos_dev": w.sim.tok})
    assert r.status_code == 200, r.text
    v = row(w)["appver"]
    assert v["ver"] == 3 and v["state"] in ("unlistened", "unknown") and v["can_notice"] is False                                       # approval is off: only its own daily check can tell it
    switch_on(w)
    w.core.approvals.template_path = fake_app(tmp_path, 9)
    tell_app(w)
    tick(w)
    assert wait_for(lambda: notices(w))
    ok(call(w.c, f"/api/app/device/{w.p.device}/approvals/off"))
    assert w.p.device not in w.core.approvals.notice_state
    assert row(w)["appver"]["state"] in ("unlistened", "current")


# ---- approving a patch run with a fingerprint --------------------------------------------------------------------------------------------------

def test_a_fingerprint_approves_a_patch_run_and_carries_the_options(world):
    w = world
    switch_on(w)
    tell_caps(w)                                                                                          # the app can answer "dev"-kind requests, which patch approval uses
    seen = {}

    def fake_patch(admin_pw, vids=None, cves=None, restart=None, restore_point=None, dry_run=False, kb_choices=None, approved=False):
        seen.update(admin_pw=admin_pw, vids=vids, cves=cves, restart=restart, restore_point=restore_point, dry_run=dry_run, kb_choices=kb_choices, approved=approved)
        return {"job": "p1", "state": "running"}

    w.core.vuln.patch = fake_patch
    r = w.c.post("/api/approve/patch", json={"vids": ["vm1"], "cves": ["CVE-1"], "restart": True, "restore_point": False, "dry_run": False}, headers=H)
    assert r.status_code == 200, r.text
    v = r.json()
    req = wait_for(w.sim.requests)[0]
    assert req[2]["p"] == "dev" and req[2]["code"] == v["code"]
    w.sim.answer(req, secret=w.sim.s_vol)                                                                 # the volume secret, not the admin one
    done = poll(w.c, f"/api/approve/patch/{v['token']}")
    assert done.json()["state"] == "failed"                                                               # a patch is an admin action: the volume secret does not authorise it
    assert not seen                                                                                       # and patch() never ran
    time.sleep(4.1)
    r = w.c.post("/api/approve/patch", json={"vids": ["vm1"], "cves": ["CVE-1"], "restart": True, "restore_point": False, "dry_run": False}, headers=H)
    v = r.json()
    w.sim.answer(wait_for(w.sim.requests)[0])                                                             # the right number and the admin secret
    done = poll(w.c, f"/api/approve/patch/{v['token']}")
    assert done.json()["state"] == "done", done.text
    assert done.json()["res"] == {"job": "p1", "state": "running"}
    assert seen["approved"] is True and seen["admin_pw"] is None                                          # patch ran with no admin password: the phone approval is the authorisation
    assert seen["vids"] == ["vm1"] and seen["cves"] == ["CVE-1"] and seen["restart"] is True and seen["restore_point"] is False and seen["dry_run"] is False
    assert seen["kb_choices"] is None                                                                     # a phone approval never carries kb decisions
    ev = [e for e in w.core.audit.read(500) if e.get("action") == "vuln.patch"]
    assert ev and ev[-1].get("via") == "phone" and ev[-1].get("phone") == w.p.device                      # written down, and by which phone


def test_a_patch_approval_cannot_be_collected_by_another_console(world):
    w = world
    switch_on(w)
    tell_caps(w)
    w.core.vuln.patch = lambda *a, **k: {"job": "p2", "state": "running"}
    r = w.c.post("/api/approve/patch", json={"vids": ["vm1"]}, headers=H)
    v = r.json()
    w.sim.answer(wait_for(w.sim.requests)[0])
    other = TestClient(w.app)
    assert other.post("/api/unlock", json={"volume_password": VOL}, headers=H).status_code == 200
    assert other.get(f"/api/approve/patch/{v['token']}").status_code == 404                               # another signed-in console cannot pick up this one's approval
    assert poll(w.c, f"/api/approve/patch/{v['token']}").json()["state"] == "done"
