"""The phone's side of fingerprint approval (android/vpn: Seal, Mailbox, Approver), compiled and run on a desktop JDK against the server's own Python: the sealed messages opened and made by
both, the hub mailbox datagrams the Java side builds, and then a whole round trip in which a pretend phone running the Java code listens through the REAL hub relay and answers a REAL VMOS
approvals service. NOT here: the Android parts (keystore, notification, screens, fingerprint): there is no Android in this sandbox. Skipped where there is no JDK or org.json."""
import base64
import os
import queue
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import ADM, Site                                        # noqa: E402
from test_approvals_flow import wait_for                              # noqa: E402
from test_hub_relay import PHONE_PUB, Rig, VMOS_PUB                   # noqa: E402
from vmos import approvals as AP                                       # noqa: E402
from vmos import sealed as S                                          # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
JARS = [j for j in ("/usr/share/java/com.android.json.jar", "/usr/share/java/org.json.jar", "/usr/share/java/json.jar") if Path(j).exists()]
pytestmark = pytest.mark.skipif(not (shutil.which("javac") and shutil.which("java") and JARS), reason="needs a JDK and an org.json jar")
OPTS = ["-XX:+UnlockDiagnosticVMOptions", "-XX:DisableIntrinsic=_base64_encodeBlock,_base64_decodeBlock"]


@pytest.fixture(scope="module")
def build(tmp_path_factory):
    out = tmp_path_factory.mktemp("apprjava")
    srcs = [str(p) for p in (ROOT / "android/wg").rglob("*.java")] + [str(ROOT / "android/src/org/vmos/admin/Diag.java")] + [str(ROOT / "android/vpn/src/org/vmos/admin" / f) for f in ("Seal.java", "Mailbox.java", "Approver.java")] \
        + [str(ROOT / "android/test/vpn/org/vmos/admin/ApprovalInterop.java")]
    r = subprocess.run(["javac", "-encoding", "UTF-8", "-cp", ":".join(JARS), "-d", str(out)] + srcs, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return out


def java(build, *args, stdin=None, timeout=60):
    return subprocess.run(["java", *OPTS, "-cp", f"{build}:{':'.join(JARS)}", "org.vmos.admin.ApprovalInterop", *args], input=stdin, capture_output=True, text=True, timeout=timeout)


def lines(r):
    assert r.returncode == 0, r.stderr
    return [x for x in r.stdout.splitlines() if x.startswith(("OK", "ERR"))]


def make_request(plain=None, rid=None):
    pp, PP = S.new_pair()
    vp, VP = S.new_pair()
    plain = plain or {"p": "unlock", "code": "42", "choices": ["17", "42", "88"], "min": 0, "ip": "192.168.1.20", "host": "vmos-box", "ttl": 120, "t": 1}
    rid = rid or os.urandom(16)
    msg, re = S.seal_request(rid, plain, vp, VP, PP)
    return pp, PP, vp, VP, rid, msg, re


# ---- the messages ------------------------------------------------------------------------------------------------------------------------------------
def test_java_opens_what_python_seals_and_python_opens_what_java_seals(build):
    pp, PP, vp, VP, rid, msg, re = make_request({"p": "admin", "code": "07", "choices": ["07", "31", "99"], "min": 30, "ip": "10.0.0.5", "host": "vmos-box", "ttl": 120, "t": 1})
    RE = S.public_of(re)
    reply_json = '{"ok":true,"s":"%s"}' % S.b64(b"\x01" * 32)
    out = lines(java(build, "vectors", stdin=f"open {pp.hex()} {PP.hex()} {VP.hex()} {msg.hex()}\nreply {pp.hex()} {PP.hex()} {VP.hex()} {rid.hex()} {RE.hex()} {reply_json.encode().hex()}\n"))
    assert out[0].startswith("OK") and f"rid={rid.hex()}" in out[0] and f"re={RE.hex()}" in out[0]
    assert "p=admin" in out[0] and "code=07" in out[0] and "choices=07,31,99" in out[0] and "min=30" in out[0] and "ip=10.0.0.5" in out[0] and "host=vmos-box" in out[0] and "admin=true" in out[0]
    sealed = bytes.fromhex(out[1].split(" ", 1)[1])
    assert S.open_reply(sealed, re, PP, VP) == {"ok": True, "s": S.b64(b"\x01" * 32)}                       # VMOS opens the phone's reply
    assert S.request_id(sealed) == rid and sealed[:3] == b"A1\x02"


def test_java_refuses_what_is_not_for_this_pairing_or_was_changed(build):
    pp, PP, vp, VP, rid, msg, re = make_request()
    _, _, _, VP2, _, _, _ = make_request()
    pp2, PP2 = S.new_pair()
    flipped = bytearray(msg)
    flipped[-3] ^= 1
    header = bytearray(msg)
    header[5] ^= 1                                                                    # a byte of the request id: part of the authenticated header
    reply = S.seal_reply(rid, {"ok": False}, pp, PP, VP, S.public_of(re))             # a REPLY handed in as a request
    low = bytes(32)
    cases = {
        "good": (pp, PP, VP, msg),
        "changed": (pp, PP, VP, bytes(flipped)),
        "header": (pp, PP, VP, bytes(header)),
        "another VMOS": (pp, PP, VP2, msg),
        "another phone key": (pp2, PP2, VP, msg),
        "a reply": (pp, PP, VP, reply),
        "short": (pp, PP, VP, msg[:40]),
        "empty": (pp, PP, VP, b"\0" * 63),
        "low order": (pp, PP, low, msg),
    }
    r = java(build, "vectors", stdin="".join(f"open {a.hex()} {b.hex()} {c.hex()} {m.hex()}\n" for a, b, c, m in cases.values()))
    out = dict(zip(cases, lines(r)))
    assert out["good"].startswith("OK")
    for name in cases:
        if name != "good":
            assert out[name].startswith("ERR"), name


def test_java_refuses_a_request_that_says_something_it_does_not_understand(build):
    bad = [
        {"p": "format", "code": "42", "choices": ["17", "42", "88"], "min": 0},                      # something it does not know
        {"p": "unlock", "code": "4", "choices": ["17", "42", "88"], "min": 0},                        # not two digits
        {"p": "unlock", "code": "42", "choices": ["17", "43", "88"], "min": 0},                       # the number is not among the choices
        {"p": "unlock", "code": "42", "choices": ["17", "42", "17"], "min": 0},                       # a repeated choice
        {"p": "unlock", "code": "42", "choices": ["17", "42"], "min": 0},                             # too few
        {"p": "admin", "code": "42", "choices": ["17", "42", "88"], "min": 7},                        # an odd length of window
        {"p": "unlock", "code": "४२", "choices": ["१७", "४२", "८८"], "min": 0},                         # digits of another script
    ]
    for plain in bad:
        pp, PP, vp, VP, rid, msg, re = make_request(plain)
        out = lines(java(build, "vectors", stdin=f"open {pp.hex()} {PP.hex()} {VP.hex()} {msg.hex()}\n"))
        assert out[0].startswith("ERR"), plain


def test_what_a_request_shows_is_cut_down_to_plain_text(build):
    pp, PP, vp, VP, rid, msg, re = make_request({"p": "unlock", "code": "42", "choices": ["17", "42", "88"], "min": 0, "ip": "1.2.3.4‮\n<b>evil</b>" + "x" * 100, "host": "box\x00name", "ttl": 99999})
    out = lines(java(build, "vectors", stdin=f"open {pp.hex()} {PP.hex()} {VP.hex()} {msg.hex()}\n"))[0]
    assert "ttl=300" in out and "host=boxname" in out and "‮" not in out and "\n" not in out.split("ip=")[1].split(" ")[0]
    assert len(out.split("ip=")[1].split(" host=")[0]) <= 45


def test_the_mailbox_datagrams_java_builds_are_the_ones_the_hub_checks(build):
    from vmos import hubproto as HP
    body = os.urandom(300)
    msg = os.urandom(200)
    out = lines(java(build, "vectors", stdin=f"pack 3 {body.hex()} {VMOS_PUB.hex()}\npack 1 - {VMOS_PUB.hex()}\ntag {msg.hex()}\n"))
    assert bytes.fromhex(out[0].split(" ", 1)[1]) == HP.mb_pack(HP.MB_MSG, body, VMOS_PUB)
    assert bytes.fromhex(out[1].split(" ", 1)[1]) == HP.mb_pack(HP.MB_HELLO, b"", VMOS_PUB)
    assert bytes.fromhex(out[2].split(" ", 1)[1]) == HP.mb_tag(msg)


# ---- the whole round trip ---------------------------------------------------------------------------------------------------------------------------
class Phone:
    """The Java phone as a process: lines it prints go to a queue; what it is told goes to its input."""

    def __init__(self, build, rig, VP, s_vol, s_adm):
        self.p = subprocess.Popen(["java", *OPTS, "-cp", f"{build}:{':'.join(JARS)}", "org.vmos.admin.ApprovalInterop", "phone", "127.0.0.1", str(rig.phone_port()), VMOS_PUB.hex(), S.b64(VP), s_vol.hex(), s_adm.hex()],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
        self.q = queue.Queue()
        self.err = []
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=lambda: [self.err.append(x) for x in self.p.stderr], daemon=True).start()
        self.PP = S.unb64(self.expect("PP=")[3:], 32)

    def _read(self):
        for x in self.p.stdout:
            self.q.put(x.strip())

    def expect(self, prefix, seconds=20):
        end = time.time() + seconds
        while time.time() < end:
            try:
                x = self.q.get(timeout=0.5)
            except queue.Empty:
                continue
            if x.startswith(prefix):
                return x
        raise AssertionError(f"the pretend phone never said {prefix!r}; it said nothing else useful. stderr: {''.join(self.err)[-600:]}")

    def say(self, line):
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()

    def close(self):
        try:
            self.say("quit")
            self.p.wait(5)
        except Exception:
            self.p.kill()


@pytest.fixture
def trip(build, tmp_path):
    rig = Rig(tmp_path / "rig")
    rig.lanes(("a", PHONE_PUB, VMOS_PUB))
    site = Site(tmp_path / "site", seed=False)
    site.start()
    core, ap = site.core, site.core.approvals
    vp, VP = S.new_pair()
    s_vol, s_adm = os.urandom(32), os.urandom(32)
    phone = Phone(build, rig, VP, s_vol, s_adm)
    did = "p_java0001"
    core.vault.add_phone_slot(did, s_vol, s_adm, core.vault.admin_key(ADM))
    ap.conf["phones"][did] = {"name": "Java phone", "vp": S.b64(vp), "VP": S.b64(VP), "PP": S.b64(phone.PP), "wg_phone": base64.b64encode(PHONE_PUB).decode(), "host": "127.0.0.1", "port": rig.vmos_port(), "at": 0}
    ap._save()
    ap.ensure_running()
    phone.say("go")
    phone.expect("READY")
    assert wait_for(lambda: ap.peer.get(did, {}).get("ok_at"), 10), "VMOS did not reach the hub"
    t = type("T", (), {})()
    t.rig, t.site, t.core, t.ap, t.phone, t.did, t.s_vol, t.s_adm = rig, site, core, ap, phone, did, s_vol, s_adm
    yield t
    phone.close()
    ap.stop()
    site.stop()
    rig.close()


def finish(t, req, seconds=15):
    wait_for(lambda: t.ap.view(req)["state"] != "waiting", seconds)
    return t.ap.view(req)


def test_the_java_phone_unlocks_a_locked_vmos_through_the_real_hub(trip):
    t = trip
    t.core.lock()
    assert not t.core.vault.unlocked
    req = t.ap.get(t.ap.start_request("unlock", ip="192.168.1.77")["token"])
    ask = t.phone.expect("ASK ")
    assert f"p=unlock code={req['code']} " in ask and "ip=192.168.1.77" in ask
    assert req["code"] in ask.split("choices=")[1].split(" ")[0].split(",")
    t.phone.say("right")
    assert t.phone.expect("SENT ") == "SENT approved"
    assert finish(t, req)["state"] == "approved"
    did, secret = t.ap.take(req)
    assert did == t.did and secret == t.s_vol
    t.core.unlock_phone(did, secret)
    assert t.core.vault.unlocked


def test_a_wrong_pick_or_a_no_on_the_java_phone_leaves_vmos_locked(trip):
    t = trip
    t.core.lock()
    for cmd, said in (("wrong", "number picked on the phone"), ("deny", "said no on the phone")):
        req = t.ap.get(t.ap.start_request("unlock")["token"])
        t.phone.expect("ASK ")
        t.phone.say(cmd)
        t.phone.expect("SENT ")
        v = finish(t, req)
        assert v["state"] == "denied" and said in v["why"]
        assert not t.core.vault.unlocked
        time.sleep(4.1)                                                              # (VMOS spaces requests four seconds apart)


def test_the_java_phone_opens_an_admin_window_with_the_admin_secret_only(trip):
    t = trip
    req = t.ap.get(t.ap.start_request("admin", minutes=30)["token"])
    ask = t.phone.expect("ASK ")
    assert "p=admin" in ask and "min=30" in ask
    t.phone.say("right")
    t.phone.expect("SENT ")
    assert finish(t, req)["state"] == "approved"
    did, secret = t.ap.take(req)
    assert secret == t.s_adm
    key = t.core.vault.admin_key_phone(did, secret)
    assert key is not None


def test_a_secret_that_is_the_wrong_one_for_the_request_opens_nothing(trip):
    t = trip
    t.core.lock()
    req = t.ap.get(t.ap.start_request("unlock")["token"])
    t.phone.expect("ASK ")
    t.phone.say("wrongsecret")                                                      # the phone sends the admin secret for a request to unlock
    t.phone.expect("SENT ")
    assert finish(t, req)["state"] == "approved"                                    # VMOS cannot tell until it tries the secret on its own wrapped copy
    did, secret = t.ap.take(req)
    with pytest.raises(Exception):
        t.core.unlock_phone(did, secret)
    assert not t.core.vault.unlocked


def test_a_request_the_phone_never_answers_expires_and_the_next_one_still_works(trip):
    t = trip
    t.core.lock()
    first = t.ap.get(t.ap.start_request("unlock")["token"])
    t.phone.expect("ASK ")
    t.phone.say("ignore")
    first["exp"] = t.ap.now() - 1                                                   # (rather than wait two minutes)
    t.ap._tidy()
    assert t.ap.view(first)["state"] == "expired"
    time.sleep(4.1)
    second = t.ap.get(t.ap.start_request("unlock")["token"])
    t.phone.expect("ASK ")
    t.phone.say("right")
    t.phone.expect("SENT ")
    assert finish(t, second)["state"] == "approved"


def test_the_java_phone_opens_the_developers_page_request_with_the_admin_secret(trip):
    t = trip
    with pytest.raises(AP.ApprovalError):
        t.ap.start_request("dev")                                                    # an app that has not said it knows "dev" is not asked
    t.ap.set_caps(t.did, ["dev"])
    req = t.ap.get(t.ap.start_request("dev", ip="192.168.1.77")["token"])
    ask = t.phone.expect("ASK ")
    assert "p=dev" in ask and "min=0" in ask and "ip=192.168.1.77" in ask
    t.phone.say("right")
    t.phone.expect("SENT ")
    assert finish(t, req)["state"] == "approved"
    did, secret = t.ap.take(req)
    assert secret == t.s_adm and t.core.vault.admin_key_phone(did, secret) is not None


def test_the_java_phone_hears_an_update_notice_and_says_which_version_it_runs(trip, tmp_path):
    import json
    import zipfile
    t = trip
    tpl = tmp_path / "app-9.apk"
    with zipfile.ZipFile(tpl, "w") as z:
        z.writestr("assets/vmos-app.json", json.dumps({"package": "org.vmos.vpn", "code": 9, "name": "9.9", "notes": ""}))
    t.ap.template_path = tpl
    t.ap.set_caps(t.did, ["dev", "upd"], ver=5, name="1.4")
    assert t.ap.app_info(t.did)["state"] == "ready"
    t.ap._upd_at = 0.0
    t.ap._update_tick()
    said = t.phone.expect("NOTICE ")
    assert "v=9 " in said and "name=9.9 " in said and "ttl=150" in said
    assert t.phone.expect("SENT ") == "SENT notice"                                    # (no number, no fingerprint: nothing is asked of the person)
    assert wait_for(lambda: t.ap.conf["phones"][t.did].get("upd_acked") == 9, 10)
    assert t.ap.conf["phones"][t.did]["ver"] == 3                                     # the phone said which version it really runs
    assert t.ap.app_info(t.did)["state"] == "told"                                    # it has heard; it has not updated yet (3 is older than 9)
