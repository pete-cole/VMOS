"""VMOS's half of the cloud hub (vmos/hub.py and its web API): setting the hub up with its SSH identity pinned, how VMOS talks to it, the periodic "I am here", and the self-test that sends real
UDP packets through a real relay.

The hub itself is the real thing here: the real control command (run as a new process, the way sshd runs it) and the real relay on this computer's loopback. What is replaced is only the
SSH hop (a stand-in hands the request to the control command), and ssh-keyscan; the exact SSH command line VMOS builds is checked separately.
NOT exercised: a real SSH connection to a real cloud machine, and a cloud network rule."""
import base64
import dataclasses
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import hubkit
from conftest import ADM, VOL
from test_hub_install import KEY_RE
from test_hub_relay import Rig
from test_portal import FakeRuntime
from vmos import hub as hubmod
from vmos import hubproto as P
from vmos.api import create_app
from vmos.core import VMOS
from vmos.vault import AuthError
from vmos.hub import Hub, HubError

H = {"X-VMOS": "1"}


def host_key():
    """A real ed25519 host key as ssh-keyscan prints it, and its fingerprint as ssh-keygen (OpenSSH itself) computes it."""
    from cryptography.hazmat.primitives import serialization as S
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    pub = Ed25519PrivateKey.generate().public_key().public_bytes(S.Encoding.OpenSSH, S.PublicFormat.OpenSSH).decode()
    return pub


def keygen_fpr(pub_line, tmp):
    f = Path(tmp) / "k.pub"
    f.write_text(pub_line + "\n")
    return subprocess.run(["/usr/bin/ssh-keygen", "-lf", str(f), "-E", "sha256"], capture_output=True, text=True).stdout.split()[1]


@pytest.fixture
def core(cfg, tmp_path):
    c = VMOS(cfg, runtime=FakeRuntime(cfg))
    c.init(VOL, ADM)
    yield c
    try:
        c.lock()
    except Exception:
        pass


class Local:
    """Stands in for the SSH hop: gives the request to the real control command with the environment sshd would give it."""

    def __init__(self, ctl_dir, state, run_dir, conf, ip="127.0.0.1"):
        self.ctl, self.ip, self.calls = ctl_dir / "vmos_hub_ctl.py", ip, []
        self.env = {"PATH": os.environ["PATH"], "VMOS_HUB_STATE": str(state), "VMOS_HUB_STATS": str(run_dir / "stats.json"), "VMOS_HUB_CONF": str(conf)}

    def __call__(self, req, conf):
        self.calls.append(req)
        p = subprocess.run([sys.executable, "-I", "-B", str(self.ctl)], input=json.dumps(req).encode(), capture_output=True, timeout=20,
                           env={**self.env, "SSH_CONNECTION": f"{self.ip} 40000 10.0.0.5 22"})
        return p.stdout.decode()


class World:
    pass


@pytest.fixture
def world(core, tmp_path):
    """A real relay and control command on loopback, and a Hub set up to use them (already trusted)."""
    w = World()
    w.core, w.rig = core, Rig(tmp_path / "rig")
    w.rig.start_auto()
    w.run_dir = tmp_path / "rigrun"
    w.run_dir.mkdir()
    w.rig.mod.STATS_FILE = str(w.run_dir / "stats.json")
    w.local = Local(w.rig.dir, w.rig.state, w.run_dir, tmp_path / "rig" / ".." / "hub.conf")
    w.local.env["VMOS_HUB_CONF"] = w.rig.mod.CONF_FILE
    w.clock = {"t": 3_000_000.0}
    w.hub = Hub(core, now=lambda: w.clock["t"], transport=w.local, udp_wait=0.3)
    key = host_key()
    conf = w.hub._ssh_key(w.hub.conf())
    conf.update(host="127.0.0.1", ssh_port=22, hostkey=key, hostkey_fpr=hubmod.fingerprint_of(base64.b64decode(key.split()[1])), trusted=True, enabled=True)
    w.hub._save(conf)
    yield w
    w.rig.close()


def wait(cond, secs=5):
    end = time.time() + secs
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.05)
    return cond()


# ---- first set-up: the hub's identity ---------------------------------------------------------------------------------------------------------------
class Scan:
    """A stand-in for ssh-keyscan (and for nothing else: any other program is a test failure)."""

    def __init__(self, out="", exc=None):
        self.out, self.exc, self.calls = out, exc, []

    def __call__(self, cmd, **kw):
        assert cmd[0] == "ssh-keyscan", cmd
        self.calls.append(cmd)
        if self.exc:
            raise self.exc
        return subprocess.CompletedProcess(cmd, 0, self.out, "")


def test_setup_shows_the_hubs_fingerprint_and_trusts_nothing_yet(core, tmp_path):
    key = host_key()
    scan = Scan(f"# 203.0.113.9:22 SSH-2.0-OpenSSH_8.9\n203.0.113.9 {key}\n")
    hub = Hub(core, run=scan)
    o = hub.setup(" 203.0.113.9 ", 22, ADM)
    assert scan.calls[0][:6] == ["ssh-keyscan", "-4", "-t", "ed25519", "-p", "22"] and scan.calls[0][-1] == "203.0.113.9"
    assert o["configured"] is False and o["trusted"] is False and o["enabled"] is False
    assert o["pending"] == {"host": "203.0.113.9", "ssh_port": 22, "fingerprint": keygen_fpr(key, tmp_path)}                    # the same text OpenSSH itself prints
    assert o["status"]["state"] == "untrusted"
    # the key to give the hub is one the installer accepts, and its private half is nowhere in what the page gets
    assert KEY_RE.match(o["ssh_public"]) and o["ssh_public"].endswith(" vmos-hub")
    assert f'--vmos-key "{o["ssh_public"]}"' in o["install_command"] and "git clone" in o["install_command"] and "hub/install.sh" in o["install_command"]
    assert "PRIVATE" not in json.dumps(o) and "ssh_private" not in json.dumps(o)
    assert any(e.get("event") == "hub.hostkey.shown" and e.get("fingerprint") == o["pending"]["fingerprint"] for e in core.audit.read())      # what was shown is on record
    # the key is made once and stays
    again = hub.setup("203.0.113.9", 22, ADM)
    assert again["ssh_public"] == o["ssh_public"]


def test_the_install_command_can_be_shown_before_the_hub_exists(core):
    hub = Hub(core, run=Scan())
    assert hub.overview()["install_command"] == "" and hub.overview()["status"]["state"] == "unconfigured"
    with pytest.raises(AuthError):
        hub.prepare("nope")
    assert hub.conf() == {}
    o = hub.prepare(ADM)
    assert KEY_RE.match(o["ssh_public"]) and o["install_command"].endswith(f'--vmos-key "{o["ssh_public"]}"') and o["configured"] is False
    assert hub.prepare(ADM)["ssh_public"] == o["ssh_public"]                           # pressing it again does not make another key
    assert o["ssh_fpr"].startswith("SHA256:") and sum(1 for e in core.audit.read() if e.get("event") == "hub.key.created") == 1


def test_setup_needs_the_admin_password_and_changes_nothing_without_it(core):
    scan = Scan(f"203.0.113.9 {host_key()}\n")
    hub = Hub(core, run=scan)
    with pytest.raises(AuthError):
        hub.setup("203.0.113.9", 22, "wrong password")
    assert scan.calls == [] and hub.conf() == {}


@pytest.mark.parametrize("host", ["", "   ", "2001:db8::1", "[2001:db8::1]", "0.0.0.0", "224.0.0.1", "255.255.255.255", "999.1.1.1", "1.2.3", "a b", "a;b", "-bad.example", "bad-.example", "x" * 300,
                                  "host:22", "$(id)", "a.b.c/../", "例え.jp", "12345"])
def test_a_bad_hub_address_is_refused_before_anything_is_run(core, host):
    scan = Scan()
    with pytest.raises(HubError):
        Hub(core, run=scan).setup(host, 22, ADM)
    assert scan.calls == []


@pytest.mark.parametrize("port", [0, -1, 65536, "x", None, 1.5 * 0 - 1])
def test_a_bad_ssh_port_is_refused(core, port):
    with pytest.raises((HubError, ValueError)):
        Hub(core, run=Scan()).setup("203.0.113.9", port, ADM)


def test_good_names_and_addresses(core):
    for h in ("203.0.113.9", "hub.example.com", "Hub-1.Example.COM", "10.0.0.5", "127.0.0.1"):
        assert hubmod.check_host(h) == h.lower()


def test_what_the_scan_returns_is_checked(core):
    good = host_key()
    rsa = "ssh-rsa " + "A" * 372
    for out, why in (("", "did not answer"), ("# only a comment\n", "did not answer"), (f"h {rsa}\n", "ed25519"), (f"h ssh-ed25519 {'A' * 68}\n", "not an ed25519"), ("h ssh-ed25519 short\n", "ed25519"),
                     (f"h ssh-ed25519 {good.split()[1][:-4]}!!!!\n", "ed25519")):
        with pytest.raises(HubError, match=why):
            Hub(core, run=Scan(out)).setup("203.0.113.9", 22, ADM)
    with pytest.raises(HubError, match="did not answer"):
        Hub(core, run=Scan(exc=subprocess.TimeoutExpired("x", 1))).setup("203.0.113.9", 22, ADM)
    with pytest.raises(HubError, match="OpenSSH is not installed"):
        Hub(core, run=Scan(exc=FileNotFoundError())).setup("203.0.113.9", 22, ADM)


def test_trusting_needs_the_fingerprint_that_was_shown_and_the_admin_password(core, tmp_path):
    key = host_key()
    hub = Hub(core, run=Scan(f"203.0.113.9 {key}\n"))
    pend = hub.setup("203.0.113.9", 2222, ADM)["pending"]
    for bad in ("", "SHA256:nope", pend["fingerprint"][:-1], pend["fingerprint"] + " "):
        with pytest.raises(HubError, match="not the fingerprint"):
            hub.trust(bad, ADM)
    with pytest.raises(AuthError):
        hub.trust(pend["fingerprint"], "wrong")
    assert hub.conf().get("trusted") is None
    # a second scan shows another key (someone is in the way): the old fingerprint cannot be used any more
    hub.run = Scan(f"203.0.113.9 {host_key()}\n")
    hub.setup("203.0.113.9", 2222, ADM)
    with pytest.raises(HubError, match="not the fingerprint"):
        hub.trust(pend["fingerprint"], ADM)
    # the right one: trusted, switched on, and what is pinned is exactly that key
    hub.run = Scan(f"203.0.113.9 {key}\n")
    pend = hub.setup("203.0.113.9", 2222, ADM)["pending"]
    hub.transport = lambda req, conf: json.dumps({"ok": True, "proto": 1, "version": "1.0", "ports": [51800, 51899], "max_lanes": 50, "relay_active": False, "ip": "203.0.113.5"})
    o = hub.trust(pend["fingerprint"], ADM)
    c = hub.conf()
    assert c["trusted"] and c["enabled"] and c["host"] == "203.0.113.9" and c["ssh_port"] == 2222 and c["hostkey"] == key and c["hostkey_fpr"] == pend["fingerprint"] and "pending" not in c
    assert o["trusted"] and o["pending"] is None and o["hostkey_fpr"] == pend["fingerprint"]


def test_the_page_never_gets_a_private_key(world):
    o = world.hub.overview()
    text = json.dumps(o)
    conf = world.hub.conf()
    assert conf["ssh_private"].strip().splitlines()[1] not in text
    world.hub.vmos_pub()
    text = json.dumps(world.hub.overview())
    assert world.hub.conf()["wg_private"] not in text and o["vmos_pub"] == "" and json.loads(text)["vmos_pub"] == world.hub.conf()["wg_pub"]


def test_forget_and_new_key_need_the_password_typed(world, core):
    hub = world.hub
    old = hub.conf()["ssh_public"]
    with pytest.raises(AuthError):
        hub.forget("")                                                               # an open admin window is not enough for this
    with pytest.raises(AuthError):
        hub.rotate_key("")
    o = hub.rotate_key(ADM)
    assert o["ssh_public"] != old and o["enabled"] is False and o["trusted"] is True and KEY_RE.match(o["ssh_public"])
    wg = hub.vmos_pub()
    o = hub.forget(ADM)
    assert o["configured"] is False and o["trusted"] is False and o["ssh_public"] == "" and o["host"] == ""
    assert hub.conf() == {k: v for k, v in hub.conf().items() if k in ("wg_private", "wg_pub")} and hub.vmos_pub() == wg      # phones keep their VMOS key


def test_switching_off_and_on(world):
    hub = world.hub
    assert hub.set_enabled(False, ADM)["enabled"] is False
    assert hub.overview()["status"]["state"] == "off"
    assert hub.set_enabled(True, ADM)["enabled"] is True
    with pytest.raises(AuthError):
        hub.set_enabled(False, "nope")
    hub.forget(ADM)
    with pytest.raises(HubError, match="Set the hub up first"):
        hub.set_enabled(True, ADM)


# ---- the SSH command line -------------------------------------------------------------------------------------------------------------------------------
class SshSpy:
    def __init__(self, out='{"ok": true}\n', rc=0, err=""):
        self.out, self.rc, self.err, self.seen = out, rc, err, []

    def __call__(self, cmd, **kw):
        assert cmd[0] == "ssh", cmd
        opts = [cmd[i + 1] for i, x in enumerate(cmd) if x == "-o"]
        key = Path(cmd[cmd.index("-i") + 1])
        kh = next(x.split("=", 1)[1] for x in opts if x.startswith("UserKnownHostsFile="))
        self.seen.append({"cmd": cmd, "opts": opts, "key_text": key.read_text(), "key_mode": key.stat().st_mode & 0o777, "key_path": key, "known_hosts": Path(kh).read_text(), "input": kw.get("input"), "env": kw.get("env")})
        return subprocess.CompletedProcess(cmd, self.rc, self.out, self.err)


@pytest.fixture
def sshhub(core):
    spy = SshSpy()
    hub = Hub(core, run=spy)
    key = host_key()
    conf = hub._ssh_key(hub.conf())
    conf.update(host="203.0.113.9", ssh_port=22, hostkey=key, hostkey_fpr="SHA256:x", trusted=True, enabled=True)
    hub._save(conf)
    hub.spy, hub.key = spy, key
    return hub


def test_the_ssh_command_pins_everything(sshhub):
    sshhub._call({"cmd": "hello"})
    s = sshhub.spy.seen[0]
    cmd, opts = s["cmd"], s["opts"]
    assert cmd[:3] == ["ssh", "-4", "-T"] and cmd[-1] == "vmoshub@203.0.113.9" and cmd[cmd.index("-p") + 1] == "22"
    for must in ("StrictHostKeyChecking=yes", "BatchMode=yes", "IdentitiesOnly=yes", "PasswordAuthentication=no", "KbdInteractiveAuthentication=no", "HostKeyAlgorithms=ssh-ed25519", "ForwardAgent=no",
                 "ClearAllForwardings=yes", "GlobalKnownHostsFile=/dev/null", "ConnectTimeout=10", "RequestTTY=no"):
        assert must in opts, must
    assert s["known_hosts"] == f"203.0.113.9 {sshhub.key}\n"                                       # only the key that was trusted, for this machine only
    assert s["key_mode"] == 0o600 and s["key_text"].startswith("-----BEGIN OPENSSH PRIVATE KEY-----")
    assert json.loads(s["input"]) == {"cmd": "hello"}                                              # the request goes in on standard input, not on the command line
    assert not any("PRIVATE" in a or sshhub.conf()["ssh_private"][40:80] in a for a in cmd)
    assert sshhub.conf()["ssh_private"][40:80] not in json.dumps(s["env"])
    # the private file is gone straight after, and overwritten first
    assert not s["key_path"].exists() and not s["key_path"].parent.exists()


def test_a_port_other_than_22_is_written_the_way_known_hosts_wants_it(sshhub):
    conf = sshhub.conf()
    conf["ssh_port"] = 2222
    sshhub._save(conf)
    sshhub._call({"cmd": "hello"})
    s = sshhub.spy.seen[0]
    assert s["known_hosts"] == f"[203.0.113.9]:2222 {sshhub.key}\n" and s["cmd"][s["cmd"].index("-p") + 1] == "2222"


@pytest.mark.parametrize("err,rc,words", [
    ("@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@", 255, "not the hub VMOS trusted"), ("Host key verification failed.", 255, "not the hub VMOS trusted"),
    ("vmoshub@203.0.113.9: Permission denied (publickey).", 255, "did not accept VMOS's key"), ("ssh: connect to host 203.0.113.9 port 22: Connection refused", 255, "could not reach the hub"),
    ("ssh: connect to host x port 22: Connection timed out", 255, "TCP port 22"), ("something odd", 255, "something odd"), ("", 255, "did not answer")])
def test_ssh_failures_are_explained(sshhub, err, rc, words):
    sshhub.spy.rc, sshhub.spy.err, sshhub.spy.out = rc, err, ""
    with pytest.raises(HubError, match=words):
        sshhub._call({"cmd": "hello"})


def test_what_the_hub_answers_is_checked(sshhub):
    for out, why in (("not json\n", "could not be understood"), ("\n", "could not be understood"), ("[1]\n", "could not be understood"), ('{"x": 1}\n', "could not be understood"),
                     ('{"ok": false, "error": "The request is too large."}\n', "too large"), ('{"ok": false}\n', "The hub refused")):
        sshhub.spy.out = out
        with pytest.raises(HubError, match=why):
            sshhub._call({"cmd": "hello"})
    sshhub.spy.out = json.dumps({"ok": True, "proto": 2, "version": "9", "ports": [1, 2], "max_lanes": 1, "relay_active": True})
    with pytest.raises(HubError, match="speaks version 2"):
        sshhub._hello()
    sshhub.run = lambda *a, **k: (_ for _ in ()).throw(subprocess.TimeoutExpired("ssh", 25))
    with pytest.raises(HubError, match="did not answer in time"):
        sshhub._call({"cmd": "hello"})
    sshhub.run = lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError())
    with pytest.raises(HubError, match="OpenSSH is not installed"):
        sshhub._call({"cmd": "hello"})


def test_nothing_is_sent_to_an_untrusted_hub(core):
    spy = SshSpy()
    hub = Hub(core, run=spy)
    with pytest.raises(HubError, match="not set up"):
        hub._call({"cmd": "hello"})
    conf = hub._ssh_key(hub.conf())
    conf.update(host="203.0.113.9", pending={"host": "203.0.113.9", "ssh_port": 22, "key": host_key(), "fpr": "SHA256:x", "at": 1})
    hub._save(conf)                                                                          # a host that was only looked at
    with pytest.raises(HubError, match="not set up"):
        hub._call({"cmd": "hello"})
    assert spy.seen == []


# ---- lanes -------------------------------------------------------------------------------------------------------------------------------------------------
def test_lanes_carry_public_keys_only_and_come_back_with_ports(world):
    hub, rig = world.hub, world.rig
    phone = hubkit.b64(hubkit.pubkey(5))
    out = hub.set_lanes({"p-anna": phone})
    assert out == {"p-anna": {"phone_port": rig.base, "vmos_port": rig.base + 1}}
    sent = json.dumps(world.local.calls)
    assert hub.vmos_pub() in sent and phone in sent
    for secret in (hub.conf()["wg_private"], hub.conf()["ssh_private"][40:80]):
        assert secret not in sent
    assert [c["cmd"] for c in world.local.calls] == ["set-lanes"]
    # the same call again changes nothing, and a second phone gets the next pair
    out2 = hub.set_lanes({"p-anna": phone, "p-ben": hubkit.b64(hubkit.pubkey(6))})
    assert out2["p-anna"] == out["p-anna"] and out2["p-ben"]["phone_port"] == rig.base + 2
    assert [x["id"] for x in hub.desired_lanes()] == ["p-anna", "p-ben"]
    assert wait(lambda: set(rig.relay.lanes) == {"p-anna", "p-ben"})


def test_lane_input_is_checked(world):
    hub = world.hub
    for bad in ({"a b": hubkit.b64(hubkit.pubkey(1))}, {"x": "not a key"}, {"selftest": hubkit.b64(hubkit.pubkey(1))}, {"x" * 30: hubkit.b64(hubkit.pubkey(1))}):
        with pytest.raises((HubError, P.ProtoError)):
            hub.set_lanes(bad)
    assert world.local.calls == [] and hub.desired_lanes() == []


# ---- the periodic part ----------------------------------------------------------------------------------------------------------------------------------
class Recorder:
    def __init__(self, answers=None, fail=False):
        self.calls, self.fail, self.answers = [], fail, answers or {}

    def __call__(self, req, conf):
        self.calls.append(req)
        if self.fail:
            raise HubError("The hub did not answer in time.")
        return json.dumps(self.answers.get(req["cmd"], {"ok": True, "ip": "203.0.113.5", "relay_active": True, "stats": {"uptime": 5, "lanes": {}}, "lanes": {}}))


def beat(hub, w):
    hub.tick()
    assert wait(lambda: not hub.busy)


def test_the_hub_hears_from_vmos_every_two_minutes_and_not_before(world):
    hub, w = world.hub, world
    rec = hub.transport = Recorder({"hello": HELLO})
    w.clock["t"] += 1000
    beat(hub, w)
    assert [c["cmd"] for c in rec.calls][:1] == ["heartbeat"] and hub.st["state"] == "ok" and hub.st["seen_ip"] == "203.0.113.5" and hub.st["relay_active"] is True
    n = len(rec.calls)                                                                  # (the first beat also asked for the hub's version)
    w.clock["t"] += 119
    beat(hub, w)
    assert len(rec.calls) == n                                                          # not yet
    w.clock["t"] += 2
    beat(hub, w)
    assert len(rec.calls) == n + 1 and rec.calls[-1]["cmd"] == "heartbeat"
    hub.set_enabled(False, ADM)
    w.clock["t"] += 500
    beat(hub, w)
    assert len(rec.calls) == n + 1                                                      # switched off: silent


def test_a_hub_that_goes_quiet_is_noticed_once_and_its_return_too(world, core):
    hub, w = world.hub, world
    hub.transport = Recorder()
    w.clock["t"] += 1000
    beat(hub, w)
    hub.transport = Recorder(fail=True)
    for _ in range(3):
        w.clock["t"] += 200
        beat(hub, w)
    assert hub.st["state"] == "down" and "did not answer" in hub.st["error"]
    hub.transport = Recorder()
    w.clock["t"] += 200
    beat(hub, w)
    assert hub.st["state"] == "ok" and hub.st["error"] == ""
    events = [e.get("event") for e in core.audit.read()]
    assert events.count("hub.down") == 1 and events.count("hub.up") == 1                  # one line when it went quiet, one when it came back: not one per try


def test_a_reinstalled_hub_is_given_its_lanes_again(world):
    hub, w = world.hub, world
    hub.set_lanes({"p-anna": hubkit.b64(hubkit.pubkey(5))})
    rec = hub.transport = Recorder({"hello": HELLO, "status": {"ok": True, "relay_active": True, "stats": {"uptime": 3, "lanes": {}}}, "set-lanes": {"ok": True, "lanes": {}}})
    w.clock["t"] += 1000
    beat(hub, w)
    assert [c["cmd"] for c in rec.calls] == ["heartbeat", "hello", "status", "set-lanes"]
    assert [x["id"] for x in rec.calls[-1]["lanes"]] == ["p-anna"]
    # when the hub already has them nothing is sent
    rec2 = hub.transport = Recorder({"status": {"ok": True, "relay_active": True, "stats": {"uptime": 3, "lanes": {"p-anna": {"phone_in": 1}}}}})
    for _ in range(hubmod.RECONCILE_EVERY):
        w.clock["t"] += 200
        beat(hub, w)
    assert "set-lanes" not in [c["cmd"] for c in rec2.calls]


def test_the_page_gets_counters_but_no_addresses(world):
    hub, w = world.hub, world
    hub.set_lanes({"p-anna": hubkit.b64(hubkit.pubkey(5))})
    lane = {"phone_in": 4, "phone_out": 3, "vmos_in": 3, "vmos_out": 4, "bytes_up": 99, "bytes_down": 88, "junk": 1, "limited": 0, "foreign": 0, "phone_age": 2.0, "vmos_age": 3.0, "phone_port": 51800, "vmos_port": 51801, "phone_addr": "9.9.9.9"}
    hub.transport = Recorder({"status": {"ok": True, "relay_active": True, "stats": {"uptime": 7, "lanes": {"p-anna": lane, "selftest": lane}}}})
    w.clock["t"] += 1000
    beat(hub, w)
    s = hub.overview()["status"]["stats"]
    assert s["uptime"] == 7 and set(s["lanes"]) == {"p-anna"} and s["lanes"]["p-anna"]["bytes_up"] == 99 and "9.9.9.9" not in json.dumps(s) and "phone_port" not in s["lanes"]["p-anna"]


# ---- the self-test against a real relay -----------------------------------------------------------------------------------------------------------------
def test_the_check_sends_real_packets_through_the_relay_both_ways(world):
    hub, rig = world.hub, world.rig
    t0 = time.time()
    o = hub.check(force=True)
    st = o["selftest"]
    assert st["ok"] is True and st["hint"] == "" and all(s["ok"] for s in st["steps"]) and len(st["steps"]) == 4, st
    assert any("comes out on VMOS's side" in s["name"] and "ms" in s["detail"] for s in st["steps"])
    assert o["status"]["state"] == "ok" and o["status"]["version"] == P.HUB_VERSION and o["status"]["ports"] == [rig.base, rig.base + 9] and o["status"]["relay_active"] is True
    assert o["status"]["seen_ip"] == "127.0.0.1"
    assert time.time() - t0 < 10
    # the test lane was removed again, and the hub keeps only the real lanes
    assert wait(lambda: "selftest" not in rig.relay.lanes)
    assert json.loads((rig.state / "lanes.json").read_text())["lanes"] == []
    assert [c["cmd"] for c in world.local.calls][:4] == ["hello", "heartbeat", "set-lanes", "status"][:3] + [world.local.calls[3]["cmd"]]


def test_the_check_does_not_disturb_real_lanes(world):
    hub, rig = world.hub, world.rig
    out = hub.set_lanes({"p-anna": hubkit.b64(hubkit.pubkey(5))})
    assert wait(lambda: "p-anna" in rig.relay.lanes)
    st = hub.check(force=True)["selftest"]
    assert st["ok"], st
    assert out["p-anna"]["phone_port"] == rig.base                                       # same port as before; the test lane took another pair
    assert wait(lambda: set(rig.relay.lanes) == {"p-anna"})


def test_a_relay_that_is_not_running_is_reported_as_that(world):
    world.rig.auto.cancel()
    world.rig.auto = None
    try:
        os.unlink(world.run_dir / "stats.json")
    except OSError:
        pass
    o = world.hub.check(force=True)
    st = o["selftest"]
    assert st["ok"] is False and "systemctl status vmos-hub-relay" in st["hint"] and o["status"]["relay_active"] is False
    assert [s["ok"] for s in st["steps"]] == [True, False]


def test_blocked_udp_is_reported_with_the_cloud_rule_to_look_at(world, tmp_path):
    # the relay runs but its range is somewhere else than the hub tells VMOS: packets sent to the hub's ports reach nothing, as when the cloud network rule drops them
    rig = world.rig
    conf = Path(rig.mod.CONF_FILE)
    other = hubkit.free_even_block(10)
    world.local.env["VMOS_HUB_CONF"] = str(tmp_path / "ctl.conf")
    (tmp_path / "ctl.conf").write_text(f"PORT_MIN={other}\nPORT_MAX={other + 9}\n")
    assert conf.exists()
    o = world.hub.check(force=True)
    st = o["selftest"]
    assert st["ok"] is False and "Security List" in st["hint"] and f"{other}-{other + 9}" in st["hint"] and "UDP" in st["hint"]
    assert [s["ok"] for s in st["steps"][:2]] == [True, True] and not any(s["ok"] for s in st["steps"][2:])


def test_packets_from_another_address_than_ssh_came_from_are_explained(world):
    world.local.ip = "127.0.0.2"                                                           # what the hub saw SSH come from; the test packets leave from 127.0.0.1
    o = world.hub.check(force=True)
    st = o["selftest"]
    assert st["ok"] is False and "not from the address your SSH connection came from (127.0.0.2)" in st["hint"], st


def test_a_hub_that_cannot_be_reached_is_reported(world):
    world.hub.transport = Recorder(fail=True)
    o = world.hub.check(force=True)
    assert o["status"]["state"] == "down" and o["selftest"]["ok"] is False and "did not answer" in o["selftest"]["steps"][0]["detail"]


def test_a_hub_with_another_protocol_is_refused(world):
    world.hub.transport = Recorder({"hello": {"ok": True, "proto": 99, "version": "9", "ports": [1, 2], "max_lanes": 1, "relay_active": True}})
    o = world.hub.check(force=True)
    assert o["status"]["state"] == "down" and "speaks version 99" in o["status"]["error"]


def test_the_test_button_cannot_be_pressed_in_a_row(world):
    world.hub.check()
    with pytest.raises(HubError, match="Wait a few seconds"):
        world.hub.check()
    world.clock["t"] += 20
    world.hub.check()


# ---- wiring and the web API ---------------------------------------------------------------------------------------------------------------------------
def test_the_core_makes_a_hub_for_the_live_site_only(cfg, tmp_path, core):
    assert isinstance(core.hub, Hub)
    scfg = dataclasses.replace(cfg, staging=True, vault_dir=tmp_path / "svault", run_dir=tmp_path / "srun", ram_dir=tmp_path / "sram")
    sc = VMOS(scfg, runtime=FakeRuntime(scfg))
    sc.init(VOL, ADM)
    try:
        assert sc.hub is None
    finally:
        sc.lock()
    h = core.hub
    core.lock()
    assert core.hub is None
    core.hub = h


@pytest.fixture
def web(core):
    app = create_app(core.cfg, core)
    c = TestClient(app, base_url="https://testserver")
    c.headers.update(H)
    assert c.post("/api/unlock", json={"volume_password": VOL}).status_code == 200
    return c


def test_the_api_walks_through_setup_trust_and_check(web, core):
    core.hub.run = Scan(f"203.0.113.9 {host_key()}\n")
    r = web.get("/api/fw/hub")
    assert r.status_code == 200 and r.json()["available"] and r.json()["configured"] is False and r.json()["status"]["state"] == "unconfigured"
    assert web.post("/api/fw/hub/prepare", json={"admin_password": ADM}).json()["install_command"].startswith("git clone ")
    assert web.post("/api/fw/hub/setup", json={"host": "203.0.113.9", "ssh_port": 22, "admin_password": "wrong"}).status_code in (400, 401, 403)
    r = web.post("/api/fw/hub/setup", json={"host": "203.0.113.9", "ssh_port": 22, "admin_password": ADM})
    assert r.status_code == 200 and r.json()["pending"]["host"] == "203.0.113.9"
    fp = r.json()["pending"]["fingerprint"]
    assert web.post("/api/fw/hub/trust", json={"fingerprint": "SHA256:wrong", "admin_password": ADM}).status_code == 400
    core.hub.transport = Recorder({"hello": {"ok": True, "proto": 1, "version": "1.0", "ports": [51800, 51899], "max_lanes": 50, "relay_active": False}})
    r = web.post("/api/fw/hub/trust", json={"fingerprint": fp, "admin_password": ADM})
    assert r.status_code == 200 and r.json()["trusted"] and r.json()["enabled"]
    assert r.json()["selftest"]["ok"] is False                                         # (the stand-in hub never makes the test lane)
    assert web.post("/api/fw/hub/enabled", json={"enabled": False, "admin_password": ADM}).json()["enabled"] is False
    assert web.post("/api/fw/hub/rotate-key", json={"admin_password": ADM}).status_code == 200
    r = web.post("/api/fw/hub/forget", json={"admin_password": ADM})
    assert r.status_code == 200 and r.json()["configured"] is False


def test_the_api_checks_its_input_and_needs_a_signed_in_console(web, core):
    for b in ({"host": "", "ssh_port": 22}, {"host": "x" * 400, "ssh_port": 22}, {"host": "1.2.3.4", "ssh_port": 0}, {"host": "1.2.3.4", "ssh_port": "x"}, {"ssh_port": 22}):
        assert web.post("/api/fw/hub/setup", json=b).status_code in (400, 422), b
    assert web.post("/api/fw/hub/trust", json={}).status_code in (400, 422)
    assert web.post("/api/fw/hub/check").status_code == 400                                 # nothing set up yet: a plain sentence, not a crash
    anon = TestClient(web.app, base_url="https://testserver")
    anon.headers.update(H)
    for m, u in (("get", "/api/fw/hub"), ("post", "/api/fw/hub/prepare"), ("post", "/api/fw/hub/setup"), ("post", "/api/fw/hub/trust"), ("post", "/api/fw/hub/check"), ("post", "/api/fw/hub/enabled"), ("post", "/api/fw/hub/forget"), ("post", "/api/fw/hub/rotate-key")):
        assert getattr(anon, m)(u, **({"json": {}} if m == "post" else {})).status_code in (401, 403), u


def test_the_staging_zone_shows_the_card_but_never_connects(cfg, tmp_path):
    scfg = dataclasses.replace(cfg, staging=True, vault_dir=tmp_path / "svault", run_dir=tmp_path / "srun", ram_dir=tmp_path / "sram")
    sc = VMOS(scfg, runtime=FakeRuntime(scfg))
    sc.init(VOL, ADM)
    try:
        app = create_app(scfg, sc)
        c = TestClient(app, base_url="https://testserver")
        c.headers.update(H)
        assert c.post("/api/unlock", json={"volume_password": VOL}).status_code == 200
        r = c.get("/api/fw/hub")
        assert r.status_code == 200 and r.json()["available"] is False and "Hot Staging Zone" in r.json()["reason"]
        for u, b in (("/api/fw/hub/prepare", {"admin_password": ADM}), ("/api/fw/hub/setup", {"host": "1.2.3.4", "ssh_port": 22, "admin_password": ADM}), ("/api/fw/hub/trust", {"fingerprint": "SHA256:x", "admin_password": ADM}), ("/api/fw/hub/check", {}),
                     ("/api/fw/hub/enabled", {"enabled": True, "admin_password": ADM}), ("/api/fw/hub/forget", {"admin_password": ADM}), ("/api/fw/hub/rotate-key", {"admin_password": ADM})):
            r = c.post(u, json=b)
            assert r.status_code == 400 and "Hot Staging Zone" in r.json()["error"], u
    finally:
        sc.lock()


def test_a_locked_vault_gives_a_plain_answer(web, core):
    core.lock()
    r = web.get("/api/fw/hub")
    assert r.status_code in (400, 401, 403)


def test_a_hub_that_lies_about_its_lanes_is_not_believed(world):
    hub = world.hub
    for answer in ({"ok": True}, {"ok": True, "lanes": []}, {"ok": True, "lanes": {"selftest": {"phone_port": 22, "vmos_port": 23}}}, {"ok": True, "lanes": {"selftest": {"phone_port": "x", "vmos_port": 5000}}},
                   {"ok": True, "lanes": {"selftest": {"phone_port": True, "vmos_port": 5000}}}, {"ok": True, "lanes": {"bad id": {"phone_port": 5000, "vmos_port": 5001}}}, {"ok": True, "lanes": {"selftest": 5}}):
        hub.transport = Recorder({"set-lanes": answer})
        with pytest.raises(HubError, match="could not be understood"):
            hub.set_lanes({"p-anna": hubkit.b64(hubkit.pubkey(5))})
    hub.transport = Recorder({"set-lanes": {"ok": True, "lanes": {}}, "hello": {"ok": True, "proto": 1, "version": "1.0", "ports": [51800, 51899], "max_lanes": 50, "relay_active": True}})
    st = hub.check(force=True)["selftest"]
    assert st["ok"] is False and any("did not make the test lane" in s["detail"] for s in st["steps"])


def test_the_beat_runs_in_a_thread_of_its_own_and_finishes(world):
    hub, w = world.hub, world
    hub.transport = Recorder()
    w.clock["t"] += 1000
    before = threading.active_count()
    hub.tick()
    assert wait(lambda: not hub.busy) and wait(lambda: threading.active_count() <= before)


HELLO = {"ok": True, "proto": 1, "version": "1.1", "ports": [51800, 51899], "max_lanes": 50}


def test_the_first_beat_after_start_reads_the_hubs_version_so_nobody_has_to_press_test(world):
    hub, w = world.hub, world
    rec = hub.transport = Recorder({"hello": HELLO})
    w.clock["t"] += 1000
    assert hub.st["version"] == ""                                                    # a fresh start knows nothing: the version is kept in memory only
    beat(hub, w)
    assert hub.st["version"] == "1.1" and hub.st["ports"] == [51800, 51899] and hub.st["max_lanes"] == 50 and [c["cmd"] for c in rec.calls][:2] == ["heartbeat", "hello"]
    n = len(rec.calls)
    w.clock["t"] += 121
    beat(hub, w)
    assert [c["cmd"] for c in rec.calls[n:]][:1] == ["heartbeat"] and "hello" not in [c["cmd"] for c in rec.calls[n:]]      # not on every beat


def test_a_hub_updated_while_vmos_runs_is_noticed_on_a_later_beat(world):
    hub, w = world.hub, world
    hub.transport = Recorder({"hello": dict(HELLO, version="1.0")})
    w.clock["t"] += 1000
    beat(hub, w)
    assert hub.st["version"] == "1.0"
    hub.transport = Recorder({"hello": HELLO})
    for _ in range(5):                                                                 # the version is looked at again every fifth beat
        w.clock["t"] += 121
        beat(hub, w)
    assert hub.st["version"] == "1.1"


def test_a_hub_that_will_not_say_its_version_leaves_it_unknown_and_the_beat_goes_on(world):
    hub, w = world.hub, world
    hub.transport = Recorder({"hello": {"ok": True, "proto": 99, "version": "9"}})      # speaks another language: refused, never believed
    w.clock["t"] += 1000
    beat(hub, w)
    assert hub.st["version"] == "" and hub.st["state"] == "ok"


def test_learn_version_asks_the_hub_now_only_when_it_has_to(world):
    hub = world.hub
    rec = hub.transport = Recorder({"hello": HELLO})
    assert hub.learn_version() == "1.1" and [c["cmd"] for c in rec.calls] == ["hello"]
    assert hub.learn_version() == "1.1" and len(rec.calls) == 1                         # known: no second question
    hub.st["version"] = ""
    hub.transport = Recorder(fail=True)
    assert hub.learn_version() == ""                                                    # not answering: unknown, never a guess
    hub.transport = Recorder({"hello": HELLO})
    conf = hub.conf()
    conf["enabled"] = False
    hub._save(conf)
    assert hub.learn_version() == "" and hub.transport.calls == []                      # switched off: nothing is asked
