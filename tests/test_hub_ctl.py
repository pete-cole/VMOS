"""The hub's control command (hub/vmos_hub_ctl.py), run the way sshd runs it: a new python process (-I -B), one JSON request on standard input, SSH_CONNECTION in its
environment, one JSON answer on standard output. The relay then reads what it wrote, so the last test joins the two."""
import json
import os
import stat
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

import hubkit
from vmos import hubproto as P

PUBS = lambda n: {"phone_pub": hubkit.b64(hubkit.pubkey(10 + n)), "vmos_pub": hubkit.b64(hubkit.pubkey(100 + n))}   # noqa: E731


class Hub:
    def __init__(self, tmp_path, lo=51800, hi=51899):
        self.dir = hubkit.lay_out(tmp_path / "lib")
        self.state, self.run = tmp_path / "state", tmp_path / "run"
        self.state.mkdir(), self.run.mkdir()
        self.conf = tmp_path / "hub.conf"
        self.conf.write_text(f"PORT_MIN={lo}\nPORT_MAX={hi}\n")
        self.env = {"PATH": os.environ["PATH"], "VMOS_HUB_STATE": str(self.state), "VMOS_HUB_STATS": str(self.run / "stats.json"), "VMOS_HUB_CONF": str(self.conf),
                    "SSH_CONNECTION": "203.0.113.9 50222 10.0.0.5 22"}

    def ask(self, req, env=None, raw=None):
        data = raw if raw is not None else json.dumps(req).encode()
        p = subprocess.run([sys.executable, "-I", "-B", str(self.dir / "vmos_hub_ctl.py")], input=data, capture_output=True, env={**self.env, **(env or {})}, timeout=20)
        out = json.loads(p.stdout.decode()) if p.stdout.strip() else None
        return out, p.returncode, p.stderr.decode()

    def lanes(self, *ids, **kw):
        return self.ask({"cmd": "set-lanes", "lanes": [{"id": i, **PUBS(n)} for n, i in enumerate(ids)]}, **kw)


@pytest.fixture
def hub(tmp_path):
    return Hub(tmp_path)


def test_hello(hub):
    out, rc, err = hub.ask({"cmd": "hello"})
    assert rc == 0 and err == "" and out == {"ok": True, "proto": 1, "version": P.HUB_VERSION, "ports": [51800, 51899], "max_lanes": 50, "relay_active": False}
    (hub.run / "stats.json").write_text("{}")                                       # the relay wrote its counters a moment ago
    assert hub.ask({"cmd": "hello"})[0]["relay_active"] is True
    old = time.time() - 600
    os.utime(hub.run / "stats.json", (old, old))                                    # ... ten minutes ago: not running
    assert hub.ask({"cmd": "hello"})[0]["relay_active"] is False


def test_a_missing_or_wrong_conf_gives_the_default_ports(hub):
    hub.conf.write_text("PORT_MIN=51801\nPORT_MAX=51899\n")
    assert hub.ask({"cmd": "hello"})[0]["ports"] == [51800, 51899]
    hub.conf.unlink()
    assert hub.ask({"cmd": "hello"})[0]["ports"] == [51800, 51899]
    hub.conf.write_text("PORT_MIN=2000\nPORT_MAX=2005\nJUNK=1\n")
    out = hub.ask({"cmd": "hello"})[0]
    assert out["ports"] == [2000, 2005] and out["max_lanes"] == 3


def test_heartbeat_records_where_vmos_connected_from(hub):
    out, rc, _ = hub.ask({"cmd": "heartbeat"})
    assert rc == 0 and out["ok"] and out["ip"] == "203.0.113.9"
    rec = json.loads((hub.state / "vmos-ip").read_text())
    assert rec["ip"] == "203.0.113.9" and abs(rec["at"] - time.time()) < 10
    assert stat.S_IMODE((hub.state / "vmos-ip").stat().st_mode) == 0o640           # the relay's group can read it, nobody else
    hub.ask({"cmd": "heartbeat"}, env={"SSH_CONNECTION": "198.51.100.4 1 10.0.0.5 22"})
    assert json.loads((hub.state / "vmos-ip").read_text())["ip"] == "198.51.100.4"


def test_heartbeat_cannot_be_given_an_address_in_the_request(hub):
    out, _, _ = hub.ask({"cmd": "heartbeat", "ip": "192.0.2.77", "SSH_CONNECTION": "192.0.2.77 1 2 3"})
    assert out["ip"] == "203.0.113.9"                                                # only what sshd itself says counts


def test_heartbeat_refuses_ipv6_and_a_missing_address_and_leaves_the_old_one(hub):
    hub.ask({"cmd": "heartbeat"})
    for bad in ("2001:db8::1 5 2001:db8::2 22", "", "garbage"):
        out, rc, _ = hub.ask({"cmd": "heartbeat"}, env={"SSH_CONNECTION": bad})
        assert rc == 0 and out["ok"] is False and out["error"]
    assert json.loads((hub.state / "vmos-ip").read_text())["ip"] == "203.0.113.9"
    env = dict(hub.env)
    del env["SSH_CONNECTION"]
    p = subprocess.run([sys.executable, "-I", "-B", str(hub.dir / "vmos_hub_ctl.py")], input=b'{"cmd":"heartbeat"}', capture_output=True, env=env)
    assert json.loads(p.stdout)["ok"] is False


def test_set_lanes_chooses_ports_and_keeps_them(hub):
    out, rc, _ = hub.lanes("p1", "p2", "p3")
    assert rc == 0 and out["ok"]
    assert out["lanes"] == {"p1": {"phone_port": 51800, "vmos_port": 51801}, "p2": {"phone_port": 51802, "vmos_port": 51803}, "p3": {"phone_port": 51804, "vmos_port": 51805}}
    f = hub.state / "lanes.json"
    assert stat.S_IMODE(f.stat().st_mode) == 0o640
    doc = json.loads(f.read_text())
    assert doc["proto"] == 1 and [x["id"] for x in doc["lanes"]] == ["p1", "p2", "p3"]
    assert set(doc["lanes"][0]) == {"id", "phone_pub", "vmos_pub", "phone_port", "vmos_port"}
    # p2 goes away, p4 comes: nobody else moves, and p4 takes the freed pair
    out2 = hub.ask({"cmd": "set-lanes", "lanes": [{"id": "p1", **PUBS(0)}, {"id": "p3", **PUBS(2)}, {"id": "p4", **PUBS(3)}]})[0]
    assert {k: v["phone_port"] for k, v in out2["lanes"].items()} == {"p1": 51800, "p3": 51804, "p4": 51802}
    # an empty list removes every lane
    assert hub.ask({"cmd": "set-lanes", "lanes": []})[0] == {"ok": True, "lanes": {}}
    assert json.loads(f.read_text())["lanes"] == []
    assert not list(hub.state.glob("*.tmp"))                                         # no half-written files left behind


def test_set_lanes_checks_everything_and_changes_nothing_when_it_refuses(hub):
    hub.lanes("p1")
    before = (hub.state / "lanes.json").read_text()
    bad = [{"cmd": "set-lanes"}, {"cmd": "set-lanes", "lanes": "x"}, {"cmd": "set-lanes", "lanes": [{"id": "a b", **PUBS(0)}]},
           {"cmd": "set-lanes", "lanes": [{"id": "a", "phone_pub": "x", "vmos_pub": "y"}]}, {"cmd": "set-lanes", "lanes": [{"id": "a", **PUBS(0)}, {"id": "a", **PUBS(1)}]},
           {"cmd": "set-lanes", "lanes": [{"id": f"l{i}", **PUBS(i)} for i in range(51)]}]               # one more than 50 phones
    for req in bad:
        out, rc, _ = hub.ask(req)
        assert rc == 0 and out["ok"] is False and out["error"], req
    assert (hub.state / "lanes.json").read_text() == before
    assert "room for 50 lanes" in hub.ask(bad[-1])[0]["error"]


def test_parallel_requests_never_hand_out_a_port_twice(hub):
    with ThreadPoolExecutor(8) as ex:
        outs = list(ex.map(lambda _: hub.lanes("a", "b", "c", "d", "e")[0], range(8)))
    assert all(o["ok"] for o in outs)
    assert all(o["lanes"] == outs[0]["lanes"] for o in outs)                          # whoever came first decided; everybody else kept it
    ports = [p for v in outs[0]["lanes"].values() for p in (v["phone_port"], v["vmos_port"])]
    assert len(set(ports)) == 10


def test_status_reports_the_relays_counters(hub):
    out = hub.ask({"cmd": "status"})[0]
    assert out == {"ok": True, "relay_active": False, "stats": None}
    (hub.run / "stats.json").write_text(json.dumps({"lanes": {"p1": {"phone_in": 3}}}))
    out = hub.ask({"cmd": "status"})[0]
    assert out["relay_active"] and out["stats"]["lanes"]["p1"]["phone_in"] == 3
    (hub.run / "stats.json").write_text("garbage")
    assert hub.ask({"cmd": "status"})[0]["stats"] is None


def test_it_runs_only_what_it_knows_and_nothing_a_caller_can_steer(hub):
    for raw in (b"", b"not json", b"[]", b'"hello"', b"null", b'{"cmd": 5}', b'{"cmd": "shell"}', b'{"cmd": "hello\\u0000"}', b"\xff\xfe", b'{"cmd":"hello"' + b" " * 20000 + b"}"):
        out, rc, _ = hub.ask(None, raw=raw)
        assert rc == 0 and out["ok"] is False and out["error"], raw
    assert not (hub.state / "lanes.json").exists() and not (hub.state / "vmos-ip").exists()
    out, _, _ = hub.ask({"cmd": "hello", "ports": [1, 2], "state": "/tmp/x"})
    assert out["ports"] == [51800, 51899]


def test_an_inside_failure_says_nothing_about_the_inside(hub, tmp_path):
    hub.env["VMOS_HUB_STATE"] = str(tmp_path / "does" / "not" / "exist")
    out, rc, err = hub.lanes("p1")
    assert rc == 1 and out == {"ok": False, "error": "The hub could not do that."}
    assert str(tmp_path) not in json.dumps(out)


def test_the_relay_reads_what_the_control_command_wrote(tmp_path):
    from test_hub_relay import Rig, got
    r = Rig(tmp_path / "rig")
    try:
        h = Hub(tmp_path / "ctl", lo=r.base, hi=r.base + 9)
        h.env["VMOS_HUB_STATE"] = str(r.state)
        out = h.ask({"cmd": "set-lanes", "lanes": [{"id": "a", "phone_pub": hubkit.b64(hubkit.pubkey(1)), "vmos_pub": hubkit.b64(hubkit.pubkey(2))}]})[0]
        ports = out["lanes"]["a"]
        assert ports == {"phone_port": r.base, "vmos_port": r.base + 1}
        h.ask({"cmd": "heartbeat"}, env={"SSH_CONNECTION": "127.0.0.1 40000 10.0.0.5 22"})
        r.tick()
        assert set(r.relay.lanes) == {"a"} and r.relay.vmos_ip == "127.0.0.1"
        phone, vmos = r.sock(), r.sock()
        vmos.sendto(hubkit.data_packet(), ("127.0.0.1", ports["vmos_port"]))
        phone.sendto(hubkit.init_packet(r.P, hubkit.pubkey(2)), ("127.0.0.1", ports["phone_port"]))
        assert got(vmos)[0][0][:1] == b"\x01"
        vmos.sendto(hubkit.resp_packet(r.P, hubkit.pubkey(1)), ("127.0.0.1", ports["vmos_port"]))
        assert got(phone)
    finally:
        r.close()
