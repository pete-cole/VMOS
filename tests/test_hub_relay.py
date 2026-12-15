"""The hub relay (hub/vmos_relay.py), run for real on this computer's loopback with real UDP sockets: what it forwards, what it drops, who may speak for VMOS, how a phone's
address can and cannot move, the rate limit, and how lanes come and go. Nothing here needs a WireGuard peer: the packets have the outside of WireGuard messages (type, length,
mac1) and random insides, which is all the relay ever looks at."""
import asyncio
import json
import socket
import threading
import time

import pytest

import hubkit

PHONE_PUB, VMOS_PUB = hubkit.pubkey(1), hubkit.pubkey(2)
PHONE2_PUB, VMOS2_PUB = hubkit.pubkey(3), hubkit.pubkey(4)


class Rig:
    """A relay running in a thread of its own, with a state folder it reads like the real one."""

    def __init__(self, tmp_path, pps=None):
        self.dir = hubkit.lay_out(tmp_path / "lib")
        self.state = tmp_path / "state"
        self.state.mkdir()
        self.mod = hubkit.load(self.dir, "vmos_relay")
        self.P = self.mod.P
        self.base = hubkit.free_even_block(10)
        conf = tmp_path / "hub.conf"
        conf.write_text(f"PORT_MIN={self.base}\nPORT_MAX={self.base + 9}\n" + (f"LANE_PPS={pps}\n" if pps else ""))
        self.mod.STATE_DIR, self.mod.STATS_FILE, self.mod.CONF_FILE = str(self.state), str(tmp_path / "stats.json"), str(conf)
        self.mod.STALE_S, self.mod.SWITCH_GAP_S = 0.6, 0.3
        self.socks = []
        self.loop = asyncio.new_event_loop()
        self.relay = None
        self.t = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.t.start()
        self.run(self._make())
        self.vmos_ip("127.0.0.1")

    async def _make(self):
        self.relay = self.mod.Relay()
        self.relay.loop = asyncio.get_running_loop()

    def run(self, coro):
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(5)

    async def _tick(self):
        self.relay.read_state()
        self.relay.load_lanes()
        await asyncio.sleep(0.15)
        self.relay.write_stats()

    def tick(self):
        self.run(self._tick())

    def vmos_ip(self, ip, at=None):
        (self.state / "vmos-ip").write_text(json.dumps({"ip": ip, "at": time.time() if at is None else at}))

    def lanes(self, *specs):
        out = [{"id": i, "phone_pub": hubkit.b64(pp), "vmos_pub": hubkit.b64(vp), "phone_port": self.base + 2 * n, "vmos_port": self.base + 2 * n + 1} for n, (i, pp, vp) in enumerate(specs)]
        (self.state / "lanes.json").write_text(json.dumps({"proto": 1, "lanes": out}))
        self.tick()
        return out

    def sock(self, host="127.0.0.1"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((host, 0))
        s.settimeout(0.4)
        self.socks.append(s)
        return s

    def phone_port(self, n=0):
        return self.base + 2 * n

    def vmos_port(self, n=0):
        return self.base + 2 * n + 1

    async def _auto(self, every):
        while True:                                                                    # what Relay.run does once a second, a little faster
            self.relay.read_state()
            self.relay.load_lanes()
            self.relay.write_stats()
            await asyncio.sleep(every)

    def start_auto(self, every=0.1):
        self.auto = asyncio.run_coroutine_threadsafe(self._auto(every), self.loop)

    def close(self):
        if getattr(self, "auto", None):
            self.auto.cancel()
        for s in self.socks:
            s.close()
        self.run(self._stop())
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.t.join(2)

    async def _stop(self):
        for ln in list(self.relay.lanes.values()):
            self.relay.close_lane(ln)

    def counters(self, lane="a"):
        return self.relay.lanes[lane].n


def got(s, n=1):
    out = []
    for _ in range(n):
        try:
            out.append(s.recvfrom(4096))
        except socket.timeout:
            break
    return out


def nothing(s):
    s.settimeout(0.25)
    try:
        s.recvfrom(4096)
    except socket.timeout:
        return True
    return False


@pytest.fixture
def rig(tmp_path):
    r = Rig(tmp_path)
    yield r
    r.close()


@pytest.fixture
def lane(rig):
    rig.lanes(("a", PHONE_PUB, VMOS_PUB))
    return rig


def test_a_conversation_goes_both_ways_unchanged(lane):
    r, P = lane, lane.P
    phone, vmos = r.sock(), r.sock()
    init = hubkit.init_packet(P, VMOS_PUB)
    phone.sendto(init, ("127.0.0.1", r.phone_port()))
    vmos.sendto(hubkit.data_packet(32), ("127.0.0.1", r.vmos_port()))              # VMOS has to speak once so the relay knows where it is
    assert got(phone) and True
    # now a full exchange
    phone.sendto(init, ("127.0.0.1", r.phone_port()))
    d = got(vmos, 5)
    assert d[-1][0] == init
    resp = hubkit.resp_packet(P, PHONE_PUB)
    vmos.sendto(resp, ("127.0.0.1", r.vmos_port()))
    assert got(phone)[0][0] == resp
    for pkt in (hubkit.data_packet(48), hubkit.data_packet(1424), hubkit.cookie_packet(), hubkit.data_packet(32)):
        phone.sendto(pkt, ("127.0.0.1", r.phone_port()))
        assert got(vmos)[0][0] == pkt
        vmos.sendto(pkt, ("127.0.0.1", r.vmos_port()))
        assert got(phone)[0][0] == pkt
    c = r.counters()
    assert c["junk"] == 0 and c["limited"] == 0 and c["phone_in"] >= 5 and c["vmos_in"] >= 5


def test_packets_are_not_held_for_a_side_that_has_not_appeared(lane):
    r = lane
    phone = r.sock()
    phone.sendto(hubkit.data_packet(), ("127.0.0.1", r.phone_port()))
    time.sleep(0.1)
    assert r.counters()["no_peer"] == 1 and r.counters()["vmos_out"] == 0
    vmos = r.sock()
    vmos.sendto(hubkit.data_packet(), ("127.0.0.1", r.vmos_port()))
    assert got(phone)                                                              # the phone's address was learned from its first (valid) packet


def test_junk_is_dropped_and_counted(lane):
    r, P = lane, lane.P
    phone, vmos = r.sock(), r.sock()
    vmos.sendto(hubkit.data_packet(), ("127.0.0.1", r.vmos_port()))                # the relay now knows both sides' addresses once the phone speaks
    phone.sendto(hubkit.data_packet(), ("127.0.0.1", r.phone_port()))
    assert got(vmos)
    bad = [b"", b"hello", b"\0" * 148, hubkit.data_packet(48)[:-1], b"\x01\0\0\0" + b"a" * 144,                       # wrong shape, or an initiation without a mac1
           hubkit.init_packet(P, PHONE_PUB),                                                                           # an initiation made for the phone, sent by the phone: not for VMOS
           hubkit.init_packet(P, hubkit.pubkey(9)),                                                                    # made for somebody else
           hubkit.resp_packet(P, PHONE_PUB), b"\x07\0\0\0" + b"a" * 60]                                                 # a response made for the phone, sent by the phone
    for pkt in bad:
        phone.sendto(pkt, ("127.0.0.1", r.phone_port()))
    assert nothing(vmos)
    time.sleep(0.1)
    assert r.counters()["junk"] == len(bad)
    # and the other way: only initiations and responses made for the phone get through from VMOS
    for pkt in (hubkit.init_packet(P, VMOS_PUB), hubkit.resp_packet(P, VMOS_PUB), b"junk"):
        vmos.sendto(pkt, ("127.0.0.1", r.vmos_port()))
    assert nothing(phone)
    vmos.sendto(hubkit.resp_packet(P, PHONE_PUB), ("127.0.0.1", r.vmos_port()))
    assert got(phone)


def test_only_the_address_vmos_connected_from_may_speak_for_vmos(lane):
    r = lane
    phone, vmos = r.sock(), r.sock()
    phone.sendto(hubkit.data_packet(), ("127.0.0.1", r.phone_port()))
    stranger = r.sock("127.0.0.2")
    stranger.sendto(hubkit.data_packet(), ("127.0.0.1", r.vmos_port()))            # a valid-looking packet from an address that is not VMOS's
    assert nothing(phone)
    time.sleep(0.1)
    assert r.counters()["foreign"] == 1 and r.counters()["vmos_in"] == 0
    vmos.sendto(hubkit.data_packet(), ("127.0.0.1", r.vmos_port()))
    assert got(phone)
    # VMOS moves (a new address on the heartbeat): the old one is shut out and the new one is in
    r.vmos_ip("127.0.0.2")
    r.tick()
    vmos.sendto(hubkit.data_packet(), ("127.0.0.1", r.vmos_port()))
    assert nothing(phone)
    stranger.sendto(hubkit.data_packet(), ("127.0.0.1", r.vmos_port()))
    assert got(phone)


def test_a_vmos_that_has_not_said_hello_recently_is_shut_out(lane):
    r = lane
    phone, vmos = r.sock(), r.sock()
    phone.sendto(hubkit.data_packet(), ("127.0.0.1", r.phone_port()))
    r.vmos_ip("127.0.0.1", at=time.time() - 3600)                                  # the last heartbeat was an hour ago
    r.tick()
    vmos.sendto(hubkit.data_packet(), ("127.0.0.1", r.vmos_port()))
    assert nothing(phone)
    (r.state / "vmos-ip").unlink()                                                 # no heartbeat at all
    r.tick()
    vmos.sendto(hubkit.data_packet(), ("127.0.0.1", r.vmos_port()))
    assert nothing(phone)
    (r.state / "vmos-ip").write_text("not json")                                   # damaged
    r.tick()
    vmos.sendto(hubkit.data_packet(), ("127.0.0.1", r.vmos_port()))
    assert nothing(phone)
    assert r.counters()["foreign"] == 3
    r.vmos_ip("127.0.0.1")
    r.tick()
    vmos.sendto(hubkit.data_packet(), ("127.0.0.1", r.vmos_port()))
    assert got(phone)


def test_a_phone_address_follows_a_handshake_but_not_a_stranger_while_the_phone_is_heard(lane):
    r, P = lane, lane.P
    a, b, vmos = r.sock(), r.sock(), r.sock()
    a.sendto(hubkit.data_packet(), ("127.0.0.1", r.phone_port()))
    vmos.sendto(hubkit.data_packet(), ("127.0.0.1", r.vmos_port()))
    assert got(a)
    # somebody else sends data to the phone's port: not followed, replies still go to the phone
    b.sendto(hubkit.data_packet(), ("127.0.0.1", r.phone_port()))
    time.sleep(0.1)
    assert r.counters()["held"] == 1
    vmos.sendto(hubkit.data_packet(), ("127.0.0.1", r.vmos_port()))
    assert got(a) and nothing(b)
    # a phone that really moves starts with a new handshake: that is followed (once the gap since the last move has passed)
    time.sleep(0.35)
    b.sendto(hubkit.init_packet(P, VMOS_PUB), ("127.0.0.1", r.phone_port()))
    got(vmos)
    vmos.sendto(hubkit.data_packet(), ("127.0.0.1", r.vmos_port()))
    assert got(b) and nothing(a)
    # but it cannot be pulled back and forth quickly: a second handshake from the old address straight away is not followed
    a.sendto(hubkit.init_packet(P, VMOS_PUB), ("127.0.0.1", r.phone_port()))
    time.sleep(0.1)
    vmos.sendto(hubkit.data_packet(), ("127.0.0.1", r.vmos_port()))
    assert got(b) and nothing(a)


def test_a_silent_phone_may_be_heard_from_a_new_address_by_any_valid_packet(lane):
    r = lane
    a, b, vmos = r.sock(), r.sock(), r.sock()
    a.sendto(hubkit.data_packet(), ("127.0.0.1", r.phone_port()))
    vmos.sendto(hubkit.data_packet(), ("127.0.0.1", r.vmos_port()))
    assert got(a)
    time.sleep(0.8)                                                                # longer than the (shortened) silence limit
    b.sendto(hubkit.data_packet(), ("127.0.0.1", r.phone_port()))                  # the phone came back on another network without a handshake yet
    vmos.sendto(hubkit.data_packet(), ("127.0.0.1", r.vmos_port()))
    assert got(b) and nothing(a)


def test_each_lane_is_rate_limited_and_the_others_are_not_affected(tmp_path):
    r = Rig(tmp_path, pps=50)
    try:
        r.lanes(("a", PHONE_PUB, VMOS_PUB), ("b", PHONE2_PUB, VMOS2_PUB))
        phone, vmos = r.sock(), r.sock()
        vmos.sendto(hubkit.data_packet(), ("127.0.0.1", r.vmos_port(0)))
        phone.sendto(hubkit.data_packet(), ("127.0.0.1", r.phone_port(0)))
        for _ in range(400):
            phone.sendto(hubkit.data_packet(), ("127.0.0.1", r.phone_port(0)))
        time.sleep(0.3)
        c = r.relay.lanes["a"].n
        assert c["limited"] > 150 and c["vmos_out"] <= 130                         # a burst of about 100, then 50 a second
        # the other lane works at once
        phone2, vmos2 = r.sock(), r.sock()
        vmos2.sendto(hubkit.data_packet(), ("127.0.0.1", r.vmos_port(1)))
        phone2.sendto(hubkit.data_packet(), ("127.0.0.1", r.phone_port(1)))
        assert got(vmos2)
        assert r.relay.lanes["b"].n["limited"] == 0
    finally:
        r.close()


def test_bucket():
    mod = hubkit.load(hubkit.lay_out(__import__("pathlib").Path(__import__("tempfile").mkdtemp())), "vmos_relay")
    b = mod.Bucket(10)
    t0 = b.at
    assert sum(b.take(t0) for _ in range(100)) == 20                               # a burst of twice the rate
    assert not b.take(t0)
    assert b.take(t0 + 0.25) and b.take(t0 + 0.25) and not b.take(t0 + 0.25)       # 10 a second refills two and a half in a quarter of a second
    assert sum(b.take(t0 + 100) for _ in range(100)) == 20                         # never more than the burst


def test_lanes_come_and_go_without_disturbing_the_others(rig):
    r = rig
    r.lanes(("a", PHONE_PUB, VMOS_PUB), ("b", PHONE2_PUB, VMOS2_PUB))
    assert set(r.relay.lanes) == {"a", "b"}
    phone, vmos = r.sock(), r.sock()
    phone.sendto(hubkit.data_packet(), ("127.0.0.1", r.phone_port(0)))
    vmos.sendto(hubkit.data_packet(), ("127.0.0.1", r.vmos_port(0)))
    assert got(phone)
    addr_before = r.relay.lanes["a"].phone_addr
    # lane b is dropped and a stays as it is (with what it has learned)
    out = [{"id": "a", "phone_pub": hubkit.b64(PHONE_PUB), "vmos_pub": hubkit.b64(VMOS_PUB), "phone_port": r.base, "vmos_port": r.base + 1}]
    (r.state / "lanes.json").write_text(json.dumps({"proto": 1, "lanes": out}))
    r.tick()
    assert set(r.relay.lanes) == {"a"} and r.relay.lanes["a"].phone_addr == addr_before
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", r.base + 2))                                                # b's ports are free again
    s.close()
    # the keys of a lane change: it is closed and opened afresh, so nothing learned under the old keys is kept
    out[0]["vmos_pub"] = hubkit.b64(VMOS2_PUB)
    (r.state / "lanes.json").write_text(json.dumps({"proto": 1, "lanes": out}))
    r.tick()
    assert r.relay.lanes["a"].phone_addr is None
    # no file at all: no lanes
    (r.state / "lanes.json").unlink()
    r.tick()
    assert r.relay.lanes == {}


def test_a_damaged_lanes_file_changes_nothing(rig):
    r = rig
    r.lanes(("a", PHONE_PUB, VMOS_PUB))
    for text in ("not json", "[]", json.dumps({"lanes": [{"id": "a"}]}), json.dumps({"lanes": "x"}),
                 json.dumps({"lanes": [{"id": "z", "phone_pub": hubkit.b64(PHONE_PUB), "vmos_pub": hubkit.b64(VMOS_PUB), "phone_port": 80, "vmos_port": 81}]}),               # a port outside the range
                 json.dumps({"lanes": [{"id": "z", "phone_pub": hubkit.b64(PHONE_PUB), "vmos_pub": hubkit.b64(VMOS_PUB), "phone_port": r.base + 4, "vmos_port": r.base + 6}]})):   # not a pair
        (r.state / "lanes.json").write_text(text)
        (r.state / "lanes.json").touch()
        r.relay.lanes_stamp = None
        r.tick()
        assert set(r.relay.lanes) == {"a"}, text


def test_an_unusable_lanes_file_is_complained_about_once(rig, capfd):
    r = rig
    r.lanes(("a", PHONE_PUB, VMOS_PUB))
    capfd.readouterr()
    (r.state / "lanes.json").write_text("not json")
    for _ in range(5):
        r.tick()
    assert capfd.readouterr().err.count("could not be read") == 1 and set(r.relay.lanes) == {"a"}
    r.lanes(("a", PHONE_PUB, VMOS_PUB), ("b", PHONE2_PUB, VMOS2_PUB))                  # a good file after a bad one is picked up at once
    assert set(r.relay.lanes) == {"a", "b"}


def test_a_lane_whose_ports_are_taken_is_skipped_and_the_rest_still_work(rig):
    r = rig
    blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    blocker.bind(("0.0.0.0", r.base))                                              # lane a's phone port
    try:
        r.lanes(("a", PHONE_PUB, VMOS_PUB), ("b", PHONE2_PUB, VMOS2_PUB))
        assert set(r.relay.lanes) == {"b"}
    finally:
        blocker.close()


def test_the_counters_say_nothing_about_the_traffic_or_the_keys(lane):
    r = lane
    phone, vmos = r.sock(), r.sock()
    vmos.sendto(hubkit.data_packet(), ("127.0.0.1", r.vmos_port()))
    phone.sendto(hubkit.data_packet(), ("127.0.0.1", r.phone_port()))
    got(vmos)
    r.tick()
    text = open(r.mod.STATS_FILE).read()
    d = json.loads(text)
    assert d["proto"] == 1 and d["vmos_ip"] == "127.0.0.1" and set(d["lanes"]) == {"a"}
    ln = d["lanes"]["a"]
    assert ln["phone_in"] >= 1 and ln["vmos_in"] >= 1 and ln["bytes_up"] > 0 and ln["phone_age"] is not None
    assert hubkit.b64(PHONE_PUB) not in text and hubkit.b64(VMOS_PUB) not in text       # not even the public keys
    assert "127.0.0.1:" not in text and "phone_addr" not in text                         # and not where the phone is


def test_the_relay_listens_on_ipv4_only_and_only_for_its_lanes(lane):
    r = lane
    assert all(tr.get_extra_info("sockname")[0] == "0.0.0.0" for ln in r.relay.lanes.values() for tr in (ln.phone_tr, ln.vmos_tr))
    assert len(r.relay.lanes) == 1
    # a port that is not part of any lane is not open
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", r.base + 4))
    s.close()


def test_the_conf_is_checked(tmp_path):
    mod = hubkit.load(hubkit.lay_out(tmp_path / "lib"), "vmos_relay")
    conf = tmp_path / "c"
    mod.CONF_FILE = str(conf)
    conf.write_text("PORT_MIN=51801\nPORT_MAX=51899\nLANE_PPS=9\n")                # an odd first port, a rate that is too low
    c = mod.read_conf()
    assert (c["lo"], c["hi"], c["pps"]) == (51800, 51899, 4000)
    conf.write_text("PORT_MIN=2000\nPORT_MAX=2009\nLANE_PPS=250\nOTHER=1\n")
    assert mod.read_conf() == {"pps": 250, "lo": 2000, "hi": 2009}
    conf.unlink()
    assert mod.read_conf() == {"pps": 4000, "lo": 51800, "hi": 51899}
