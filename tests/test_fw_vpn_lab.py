"""VPN rules with real packets. This kernel cannot make a WireGuard interface, so the two things that are specific to WireGuard (making the interface, and `wg syncconf`) are
played by `Emu`: an interface called vmos-wg or vs-<site> is a veth to a namespace that stands for the people's phones or for the other site. Everything else is the real thing:
the root helper runs its real `ip` commands for addresses, routes and links; the compiler's ruleset is loaded into the kernel; and packets from "phones" and from "the other
office" try to reach machines, the server and the Internet. What cannot be shown here is the encryption itself (needs a kernel with WireGuard: tests/test_fw_vpn_wg.py).
Needs root, ip, nft; skipped otherwise."""
import contextlib
import copy
import json
from types import SimpleNamespace

import pytest

from tests import netlab
from tests.test_fw_traffic import make_state, EXPECT, PUB, M1, M2, GW
from vmos.fw import apply as A, compile as C, model as M, simulate as S, vpn as V

WHY = netlab.available()
pytestmark = pytest.mark.skipif(bool(WHY), reason=WHY or "")

ALICE, BOB, GUEST, HQ = "10.99.0.2", "10.99.0.3", "10.99.0.4", "172.16.30.5"
VPN_GW = "10.99.0.1"
KEYS = {"access": V.new_keypair()[0], "sites": {"hq": V.new_keypair()[0]}}
PUBS = [V.new_keypair()[1] for _ in range(5)]


def device(i, name, person, ip, enabled=True):
    return {"id": f"d{i}", "name": name, "person": person, "pub": PUBS[i], "ip": ip, "enabled": enabled, "created": 1}


def rule(i, name, sz, dz, service, action="allow", src="any", dst="any"):
    return {"id": f"v{i}", "name": name, "enabled": True, "src_zone": sz, "dst_zone": dz, "src": src, "dst": dst, "service": service, "action": action, "log": False, "schedule": "", "comment": "", "origin": "manual", "pin": False}


def vpn_state(vpn=None, rules=(), role_vpn=None, devices=None):
    def edit(p):
        v = dict(M.default_vpn(), enabled=True, endpoint="vpn.example.com", ping=True, portal=True,
                 devices=devices if devices is not None else [device(1, "Alice phone", "alice", ALICE), device(2, "Bob laptop", "bob", BOB), device(3, "Guest", "", GUEST)],
                 sites=[{"id": "hq", "name": "Head office", "enabled": True, "port": 51821, "endpoint": "hq.example.com:51820", "pub": PUBS[0], "nets": ["172.16.30.0/24"], "keepalive": 25}])
        v.update(vpn or {})
        p["vpn"] = v
        p["rules"] += [rule(1, "HQ may ssh into machines", "hq", "machines", "ssh"), rule(2, "Machines may browse HQ", "machines", "hq", "web"),
                       rule(3, "VPN users may open the server's web page", "vpn", "host", "https")] + list(rules)
    st = make_state(edit=edit)
    for m in st["machines"]:
        m["owner"] = {"m1": "alice", "m2": "bob"}.get(m["name"], "")
    st["roles"][0]["net"] = M.clean_role_net({"zone": "machines", "internet": "web", "peers": "role", "local": [{"dst": "private", "service": "smb"}],
                                               "vpn": role_vpn or {"mode": "own", "service": "ssh", "internet": "web"}}, st["policy"])
    st["roles"][0]["people"] = ["alice", "bob"]
    st["uplink"] = {"web_port": 8443}
    return st


class Emu:
    """The `run` the helper is given: everything goes to the real `ip` inside the server's namespace, except what only a WireGuard kernel and `wg` can do."""

    def __init__(self, lab):
        self.lab, self.links, self.synced, self.calls = lab, set(), {}, []

    def __call__(self, args, inp=None, check=True):
        a = [str(x) for x in args]
        self.calls.append(a)
        ok = SimpleNamespace(returncode=0, stdout="", stderr="")
        if a[:6] == ["ip", "-j", "link", "show", "type", "wireguard"]:
            return SimpleNamespace(returncode=0, stdout=json.dumps([{"ifname": n} for n in sorted(self.links)]), stderr="")
        if a[:4] == ["ip", "link", "add", "dev"] and a[5:7] == ["type", "wireguard"]:
            name = a[4]
            other = "phone" if name == M.VPN_IF else name[3:]
            if other not in self.lab.ns:
                self.lab.add_ns(other)
            self.lab.veth("fw", name, other, "eth0")
            self.lab.sh("ip", "link", "set", "eth0", "up", ns=other)
            if name.startswith("vs-"):                                                  # a real tunnel has no addresses to ask about; this link answers for whatever the server can route
                self.lab.sh("sysctl", "-qw", f"net/ipv4/conf/{name}/proxy_arp=1", ns="fw")
            self.links.add(name)
            return ok
        if a[:2] == ["wg", "syncconf"]:
            self.synced[a[2]] = inp
            return ok
        if a[:3] == ["ip", "link", "del"]:
            self.links.discard(a[3])
        r = self.lab.sh(*a, ns="fw", check=False, inp=inp)
        if check and r.returncode:
            raise RuntimeError(f"{' '.join(a[:3])}: {(r.stderr or r.stdout).strip()[:400]}")
        return r


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    lb = netlab.Lab()
    tmp = tmp_path_factory.mktemp("vpn")
    try:
        st = vpn_state()
        built = C.build(st)
        lb.build(built["zones"], st["machines"])
        emu = Emu(lb)
        ap = A.Applier(tmp / "in", tmp / "run", run=emu, systemd=False, filterdir=tmp / "filter")
        ap.which = lambda name: "/usr/bin/wg"
        lb.emu, lb.ap = emu, ap
        info = ap.vpn(built, KEYS)
        assert info == {"active": True, "up": ["access", "hq"], "errors": {}}, info
        for ip in (ALICE, BOB, GUEST):
            lb.sh("ip", "addr", "add", f"{ip}/24", "dev", "eth0", ns="phone")
        lb.sh("ip", "route", "add", "default", "via", VPN_GW, "dev", "eth0", ns="phone")
        lb.sh("ip", "addr", "add", f"{HQ}/32", "dev", "lo", ns="hq")
        for net in ("10.77.0.0/24", "10.78.0.0/24", "10.99.0.0/24"):
            lb.sh("ip", "route", "add", net, "dev", "eth0", "src", HQ, ns="hq")
        lb.sh("ip", "route", "add", "default", "dev", "eth0", "src", HQ, ns="hq")
        lb.serve("net", tcp=(22, 80, 443, 445, 8080), udp=(123,), ips=(PUB, netlab.LAN_IP, netlab.INTRANET_IP, netlab.UP_NET_IP))
        lb.serve("fw", tcp=(443, 8080, 8443), udp=(53,), ips=(GW, "10.78.0.1", netlab.UP_FW, VPN_GW))
        for k in ("m1", "m2", "m3"):
            lb.serve(k, tcp=(22, 80, 8000))
        lb.serve("d1", tcp=(22, 80, 443, 8443))
        lb.serve("phone", tcp=(22, 80), ips=(ALICE, BOB, GUEST))
        lb.serve("hq", tcp=(22, 80, 445), ips=(HQ,))
        lb.apply(built["nft"])
        yield lb
    finally:
        lb.close()


def reapply(lab, st, keys=None):
    built = C.build(st)
    info = lab.ap.vpn(built, keys or KEYS)
    lab.apply(built["nft"])
    return info


@contextlib.contextmanager
def from_ip(lab, ns, src, dst):
    """What a device's address is: the phone namespace holds several, so the one a probe leaves from is picked by the route to its destination."""
    if ns == "phone":
        lab.sh("ip", "route", "replace", f"{dst}/32", "via", VPN_GW, "dev", "eth0", "src", src, ns=ns)
    try:
        yield
    finally:
        if ns == "phone":
            lab.sh("ip", "route", "del", f"{dst}/32", ns=ns, check=False)


def kernel(lab, ns, src, dst, port, proto="tcp"):
    with from_ip(lab, ns, src, dst):
        return lab.ping(ns, dst) if proto == "icmp" else lab.probe(ns, dst, port, proto)


def agree(lab, st, cases):
    """cases: (namespace, source address, destination, port, proto). What the kernel does must be what the simulator says; returns {case: what happened}."""
    got, bad = {}, []
    for c in cases:
        ns, src, dst, port, proto = c
        got[c] = kernel(lab, ns, src, dst, port, proto)
        want = S.evaluate(st, src, dst, proto, port)
        if EXPECT[want["verdict"]] != got[c]:
            bad.append(f"{ns} ({src}) -> {dst}:{port}/{proto}: kernel says {got[c]}, simulator says {want['verdict']} ({want['text']})")
    assert not bad, "\n".join(bad)
    return got


def ip_json(lab, *args):
    return json.loads(lab.sh("ip", "-j", *args, ns="fw").stdout or "[]")


# ---- the helper, with real `ip` --------------------------------------------------------------------------------------------------------------

def test_the_helper_leaves_the_interfaces_addresses_and_routes_the_plan_asks_for(lab):
    links = {x["ifname"]: x for x in ip_json(lab, "link", "show")}
    assert links["vmos-wg"]["mtu"] == 1420 and "UP" in links["vmos-wg"]["flags"] and "UP" in links["vs-hq"]["flags"]
    addrs = {x["ifname"]: [f"{a['local']}/{a['prefixlen']}" for a in x["addr_info"] if a["family"] == "inet"] for x in ip_json(lab, "addr", "show")}
    assert addrs["vmos-wg"] == [f"{VPN_GW}/24"] and addrs["vs-hq"] == []                              # the tunnel to a site has no address of its own
    routes = {(r["dst"], r["dev"]) for r in ip_json(lab, "-4", "route", "show")}
    assert ("10.99.0.0/24", "vmos-wg") in routes and ("172.16.30.0/24", "vs-hq") in routes
    assert KEYS["access"] in lab.emu.synced["vmos-wg"] and f"PublicKey = {PUBS[1]}\nAllowedIPs = {ALICE}/32" in lab.emu.synced["vmos-wg"]
    assert f"PublicKey = {PUBS[0]}\nAllowedIPs = 172.16.30.0/24\nEndpoint = hq.example.com:51820" in lab.emu.synced["vs-hq"]
    assert all(KEYS["access"] not in " ".join(c) and KEYS["sites"]["hq"] not in " ".join(c) for c in lab.emu.calls)


def test_applying_the_same_plan_again_touches_no_interface(lab):
    st = vpn_state()
    lab.emu.calls.clear()
    assert reapply(lab, st)["errors"] == {}
    changed = [c for c in lab.emu.calls if c[:3] in (["ip", "link", "add"], ["ip", "addr", "add"], ["ip", "addr", "flush"], ["ip", "route", "replace"], ["ip", "route", "del"], ["ip", "link", "del"])]
    assert changed == []


def test_a_device_added_or_a_network_changed_is_loaded_without_remaking_the_interface(lab):
    st = vpn_state(devices=[device(1, "Alice phone", "alice", ALICE), device(2, "Bob laptop", "bob", BOB), device(3, "Guest", "", GUEST), device(4, "New", "", "10.99.0.9")])
    lab.emu.calls.clear()
    reapply(lab, st)
    assert PUBS[4] in lab.emu.synced["vmos-wg"] and not [c for c in lab.emu.calls if c[:3] == ["ip", "link", "add"]]
    reapply(lab, vpn_state())                                                                           # and back


# ---- what people on the VPN may reach ---------------------------------------------------------------------------------------------------------

def test_each_person_reaches_their_own_machine_by_the_service_their_role_gives_and_nothing_else(lab):
    st = vpn_state()
    reapply(lab, st)
    got = agree(lab, st, [("phone", ALICE, M1, 22, "tcp"), ("phone", ALICE, M1, 80, "tcp"), ("phone", ALICE, M2, 22, "tcp"), ("phone", BOB, M2, 22, "tcp"), ("phone", BOB, M1, 22, "tcp"),
                          ("phone", GUEST, M1, 22, "tcp"), ("phone", GUEST, M2, 22, "tcp"), ("phone", ALICE, "10.77.0.12", 22, "tcp"), ("phone", ALICE, "10.78.0.20", 22, "tcp")])
    assert got[("phone", ALICE, M1, 22, "tcp")] == "open" and got[("phone", BOB, M2, 22, "tcp")] == "open"
    assert [got[c] for c in got if c[3] == 80 or c[1] == GUEST] == ["timeout", "timeout", "timeout"]     # not even one door more: dropped, not refused
    assert got[("phone", ALICE, M2, 22, "tcp")] == "timeout" and got[("phone", BOB, M1, 22, "tcp")] == "timeout"


def test_the_whole_zone_mode_opens_every_machine_to_the_people_in_the_role(lab):
    st = vpn_state(role_vpn={"mode": "zone", "service": "ssh", "internet": "none"})
    reapply(lab, st)
    got = agree(lab, st, [("phone", ALICE, M1, 22, "tcp"), ("phone", ALICE, M2, 22, "tcp"), ("phone", ALICE, "10.77.0.12", 22, "tcp"), ("phone", GUEST, M1, 22, "tcp"), ("phone", ALICE, M1, 80, "tcp")])
    assert [got[c] for c in got] == ["open", "open", "open", "timeout", "timeout"]
    reapply(lab, vpn_state())


def test_a_device_switched_off_loses_access_at_once_and_the_others_keep_theirs(lab):
    off = vpn_state(devices=[device(1, "Alice phone", "alice", ALICE, enabled=False), device(2, "Bob laptop", "bob", BOB), device(3, "Guest", "", GUEST)])
    reapply(lab, off)
    got = agree(lab, off, [("phone", ALICE, M1, 22, "tcp"), ("phone", BOB, M2, 22, "tcp"), ("phone", ALICE, PUB, 80, "tcp")])
    assert [got[c] for c in got] == ["timeout", "open", "timeout"]
    assert PUBS[1] not in lab.emu.synced["vmos-wg"] and PUBS[2] in lab.emu.synced["vmos-wg"]
    reapply(lab, vpn_state())
    assert kernel(lab, "phone", ALICE, M1, 22) == "open"


def test_a_rule_that_names_a_person_with_no_device_matches_nobody(lab):
    st = vpn_state(rules=[rule(9, "Carol may do anything", "vpn", "machines", "all", src="vpn:carol")])
    reapply(lab, st)
    got = agree(lab, st, [("phone", GUEST, M1, 22, "tcp"), ("phone", ALICE, M1, 80, "tcp"), ("phone", BOB, "10.77.0.12", 22, "tcp")])
    assert set(got.values()) == {"timeout"}
    reapply(lab, vpn_state())


def test_people_browse_the_web_through_the_server_and_the_rest_of_the_internet_is_closed(lab):
    st = vpn_state()
    reapply(lab, st)
    got = agree(lab, st, [("phone", ALICE, PUB, 80, "tcp"), ("phone", ALICE, PUB, 443, "tcp"), ("phone", ALICE, PUB, 22, "tcp"), ("phone", ALICE, PUB, 445, "tcp"),
                          ("phone", GUEST, PUB, 80, "tcp"), ("phone", ALICE, netlab.LAN_IP, 80, "tcp")])
    assert got[("phone", ALICE, PUB, 80, "tcp")] == "open" and got[("phone", ALICE, PUB, 443, "tcp")] == "open"           # the answer came back: the server speaks for the phone (masquerade)
    assert got[("phone", ALICE, PUB, 22, "tcp")] == "rejected" and got[("phone", ALICE, PUB, 445, "tcp")] == "rejected"
    assert got[("phone", GUEST, PUB, 80, "tcp")] == "timeout"                                                          # a device that is nobody's gets nothing


def test_full_internet_through_the_vpn_when_the_role_says_so_but_not_into_the_local_network(lab):
    st = vpn_state(role_vpn={"mode": "none", "service": "all", "internet": "all"})
    reapply(lab, st)
    got = agree(lab, st, [("phone", ALICE, PUB, 22, "tcp"), ("phone", ALICE, PUB, 445, "tcp"), ("phone", ALICE, netlab.LAN_IP, 445, "tcp"), ("phone", ALICE, netlab.INTRANET_IP, 445, "tcp"), ("phone", ALICE, M1, 22, "tcp")])
    assert got[("phone", ALICE, PUB, 22, "tcp")] == "open" and got[("phone", ALICE, PUB, 445, "tcp")] == "open"
    assert got[("phone", ALICE, netlab.LAN_IP, 445, "tcp")] == "timeout" and got[("phone", ALICE, netlab.INTRANET_IP, 445, "tcp")] == "timeout" and got[("phone", ALICE, M1, 22, "tcp")] == "timeout"
    reapply(lab, vpn_state())


# ---- the server itself --------------------------------------------------------------------------------------------------------------------------

def test_people_on_the_vpn_reach_the_sign_in_page_and_a_ping_but_nothing_else_on_the_server(lab):
    st = vpn_state()
    reapply(lab, st)
    got = agree(lab, st, [("phone", GUEST, VPN_GW, 8443, "tcp"), ("phone", ALICE, VPN_GW, 8443, "tcp"), ("phone", ALICE, VPN_GW, 8080, "tcp"), ("phone", ALICE, VPN_GW, 0, "icmp"),
                          ("phone", ALICE, VPN_GW, 443, "tcp"), ("phone", ALICE, GW, 443, "tcp"), ("phone", ALICE, GW, 8080, "tcp")])
    assert got[("phone", GUEST, VPN_GW, 8443, "tcp")] == "open" and got[("phone", ALICE, VPN_GW, 0, "icmp")] == "open"
    assert got[("phone", ALICE, VPN_GW, 8080, "tcp")] == "timeout"
    assert got[("phone", ALICE, VPN_GW, 443, "tcp")] == "open"                                                         # the administrator's own rule for the server's https
    assert got[("phone", ALICE, GW, 8080, "tcp")] == "timeout"                                                         # the server's address in a machine zone is another matter


def test_the_sign_in_page_and_ping_can_be_switched_off(lab):
    st = vpn_state(vpn={"portal": False, "ping": False})
    reapply(lab, st)
    got = agree(lab, st, [("phone", ALICE, VPN_GW, 8443, "tcp"), ("phone", ALICE, VPN_GW, 0, "icmp"), ("phone", ALICE, VPN_GW, 443, "tcp")])
    assert [got[c] for c in got] == ["timeout", "timeout", "open"]
    reapply(lab, vpn_state())


# ---- machines towards devices, and the other site ----------------------------------------------------------------------------------------------------------

def test_machines_do_not_reach_vpn_devices_unless_a_rule_says_so(lab):
    st = vpn_state()
    reapply(lab, st)
    assert lab.probe("m1", ALICE, 22) == "timeout" and not S.evaluate(st, M1, ALICE, "tcp", 22)["allowed"]
    st2 = vpn_state(rules=[rule(8, "Machines reach VPN devices by ssh", "machines", "vpn", "ssh")])
    reapply(lab, st2)
    assert lab.probe("m1", ALICE, 22) == "open" and lab.probe("m1", ALICE, 80) == "timeout" and S.evaluate(st2, M1, ALICE, "tcp", 22)["allowed"]
    reapply(lab, vpn_state())


def test_the_other_site_reaches_only_what_the_rules_open_and_machines_reach_it_the_same_way(lab):
    st = vpn_state()
    reapply(lab, st)
    got = agree(lab, st, [("hq", HQ, M1, 22, "tcp"), ("hq", HQ, M1, 80, "tcp"), ("hq", HQ, "10.77.0.12", 22, "tcp"), ("hq", HQ, "10.78.0.20", 22, "tcp"), ("hq", HQ, GW, 8080, "tcp"),
                          ("hq", HQ, PUB, 80, "tcp"), ("m1", M1, HQ, 80, "tcp"), ("m1", M1, HQ, 22, "tcp"), ("m1", M1, HQ, 445, "tcp"), ("m2", M2, HQ, 80, "tcp")])
    assert got[("hq", HQ, M1, 22, "tcp")] == "open" and got[("hq", HQ, "10.77.0.12", 22, "tcp")] == "open"
    assert got[("hq", HQ, M1, 80, "tcp")] == "timeout" and got[("hq", HQ, "10.78.0.20", 22, "tcp")] == "timeout" and got[("hq", HQ, PUB, 80, "tcp")] == "timeout"
    assert got[("m1", M1, HQ, 80, "tcp")] == "open" and got[("m2", M2, HQ, 80, "tcp")] == "open" and got[("m1", M1, HQ, 22, "tcp")] == "timeout"


def test_a_site_that_is_switched_off_has_no_interface_and_no_way_in(lab):
    st = vpn_state()
    st["policy"]["vpn"]["sites"][0]["enabled"] = False
    assert reapply(lab, st)["up"] == ["access"]
    assert "vs-hq" not in {x["ifname"] for x in ip_json(lab, "link", "show")}
    assert lab.probe("m1", HQ, 80) != "open"
    assert "vs-hq" not in C.build(st)["nft"]
    st2 = vpn_state()
    info = reapply(lab, st2)
    assert info["up"] == ["access", "hq"] and ("172.16.30.0/24", "vs-hq") in {(r["dst"], r["dev"]) for r in ip_json(lab, "-4", "route", "show")}
    lab.sh("ip", "route", "replace", "10.77.0.0/24", "dev", "eth0", "src", HQ, ns="hq")                  # the other end of the pretend tunnel was remade along with its interface
    assert lab.probe("m1", HQ, 80) == "open"


def test_with_the_vpn_off_nothing_of_it_is_left(lab):
    st = vpn_state(vpn={"enabled": False})
    st["policy"]["rules"] = [r for r in st["policy"]["rules"] if "hq" not in (r["src_zone"], r["dst_zone"])]                # a site cannot be removed while a rule uses it
    st["policy"]["vpn"]["sites"] = []
    info = reapply(lab, st)
    assert info == {"active": False, "up": [], "errors": {}} and lab.emu.links == set()
    assert not {x["ifname"] for x in ip_json(lab, "link", "show")} & {"vmos-wg", "vs-hq"}
    assert "vmos-wg" not in C.build(st)["nft"] and lab.sh("nft", "list", "ruleset", ns="fw").stdout.count("vmos-wg") == 0
