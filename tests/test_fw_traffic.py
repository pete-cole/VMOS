"""The firewall, with real packets: the ruleset the compiler writes is loaded into the kernel inside a virtual network, machines (namespaces) try to
reach each other, the Internet and the server, and what actually happens must match both the administrator's rules and the simulator's answer."""
import copy
import datetime as dt
from concurrent.futures import ThreadPoolExecutor

import pytest

from tests import netlab
from vmos.fw import compile as C, model as M, simulate as S

WHY = netlab.available()
pytestmark = pytest.mark.skipif(bool(WHY), reason=WHY or "")

PUB, LAN, INTRA = netlab.PUBLIC_IP, netlab.LAN_IP, netlab.INTRANET_IP
M1, M2, M3, D1 = "10.77.0.10", "10.77.0.11", "10.77.0.12", "10.78.0.20"
GW = "10.77.0.1"
EXPECT = {"allow": "open", "deny": "rejected", "discard": "timeout"}


def make_state(now="2026-12-10T09:00:00", edit=None):
    pol = M.default_policy()
    pol["zones"].append({"id": "dmz", "name": "DMZ", "subnet": "10.78.0.0/24", "intra": "deny"})
    pol["addresses"] += [{"id": "web1", "name": "Web 1", "type": "host", "value": D1}, {"id": "intra", "name": "Intranet", "type": "fqdn", "value": "intranet.example.com"}]
    pol["rules"] = [
        {"id": "r3", "name": "Staff never reach the intranet files", "src_zone": "machines", "dst_zone": "lan", "src": "role:staff", "dst": "intra", "service": "smb", "action": "deny"},
        {"id": "r2", "name": "Machines reach the DMZ web server", "src_zone": "machines", "dst_zone": "dmz", "dst": "web1", "service": "web", "action": "allow"},
        {"id": "r1", "name": "DMZ may not ssh into Machines", "src_zone": "dmz", "dst_zone": "machines", "service": "ssh", "action": "deny"},
        {"id": "r4", "name": "No ssh between machines", "src_zone": "machines", "dst_zone": "machines", "service": "ssh", "action": "discard"},
        {"id": "r5", "name": "Machines reach the server's web page", "src_zone": "machines", "dst_zone": "host", "service": "https", "action": "allow"},
    ] + pol["rules"]
    pol["nat"].append({"id": "pf1", "name": "Publish web", "kind": "dnat", "in_zone": "wan", "service": "https", "to": "web1", "to_port": 8443})
    if edit:
        edit(pol)
    pol = M.clean(pol)
    machines = [{"vid": "a1a1a1a1a1", "name": "m1", "zone": "machines", "ip": M1, "role": "staff"},
                {"vid": "b2b2b2b2b2", "name": "m2", "zone": "machines", "ip": M2, "role": ""},
                {"vid": "e5e5e5e5e5", "name": "m3", "zone": "machines", "ip": M3, "role": ""},
                {"vid": "c3c3c3c3c3", "name": "d1", "zone": "dmz", "ip": D1, "role": ""}]
    for m in machines:
        m["mac"] = C.mac_for(m["vid"])
    roles = [{"name": "staff", "net": M.clean_role_net({"zone": "machines", "internet": "web", "peers": "role", "local": [{"dst": "private", "service": "smb"}]}, pol)}]
    return {"policy": pol, "machines": machines, "roles": roles, "fqdn": {"intranet.example.com": [INTRA]}, "now": now, "uplink": {}}


@pytest.fixture(scope="module")
def lab():
    lb = netlab.Lab()
    try:
        st = make_state()
        built = C.build(st)
        lb.build(built["zones"], st["machines"])
        lb.serve("net", tcp=(22, 80, 443, 445, 8080), udp=(123,), ips=(PUB, LAN, INTRA, netlab.UP_NET_IP))
        lb.serve("fw", tcp=(443, 8080), udp=(53,), ips=(GW, "10.78.0.1", netlab.UP_FW))
        for k in ("m1", "m2", "m3"):
            lb.serve(k, tcp=(22, 80, 8000))
        lb.serve("d1", tcp=(22, 80, 443, 8443))
        lb.apply(built["nft"])
        yield lb
    finally:
        lb.close()


def run_cases(lab, st, cases):
    """cases: (source machine, destination ip, port, proto). Probes in parallel, compares with the simulator and returns what happened."""
    ips = {m["name"]: m["ip"] for m in st["machines"]}

    def one(c):
        src, dst, port, proto = c
        if proto == "icmp":
            return lab.ping(src, dst)
        return lab.probe(src, dst, port, proto)

    with ThreadPoolExecutor(8) as ex:
        seen = list(ex.map(one, cases))
    bad = []
    for c, got in zip(cases, seen):
        src, dst, port, proto = c
        want = S.evaluate(st, ips[src], dst, proto, port)
        if EXPECT[want["verdict"]] != got:
            bad.append(f"{src} -> {dst}:{port}/{proto}: kernel says {got}, simulator says {want['verdict']} ({want['text']})")
    assert not bad, "\n".join(bad)
    return dict(zip(cases, seen))


def test_rules_in_the_kernel_match_the_simulator(lab):
    st = make_state()
    lab.apply(C.build(st)["nft"])
    cases = [
        ("m1", PUB, 443, "tcp"), ("m1", PUB, 22, "tcp"), ("m2", PUB, 22, "tcp"), ("m2", PUB, 8080, "tcp"), ("m2", PUB, 123, "udp"), ("m2", PUB, 0, "icmp"), ("m1", PUB, 0, "icmp"),
        ("m1", M2, 80, "tcp"), ("m2", M1, 80, "tcp"), ("m2", M3, 80, "tcp"), ("m2", M3, 22, "tcp"), ("m3", M2, 8000, "tcp"),
        ("m1", LAN, 445, "tcp"), ("m1", INTRA, 445, "tcp"), ("m2", LAN, 445, "tcp"), ("m2", INTRA, 445, "tcp"),
        ("m2", D1, 80, "tcp"), ("m2", D1, 22, "tcp"), ("m2", D1, 8443, "tcp"), ("d1", M2, 22, "tcp"), ("d1", M2, 80, "tcp"), ("d1", PUB, 443, "tcp"),
        ("m2", GW, 443, "tcp"), ("m2", GW, 8080, "tcp"), ("m2", GW, 0, "icmp"), ("m2", GW, 53, "udp"), ("m1", GW, 443, "tcp"),
    ]
    got = run_cases(lab, st, cases)
    assert got[("m1", PUB, 443, "tcp")] == "open" and got[("m1", PUB, 22, "tcp")] == "rejected" and got[("m2", PUB, 22, "tcp")] == "open"
    assert got[("m1", M2, 80, "tcp")] == "timeout" and got[("m2", M3, 80, "tcp")] == "open" and got[("m2", M3, 22, "tcp")] == "timeout"
    assert got[("m1", LAN, 445, "tcp")] == "open" and got[("m1", INTRA, 445, "tcp")] == "rejected" and got[("m2", LAN, 445, "tcp")] == "timeout"
    assert got[("m2", D1, 80, "tcp")] == "open" and got[("d1", M2, 22, "tcp")] == "rejected"


def test_port_forward_reaches_the_machine_and_nothing_else(lab):
    st = make_state()
    lab.apply(C.build(st)["nft"])
    assert lab.probe("net", netlab.UP_FW, 443, who=True) == "open:d1"        # published: 198.51.100.2:443 -> the web server's port 8443
    r = S.evaluate(st, netlab.UP_NET_IP, netlab.UP_FW, "tcp", 443)
    assert r["allowed"] and "forwarded to 10.78.0.20:8443" in r["nat"]
    assert lab.probe("net", netlab.UP_FW, 8080, who=True) == "open:fw"       # anything else answered here is the server itself, not a machine
    st2 = make_state(edit=lambda p: p["nat"][-1].update(enabled=False))
    lab.apply(C.build(st2)["nft"])
    assert lab.probe("net", netlab.UP_FW, 443, who=True) == "open:fw"        # unpublished: the same address now reaches the server's own listener
    assert not S.evaluate(st2, netlab.UP_NET_IP, netlab.UP_FW, "tcp", 443)["allowed"]
    st3 = make_state(edit=lambda p: p["rules"].append({"id": "rr", "name": "No DMZ web", "src_zone": "wan", "dst_zone": "dmz", "service": "all", "action": "deny"}))
    st3["policy"]["rules"].insert(0, st3["policy"]["rules"].pop())           # an administrator's own deny comes before the forward's automatic allow
    lab.apply(C.build(st3)["nft"])
    assert lab.probe("net", netlab.UP_FW, 443) == "rejected"
    assert not S.evaluate(st3, netlab.UP_NET_IP, netlab.UP_FW, "tcp", 443)["allowed"]


def test_machines_cannot_pretend_to_be_someone_else(lab):
    st = make_state()
    lab.apply(C.build(st)["nft"])
    assert lab.probe("m2", PUB, 443) == "open"
    lab.sh("ip", "addr", "flush", "dev", "eth0", ns="m2")                      # m2 takes an address that is not its own
    lab.sh("ip", "addr", "add", "10.77.0.50/24", "dev", "eth0", ns="m2"); lab.sh("ip", "route", "add", "default", "via", GW, ns="m2")
    try:
        assert lab.probe("m2", PUB, 443) == "timeout"
        assert lab.counters().get("spoof-arp", 0) > 0                          # it cannot even ask who the gateway is...
        gwmac = [ln.split()[1] for ln in lab.sh("ip", "link", "show", "vmz-machines", ns="fw").stdout.splitlines() if "link/ether" in ln][0]
        lab.sh("ip", "neigh", "replace", GW, "lladdr", gwmac, "dev", "eth0", "nud", "permanent", ns="m2")
        assert lab.probe("m2", PUB, 443) == "timeout"
        assert lab.counters().get("spoof-ip", 0) > 0                           # ...and skipping that step does not help
    finally:
        lab.sh("ip", "addr", "flush", "dev", "eth0", ns="m2")
        lab.sh("ip", "addr", "add", f"{M2}/24", "dev", "eth0", ns="m2"); lab.sh("ip", "route", "add", "default", "via", GW, ns="m2", check=False)
    assert lab.probe("m2", PUB, 443) == "open"
    old = [m for m in st["machines"] if m["name"] == "m2"][0]["mac"]
    lab.sh("ip", "link", "set", "eth0", "address", "52:54:00:00:00:99", ns="m2")
    try:
        assert lab.probe("m2", PUB, 443) == "timeout"
        assert lab.counters().get("spoof-mac", 0) > 0
    finally:
        lab.sh("ip", "link", "set", "eth0", "address", old, ns="m2")
    assert lab.probe("m2", PUB, 443) == "open"


def test_changing_a_rule_takes_effect_at_once_and_counts_hits(lab):
    st = make_state()
    lab.apply(C.build(st)["nft"])
    assert lab.probe("m2", D1, 80) == "open"
    st2 = make_state(edit=lambda p: next(r for r in p["rules"] if r["id"] == "r2").update(action="deny"))
    lab.apply(C.build(st2)["nft"])                                              # replaces the old ruleset in one step
    assert lab.probe("m2", D1, 80) == "rejected"
    assert lab.counters().get("r2", 0) >= 1
    lab.apply(C.build(st)["nft"])
    assert lab.probe("m2", D1, 80) == "open"


def test_schedules_switch_a_rule_on_and_off(lab):
    def edit(p):
        p["schedules"] = [{"id": "work", "name": "Working hours", "windows": [{"days": [0, 1, 2, 3, 4], "start": "09:00", "end": "17:00"}]}]
        p["rules"].insert(0, {"id": "rs", "name": "No ssh out in working hours", "src_zone": "machines", "dst_zone": "wan", "src": "any", "dst": "any", "service": "ssh", "action": "deny", "schedule": "work"})

    thursday, saturday = "2026-12-10T10:00:00", "2026-12-12T10:00:00"
    for now, want in ((thursday, "rejected"), (saturday, "open")):
        st = make_state(now=now, edit=edit)
        lab.apply(C.build(st)["nft"])
        assert lab.probe("m2", PUB, 22) == want
        assert EXPECT[S.evaluate(st, M2, PUB, "tcp", 22)["verdict"]] == want
    pol = make_state(edit=edit)["policy"]
    assert C.next_schedule_change(pol, dt.datetime(2026, 12, 10, 10, 0)) == dt.datetime(2026, 12, 10, 17, 0)
    assert C.next_schedule_change(pol, dt.datetime(2026, 12, 12, 10, 0)) == dt.datetime(2026, 12, 14, 9, 0)


def test_zone_default_deny_blocks_machines_talking_and_allow_rule_opens_one_door(lab):
    def edit(p):
        next(z for z in p["zones"] if z["id"] == "machines")["intra"] = "deny"
        p["rules"].insert(0, {"id": "ra", "name": "Everyone may use the web page on 8000", "src_zone": "machines", "dst_zone": "machines", "service": "all", "dst": f"machine:e5e5e5e5e5", "action": "allow"})
    st = make_state(edit=edit)
    lab.apply(C.build(st)["nft"])
    run_cases(lab, st, [("m2", M1, 80, "tcp"), ("m2", M3, 8000, "tcp"), ("m3", M2, 8000, "tcp"), ("m2", PUB, 443, "tcp")])
    assert lab.probe("m2", M3, 8000) == "open" and lab.probe("m3", M2, 8000) == "timeout"


def test_window_set_opens_a_hole_for_a_short_time(lab):
    st = make_state()
    lab.apply(C.build(st)["nft"])
    assert lab.probe("m2", LAN, 445) == "timeout"
    lab.sh("nft", "add", "element", "inet", "vmosfw", "windows", f"{{ {LAN} . tcp . 445 timeout 20s }}", ns="fw")
    assert lab.probe("m2", LAN, 445) == "open"


def test_role_peer_settings_keep_people_apart_in_both_directions(lab):
    """A role that talks to nobody can neither start a conversation with others nor be reached by them, whatever the other side's role says.
    (The simulator reads the same generated rules, so these answers are asserted outright, not only compared.)"""
    def edit(st):
        by = {m["name"]: m for m in st["machines"]}
        by["m1"]["role"], by["m2"]["role"], by["m3"]["role"] = "staff", "guest", "open"
        pol = st["policy"]
        st["roles"] = [st["roles"][0], {"name": "guest", "net": M.clean_role_net({"zone": "machines", "internet": "all", "peers": "none"}, pol)},
                       {"name": "open", "net": M.clean_role_net({"zone": "machines", "internet": "all", "peers": "all"}, pol)}]
    st = make_state()
    edit(st)
    built = C.build(st)
    lab.apply(built["nft"])
    cases = [("m1", M2, 80, "tcp"), ("m2", M1, 80, "tcp"), ("m2", M3, 80, "tcp"), ("m3", M2, 80, "tcp"), ("m1", M3, 80, "tcp"), ("m3", M1, 80, "tcp"), ("m2", PUB, 443, "tcp"), ("m3", PUB, 22, "tcp")]
    got = run_cases(lab, st, cases)
    for c in cases[:6]:
        assert got[c] == "timeout", f"{c} should be blocked, got {got[c]}"
    assert got[("m2", PUB, 443, "tcp")] == "open" and got[("m3", PUB, 22, "tcp")] == "open"         # the Internet is a separate setting
    ids = {r["id"] for r in C.role_rules(st["policy"], st["roles"])}
    assert {"role-guest-p1", "role-guest-p2", "role-open-p1", "role-open-p2"} <= ids
