"""Threat blocking with real packets: the table the root helper writes is loaded into a virtual network and machines (namespaces) and "Internet" hosts try to talk
through it. Known-bad addresses and countries are blocked in the chosen directions only, exceptions win, replies are never judged, and floods are cut off per machine
and per outside source without touching anyone else (needs root, ip, nft; skipped otherwise)."""
import json
import re
import shutil
import subprocess
import sys
import textwrap
import time

import pytest

from tests import netlab
from tests.test_fw_apply import ROOT
from tests.test_fw_traffic import make_state
from vmos.fw import compile as C, model as M

WHY = netlab.available()
pytestmark = pytest.mark.skipif(bool(WHY), reason=WHY or "")

PUB, BAD, BAD2, NZ, DNS = netlab.PUBLIC_IP, "93.184.216.35", "93.184.216.36", "45.9.0.7", "9.9.9.9"          # PUB is not on any list; BAD and BAD2 are "attackers"; NZ stands for a foreign country
M1, M2, M3 = "m1", "m2", "m3"
PUBLISHED = netlab.UP_FW                                                                         # 198.51.100.2:443 is forwarded to the web machine d1

CONNECT = textwrap.dedent('''
    import socket, sys
    ip, port, n, stop = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
    wait = float(sys.argv[5]) if len(sys.argv) > 5 else 0.3
    ok = fail = run = 0
    for _ in range(n):
        s = socket.socket(); s.settimeout(wait)
        try:
            s.connect((ip, port)); s.recv(10); ok += 1; run = 0
        except OSError:
            fail += 1; run += 1
        finally:
            s.close()
        if run >= stop:
            break
    print(ok, fail)
''')

HOLD_SERVER = textwrap.dedent('''
    import socket, sys
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((sys.argv[1], int(sys.argv[2]))); s.listen(1024)
    print("ready", flush=True)
    keep = []
    while True:
        c, _ = s.accept(); keep.append(c)                  # every connection is kept open
''')
HOLD_CLIENT = textwrap.dedent('''
    import socket, sys
    ip, port, n, wait = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])
    keep, ok, fail = [], 0, 0
    for _ in range(n):
        s = socket.socket(); s.settimeout(wait)
        try:
            s.connect((ip, port)); keep.append(s); ok += 1
        except OSError:
            fail += 1; s.close()
    print(ok, fail)
''')

HELPER = textwrap.dedent('''
    import json, sys
    sys.path.insert(0, %r)
    from vmos.fw import apply as A, compile as C
    st = json.load(open(%r))
    ap = A.Applier(%r, %r, systemd=False, filterdir=%r)
    ap.rundir.mkdir(parents=True, exist_ok=True)
    print(json.dumps(ap.threat(C.build(st))))
''')


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    lb = netlab.Lab()
    tmp = tmp_path_factory.mktemp("threat")
    lb.tmp = tmp
    try:
        st = make_state(edit=lambda p: p["rules"].insert(0, {"id": "rl", "name": "Machines reach the local network", "src_zone": "machines", "dst_zone": "lan", "service": "all", "action": "allow"}))
        built = C.build(st)
        lb.build(built["zones"], st["machines"])
        for ip in (BAD, BAD2, NZ, DNS):
            lb.sh("ip", "addr", "add", f"{ip}/32", "dev", "lo", ns="net")
        lb.serve("net", tcp=(22, 80, 443, 445, 8080), udp=(123,), ips=(PUB, netlab.LAN_IP, netlab.INTRANET_IP, netlab.UP_NET_IP, BAD, BAD2, NZ, DNS))
        lb.serve("fw", tcp=(443, 8080), udp=(53,), ips=("10.77.0.1", "10.78.0.1", netlab.UP_FW))
        lb.serve("d1", tcp=(22, 80, 443, 8443))
        hold = subprocess.Popen(["ip", "netns", "exec", lb.ns["net"], sys.executable, "-I", "-c", HOLD_SERVER, PUB, "9000"], stdout=subprocess.PIPE, text=True)
        lb.procs.append(hold)
        assert hold.stdout.readline().strip() == "ready"
        lb.apply(built["nft"])
        yield lb
    finally:
        lb.close()


def settings(**t):
    base = M.default_threat()
    return {**base, **t}


def lists(lab, **files):
    d = lab.tmp / "filter" / "threat"
    d.mkdir(parents=True, exist_ok=True)
    for f in d.glob("*.net"):
        f.unlink()
    for name, nets in files.items():
        (d / f"{name.replace('_', '-')}.net").write_text("".join(n + "\n" for n in nets))


def threat(lab, **t):
    """What the control service and the helper do: settings in, the table in the kernel out."""
    st = make_state(edit=lambda p: p.update(threat=settings(**t)))
    (lab.tmp / "state.json").write_text(json.dumps(st))
    code = HELPER % (str(ROOT), str(lab.tmp / "state.json"), str(lab.tmp / "in"), str(lab.tmp / "run"), str(lab.tmp / "filter"))
    r = lab.sh(sys.executable, "-I", "-c", code, ns="fw", check=False)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


def hits(lab) -> dict:
    r = lab.sh("nft", "-j", "list", "table", "inet", "vmosthreat", ns="fw", check=False)
    total = {}
    if r.returncode:
        return total
    for item in json.loads(r.stdout)["nftables"]:
        rule = item.get("rule")
        if rule and rule.get("comment"):
            for ex in rule["expr"]:
                if "counter" in ex:
                    total[rule["comment"]] = total.get(rule["comment"], 0) + ex["counter"]["packets"]
    return total


def connect(lab, ns, ip, port, n, stop=5, wait=0.3):
    r = lab.sh(sys.executable, "-I", "-c", CONNECT, ip, port, n, stop, wait, ns=ns)
    ok, fail = map(int, r.stdout.split())
    return ok, fail


def source_for_published(lab, ip):
    """The 'Internet' side reaches the published service from this address."""
    lab.sh("ip", "route", "replace", f"{PUBLISHED}/32", "dev", "upnet", "src", ip, ns="net")


def bans(lab) -> dict:
    r = lab.sh("nft", "-j", "list", "set", "inet", "vmosthreat", "ban", ns="fw", check=False)
    out = {}
    try:
        for item in json.loads(r.stdout)["nftables"]:
            for el in (item.get("set") or {}).get("elem", []):
                e = el.get("elem", el)
                out[e["val"]] = int(e.get("expires", 0))
    except (ValueError, KeyError):
        pass
    return out


def clear_flood_state(lab):
    lab.sh("nft", "flush", "set", "inet", "vmosthreat", "ban", ns="fw", check=False)
    for s in ("m_new", "m_icmp", "s_new", "s_icmp", "m_conns"):
        lab.sh("nft", "flush", "set", "inet", "vmosthreat", s, ns="fw", check=False)


# ---- known-bad addresses ------------------------------------------------------------------------------------------------------------------

def test_machines_cannot_reach_known_bad_addresses_but_everything_else_works(lab):
    lists(lab, ipsum5=[f"{BAD}/32"])
    info = threat(lab, known={"lists": ["ipsum5"], "out": True, "in": True})
    assert info["active"] and info["known"] == 1
    assert lab.probe(M1, BAD, 80) == "timeout"                                                    # dropped without a word, like a dead address
    assert lab.probe(M1, PUB, 80) == "open" and lab.probe(M2, BAD2, 80) == "open"                  # another address, same network: untouched
    assert lab.probe(M1, netlab.LAN_IP, 80) == "open" and lab.probe(M1, netlab.INTRANET_IP, 80) == "open"
    assert lab.probe(M2, BAD, 80) == "timeout"                                                    # every machine, not one
    assert hits(lab)["known-bad-out"] >= 2
    threat(lab, known={"lists": [], "out": True, "in": True})                                      # switched off: the table is gone and so is the block
    assert lab.probe(M1, BAD, 80) == "open"
    assert lab.sh("nft", "list", "table", "inet", "vmosthreat", ns="fw", check=False).returncode != 0


def test_a_known_bad_address_is_kept_away_from_published_services_and_good_ones_get_through(lab):
    lists(lab, ipsum5=[f"{BAD}/32"])
    threat(lab, known={"lists": ["ipsum5"], "out": True, "in": True})
    source_for_published(lab, BAD)
    assert lab.probe("net", PUBLISHED, 443, who=True) == "timeout"
    source_for_published(lab, PUB)
    assert lab.probe("net", PUBLISHED, 443, who=True) == "open:d1"
    assert hits(lab)["known-bad-in"] >= 1


def test_each_direction_can_be_switched_off_on_its_own(lab):
    lists(lab, ipsum5=[f"{BAD}/32"])
    threat(lab, known={"lists": ["ipsum5"], "out": True, "in": False})
    source_for_published(lab, BAD)
    assert lab.probe("net", PUBLISHED, 443, who=True) == "open:d1" and lab.probe(M1, BAD, 80) == "timeout"
    threat(lab, known={"lists": ["ipsum5"], "out": False, "in": True})
    assert lab.probe("net", PUBLISHED, 443, who=True) == "timeout" and lab.probe(M1, BAD, 80) == "open"
    source_for_published(lab, PUB)


def test_replies_to_a_machines_own_connections_are_never_judged(lab):
    lists(lab, ipsum5=[f"{PUB}/32"])
    threat(lab, known={"lists": ["ipsum5"], "out": False, "in": True})                             # only blocking those who start a connection towards us
    assert lab.probe(M1, PUB, 80) == "open"                                                       # PUB is on the list, but it only answers
    threat(lab, known={"lists": ["ipsum5"], "out": True, "in": False})
    assert lab.probe(M1, PUB, 80) == "timeout"


def test_addresses_on_the_never_block_list_always_get_through(lab):
    lists(lab, ipsum5=[f"{BAD}/32", f"{BAD2}/32"])
    threat(lab, known={"lists": ["ipsum5"], "out": True, "in": True}, exempt=[BAD])
    assert lab.probe(M1, BAD, 80) == "open" and lab.probe(M1, BAD2, 80) == "timeout"
    source_for_published(lab, BAD)
    assert lab.probe("net", PUBLISHED, 443, who=True) == "open:d1"
    source_for_published(lab, BAD2)
    assert lab.probe("net", PUBLISHED, 443, who=True) == "timeout"
    source_for_published(lab, PUB)
    threat(lab, known={"lists": ["ipsum5"], "out": True, "in": True}, exempt=["93.184.216.0/24"])   # a whole network
    assert lab.probe(M1, BAD, 80) == "open" and lab.probe(M1, BAD2, 80) == "open"


def test_a_list_cannot_cut_off_the_local_network_or_the_server(lab):
    d = lab.tmp / "filter" / "threat"
    d.mkdir(parents=True, exist_ok=True)
    for f in d.glob("*.net"):
        f.unlink()
    (d / "ipsum5.net").write_text("0.0.0.0/0\n10.0.0.0/8\n192.168.50.5\n10.1.2.3\n198.51.100.0/24\n10.77.0.1\n127.0.0.1\n10.77.0.0/16\n8.0.0.0/5\n")        # every line is refused
    info = threat(lab, known={"lists": ["ipsum5"], "out": True, "in": True})
    assert info["known"] == 0
    assert lab.probe(M1, netlab.LAN_IP, 80) == "open" and lab.probe(M1, netlab.INTRANET_IP, 80) == "open" and lab.probe(M1, "10.77.0.1", 443) == "open" and lab.probe(M1, PUB, 80) == "open"


# ---- countries --------------------------------------------------------------------------------------------------------------------------

def test_blocking_a_country_stops_both_ways_and_nothing_else(lab):
    lists(lab, cc_nz=["45.9.0.0/16"])
    info = threat(lab, geo={"mode": "block", "codes": ["NZ"], "out": True, "in": True})
    assert info["geo"] == 1 and info["waiting"] == []
    assert lab.probe(M1, NZ, 80) == "timeout" and lab.probe(M1, PUB, 80) == "open"
    assert hits(lab)["country-out"] >= 1
    lab.sh("ip", "addr", "add", "45.9.0.9/32", "dev", "lo", ns="net")
    lab.serve("net", tcp=(443,), ips=("45.9.0.9",))
    lab.sh("ip", "route", "replace", f"{PUBLISHED}/32", "dev", "upnet", "src", "45.9.0.9", ns="net")
    assert lab.probe("net", PUBLISHED, 443, who=True) == "timeout" and hits(lab)["country-in"] >= 1
    source_for_published(lab, PUB)
    assert lab.probe("net", PUBLISHED, 443, who=True) == "open:d1"


def test_only_these_countries_lets_those_through_and_leaves_the_local_network_and_name_servers_alone(lab):
    lists(lab, cc_us=["93.184.216.0/24"], cc_nz=["45.9.0.0/16"])
    threat(lab, geo={"mode": "only", "codes": ["US"], "out": True, "in": True})
    assert lab.probe(M1, PUB, 80) == "open"                                                       # inside the chosen country
    assert lab.probe(M1, NZ, 80) == "timeout"                                                     # elsewhere
    assert lab.probe(M1, netlab.LAN_IP, 80) == "open" and lab.probe(M1, netlab.INTRANET_IP, 80) == "open"      # the local network is never "foreign"
    assert lab.probe(M1, DNS, 80) == "open"                                                       # nor is the name server machines are told to use
    threat(lab, geo={"mode": "only", "codes": ["US"], "out": True, "in": True}, exempt=[NZ])
    assert lab.probe(M1, NZ, 80) == "open"                                                        # and exceptions still win
    threat(lab, geo={"mode": "only", "codes": ["US"], "out": False, "in": True})                    # only inbound judged: outbound connections to a foreign host still get their replies
    assert lab.probe(M1, NZ, 80) == "open"


def test_an_only_these_countries_rule_without_its_lists_blocks_nothing(lab):
    lists(lab)                                                                                     # nothing downloaded yet
    info = threat(lab, geo={"mode": "only", "codes": ["NZ"], "out": True, "in": True})
    assert info["waiting"] == ["cc-nz"] and info["geo"] == 0
    assert lab.probe(M1, PUB, 80) == "open" and lab.probe(M1, NZ, 80) == "open"


# ---- floods ----------------------------------------------------------------------------------------------------------------------------

def test_a_machine_that_opens_connections_too_fast_is_quarantined_and_nobody_else_is(lab):
    threat(lab, flood={"level": "custom", "machine_new": 20, "machine_conns": 100000, "source_new": 1000, "icmp": 1000, "ban_min": 1})
    clear_flood_state(lab)
    ok, fail = connect(lab, M2, PUB, 80, 300)
    assert 20 <= ok <= 70 and fail >= 1                                                           # a burst gets through, then the limit bites
    assert lab.probe(M2, PUB, 80) == "timeout"                                                    # the machine is now in quarantine, for everything
    assert lab.probe(M2, netlab.INTRANET_IP, 80) == "timeout" and lab.probe(M2, "10.77.0.1", 443) == "timeout"
    assert lab.probe(M1, PUB, 80) == "open" and lab.probe(M3, netlab.INTRANET_IP, 80) == "open"
    b = bans(lab)
    assert "10.77.0.11" in b and 0 < b["10.77.0.11"] <= 60 and "10.77.0.10" not in b
    assert hits(lab)["flood-machine-new"] >= 1 and hits(lab)["flood-quarantine"] >= 1
    lab.sh("nft", "delete", "element", "inet", "vmosthreat", "ban", "{", "10.77.0.11", "}", ns="fw")      # what "Release" does
    assert lab.probe(M2, PUB, 80) == "open"


def test_a_quarantine_survives_a_change_of_settings_and_a_new_list(lab):
    threat(lab, flood={"level": "custom", "machine_new": 20, "machine_conns": 100000, "source_new": 1000, "icmp": 1000, "ban_min": 1})
    clear_flood_state(lab)
    connect(lab, M2, PUB, 80, 300)
    assert "10.77.0.11" in bans(lab)
    lists(lab, ipsum5=[f"{BAD}/32"])
    threat(lab, known={"lists": ["ipsum5"]}, flood={"level": "custom", "machine_new": 20, "machine_conns": 100000, "source_new": 1000, "icmp": 1000, "ban_min": 1})
    assert "10.77.0.11" in bans(lab) and lab.probe(M2, PUB, 80) == "timeout"                       # the table was rebuilt, the quarantine was not lost
    threat(lab, flood={"level": "off"})                                                           # switching protection off lifts it
    assert lab.probe(M2, PUB, 80) == "open"


def test_with_no_quarantine_minutes_the_excess_is_only_dropped(lab):
    threat(lab, flood={"level": "custom", "machine_new": 20, "machine_conns": 100000, "source_new": 1000, "icmp": 1000, "ban_min": 0})
    clear_flood_state(lab)
    connect(lab, M2, PUB, 80, 150, stop=1000, wait=0.05)
    assert bans(lab) == {}
    time.sleep(2.5)                                                                               # the allowance refills
    assert lab.probe(M2, PUB, 80) == "open"


def test_a_machine_cannot_hold_more_connections_than_its_limit(lab):
    threat(lab, flood={"level": "custom", "machine_new": 100000, "machine_conns": 100, "source_new": 1000, "icmp": 1000, "ban_min": 1})
    clear_flood_state(lab)
    r = lab.sh(sys.executable, "-I", "-c", HOLD_CLIENT, PUB, 9000, 150, 0.1, ns=M3)                  # 150 connections, all kept open
    ok, fail = map(int, r.stdout.split())
    assert 95 <= ok <= 105 and fail >= 40                                                         # the 101st connection and later are refused
    assert lab.probe(M1, PUB, 80) == "open"                                                       # someone else is not counted
    assert hits(lab)["flood-machine-conns"] >= 40


def test_an_outside_source_that_floods_a_published_service_is_cut_off_alone(lab):
    threat(lab, flood={"level": "custom", "machine_new": 100000, "machine_conns": 100000, "source_new": 5, "icmp": 1000, "ban_min": 1})
    clear_flood_state(lab)
    source_for_published(lab, BAD2)
    r = lab.sh(sys.executable, "-I", "-c", CONNECT, PUBLISHED, 443, 120, 5, ns="net")
    ok, fail = map(int, r.stdout.split())
    assert 5 <= ok <= 25 and fail >= 1
    assert BAD2 in bans(lab) and hits(lab)["flood-source-new"] >= 1
    source_for_published(lab, PUB)
    assert lab.probe("net", PUBLISHED, 443, who=True) == "open:d1"                                # a different outside address is fine
    lab.sh("nft", "flush", "set", "inet", "vmosthreat", "ban", ns="fw")
    threat(lab, flood={"level": "custom", "machine_new": 100000, "machine_conns": 100000, "source_new": 5, "icmp": 1000, "ban_min": 1}, exempt=[BAD2])
    clear_flood_state(lab)
    source_for_published(lab, BAD2)
    r = lab.sh(sys.executable, "-I", "-c", CONNECT, PUBLISHED, 443, 60, 5, ns="net")
    assert int(r.stdout.split()[0]) == 60                                                         # a trusted address is not rate limited
    source_for_published(lab, PUB)


def test_a_ping_flood_is_cut_to_the_limit(lab):
    threat(lab, flood={"level": "custom", "machine_new": 100000, "machine_conns": 100000, "source_new": 1000, "icmp": 5, "ban_min": 1})
    clear_flood_state(lab)
    r = lab.sh("ping", "-c", "60", "-i", "0.02", "-W", "1", "-q", PUB, ns=M3, check=False)
    got = int(re.search(r"(\d+) received", r.stdout).group(1))
    assert 3 <= got <= 25, r.stdout                                                               # ten at once, then five a second
    threat(lab, flood={"level": "off"})
    r = lab.sh("ping", "-c", "30", "-i", "0.02", "-W", "1", "-q", PUB, ns=M3, check=False)
    assert int(re.search(r"(\d+) received", r.stdout).group(1)) == 30


def test_normal_use_is_untouched_by_standard_protection_and_lists(lab):
    lists(lab, ipsum5=[f"{BAD}/32"], cc_nz=["45.9.0.0/16"])
    threat(lab, known={"lists": ["ipsum5"]}, geo={"mode": "block", "codes": ["NZ"]}, flood={"level": "standard"})
    clear_flood_state(lab)
    for ns in (M1, M2, M3):
        assert connect(lab, ns, PUB, 80, 40) == (40, 0)
        assert lab.probe(ns, netlab.INTRANET_IP, 80) == "open" and lab.probe(ns, "10.77.0.1", 443) == "open"
    assert bans(lab) == {}
    threat(lab)


def test_the_table_is_replaced_not_stacked(lab):
    lists(lab, ipsum5=[f"{BAD}/32"])
    for _ in range(3):
        threat(lab, known={"lists": ["ipsum5"]}, flood={"level": "standard"})
    out = lab.sh("nft", "list", "ruleset", ns="fw").stdout
    assert out.count("table inet vmosthreat") == 1 and out.count("chain t_forward") == 1
    threat(lab)
