"""VPN (WireGuard) without a network lab: keys and configuration files, the policy's rules about tunnels, the zones and rules the compiler makes of them, what the root
helper asks the system to do, and the screens' API. Real packets through the firewall rules are in test_fw_vpn_lab.py."""
import base64
import json
import os
import re
import shutil
import subprocess
from types import SimpleNamespace

import pytest

from conftest import ADM
from test_console_api import site            # noqa: F401  (fixture)
from test_fw_api import web, call, ok, H     # noqa: F401  (fixture and helpers)   (call() adds the admin password)
from test_portal_api import post
from vmos.crypto import PolicyError
from vmos.fw import apply as A, compile as C, model as M, simulate as S, vpn as V

K1, K2, K3, K4 = (V.new_keypair()[1] for _ in range(4))
SK = V.new_keypair()[0]


def pol_with(**vpn):
    p = M.default_policy("10.77.0.0/24")
    p["vpn"] = dict(M.default_vpn(), **vpn)
    return M.clean(p)


def dev(i, pub, person="", ip=None, enabled=True):
    return {"id": f"d{i}", "name": f"Device {i}", "person": person, "pub": pub, "ip": ip or f"10.99.0.{i + 1}", "enabled": enabled, "created": 1}


def state(pol, machines=(), roles=(), **up):
    return {"policy": pol, "machines": list(machines), "roles": list(roles), "fqdn": {}, "safe": {}, "uplink": up, "now": "2026-12-10T10:00:00"}


def machine(vid, ip, owner="", role="", zone="machines"):
    return {"vid": vid, "name": "PC " + vid, "zone": zone, "ip": ip, "mac": C.mac_for(vid), "role": role, "owner": owner}


# ---- keys ---------------------------------------------------------------------------------------------------------------------

def test_a_public_key_is_what_wg_pubkey_prints():
    # RFC 7748, section 6.1 (Alice): WireGuard uses X25519, so its keys follow the same vector
    priv = base64.b64encode(bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")).decode()
    assert V.pub_of(priv) == base64.b64encode(bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")).decode()


def test_new_keys_are_clamped_unique_and_match():
    a, b = V.new_keypair(), V.new_keypair()
    assert a != b and V.pub_of(a[0]) == a[1]
    for _ in range(64):                                                                                   # one key could be clamped by luck (1 in 8): sixty-four cannot
        priv, pub = V.new_keypair()
        raw = base64.b64decode(priv)
        assert len(raw) == 32 and raw[0] & 7 == 0 and raw[31] & 128 == 0 and raw[31] & 64 == 64          # as `wg genkey` makes them
        assert V.pub_of(priv) == pub


@pytest.mark.parametrize("bad", ["", "abc", "A" * 44, "A" * 43 + "=", base64.b64encode(b"x" * 31).decode(), base64.b64encode(b"x" * 33).decode(), K1[:-1] + "B", K1[:20] + "\n" + K1[20:], "!" * 43 + "=", None, 5])
def test_only_well_formed_keys_pass(bad):
    with pytest.raises(PolicyError):
        M.key_ok(bad)


def test_a_good_key_passes_with_spaces_around_it():
    assert M.key_ok("  " + K1 + " ") == K1 and M.key_ok(K1 + "\n") == K1
    assert not M.KEY_RE.match(K1 + "\n") and not M.SITE_RE.match("hq\n") and not M.PERSON_RE.match("alice\n")          # a trailing newline never slips past the patterns


# ---- the files ----------------------------------------------------------------------------------------------------------------

def test_the_servers_file_holds_only_checked_pieces():
    txt = V.server_conf(SK, 51820, [{"pub": K1, "allowed": ["10.99.0.2/32"]}, {"pub": K2, "allowed": ["192.168.50.0/24", "192.168.60.0/24"], "endpoint": "branch.example.com:51821", "keepalive": 25}])
    assert txt.startswith("[Interface]\nPrivateKey = " + SK + "\nListenPort = 51820\n")
    assert f"[Peer]\nPublicKey = {K1}\nAllowedIPs = 10.99.0.2/32\n" in txt
    assert "AllowedIPs = 192.168.50.0/24, 192.168.60.0/24\nEndpoint = branch.example.com:51821\nPersistentKeepalive = 25\n" in txt
    for evil in ({"pub": K1 + "\nAllowedIPs = 0.0.0.0/0", "allowed": ["10.99.0.2/32"]}, {"pub": K1, "allowed": ["10.99.0.2/32\nEndpoint = evil"]}, {"pub": K1, "allowed": ["10.9.0.0/24"], "endpoint": "a.example.com:1\nX"},
                 {"pub": K1, "allowed": ["10.9.0.0/24"], "endpoint": "a b.example.com:1"}):
        with pytest.raises((PolicyError, ValueError)):
            V.server_conf(SK, 51820, [evil])
    with pytest.raises(PolicyError):
        V.server_conf("not a key", 51820, [])


def test_a_peer_with_nothing_to_route_is_left_out():
    assert "[Peer]" not in V.server_conf(SK, 51820, [{"pub": K1, "allowed": []}])


def test_a_devices_file_points_at_the_server_and_carries_the_right_networks():
    pol = pol_with(enabled=True, endpoint="vpn.example.com", dns=["10.77.0.1"], devices=[dev(1, K1, "alice")])
    txt = V.client_conf(pol, pol["vpn"]["devices"][0], SK, K2)
    assert f"[Interface]\nPrivateKey = {SK}\nAddress = 10.99.0.2/32\nDNS = 10.77.0.1\n" in txt
    assert f"[Peer]\nPublicKey = {K2}\nAllowedIPs = 10.77.0.0/24, 10.99.0.0/24\nEndpoint = vpn.example.com:51820\nPersistentKeepalive = 25\n" in txt
    full = pol_with(enabled=True, endpoint="203.0.113.5", port=4500, route="full", devices=[dev(1, K1)])
    t2 = V.client_conf(full, full["vpn"]["devices"][0], SK, K2)
    assert "AllowedIPs = 0.0.0.0/0\n" in t2 and "Endpoint = 203.0.113.5:4500\n" in t2 and "DNS" not in t2


def test_the_name_the_console_was_opened_with_is_the_fallback_endpoint():
    pol = pol_with(enabled=True, devices=[dev(1, K1)])
    assert "Endpoint = vmos.example.com:51820" in V.client_conf(pol, pol["vpn"]["devices"][0], SK, K2, "vmos.example.com")
    with pytest.raises(PolicyError, match="Say which name or address"):
        V.client_conf(pol, pol["vpn"]["devices"][0], SK, K2)
    with pytest.raises(PolicyError):
        V.client_conf(pol, pol["vpn"]["devices"][0], SK, K2, "bad host name")


def test_the_networks_a_device_can_reach_include_active_sites_only():
    site_ = {"id": "hq", "name": "HQ", "enabled": True, "port": 51821, "endpoint": "", "pub": K3, "nets": ["192.168.50.0/24"], "keepalive": 25}
    off = dict(site_, id="old", enabled=False, pub=K4, nets=["192.168.60.0/24"])
    pol = pol_with(enabled=True, sites=[site_, off])
    assert V.local_nets(pol) == ["10.77.0.0/24", "10.99.0.0/24", "192.168.50.0/24"]


def test_the_other_ends_settings_hold_no_secret_and_leave_out_their_own_network():
    pol = pol_with(enabled=True, endpoint="vpn.example.com", sites=[{"id": "hq", "name": "HQ", "enabled": True, "port": 51821, "endpoint": "hq.example.com:51820", "pub": K3, "nets": ["192.168.50.0/24"], "keepalive": 25}])
    txt = V.site_snippet(pol, pol["vpn"]["sites"][0], K1)
    assert f"PublicKey = {K1}" in txt and "AllowedIPs = 10.77.0.0/24, 10.99.0.0/24\n" in txt and "192.168.50.0/24" not in txt
    assert "Endpoint = vpn.example.com:51821" in txt and "<your private key>" in txt and SK not in txt


def test_file_names_are_safe_for_the_app_and_for_wg_quick():
    assert V.file_name("Alice's iPhone 15 Pro!") == "vmos-alice-s-i.conf"
    assert V.file_name("../../etc") == "vmos-etc.conf" and V.file_name("???") == "vmos-device.conf"
    assert all(len(V.file_name(n)) - len(".conf") <= 15 for n in ("a" * 50, "Ünï", "x y"))


def test_a_qr_code_is_an_image_a_page_can_show(monkeypatch):
    uri = V.qr_data_uri("[Interface]\nPrivateKey = x\n")
    assert uri.startswith("data:image/svg+xml") and len(uri) > 200 and uri != V.qr_data_uri("[Interface]\nPrivateKey = y\n")
    monkeypatch.setitem(__import__("sys").modules, "segno", None)                                        # the library is missing: no picture, no crash
    assert V.qr_data_uri("x") == ""


def test_what_wg_show_says_is_read_back_and_nothing_else():
    hs = f"{K1}\t1000\n{K2}\t0\nnot-a-key\t5\n"
    tr = f"{K1}\t5000\t7000\n{K2}\t0\t0\n"
    ep = f"{K1}\t203.0.113.9:40000\n{K2}\t(none)\n"
    got = V.peer_status(hs, tr, ep, now=1090)
    assert got[K1] == {"handshake": 90, "rx": 5000, "tx": 7000, "endpoint": "203.0.113.9:40000"}
    assert got[K2] == {"handshake": None, "rx": 0, "tx": 0, "endpoint": ""} and len(got) == 2
    assert V.peer_status("", "", "") == {} and V.peer_status("garbage\n\x00", f"{K1}\tx\ty\n", "")[K1]["rx"] == 0


# ---- the policy ---------------------------------------------------------------------------------------------------------------

def test_a_policy_with_no_vpn_section_gets_one_that_does_not_clash_with_its_zones():
    p = M.default_policy("10.99.0.0/24")                                                                   # an upgraded install whose zone already uses the usual VPN range
    assert M.clean(p)["vpn"]["subnet"] == "10.98.0.0/24"
    assert M.clean(M.default_policy("10.77.0.0/24"))["vpn"] == dict(M.default_vpn(), subnet="10.99.0.0/24")
    again = M.clean(M.clean(p))
    assert again["vpn"]["subnet"] == "10.98.0.0/24"


@pytest.mark.parametrize("change,msg", [
    (dict(port=80), "between 1024 and 65535"), (dict(port="x"), "must be a number"), (dict(port=70000), "between 1024"),
    (dict(subnet="8.8.8.0/24"), "private range"), (dict(subnet="10.0.0.0/8"), "between /16 and /28"), (dict(subnet="10.99.0.0/30"), "between /16 and /28"), (dict(subnet="10.77.0.0/25"), "overlaps the zone network"),
    (dict(route="some"), "only the networks it needs"), (dict(intra="maybe"), "may or may not"), (dict(dns=["1.1.1.1", "1.0.0.1", "8.8.8.8", "9.9.9.9"]), "at most three"), (dict(dns=["nope"]), "not an IP"),
    (dict(endpoint="bad host"), "not a web name"), (dict(endpoint="vpn"), "not a web name"), (dict(endpoint="a.example.com:51820"), "not a web name"),
])
def test_mistakes_in_the_vpn_settings_are_refused_with_a_sentence(change, msg):
    with pytest.raises(PolicyError, match=msg):
        pol_with(**change)


def test_endpoints_and_dns_are_normalised():
    v = pol_with(endpoint="  VPN.Example.COM. ", dns=["1.1.1.1", "1.1.1.1", "9.9.9.9"])["vpn"]
    assert v["endpoint"] == "vpn.example.com" and v["dns"] == ["1.1.1.1", "9.9.9.9"]
    assert pol_with(endpoint="203.0.113.5")["vpn"]["endpoint"] == "203.0.113.5"


@pytest.mark.parametrize("d,msg", [
    (dict(ip="10.99.1.5"), "outside the VPN"), (dict(ip="10.99.0.1"), "outside the VPN"), (dict(ip="10.99.0.0"), "outside the VPN"), (dict(ip="10.99.0.255"), "outside the VPN"),
    (dict(pub="x"), "device key"), (dict(person="bad name"), "sign-in name"), (dict(id="Bad Id"), "invalid id"), (dict(name=""), "name"),
])
def test_a_vpn_device_is_checked(d, msg):
    with pytest.raises(PolicyError, match=msg):
        pol_with(devices=[dict(dev(1, K1), **d)])


def test_two_devices_cannot_share_a_key_an_address_or_an_id():
    for second in (dev(2, K1), dev(2, K2, ip="10.99.0.2"), dict(dev(2, K2), id="d1")):
        with pytest.raises(PolicyError):
            pol_with(devices=[dev(1, K1), second])
    assert len(pol_with(devices=[dev(1, K1), dev(2, K2)])["vpn"]["devices"]) == 2


def site_in(**kw):
    return dict({"id": "hq", "name": "HQ", "enabled": True, "port": 51821, "endpoint": "", "pub": K3, "nets": ["192.168.50.0/24"], "keepalive": 25}, **kw)


@pytest.mark.parametrize("s,msg", [
    (dict(id="Hq"), "invalid short name"), (dict(id="machines"), "invalid short name"), (dict(id="vpn"), "invalid short name"), (dict(id="wan"), "invalid short name"), (dict(id="1a"), "invalid short name"),
    (dict(id="verylongname"), "invalid short name"), (dict(pub=K1), "share a key"), (dict(pub="bad"), "public key"),
    (dict(nets=[]), "at least one network"), (dict(nets=["8.8.8.0/24"]), "not a private network"), (dict(nets=["0.0.0.0/0"]), "not a private network"), (dict(nets=["10.77.0.0/24"]), "overlaps"),
    (dict(nets=["10.77.0.128/25"]), "overlaps"), (dict(nets=["10.99.0.0/24"]), "overlaps"), (dict(nets=["bad"]), "not a network"),
    (dict(port=80), "between 1024"), (dict(keepalive=500), "between 0"), (dict(keepalive="x"), "number of seconds"),
    (dict(endpoint="hq.example.com"), "should look like"), (dict(endpoint="hq.example.com:0"), "should look like"), (dict(endpoint="hq.example.com:99999"), "should look like"), (dict(endpoint=":51820"), "should look like"),
])
def test_a_site_tunnel_is_checked(s, msg):
    with pytest.raises(PolicyError, match=msg):
        pol_with(devices=[dev(1, K1)], sites=[site_in(**s)])


def test_sites_cannot_share_addresses_a_zone_name_or_a_port():
    with pytest.raises(PolicyError, match="overlaps"):
        pol_with(sites=[site_in(), site_in(id="b", pub=K4, port=51822, nets=["192.168.50.128/25"])])
    with pytest.raises(PolicyError, match="Each tunnel listens on its own"):
        pol_with(sites=[site_in(), site_in(id="b", pub=K4, nets=["192.168.51.0/24"])])
    with pytest.raises(PolicyError, match="Each tunnel listens on its own"):
        pol_with(enabled=True, port=51821, sites=[site_in()])
    assert pol_with(enabled=False, port=51821, sites=[site_in()])["vpn"]["sites"]                       # remote access is off: its port is free
    assert pol_with(sites=[site_in(), site_in(id="b", pub=K4, enabled=False, nets=["192.168.51.0/24"])])["vpn"]["sites"][1]["enabled"] is False     # a tunnel that is off does not hold its port
    p = M.default_policy("10.77.0.0/24")
    p["zones"].append({"id": "hq", "name": "x", "subnet": "10.78.0.0/24"})
    p["vpn"] = dict(M.default_vpn(), sites=[site_in()])
    with pytest.raises(PolicyError, match="invalid short name"):
        M.clean(p)                                                                                       # the site's name is already a zone's


def test_the_networks_of_one_site_may_not_overlap_each_other_but_may_be_said_twice():
    with pytest.raises(PolicyError, match="overlaps"):
        pol_with(sites=[site_in(nets=["192.168.50.0/24", "192.168.50.128/25"])])
    assert pol_with(sites=[site_in(nets=["192.168.50.0/24", "192.168.50.0/24", "192.168.51.0/24"])])["vpn"]["sites"][0]["nets"] == ["192.168.50.0/24", "192.168.51.0/24"]


def test_a_private_range_of_any_kind_is_welcome_on_the_far_side():
    for net in ("10.5.0.0/16", "172.20.0.0/14".replace("/14", "/16"), "192.168.1.0/24", "100.64.8.0/24"):
        assert pol_with(sites=[site_in(nets=[net])])["vpn"]["sites"][0]["nets"] == [net]


def test_vpn_zones_exist_for_rules_and_have_names():
    pol = pol_with(sites=[site_in()])
    assert M.zone_ids(pol) >= {"machines", "wan", "lan", "host", "vpn", "hq"}
    assert (M.zone_name(pol, "vpn"), M.zone_name(pol, "hq")) == ("VPN users", "HQ")
    assert [str(n) for n in M.vpn_nets(pol, "vpn")] == ["10.99.0.0/24"] and [str(n) for n in M.vpn_nets(pol, "hq")] == ["192.168.50.0/24"] and M.vpn_nets(pol, "nope") == []
    r = {"id": "r1", "name": "HQ to machines", "src_zone": "hq", "dst_zone": "machines", "src": "any", "dst": "any", "service": "ssh", "action": "allow"}
    p = dict(pol, rules=[r])
    assert M.clean(p)["rules"][0]["src_zone"] == "hq"
    for bad in ("nowhere",):
        with pytest.raises(PolicyError):
            M.clean(dict(pol, rules=[dict(r, src_zone=bad)]))
    assert "VPN users" in M.sentence(pol, dict(r, src_zone="vpn"))


def test_a_role_says_what_remote_access_it_gives():
    pol = M.clean(M.default_policy("10.77.0.0/24"))
    assert M.clean_role_net({"zone": "machines"}, pol)["vpn"] == {"mode": "none", "service": "all", "internet": "none"}
    assert M.clean_role_net({"zone": "machines", "vpn": {"mode": "own", "service": "rdp", "internet": "web"}}, pol)["vpn"] == {"mode": "own", "service": "rdp", "internet": "web"}
    for bad, msg in (({"mode": "all"}, "Remote access"), ({"mode": "own", "service": "nope"}, "service that does not exist"), ({"internet": "some"}, "Internet through the VPN")):
        with pytest.raises(PolicyError, match=msg):
            M.clean_role_net({"zone": "machines", "vpn": bad}, pol)
    p2 = pol_with(sites=[site_in()])
    assert M.clean_role_net({"zone": "machines", "local": [{"dst": "private", "service": "all", "zone": "hq"}]}, p2)["local"][0]["zone"] == "hq"       # a machine zone may be given a place at a site
    with pytest.raises(PolicyError, match="site tunnel"):
        M.clean_role_net({"zone": "machines", "local": [{"dst": "private", "service": "all", "zone": "vpn"}]}, p2)


# ---- what the compiler makes of it -------------------------------------------------------------------------------------------

def role(name="staff", mode="own", service="rdp", internet="none", people=("alice",), zone="machines"):
    return {"name": name, "net": M.clean_role_net({"zone": zone, "internet": "web", "peers": "inherit", "vpn": {"mode": mode, "service": service, "internet": internet}}, M.clean(M.default_policy("10.77.0.0/24"))), "people": list(people)}


def rules_of(pol, roles, machines):
    return [r for r in C.effective_rules(pol, roles, machines, {}) if r["src_zone"] == "vpn"]


def test_a_person_with_a_device_may_reach_their_own_machine_and_nothing_else():
    pol = pol_with(enabled=True, devices=[dev(1, K1, "alice"), dev(2, K2, "bob")])
    ms = [machine("0000000001", "10.77.0.20", owner="alice"), machine("0000000002", "10.77.0.21", owner="bob"), machine("0000000003", "10.77.0.22")]
    rs = rules_of(pol, [role(people=("alice", "bob", "carol"))], ms)
    assert [(r["src"], r["dst_zone"], r["dst"], r["service"]) for r in rs] == [("vpn:alice", "machines", "machine:0000000001", "rdp"), ("vpn:bob", "machines", "machine:0000000002", "rdp")]
    assert all(r["tier"] == 2 and r["origin"] == "role:staff" and r["action"] == "allow" for r in rs)
    assert [str(n) for n in C.resolve(pol, "vpn:alice", ms, None, {})] == ["10.99.0.2/32"] and C.resolve(pol, "vpn:carol", ms, None, {}) == []


def test_the_whole_zone_mode_and_internet_modes_make_the_rules_they_say():
    pol = pol_with(enabled=True, devices=[dev(1, K1, "alice")])
    ms = [machine("0000000001", "10.77.0.20", owner="alice")]
    zone = rules_of(pol, [role(mode="zone", service="ssh")], ms)
    assert [(r["dst_zone"], r["dst"], r["service"]) for r in zone] == [("machines", "any", "ssh")]
    web = rules_of(pol, [role(mode="none", internet="web")], ms)
    assert [(r["dst_zone"], r["service"], r["action"]) for r in web] == [("wan", "web", "allow"), ("wan", "all", "deny")]
    allnet = rules_of(pol, [role(mode="own", internet="all")], ms)
    assert [(r["dst_zone"], r["action"]) for r in allnet] == [("machines", "allow"), ("wan", "allow")]
    assert rules_of(pol, [role(mode="none", internet="none")], ms) == []


def test_no_device_a_switched_off_device_or_someone_outside_the_role_means_no_rules():
    ms = [machine("0000000001", "10.77.0.20", owner="alice")]
    assert rules_of(pol_with(enabled=True, devices=[]), [role()], ms) == []
    assert rules_of(pol_with(enabled=True, devices=[dev(1, K1, "alice", enabled=False)]), [role()], ms) == []
    assert rules_of(pol_with(enabled=True, devices=[dev(1, K1, "alice")]), [role(people=("bob",))], ms) == []
    assert rules_of(pol_with(enabled=True, devices=[dev(1, K1, "")]), [role()], ms) == []                 # a device that belongs to nobody gets no role rules


def test_rule_ids_stay_unique_for_look_alike_names():
    pol = pol_with(enabled=True, devices=[dev(1, K1, "al.ice"), dev(2, K2, "al-ice")])
    rs = rules_of(pol, [role(mode="zone", people=("al.ice", "al-ice"))], [])
    assert len({r["id"] for r in rs}) == 2
    pol = pol_with(enabled=True, devices=[dev(1, K1, "alice1"), dev(2, K2, "alice2"), dev(3, K3, "alice3")])       # the same first letters, and nothing else in common
    rs = rules_of(pol, [role(mode="zone", people=("alice1", "alice2", "alice3"))], [])
    assert len({r["id"] for r in rs}) == 3 == len(rs)


def vpn_text(pol, **kw):
    return C.build(state(pol, **kw))["nft"]


def test_the_vpn_is_a_zone_in_the_ruleset_only_while_it_is_switched_on():
    off = vpn_text(pol_with(enabled=False, devices=[dev(1, K1, "alice")]))
    assert "vmos-wg" not in off
    on = vpn_text(pol_with(enabled=True, devices=[dev(1, K1, "alice")]), uplink={"web_port": 8443})
    assert '"vmz-machines", "vmos-wg"' in on                                                          # inside, like a machine zone: not judged as the Internet or the local network
    assert 'iifname "vmos-wg" jump hin_vpn' in on
    assert 'iifname "vmos-wg" oifname != @zone_ifs ip saddr 10.99.0.0/24 counter masquerade comment "vpn-masq"' in on
    assert "chain hin_vpn" in on and 'ip daddr 10.99.0.1 icmp type echo-request counter accept comment "host-ping"' in on and 'tcp dport 8443 counter accept comment "host-portal"' in on


def test_ping_the_sign_in_page_and_the_same_zone_rule_follow_their_switches():
    t = vpn_text(pol_with(enabled=True, ping=False, portal=False, intra="allow"))
    assert "host-ping" not in t.split("chain hin_vpn")[1].split("chain")[0] and "host-portal" not in t
    assert 'iifname "vmos-wg" oifname "vmos-wg" accept comment "same-zone"' in t
    assert 'oifname "vmos-wg" accept comment "same-zone"' not in vpn_text(pol_with(enabled=True))


def test_a_role_rule_reaches_the_kernel_as_a_rule_between_the_vpn_and_the_zone():
    pol = pol_with(enabled=True, devices=[dev(1, K1, "alice")])
    ms = [machine("0000000001", "10.77.0.20", owner="alice")]
    t = vpn_text(pol, machines=ms, roles=[role()])
    assert 'iifname "vmos-wg" oifname "vmz-machines" jump z_vpn__machines' in t
    chain = t.split("chain z_vpn__machines {")[1].split("}")[0]
    assert "ip saddr @" in chain and "ip daddr @" in chain and "tcp dport 3389" in chain and "udp dport 3389" in chain and 'comment "role-staff-vpn-' in chain
    t2 = vpn_text(pol, machines=ms, roles=[role(internet="all")])
    assert 'iifname "vmos-wg" oifname != @zone_ifs ip daddr != @lan_nets jump z_vpn__wan' in t2


def test_a_manual_rule_from_vpn_users_to_the_server_goes_into_the_hosts_chain():
    pol = pol_with(enabled=True)
    pol["rules"] = [{"id": "r1", "name": "SSH to server", "enabled": True, "src_zone": "vpn", "dst_zone": "host", "src": "any", "dst": "any", "service": "ssh", "action": "allow", "log": False, "schedule": "", "comment": "", "origin": "manual", "pin": False}]
    t = vpn_text(M.clean(pol))
    assert "tcp dport 22" in t.split("chain hin_vpn {")[1].split("default-deny-host")[0]
    # and a rule between VPN devices needs a chain of its own
    pol["rules"] = [dict(pol["rules"][0], id="r2", dst_zone="vpn", dst="any")]
    assert 'iifname "vmos-wg" oifname "vmos-wg" jump z_vpn__vpn' in vpn_text(M.clean(pol))


def test_a_site_is_a_zone_with_its_own_interface_and_rules_between_it_and_the_machines():
    pol = pol_with(sites=[site_in(), site_in(id="old", pub=K4, port=51822, nets=["192.168.51.0/24"], enabled=False)])
    pol["rules"] = [{"id": "r1", "name": "HQ in", "enabled": True, "src_zone": "hq", "dst_zone": "machines", "src": "any", "dst": "any", "service": "smb", "action": "allow", "log": False, "schedule": "", "comment": "", "origin": "manual", "pin": False},
                    {"id": "r2", "name": "Out to HQ", "enabled": True, "src_zone": "machines", "dst_zone": "hq", "src": "any", "dst": "any", "service": "all", "action": "allow", "log": False, "schedule": "", "comment": "", "origin": "manual", "pin": False},
                    {"id": "r3", "name": "Ghost", "enabled": True, "src_zone": "old", "dst_zone": "machines", "src": "any", "dst": "any", "service": "all", "action": "allow", "log": False, "schedule": "", "comment": "", "origin": "manual", "pin": False}]
    t = vpn_text(M.clean(pol))
    assert '"vmz-machines", "vs-hq"' in t and "vs-old" not in t and "z_old__" not in t                    # a tunnel that is off has no interface and no rules
    assert 'iifname "vs-hq" oifname "vmz-machines" jump z_hq__machines' in t and 'iifname "vmz-machines" oifname "vs-hq" jump z_machines__hq' in t
    assert 'iifname "vs-hq" jump hin_hq' in t and "vpn-masq" not in t


def test_the_plan_for_the_helper_holds_peers_and_routes_but_no_secrets():
    pol = pol_with(enabled=True, devices=[dev(1, K1, "alice"), dev(2, K2, "", enabled=False)], sites=[site_in(endpoint="hq.example.com:51820")])
    plan = C.build(state(pol))["vpn"]
    assert plan["access"] == {"id": "access", "ifname": "vmos-wg", "address": "10.99.0.1/24", "port": 51820, "peers": [{"pub": K1, "allowed": ["10.99.0.2/32"]}], "routes": []}
    assert plan["sites"] == [{"id": "hq", "ifname": "vs-hq", "address": "", "port": 51821, "peers": [{"pub": K3, "allowed": ["192.168.50.0/24"], "endpoint": "hq.example.com:51820", "keepalive": 25}], "routes": ["192.168.50.0/24"]}]
    assert C.vpn_plan(pol_with())["access"] is None and C.vpn_plan(pol_with())["sites"] == []
    assert SK not in json.dumps(C.build(state(pol)), default=str)


def test_the_threat_table_treats_vpn_interfaces_as_inside():
    pol = pol_with(enabled=True, sites=[site_in()])
    assert C.threat_plan(pol, [], {})["zone_ifs"] == ["vmz-machines", "vmos-wg", "vs-hq"]
    assert C.threat_plan(pol_with(), [], {})["zone_ifs"] == ["vmz-machines"]


def test_what_the_helper_may_be_given_is_checked():
    assert C.check_keys({"access": SK, "sites": {"hq": SK}}) == {"access": SK, "sites": {"hq": SK}} and C.check_keys(None) == {"access": "", "sites": {}}
    for bad in ({"access": "x"}, {"sites": {"HQ": SK}}, {"sites": {"hq": "x"}}, {"sites": {"hq; rm": SK}}):
        with pytest.raises(PolicyError):
            C.check_keys(bad)
    pol = pol_with()
    for ms in ([dict(machine("0000000001", "10.77.0.20"), owner="bad owner")],):
        with pytest.raises(PolicyError, match="owner"):
            C.build(state(pol, machines=ms))
    with pytest.raises(PolicyError, match="sign-in name"):
        C.build(state(pol, roles=[dict(role(), people=["bad name"])]))
    with pytest.raises(PolicyError, match="web port"):
        C.build(state(pol, web_port=70000))


def test_the_nft_engine_accepts_every_shape_of_the_vpn_ruleset(tmp_path):
    if not shutil.which("nft") or not shutil.which("unshare"):
        pytest.skip("needs nft and unshare")
    pol = pol_with(enabled=True, intra="allow", devices=[dev(1, K1, "alice")], sites=[site_in(), site_in(id="b", pub=K4, port=51822, nets=["192.168.51.0/24"])])
    pol["rules"] = [{"id": "r1", "name": "HQ in", "enabled": True, "src_zone": "hq", "dst_zone": "machines", "src": "any", "dst": "any", "service": "smb", "action": "allow", "log": True, "schedule": "", "comment": "", "origin": "manual", "pin": False},
                    {"id": "r2", "name": "VPN to server", "enabled": True, "src_zone": "vpn", "dst_zone": "host", "src": "any", "dst": "any", "service": "ssh", "action": "allow", "log": False, "schedule": "", "comment": "", "origin": "manual", "pin": False},
                    {"id": "r3", "name": "VPN to VPN", "enabled": True, "src_zone": "vpn", "dst_zone": "vpn", "src": "any", "dst": "any", "service": "ping", "action": "allow", "log": False, "schedule": "", "comment": "", "origin": "manual", "pin": False},
                    {"id": "r4", "name": "B to VPN", "enabled": True, "src_zone": "b", "dst_zone": "vpn", "src": "any", "dst": "zone:vpn", "service": "all", "action": "deny", "log": False, "schedule": "", "comment": "", "origin": "manual", "pin": False}]
    ms = [machine("0000000001", "10.77.0.20", owner="alice")]
    for threat in (False, True):
        p = M.clean(dict(pol, threat={"flood": {"level": "standard"}} if threat else None))
        text = vpn_text(p, machines=ms, roles=[role(internet="all")], web_port=8443)
        r = subprocess.run(["unshare", "-rn", "nft", "-c", "-f", "-"], input=text, text=True, capture_output=True)
        assert r.returncode == 0, r.stderr


# ---- the simulator ------------------------------------------------------------------------------------------------------------

def test_the_test_page_knows_about_vpn_users_and_sites():
    pol = pol_with(enabled=True, devices=[dev(1, K1, "alice")], sites=[site_in()])
    ms = [machine("0000000001", "10.77.0.20", owner="alice")]
    st = state(pol, machines=ms, roles=[role(mode="own", service="rdp")], web_port=8443)
    st["policy"]["rules"] = [{"id": "r1", "name": "HQ in", "enabled": True, "src_zone": "hq", "dst_zone": "machines", "src": "any", "dst": "any", "service": "smb", "action": "allow", "log": False, "schedule": "", "comment": "", "origin": "manual", "pin": False}]
    ev = lambda *a, **k: S.evaluate(st, *a, **k)
    assert S.classify(pol, ms, "10.99.0.2") == ("vpn", "") and S.classify(pol, ms, "10.99.0.1") == ("host", "vpn") and S.classify(pol, ms, "192.168.50.7") == ("hq", "")
    assert S.classify(pol_with(), ms, "10.99.0.2")[0] == "lan"                                              # with the VPN off it is just a private address
    ok1 = ev("10.99.0.2", "10.77.0.20", "tcp", 3389)
    assert ok1["allowed"] and ok1["src_zone"] == "vpn" and ok1["rule"]["origin"] == "role:staff"
    assert not ev("10.99.0.2", "10.77.0.20", "tcp", 22)["allowed"]                                       # a service the role does not give
    assert not ev("10.99.0.2", "10.77.0.99", "tcp", 3389)["allowed"]                                      # somebody else's machine
    assert not ev("10.99.0.9", "10.77.0.20", "tcp", 3389)["allowed"]                                      # a device nobody owns
    assert ev("192.168.50.7", "10.77.0.20", "tcp", 445)["allowed"] and not ev("192.168.50.7", "10.77.0.20", "tcp", 3389)["allowed"]
    assert ev("10.99.0.2", "10.99.0.1", "icmp")["allowed"] and ev("10.99.0.2", "10.99.0.1", "tcp", 8443)["allowed"] and not ev("10.99.0.2", "10.99.0.1", "tcp", 22)["allowed"]
    other = ev("10.99.0.2", "10.99.0.3", "tcp", 80)
    assert not other["allowed"] and other["path"] == "zone" and "Devices in VPN users may not talk" in other["text"]


# ---- the root helper ----------------------------------------------------------------------------------------------------------

class Ip:
    """A pretend `ip` and `wg`: remembers what was created and configured, and answers like the real ones."""

    def __init__(self, kernel_has_wireguard=True, links=(), wg=True):
        self.calls, self.links, self.addrs, self.routes, self.conf, self.kernel, self.wg = [], set(links), {}, {}, {}, kernel_has_wireguard, wg

    def __call__(self, args, inp=None, check=True):
        self.calls.append((list(args), inp))
        a = list(args)
        out, err, rc = "", "", 0
        if a[:5] == ["ip", "-j", "link", "show", "type"]:
            out = json.dumps([{"ifname": n} for n in sorted(self.links)])
        elif a[:4] == ["ip", "link", "add", "dev"]:
            if not self.kernel:
                err, rc = "Error: Unknown device type.", 2
            else:
                self.links.add(a[4])
        elif a[:3] == ["ip", "link", "del"]:
            self.links.discard(a[3])
        elif a[:2] == ["wg", "syncconf"]:
            self.conf[a[2]] = inp
        elif a[:5] == ["ip", "-j", "-4", "addr", "show"]:
            out = json.dumps([{"ifname": a[6], "addr_info": [{"local": x.split("/")[0], "prefixlen": int(x.split("/")[1])} for x in self.addrs.get(a[6], [])]}])
        elif a[:3] == ["ip", "addr", "add"]:
            self.addrs.setdefault(a[5], []).append(a[3])
            self.routes.setdefault(a[5], set()).add(str(__import__("ipaddress").ip_network(a[3], strict=False)))
        elif a[:3] == ["ip", "addr", "flush"]:
            self.addrs[a[4]] = []
            self.routes[a[4]] = set()
        elif a[:5] == ["ip", "-j", "-4", "route", "show"]:
            out = json.dumps([{"dst": r} for r in sorted(self.routes.get(a[6], ()))])
        elif a[:3] == ["ip", "route", "replace"]:
            self.routes.setdefault(a[5], set()).add(a[3])
        elif a[:3] == ["ip", "route", "del"]:
            self.routes.setdefault(a[5], set()).discard(a[3])
        if check and rc:
            raise RuntimeError(f"{' '.join(a[:3])}: {err}")
        return SimpleNamespace(returncode=rc, stdout=out, stderr=err)

    def did(self, *prefix):
        return [c for c, _ in self.calls if c[:len(prefix)] == list(prefix)]


def helper(tmp_path, run, wg=True):
    ap = A.Applier(tmp_path / "in", tmp_path / "run", run=run, systemd=False, filterdir=tmp_path / "filter")
    ap.which = lambda name: "/usr/bin/wg" if wg and name == "wg" else None
    ap.rundir.mkdir(parents=True, exist_ok=True)
    return ap


def built_of(pol, **kw):
    return C.build(state(pol, **kw))


def test_the_helper_makes_the_interface_loads_the_peers_and_routes_the_networks(tmp_path):
    run = Ip()
    pol = pol_with(enabled=True, devices=[dev(1, K1, "alice")], sites=[site_in(endpoint="hq.example.com:51820")])
    keys = {"access": SK, "sites": {"hq": V.new_keypair()[0]}}
    info = helper(tmp_path, run).vpn(built_of(pol), keys)
    assert info == {"active": True, "up": ["access", "hq"], "errors": {}} and run.links == {"vmos-wg", "vs-hq"}
    assert run.conf["vmos-wg"] == V.server_conf(SK, 51820, [{"pub": K1, "allowed": ["10.99.0.2/32"]}])
    assert f"PublicKey = {K3}\nAllowedIPs = 192.168.50.0/24\nEndpoint = hq.example.com:51820\nPersistentKeepalive = 25" in run.conf["vs-hq"]
    assert run.addrs["vmos-wg"] == ["10.99.0.1/24"] and run.addrs.get("vs-hq", []) == []
    assert run.routes["vs-hq"] == {"192.168.50.0/24"} and run.routes["vmos-wg"] == {"10.99.0.0/24"}
    assert run.did("ip", "link", "set", "dev", "vmos-wg", "mtu", "1420", "up")


def test_a_private_key_never_appears_in_a_command_line_or_in_what_is_reported(tmp_path):
    run = Ip()
    pol = pol_with(enabled=True, devices=[dev(1, K1, "alice")])
    info = helper(tmp_path, run).vpn(built_of(pol), {"access": SK, "sites": {}})
    assert all(SK not in " ".join(c) for c, _ in run.calls) and SK not in json.dumps(info)
    assert [inp for c, inp in run.calls if c[:2] == ["wg", "syncconf"]] and run.did("wg", "syncconf", "vmos-wg", "/dev/stdin")                 # it goes in through standard input


def test_applying_again_changes_what_changed_and_nothing_else(tmp_path):
    run = Ip()
    ap = helper(tmp_path, run)
    pol = pol_with(enabled=True, devices=[dev(1, K1, "alice")], sites=[site_in()])
    keys = {"access": SK, "sites": {"hq": SK}}
    ap.vpn(built_of(pol), keys)
    n = len(run.did("ip", "link", "add", "dev"))
    run.calls.clear()
    ap.vpn(built_of(pol), keys)
    assert not run.did("ip", "link", "add", "dev") and not run.did("ip", "addr", "add") and not run.did("ip", "route") and not run.did("ip", "addr", "flush")
    pol2 = pol_with(enabled=True, subnet="10.98.0.0/24", sites=[site_in(nets=["192.168.51.0/24"])])                                       # another network, another site network
    run.calls.clear()
    ap.vpn(built_of(pol2), keys)
    assert run.addrs["vmos-wg"] == ["10.98.0.1/24"] and run.routes["vmos-wg"] == {"10.98.0.0/24"} and run.routes["vs-hq"] == {"192.168.51.0/24"} and n == 2


def test_interfaces_that_are_no_longer_wanted_go_but_only_ours(tmp_path):
    run = Ip(links={"vmos-wg", "vs-old", "wg0", "mywg"})
    info = helper(tmp_path, run).vpn(built_of(pol_with()), {"access": "", "sites": {}})
    assert info == {"active": False, "up": [], "errors": {}} and run.links == {"wg0", "mywg"}                                            # an administrator's own interfaces stay


def test_a_tunnel_that_cannot_start_is_reported_without_stopping_the_others(tmp_path):
    run = Ip()
    pol = pol_with(enabled=True, sites=[site_in()])
    info = helper(tmp_path, run).vpn(built_of(pol), {"access": SK, "sites": {}})                                                          # the site has no key
    assert info["up"] == ["access"] and info["errors"] == {"hq": "The tunnel has no key yet."}
    info = helper(tmp_path, Ip(), wg=False).vpn(built_of(pol), {"access": SK, "sites": {"hq": SK}})
    assert info["up"] == [] and set(info["errors"]) == {"access", "hq"} and "sudo apt install wireguard-tools" in info["errors"]["access"]
    info = helper(tmp_path, Ip(kernel_has_wireguard=False)).vpn(built_of(pol_with(enabled=True)), {"access": SK, "sites": {}})
    assert "kernel cannot create a WireGuard interface" in info["errors"]["access"] and "5.6" in info["errors"]["access"]


def test_error_messages_never_carry_a_key():
    msg = A.Applier._scrub(f"Line unrecognized: `PrivateKey={SK}'")
    assert SK not in msg and "<key>" in msg and len(A.Applier._scrub("x" * 1000)) == 300


def test_the_whole_apply_reports_the_vpn_and_checks_the_keys_it_is_given(tmp_path):
    run = Ip()
    ap = helper(tmp_path, run)
    pol = pol_with(enabled=True, devices=[dev(1, K1, "alice")])
    (tmp_path / "in").mkdir()
    desired = {"version": 7, "state": dict(state(pol), vpn_keys={"access": SK, "sites": {}})}
    (tmp_path / "in" / "desired.json").write_text(json.dumps(desired))
    ap.bridges = lambda built: None
    ap.firewall = lambda built: None
    ap.dns = lambda built, up: None
    ap.filters = lambda built, up: None
    ap.threat = lambda built: {}
    res = ap.apply()
    assert res["ok"] and res["vpn"]["up"] == ["access"] and SK not in json.dumps(res)
    assert SK not in (tmp_path / "run" / "result.json").read_text()
    desired["state"]["vpn_keys"] = {"access": "garbage"}
    (tmp_path / "in" / "desired.json").write_text(json.dumps(desired))
    res = ap.apply()
    assert not res["ok"] and "not a WireGuard key" in res["error"]


# ---- the service and its screens ----------------------------------------------------------------------------------------------

def setup_vpn(op, **kw):
    r = post(op, "/api/fw/vpn", admin_password=ADM, enabled=True, endpoint="vpn.example.com", **kw)
    assert r.status_code == 200, r.text


def test_a_device_is_made_once_with_its_file_and_qr_and_the_key_is_kept_nowhere(site):
    app, op, core, g = site
    core.create_user("alice", "Alice-Pass-2026!xyz", "user", ADM)
    setup_vpn(op)
    r = post(op, "/api/fw/vpn/devices", name="Alice's phone", person="alice", host="", admin_password=ADM)
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store"                                                          # nothing may keep a copy of an answer that holds a private key
    d = r.json()
    priv = re.search(r"PrivateKey = (\S+)", d["config"]).group(1)
    assert d["filename"] == "vmos-alice-s-p.conf" and d["qr"].startswith("data:image/svg+xml") and d["device"]["ip"] == "10.99.0.2" and d["device"]["person"] == "alice"
    assert "Endpoint = vpn.example.com:51820" in d["config"] and f"PublicKey = {V.pub_of(core.index.kv_get and json.loads(core.index.kv_get('fw:vpn:keys'))['access'])}" in d["config"]
    assert V.pub_of(priv) == d["device"]["pub"]
    # the private key is in no stored place: not the policy, not its history, not the overview, not the audit log, not any key-value row
    stored = json.dumps(core.index.kv_list(""))
    assert priv not in stored and priv not in json.dumps(op.get("/api/fw", headers=H).json()) and priv not in json.dumps(op.get("/api/fw/vpn", headers=H).json())
    assert priv not in json.dumps(op.get("/api/fw/history", headers=H).json())
    assert d["device"]["pub"] in stored


def test_the_server_key_is_made_once_kept_in_the_index_and_never_shown(site):
    app, op, core, g = site
    first = op.get("/api/fw/vpn", headers=H).json()
    again = op.get("/api/fw/vpn", headers=H).json()
    k = json.loads(core.index.kv_get("fw:vpn:keys"))
    assert first["server_pub"] == again["server_pub"] == V.pub_of(k["access"])
    assert k["access"] not in json.dumps(first) and k["access"] not in json.dumps(op.get("/api/fw", headers=H).json())
    assert first["settings"]["enabled"] is False and first["devices"] == [] and first["wg"] in (True, False) and first["live"] is False


def test_devices_get_addresses_names_owners_and_can_be_switched_off_or_removed(site):
    app, op, core, g = site
    core.create_user("alice", "Alice-Pass-2026!xyz", "user", ADM)
    setup_vpn(op)
    a = post(op, "/api/fw/vpn/devices", name="Phone", person="Alice", admin_password=ADM).json()["device"]
    b = post(op, "/api/fw/vpn/devices", name="Laptop", person="", admin_password=ADM).json()["device"]
    assert (a["ip"], b["ip"]) == ("10.99.0.2", "10.99.0.3") and a["person"] == "alice"                      # the person's exact sign-in name, whatever case was typed
    ov = op.get("/api/fw/vpn", headers=H).json()
    assert [d["name"] for d in ov["devices"]] == ["Phone", "Laptop"] and ov["devices"][0]["role"] == "user" and ov["devices"][0]["role_vpn"] == "none"
    assert op.patch(f"/api/fw/vpn/devices/{a['id']}", json={"enabled": False, "name": "Old phone", "admin_password": ADM}, headers=H).status_code == 200
    d = next(x for x in op.get("/api/fw/vpn", headers=H).json()["devices"] if x["id"] == a["id"])
    assert d["enabled"] is False and d["name"] == "Old phone"
    assert post(op, f"/api/fw/vpn/devices/{a['id']}/delete", admin_password=ADM).status_code == 200
    c = post(op, "/api/fw/vpn/devices", name="New", person="", admin_password=ADM).json()["device"]
    assert c["ip"] == "10.99.0.2" and len(op.get("/api/fw/vpn", headers=H).json()["devices"]) == 2           # a freed address is used again


def test_a_new_key_for_a_device_replaces_the_old_one_and_keeps_its_address(site):
    app, op, core, g = site
    setup_vpn(op)
    d = post(op, "/api/fw/vpn/devices", name="Phone", person="", admin_password=ADM).json()["device"]
    r = post(op, f"/api/fw/vpn/devices/{d['id']}/reissue", admin_password=ADM, host="")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    n = r.json()
    assert n["device"]["id"] == d["id"] and n["device"]["ip"] == d["ip"] and n["device"]["pub"] != d["pub"] and V.pub_of(re.search(r"PrivateKey = (\S+)", n["config"]).group(1)) == n["device"]["pub"]
    assert post(op, "/api/fw/vpn/devices/nope/reissue", admin_password=ADM).status_code == 400


def test_mistakes_with_devices_are_refused_before_anything_changes(site):
    app, op, core, g = site
    r = post(op, "/api/fw/vpn/devices", name="Phone", person="", admin_password=ADM)
    assert r.status_code == 400 and "Say which name or address" in r.json()["error"]                       # nobody would know where to connect
    setup_vpn(op)
    assert post(op, "/api/fw/vpn/devices", name="Phone", person="nobody", admin_password=ADM).status_code == 400
    assert post(op, "/api/fw/vpn/devices", name="", person="", admin_password=ADM).status_code == 400
    assert post(op, "/api/fw/vpn/devices", name="Phone", person="", host="bad host", admin_password=ADM).status_code == 400
    assert post(op, "/api/fw/vpn/devices", name="Phone", person="", admin_password="wrong-password").status_code == 401
    assert op.get("/api/fw/vpn", headers=H).json()["devices"] == []
    assert post(op, "/api/fw/vpn/devices", name="Phone", person="", host="vmos.example.com", admin_password=ADM).status_code == 200          # the console's own name works when none was chosen
    core.create_user("carol", "Carol-Pass-2026!xyz", "user", ADM)
    core.set_disabled = None
    uid = core.accounts.by_name("carol")["id"]
    core.accounts.set_disabled(uid, True)
    assert post(op, "/api/fw/vpn/devices", name="Phone", person="carol", admin_password=ADM).status_code == 400                                  # someone who cannot sign in


def test_settings_are_saved_checked_and_the_network_is_fixed_once_devices_use_it(site):
    app, op, core, g = site
    setup_vpn(op, port=51999, dns=["1.1.1.1"], route="full", intra="allow", ping=False, portal=False)
    s = op.get("/api/fw/vpn", headers=H).json()["settings"]
    assert s == {"enabled": True, "port": 51999, "subnet": "10.99.0.0/24", "endpoint": "vpn.example.com", "dns": ["1.1.1.1"], "route": "full", "intra": "allow", "ping": False, "portal": False}
    assert post(op, "/api/fw/vpn", port=70, admin_password=ADM).status_code == 400
    assert post(op, "/api/fw/vpn", subnet="10.77.0.0/24", admin_password=ADM).status_code == 400
    assert post(op, "/api/fw/vpn", subnet="10.55.0.0/24", admin_password=ADM).status_code == 200 and post(op, "/api/fw/vpn", subnet="10.55.0.0/24", admin_password=ADM).status_code == 200
    post(op, "/api/fw/vpn/devices", name="Phone", person="", admin_password=ADM)
    r = post(op, "/api/fw/vpn", subnet="10.56.0.0/24", admin_password=ADM)
    assert r.status_code == 400 and "Remove them first" in r.json()["error"]
    assert post(op, "/api/fw/vpn", subnet="10.55.0.0/24", port=51820, admin_password=ADM).status_code == 200       # saying the same network again is fine
    assert post(op, "/api/fw/vpn", port=51820, admin_password="wrong-password").status_code == 401


def test_a_role_with_remote_access_makes_rules_for_the_people_who_have_devices(site):
    app, op, core, g = site
    r = post(op, "/api/roles", name="staff", label="Staff", machine="none", net={"internet": "web", "peers": "none", "local": [], "vpn": {"mode": "own", "service": "rdp", "internet": "web"}}, admin_password=ADM)
    assert r.status_code == 200 and r.json()["net"]["vpn"] == {"mode": "own", "service": "rdp", "internet": "web"}
    u = core.create_user("alice", "Alice-Pass-2026!xyz", "staff", ADM)
    vm = core.create_vm("Alice PC", 0.02, 512, 1, owner=u["id"])
    core.create_user("bob", "Bob-Pass-2026!xyz", "staff", ADM)
    core.fw.sync_machines()
    setup_vpn(op)
    assert [r["name"] for r in op.get("/api/fw", headers=H).json()["generated"] if r["src_zone"] == "vpn"] == []                  # nobody has a device yet
    d = post(op, "/api/fw/vpn/devices", name="Phone", person="alice", admin_password=ADM).json()["device"]
    post(op, "/api/fw/vpn/devices", name="Bob's", person="bob", admin_password=ADM)
    gen = [r for r in op.get("/api/fw", headers=H).json()["generated"] if r["src_zone"] == "vpn"]
    assert sorted(r["name"] for r in gen) == ["Role staff: alice browses the web through the VPN", "Role staff: alice has nothing else on the Internet", "Role staff: alice reaches their own machine by VPN",
                                            "Role staff: bob browses the web through the VPN", "Role staff: bob has nothing else on the Internet"]                    # bob has no machine of his own
    ip = next(m["ip"] for m in core.fw.machines() if m["vid"] == vm["id"])
    t = post(op, "/api/fw/test", src=d["ip"], dst=ip, proto="tcp", port=3389).json()
    assert t["allowed"] and t["src_zone"] == "vpn" and "alice" in t["rule"]["name"]
    assert not post(op, "/api/fw/test", src=d["ip"], dst=ip, proto="tcp", port=22).json()["allowed"]
    # a person who is switched off loses the device at once, without the device being forgotten
    core.accounts.set_disabled(u["id"], True)
    names = [r["name"] for r in C.role_rules(core.fw.policy(), core.fw.state()["roles"], core.fw.state()["machines"]) if r["src_zone"] == "vpn"]
    assert not any("alice" in n for n in names)
    st = core.fw.state()
    assert next(x for x in st["policy"]["vpn"]["devices"] if x["id"] == d["id"])["enabled"] is False
    assert next(x for x in core.fw.policy()["vpn"]["devices"] if x["id"] == d["id"])["enabled"] is True              # what is stored is untouched
    assert C.build(st)["vpn"]["access"]["peers"] != [] and all(p["pub"] != d["pub"] for p in C.build(st)["vpn"]["access"]["peers"])


def test_a_site_tunnel_is_added_edited_shown_to_the_other_end_and_removed(site):
    app, op, core, g = site
    setup_vpn(op)
    r = post(op, "/api/fw/vpn/sites", name="Head office", endpoint="hq.example.com:51820", pub=K3, nets="192.168.50.0/24, 192.168.51.0/24", keepalive=25, admin_password=ADM)
    assert r.status_code == 200, r.text
    sid = r.json()["id"]
    s = op.get("/api/fw/vpn", headers=H).json()["sites"][0]
    assert s["id"] == sid and s["nets"] == ["192.168.50.0/24", "192.168.51.0/24"] and s["port"] == 51821 and s["enabled"] is True and s["pub"] == K3
    ours = json.loads(core.index.kv_get("fw:vpn:keys"))["sites"][sid]
    assert s["our_pub"] == V.pub_of(ours) and ours not in json.dumps(op.get("/api/fw/vpn", headers=H).json())
    snip = post(op, f"/api/fw/vpn/sites/{sid}/snippet", host="").json()
    assert snip["our_pub"] == s["our_pub"] and f"PublicKey = {s['our_pub']}" in snip["text"] and "AllowedIPs = 10.77.0.0/24, 10.99.0.0/24" in snip["text"] and ours not in snip["text"]
    assert op.patch(f"/api/fw/vpn/sites/{sid}", json={"nets": ["192.168.60.0/24"], "enabled": False, "admin_password": ADM}, headers=H).status_code == 200
    s = op.get("/api/fw/vpn", headers=H).json()["sites"][0]
    assert s["nets"] == ["192.168.60.0/24"] and s["enabled"] is False and s["name"] == "Head office" and s["our_pub"] == V.pub_of(ours)       # the key stays the same through edits
    assert post(op, f"/api/fw/vpn/sites/{sid}/delete", admin_password=ADM).status_code == 200
    assert op.get("/api/fw/vpn", headers=H).json()["sites"] == [] and "sites" in json.loads(core.index.kv_get("fw:vpn:keys")) and sid not in json.loads(core.index.kv_get("fw:vpn:keys"))["sites"]
    assert post(op, f"/api/fw/vpn/sites/{sid}/snippet", host="").status_code == 400


def test_every_new_tunnel_gets_a_port_of_its_own(site):
    app, op, core, g = site
    ports = []
    ids = []
    for i, (key, net) in enumerate(((K3, "192.168.50.0/24"), (K4, "192.168.51.0/24"), (K2, "192.168.52.0/24"))):
        r = post(op, "/api/fw/vpn/sites", name=f"Site {i}", pub=key, nets=net, admin_password=ADM)
        assert r.status_code == 200, r.text
        ids.append(r.json()["id"])
    got = {s["id"]: s["port"] for s in op.get("/api/fw/vpn", headers=H).json()["sites"]}
    assert sorted(got.values()) == [51821, 51822, 51823]
    assert post(op, f"/api/fw/vpn/sites/{ids[0]}/delete", admin_password=ADM).status_code == 200            # the first one's port is free again, the others keep theirs
    r = post(op, "/api/fw/vpn/sites", name="Again", pub=K1, nets="192.168.53.0/24", admin_password=ADM)
    assert r.status_code == 200, r.text
    got2 = {s["id"]: s["port"] for s in op.get("/api/fw/vpn", headers=H).json()["sites"]}
    assert got2[ids[1]] == got[ids[1]] and got2[ids[2]] == got[ids[2]] and got2[r.json()["id"]] == 51821
    assert post(op, "/api/fw/vpn", admin_password=ADM, enabled=False, port=51824).status_code == 200      # the port people connect to is not handed to a tunnel either
    r = post(op, "/api/fw/vpn/sites", name="Last", pub=V.new_keypair()[1], nets="192.168.54.0/24", admin_password=ADM)
    assert r.status_code == 200, r.text
    assert next(s["port"] for s in op.get("/api/fw/vpn", headers=H).json()["sites"] if s["id"] == r.json()["id"]) == 51825


def test_mistakes_with_sites_are_refused(site):
    app, op, core, g = site
    for body, msg in ((dict(name="HQ", pub="x", nets="192.168.50.0/24"), "public key"), (dict(name="HQ", pub=K3, nets="8.8.8.0/24"), "not a private"), (dict(name="HQ", pub=K3, nets="10.77.0.0/24"), "overlaps"),
                      (dict(name="HQ", pub=K3, nets=""), "at least one network"), (dict(name="", pub=K3, nets="192.168.50.0/24"), "name")):
        r = post(op, "/api/fw/vpn/sites", admin_password=ADM, **body)
        assert r.status_code == 400 and msg in r.json()["error"], r.text
    assert op.get("/api/fw/vpn", headers=H).json()["sites"] == []
    assert op.patch("/api/fw/vpn/sites/nope", json={"name": "x", "admin_password": ADM}, headers=H).status_code == 400
    assert post(op, "/api/fw/vpn/sites/nope/delete", admin_password=ADM).status_code == 400


def test_a_tunnel_in_use_cannot_be_removed_and_its_zone_works_in_rules(site):
    app, op, core, g = site
    sid = post(op, "/api/fw/vpn/sites", name="HQ", pub=K3, nets="192.168.50.0/24", admin_password=ADM).json()["id"]
    r = call(op, "POST", "/api/fw/rules", name="HQ may reach machines", src_zone=sid, dst_zone="machines", src="any", dst="any", service="smb", action="allow", schedule="", log=False, comment="", enabled=True, position="bottom")
    assert r.status_code == 200, r.text
    t = post(op, "/api/fw/test", src="192.168.50.7", dst="10.77.0.9", proto="tcp", port=445).json()
    assert t["allowed"] and t["src_zone"] == sid
    r = post(op, f"/api/fw/vpn/sites/{sid}/delete", admin_password=ADM)
    assert r.status_code == 400 and "HQ may reach machines" in r.json()["error"]
    rid = next(x["id"] for x in op.get("/api/fw", headers=H).json()["policy"]["rules"] if x["name"] == "HQ may reach machines")
    assert post(op, f"/api/fw/rules/{rid}/delete", admin_password=ADM).status_code == 200
    assert post(op, f"/api/fw/vpn/sites/{sid}/delete", admin_password=ADM).status_code == 200


def test_a_service_a_role_gives_by_vpn_cannot_be_deleted_from_under_it(site):
    app, op, core, g = site
    sv = ok(call(op, "POST", "/api/fw/objects/service", name="Payroll", type="single", entries=[{"proto": "tcp", "ports": "8443"}], members=[], note=""))["id"]
    assert post(op, "/api/roles", name="staff", label="Staff", machine="none", net={"vpn": {"mode": "zone", "service": sv}}, admin_password=ADM).status_code == 200
    r = call(op, "POST", f"/api/fw/objects/service/{sv}/delete")
    assert r.status_code == 400 and "still used by the role “Staff”" in r.json()["error"]                 # said in words the admin can act on, not as a failed rebuild


def test_a_tunnel_that_cannot_start_makes_the_change_fail_and_puts_things_back(site):
    app, op, core, g = site
    f = core.fw
    f.live_override = None
    pushes = []

    def fake_put(state, built):
        pushes.append(built["vpn"]["access"] is not None)
        return {"ok": True, "version": 1, "vpn": {"errors": {"access": "WireGuard's tools are not installed on this server."}} if built["vpn"]["access"] else {"errors": {}}}
    type(f).live = property(lambda self: True)
    try:
        f._put = fake_put
        f._nft_check = lambda built: None
        r = post(op, "/api/fw/vpn", enabled=True, endpoint="vpn.example.com", admin_password=ADM)
        assert r.status_code == 400 and "remote access: WireGuard's tools are not installed" in r.json()["error"], r.text
        assert pushes == [True, False]                                                       # it tried, then put the old settings back
        assert op.get("/api/fw/vpn", headers=H).json()["settings"]["enabled"] is False        # nothing was kept
        r = post(op, "/api/fw/vpn", port=51888, admin_password=ADM)                           # a change that does not need a tunnel is not blocked by one
        assert r.status_code == 200
    finally:
        del type(f).live
        type(f).live = property(lambda self: self.c.cfg.net_mode == "tap")


def test_keys_go_to_the_helper_only_when_a_tunnel_is_wanted(site):
    app, op, core, g = site
    f = core.fw
    assert f._wanted_keys(f.policy()) == {}
    setup_vpn(op)
    k = f._wanted_keys(f.policy())
    assert k["access"] and k["sites"] == {}
    sid = post(op, "/api/fw/vpn/sites", name="HQ", pub=K3, nets="192.168.50.0/24", admin_password=ADM).json()["id"]
    post(op, f"/api/fw/vpn/sites/{sid}", admin_password=ADM)
    k2 = f._wanted_keys(f.policy())
    assert set(k2["sites"]) == {sid} and k2["access"] == k["access"]
    off = post(op, "/api/fw/vpn/sites", name="Depot", pub=K4, nets="192.168.70.0/24", enabled=False, admin_password=ADM).json()["id"]
    k3 = f._wanted_keys(f.policy())
    assert set(k3["sites"]) == {sid} and off not in k3["sites"]                                            # a switched-off tunnel's key stays where it is
    post(op, "/api/fw/vpn", enabled=False, admin_password=ADM)
    assert f._wanted_keys(f.policy())["access"] == "" and set(f._wanted_keys(f.policy())["sites"]) == {sid}


def test_a_new_server_key_is_put_into_use_and_old_configs_stop_matching(site):
    app, op, core, g = site
    setup_vpn(op)
    before = op.get("/api/fw/vpn", headers=H).json()["server_pub"]
    assert post(op, "/api/fw/vpn/key", which="access", admin_password=ADM).status_code == 200
    assert op.get("/api/fw/vpn", headers=H).json()["server_pub"] != before
    assert post(op, "/api/fw/vpn/key", which="nope", admin_password=ADM).status_code == 400
    assert post(op, "/api/fw/vpn/key", which="access", admin_password="wrong-password").status_code == 401


def test_vpn_changes_can_be_undone_from_the_history(site):
    app, op, core, g = site
    setup_vpn(op)
    d = post(op, "/api/fw/vpn/devices", name="Phone", person="", admin_password=ADM).json()["device"]
    hist = op.get("/api/fw/history", headers=H).json()["history"]
    first = [h for h in hist if h["action"] == "vpn"][-1]["n"]
    assert post(op, "/api/fw/rollback", n=first, admin_password=ADM).status_code == 200
    assert op.get("/api/fw/vpn", headers=H).json()["devices"] == [] and op.get("/api/fw/vpn", headers=H).json()["settings"]["enabled"] is True and d["id"]


def test_the_firewall_file_the_helper_reads_carries_the_keys_and_nothing_stored_does(site, tmp_path):
    app, op, core, g = site
    setup_vpn(op)
    f = core.fw
    f._ver = 0
    cfg = core.cfg
    seen = {}
    real_time = __import__("time")

    def fake_wait(self_, state):
        return None
    st = f.state()
    d = cfg.fw_in
    d.mkdir(parents=True, exist_ok=True)
    (cfg.fw_run).mkdir(parents=True, exist_ok=True)
    f.c.cfg.fw_wait_s = 0
    f._push(st)                                                                                            # nobody answers: it times out, but the file was written
    desired = json.loads((d / "desired.json").read_text())
    keys = json.loads(core.index.kv_get("fw:vpn:keys"))
    assert desired["state"]["vpn_keys"] == {"access": keys["access"], "sites": {}}
    assert oct(os.stat(d / "desired.json").st_mode & 0o777) == "0o600"                                    # readable by the service and by root, nobody else
    assert "vpn_keys" not in json.dumps(f.state()) and keys["access"] not in json.dumps(f.state()) and seen == {} and real_time


def test_a_rule_may_name_one_persons_vpn_devices_and_a_person_without_any_matches_nobody():
    pol = pol_with(enabled=True, devices=[dev(1, K1, "alice"), dev(2, K2, "alice", ip="10.99.0.9"), dev(3, K3, "bob", enabled=False)])
    base = {"id": "r1", "name": "Alice's devices", "enabled": True, "src_zone": "vpn", "dst_zone": "machines", "src": "vpn:alice", "dst": "any", "service": "ssh", "action": "allow", "log": False,
            "schedule": "", "comment": "", "origin": "manual", "pin": False}
    pol["rules"] = [base, dict(base, id="r2", src="vpn:carol"), dict(base, id="r3", src="vpn:bob")]
    pol = M.clean(pol)
    assert [str(n) for n in C.resolve(pol, "vpn:alice", [], None, {})] == ["10.99.0.2/32", "10.99.0.9/32"]
    assert C.resolve(pol, "vpn:carol", [], None, {}) == [] and C.resolve(pol, "vpn:bob", [], None, {}) == []          # nobody, a switched-off device: no addresses, so the rule can match no packet
    text = vpn_text(pol)
    chain = text.split("chain z_vpn__machines {")[1].split("}")[0]
    assert chain.count("tcp dport 22") == 3
    empties = re.findall(r"set (s\d+) \{ type ipv4_addr; flags interval; \}", text)
    assert len(empties) == 1 and chain.count(f"ip saddr @{empties[0]} ") == 2                                         # both rules use the same empty set: they match nothing
    for bad in ("vpn:a b", "vpn:", "vpn:ab", "vpn:alice\n"):
        with pytest.raises(PolicyError):
            M.clean(dict(pol, rules=[dict(base, src=bad)]))
    assert M.describe_address(pol, "vpn:alice") == "the VPN devices of alice"
