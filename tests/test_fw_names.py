"""Round 2 of the firewall, the parts that need no network lab: chosen addresses for machines, names for equipment, domain name servers, and speed limits
(how a limit is picked for a machine, what gets compiled, and how the server paces a machine's port)."""
import shutil
import subprocess
import types

import pytest

from test_fw_api import web, call, ok, overview      # noqa: F401  (fixture and helpers)
from vmos.crypto import PolicyError
from vmos.fw import apply as A, compile as C, model as M


def machine(c, vid):
    return next(m for z in overview(c)["overview"]["zones"] for m in z["machines"] if m["vid"] == vid)


def first_vm(core):
    core.fw.sync_machines()
    return core.index.vms()[0]["id"]


# ---- chosen addresses ------------------------------------------------------------------------------------------------------

def test_a_machine_can_be_given_an_address_and_mistakes_are_explained(web):
    c, core = web
    vid = first_vm(core)
    r = ok(call(c, "POST", f"/api/fw/machines/{vid}/address", ip="10.77.0.50"))
    assert r["ip"] == "10.77.0.50" and machine(c, vid)["ip"] == "10.77.0.50" and machine(c, vid)["fixed"] is True
    for bad, why in (("10.78.0.5", "outside the zone"), ("10.77.0.1", "server’s own address"), ("10.77.0.0", "network or broadcast"), ("10.77.0.255", "network or broadcast"),
                     ("10.77.0.254", "web-filtering"), ("banana", "is not an address"), ("10.77.0.5/24", "is not an address")):
        r = call(c, "POST", f"/api/fw/machines/{vid}/address", ip=bad)
        assert r.status_code == 400 and why in r.json()["error"], (bad, r.text)
    assert machine(c, vid)["ip"] == "10.77.0.50"                                    # none of the refusals changed anything
    assert call(c, "POST", f"/api/fw/machines/{vid}/address", ip="10.77.0.60", admin_password="wrong-password").status_code == 401


def test_two_machines_cannot_share_an_address_and_the_choice_survives_a_refresh(web):
    c, core = web
    vid = first_vm(core)
    other = core.create_vm("Other", 0.01, 64, 1)["id"]
    core.fw.sync_machines()
    ok(call(c, "POST", f"/api/fw/machines/{vid}/address", ip="10.77.0.50"))
    r = call(c, "POST", f"/api/fw/machines/{other}/address", ip="10.77.0.50")
    assert r.status_code == 400 and "already used by “Mint”" in r.json()["error"]
    core.fw.refresh()
    core.fw.sync_machines()
    assert machine(c, vid)["ip"] == "10.77.0.50"
    assert next(m for m in core.fw.state()["machines"] if m["vid"] == vid)["ip"] == "10.77.0.50"        # rules about the machine follow its new address
    r = ok(call(c, "POST", f"/api/fw/machines/{vid}/address", ip=""))                                   # back to automatic
    assert machine(c, vid)["fixed"] is False and r["ip"] != "10.77.0.50"


def test_an_awake_machine_keeps_its_address(web):
    c, core = web
    vid = first_vm(core)
    core.runtime.rts[vid] = types.SimpleNamespace(active=vid)                                   # a machine is awake (the server keeps one runtime for each)
    try:
        r = call(c, "POST", f"/api/fw/machines/{vid}/address", ip="10.77.0.50")
        assert r.status_code == 400 and "Freeze or shut the machine down" in r.json()["error"]
    finally:
        core.runtime.rts.pop(vid, None)


def test_moving_a_machine_to_another_zone_drops_a_chosen_address(web):
    c, core = web
    vid = first_vm(core)
    ok(call(c, "POST", "/api/fw/zones", id="dmz", name="DMZ", subnet="10.78.0.0/24", intra="allow", internet=True))
    ok(call(c, "POST", f"/api/fw/machines/{vid}/address", ip="10.77.0.50"))
    ok(call(c, "POST", f"/api/fw/machines/{vid}/zone", zone="dmz"))
    m = machine(c, vid)
    assert m["ip"].startswith("10.78.0.") and m["fixed"] is False


def test_the_last_addresses_of_every_zone_are_kept_for_name_filter_servers():
    for cidr, count in (("10.0.0.0/24", 240), ("10.0.0.0/20", 4080), ("10.0.0.0/28", 9)):
        p = C.zone_plan({"id": "t", "name": "t", "subnet": cidr})
        assert len(p["resolvers"]) == 4 and len(p["reserve"]) == count and not set(p["resolvers"]) & set(p["reserve"])
    assert C.zone_plan({"id": "t", "name": "t", "subnet": "10.77.0.0/24"})["resolvers"][-1] == "10.77.0.254"


# ---- names ---------------------------------------------------------------------------------------------------------------------

def test_local_names_and_domain_servers_are_checked_and_listed(web):
    c, core = web
    a = ok(call(c, "POST", "/api/fw/items/name", name="Files", ip="192.168.1.20", note="file server"))["id"]
    assert overview(c)["policy"]["names_local"][0]["name"] == "files"                    # names are kept in lower case
    for body, why in (({"name": "files", "ip": "192.168.1.21"}, "listed twice"), ({"name": "two words", "ip": "192.168.1.21"}, "is not a name"),
                      ({"name": "x\nport=53", "ip": "192.168.1.21"}, "is not a name"), ({"name": "ok", "ip": "not-an-ip"}, "IP address")):
        r = call(c, "POST", "/api/fw/items/name", **body)
        assert r.status_code == 400 and why in r.json()["error"], (body, r.text)
    ok(call(c, "PATCH", f"/api/fw/items/name/{a}", name="files", ip="192.168.1.22"))
    assert overview(c)["policy"]["names_local"][0]["ip"] == "192.168.1.22"
    f = ok(call(c, "POST", "/api/fw/items/forwarder", domain="corp.example.com", server="192.168.1.2"))["id"]
    r = call(c, "POST", "/api/fw/items/forwarder", domain="corp.example.com", server="192.168.1.3")
    assert r.status_code == 400 and "already has a name server" in r.json()["error"]
    ok(call(c, "POST", f"/api/fw/items/forwarder/{f}/delete"))
    ok(call(c, "POST", f"/api/fw/items/name/{a}/delete"))
    assert overview(c)["policy"]["names_local"] == [] and overview(c)["policy"]["names_forward"] == []
    assert call(c, "POST", "/api/fw/items/bogus", name="x").status_code == 400


def test_names_reach_the_address_service_as_plain_checked_lines(web):
    c, core = web
    ok(call(c, "POST", "/api/fw/items/name", name="files", ip="192.168.1.20"))
    ok(call(c, "POST", "/api/fw/items/forwarder", domain="corp.example.com", server="192.168.1.2"))
    built = C.build(core.fw.state())
    conf = A.dnsmasq_conf(built, "/h", "/p", "/l", [])
    assert "host-record=files,192.168.1.20" in conf.splitlines() and "server=/corp.example.com/192.168.1.2" in conf.splitlines()
    # the helper builds those lines from the checked policy, so a poisoned file from the service is refused before anything is written
    bad = core.fw.state()
    bad["policy"]["names_local"][0]["name"] = "files\ndhcp-script=/tmp/evil"
    with pytest.raises(PolicyError):
        C.build(bad)
    bad = core.fw.state()
    bad["policy"]["names_forward"][0]["server"] = "1.1.1.1\nport=5353"
    with pytest.raises(PolicyError):
        C.build(bad)


# ---- speed limits ----------------------------------------------------------------------------------------------------------------

def state_with(web_core, classes, assign, role=""):
    st = web_core.fw.state()
    st["policy"]["bw_classes"], st["policy"]["bw_assign"] = classes, assign
    for m in st["machines"]:
        m["role"] = role
    return st


def test_the_most_specific_speed_limit_wins(web):
    c, core = web
    vid = first_vm(core)
    classes = [{"id": "slow", "name": "Slow", "down": 1000, "up": 500}, {"id": "mid", "name": "Medium", "down": 5000, "up": 2000}, {"id": "fast", "name": "Fast", "down": 0, "up": 50000}]
    st = state_with(core, classes, [{"id": "a1", "class": "slow", "who": "any"}], role="staff")
    pol = M.clean(st["policy"])
    m = st["machines"][0]
    assert C.bandwidth_for(pol, m)["name"] == "Slow" and C.bandwidth_for(pol, m)["from"] == "any"
    pol["bw_assign"].append({"id": "a2", "class": "mid", "who": "zone:machines"})
    assert C.bandwidth_for(M.clean(pol), m)["name"] == "Medium"
    pol["bw_assign"].append({"id": "a3", "class": "fast", "who": "role:staff"})
    assert C.bandwidth_for(M.clean(pol), m)["name"] == "Fast"
    pol["bw_assign"].append({"id": "a4", "class": "slow", "who": f"machine:{vid}"})
    assert C.bandwidth_for(M.clean(pol), m)["name"] == "Slow" and C.bandwidth_for(M.clean(pol), m)["from"] == f"machine:{vid}"
    assert C.bandwidth_for(M.clean(pol), dict(m, vid="ffffffffff", role="", zone="machines"))["name"] == "Medium"       # a machine nobody mentioned: its zone's limit
    assert C.bandwidth_for(M.default_policy(), m) is None


def test_speed_limits_are_validated_with_sentences(web):
    c, core = web
    cid = ok(call(c, "POST", "/api/fw/items/bwclass", name="Office", down=20000, up=5000))["id"]
    for body, why in (({"name": "Nothing", "down": 0, "up": 0}, "needs a download or an upload speed"), ({"name": "Neg", "down": -5, "up": 10}, "between 0"), ({"name": "Word", "down": "fast", "up": 10}, "kilobits")):
        r = call(c, "POST", "/api/fw/items/bwclass", **body)
        assert r.status_code == 400 and why in r.json()["error"], (body, r.text)
    for who, why in (("zone:nowhere", "zone"), ("machine:nothex", "machine"), ("somebody", "who")):
        r = call(c, "POST", "/api/fw/items/bwassign", **{"class": cid, "who": who})
        assert r.status_code == 400, (who, r.text)
    r = call(c, "POST", "/api/fw/items/bwassign", **{"class": "nope", "who": "any"})
    assert r.status_code == 400 and "does not exist" in r.json()["error"]
    aid = ok(call(c, "POST", "/api/fw/items/bwassign", **{"class": cid, "who": "zone:machines"}))["id"]
    r = call(c, "POST", "/api/fw/items/bwassign", **{"class": cid, "who": "zone:machines"})
    assert r.status_code == 400 and "only one bandwidth limit" in r.json()["error"]           # one limit per target
    r = call(c, "POST", f"/api/fw/items/bwclass/{cid}/delete")
    assert r.status_code == 400 and "still used by the assignment for the zone “Machines”" in r.json()["error"]
    r = call(c, "POST", "/api/fw/zones/machines/delete")
    assert r.status_code == 400
    ok(call(c, "POST", f"/api/fw/items/bwassign/{aid}/delete"))
    ok(call(c, "POST", f"/api/fw/items/bwclass/{cid}/delete"))


def test_upload_limits_are_rules_for_that_machine_only(web):
    c, core = web
    vid = first_vm(core)
    other = core.create_vm("Other", 0.01, 64, 1)["id"]
    core.fw.sync_machines()
    cid = ok(call(c, "POST", "/api/fw/items/bwclass", name="Office", down=8000, up=2000))["id"]
    ok(call(c, "POST", "/api/fw/items/bwassign", **{"class": cid, "who": f"machine:{vid}"}))
    built = C.build(core.fw.state())
    lines = [ln for ln in built["nft"].splitlines() if "limit-up" in ln]
    assert len(lines) == 1 and f'iifname "vt{vid}"' in lines[0] and "limit rate over 250000 bytes/second" in lines[0] and "drop" in lines[0]
    assert [x["vid"] for x in built["limits"]] == [vid] and vid != other
    if shutil.which("nft"):
        r = subprocess.run(["nft", "-c", "-f", "-"], input=built["nft"], text=True, capture_output=True)
        assert r.returncode == 0 or "ermitted" in r.stderr or "etlink" in r.stderr, r.stderr
    ok(call(c, "PATCH", f"/api/fw/items/bwclass/{cid}", name="Office", down=8000, up=0))
    assert not [ln for ln in C.build(core.fw.state())["nft"].splitlines() if "limit-up" in ln]           # a download-only limit adds no upload rule


# ---- pacing a machine's port -------------------------------------------------------------------------------------------------------

class FakeRun:
    def __init__(self, fail_on=None):
        self.calls, self.fail_on = [], fail_on

    def __call__(self, args, inp=None, timeout=15):
        self.calls.append(list(args))
        bad = self.fail_on and self.fail_on in " ".join(args)
        return types.SimpleNamespace(returncode=1 if bad else 0, stdout="", stderr="RTNETLINK answers: Operation not supported\n" if bad else "")


def test_download_limits_are_put_on_the_machines_port_and_removed_again(web, monkeypatch):
    c, core = web
    vid = first_vm(core)
    fw = core.fw
    tap = C.tap_name(vid)
    run = FakeRun()
    monkeypatch.setattr(type(fw), "live", property(lambda s: True))
    monkeypatch.setattr(fw, "run", run)
    monkeypatch.setattr(fw, "_taps", lambda: [tap])
    monkeypatch.setattr(fw, "_push", lambda state: {"ok": True, "version": 1})
    cid = ok(call(c, "POST", "/api/fw/items/bwclass", name="Office", down=8000, up=0))["id"]
    ok(call(c, "POST", "/api/fw/items/bwassign", **{"class": cid, "who": "any"}))
    tc = [x for x in run.calls if x[0] == "tc"]
    assert tc and tc[-1][:7] == ["tc", "qdisc", "replace", "dev", tap, "root", "tbf"] and "8000kbit" in tc[-1] and "latency" in tc[-1]
    burst = int(tc[-1][tc[-1].index("burst") + 1])
    assert burst >= 131072                                                           # never smaller than a large frame, or big packets would be lost
    run.calls.clear()
    ok(call(c, "PATCH", f"/api/fw/items/bwclass/{cid}", name="Office", down=0, up=1000))
    assert ["tc", "qdisc", "del", "dev", tap, "root"] in run.calls                    # no download limit any more: the pacing is taken off


def test_a_limit_that_cannot_be_applied_undoes_the_change(web, monkeypatch):
    c, core = web
    vid = first_vm(core)
    fw = core.fw
    tap = C.tap_name(vid)
    monkeypatch.setattr(type(fw), "live", property(lambda s: True))
    monkeypatch.setattr(fw, "run", FakeRun(fail_on="tbf"))
    monkeypatch.setattr(fw, "_taps", lambda: [tap])
    monkeypatch.setattr(fw, "_push", lambda state: {"ok": True, "version": 1})
    cid = ok(call(c, "POST", "/api/fw/items/bwclass", name="Office", down=8000, up=0))["id"]          # a limit nobody has yet changes nothing on the ports
    r = call(c, "POST", "/api/fw/items/bwassign", **{"class": cid, "who": "any"})
    assert r.status_code == 400 and "could not apply this change" in r.json()["error"] and "speed limit could not be applied" in r.json()["error"]
    assert overview(c)["policy"]["bw_assign"] == []


def test_a_starting_machine_with_a_limit_never_starts_unlimited(web, monkeypatch):
    c, core = web
    vid = first_vm(core)
    fw = core.fw
    run = FakeRun(fail_on="tbf")
    monkeypatch.setattr(type(fw), "live", property(lambda s: True))
    monkeypatch.setattr(fw, "run", run)
    monkeypatch.setattr(fw, "_push", lambda state: {"ok": True, "version": 1})
    # put a limit in the stored policy directly (changing it through the API would be refused by the failing tc above)
    pol = fw.policy()
    pol["bw_classes"] = [{"id": "b1", "name": "Office", "down": 8000, "up": 0}]
    pol["bw_assign"] = [{"id": "w1", "class": "b1", "who": "any"}]
    core.index.kv_set("fw:policy", __import__("json").dumps(M.clean(pol)))
    tap, note = fw.attach(vid)
    assert tap is None and "started without network" in note
    assert ["ip", "link", "del", C.tap_name(vid)] in run.calls
    run.fail_on = None
    tap, note = fw.attach(vid)
    assert tap and tap["ifname"] == C.tap_name(vid) and not note
    assert any(x[:3] == ["tc", "qdisc", "replace"] for x in run.calls)
