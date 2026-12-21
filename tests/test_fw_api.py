"""The firewall's web API exactly as the Share & network screens use it: every call carries the admin password, edits merge into what exists, and mistakes are refused with a sentence."""
import pytest
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from vmos.api import create_app
from vmos.core import VMOS

H = {"X-VMOS": "1"}


@pytest.fixture
def web(cfg):
    core = VMOS(cfg)
    app = create_app(cfg, core)
    c = TestClient(app)
    assert c.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H).status_code == 200
    core.create_vm("Mint", 0.01, 64, 1)
    yield c, core
    app.state.portal.stop()
    if core.vault.unlocked:
        core.lock()


def call(c, method, url, **body):
    body.setdefault("admin_password", ADM)
    r = c.request(method, url, json=body, headers=H)
    return r


def ok(r):
    assert r.status_code == 200, r.text
    return r.json()


def overview(c):
    return ok(c.get("/api/fw", headers=H))


def test_zone_rule_edit_move_delete(web):
    c, _ = web
    ov = overview(c)
    assert [z["id"] for z in ov["policy"]["zones"]] == ["machines"] and ov["overview"]["live"] is False
    ok(call(c, "POST", "/api/fw/zones", id="finance", name="Finance", subnet="10.78.0.0/24", intra="allow", internet=True, dhcp=True, lock=True, host={"dhcp": True, "dns": True, "ping": True}, note=""))
    ok(call(c, "PATCH", "/api/fw/zones/finance", name="Finance team", subnet="10.78.0.0/24", intra="deny", dhcp=True, lock=True, host={"dhcp": True, "dns": False, "ping": True}, note="x"))
    z = next(z for z in overview(c)["policy"]["zones"] if z["id"] == "finance")
    assert z["name"] == "Finance team" and z["intra"] == "deny" and z["host"]["dns"] is False
    # a rule: create, switch off and on (a partial PATCH, as the switch sends it), edit, reorder, remove
    rid = ok(call(c, "POST", "/api/fw/rules", name="SSH to Finance", src_zone="machines", dst_zone="finance", src="any", dst="any", service="ssh", action="allow", schedule="", log=False, comment="", enabled=True, position="bottom"))["id"]
    ok(call(c, "PATCH", f"/api/fw/rules/{rid}", enabled=False))
    assert next(r for r in overview(c)["policy"]["rules"] if r["id"] == rid)["enabled"] is False
    ok(call(c, "PATCH", f"/api/fw/rules/{rid}", enabled=True))
    ok(call(c, "PATCH", f"/api/fw/rules/{rid}", name="SSH only", service="https", action="deny"))
    r = next(r for r in overview(c)["policy"]["rules"] if r["id"] == rid)
    assert (r["name"], r["service"], r["action"], r["enabled"], r["src_zone"]) == ("SSH only", "https", "deny", True, "machines")
    top = ok(call(c, "POST", "/api/fw/rules", name="First", src_zone="machines", dst_zone="wan", src="any", dst="any", service="all", action="deny", schedule="", log=False, comment="", enabled=True, position="top"))["id"]
    ids = [r["id"] for r in overview(c)["policy"]["rules"]]
    assert ids[0] == top
    ok(call(c, "POST", f"/api/fw/rules/{rid}/move", to=0))
    assert overview(c)["policy"]["rules"][0]["id"] == rid
    ok(call(c, "POST", f"/api/fw/rules/{top}/delete"))
    assert top not in [r["id"] for r in overview(c)["policy"]["rules"]]
    # the tester agrees with the rules
    t = ok(c.post("/api/fw/test", json={"src": "10.77.0.20", "dst": "10.78.0.9", "proto": "tcp", "port": 443}, headers=H))
    assert t["allowed"] is False and t["rule"]["name"] == "SSH only"
    # a zone still used by a rule cannot go
    r = call(c, "POST", "/api/fw/zones/finance/delete")
    assert r.status_code == 400 and "SSH only" in r.json()["error"]


def test_objects_nat_dns_history(web):
    c, core = web
    a = ok(call(c, "POST", "/api/fw/objects/address", name="File server", type="host", value="192.168.1.20", members=[], note=""))["id"]
    ok(call(c, "PATCH", f"/api/fw/objects/address/{a}", name="File server", type="host", value="192.168.1.21", members=[], note=""))
    g = ok(call(c, "POST", "/api/fw/objects/address", name="Servers", type="group", value="", members=[a], note=""))["id"]
    s = ok(call(c, "POST", "/api/fw/objects/service", name="Payroll", type="single", entries=[{"proto": "tcp", "ports": "8443"}, {"proto": "icmp", "icmp": "echo-request"}], members=[], note=""))["id"]
    sg = ok(call(c, "POST", "/api/fw/objects/service", name="Office apps", type="group", entries=[], members=[s, "https"], note=""))["id"]
    t = ok(call(c, "POST", "/api/fw/objects/schedule", name="Office hours", windows=[{"days": [0, 1, 2, 3, 4], "start": "08:00", "end": "18:00"}]))["id"]
    ok(call(c, "PATCH", f"/api/fw/objects/schedule/{t}", name="Office hours", windows=[{"days": [0, 1, 2, 3, 4, 5], "start": "07:00", "end": "19:00"}]))
    pol = overview(c)["policy"]
    assert next(x for x in pol["addresses"] if x["id"] == a)["value"] == "192.168.1.21" and next(x for x in pol["schedules"] if x["id"] == t)["windows"][0]["start"] == "07:00"
    # a rule that uses them, then the guards refuse removing what is in use
    ok(call(c, "POST", "/api/fw/rules", name="Payroll access", src_zone="machines", dst_zone="lan", src="any", dst=g, service=sg, action="allow", schedule=t, log=True, comment="", enabled=True))
    for url, what in ((f"/api/fw/objects/address/{g}/delete", "Payroll access"), (f"/api/fw/objects/service/{sg}/delete", "Payroll access"), (f"/api/fw/objects/schedule/{t}/delete", "Payroll access")):
        r = call(c, "POST", url)
        assert r.status_code == 400 and what in r.json()["error"], url
    assert call(c, "POST", "/api/fw/objects/address/private/delete").status_code == 400                      # built in
    # a port forward: create, switch off, edit, remove; its rule is made for it
    core.fw.sync_machines()                                                                 # the service does this every half minute
    mid = next(m["vid"] for m in overview(c)["overview"]["zones"][0]["machines"])
    nid = ok(call(c, "POST", "/api/fw/nat", kind="dnat", name="Web", in_zone="wan", service="https", to=f"machine:{mid}", to_port=None, src="any", auto_rule=True, enabled=True))["id"]
    assert any(r["origin"] == f"nat:{nid}" for r in overview(c)["generated"])
    ok(call(c, "PATCH", f"/api/fw/nat/{nid}", enabled=False))
    assert not any(r["origin"] == f"nat:{nid}" for r in overview(c)["generated"])
    ok(call(c, "PATCH", f"/api/fw/nat/{nid}", enabled=True, name="Web site", to_port=8443, service="http"))
    n = next(n for n in overview(c)["policy"]["nat"] if n["id"] == nid)
    assert (n["name"], n["to_port"], n["service"], n["enabled"]) == ("Web site", 8443, "http", True)
    ok(call(c, "POST", f"/api/fw/nat/{nid}/delete"))
    # name servers, then history: go back to before the address existed
    ok(call(c, "POST", "/api/fw/dns", servers=["1.1.1.1", "1.0.0.1"]))
    assert overview(c)["policy"]["dns"] == ["1.1.1.1", "1.0.0.1"]
    hist = ok(c.get("/api/fw/history", headers=H))["history"]
    assert hist[0]["n"] > hist[-1]["n"] and hist[0]["action"] == "dns"
    first = hist[-1]
    ok(call(c, "POST", "/api/fw/rollback", n=first["n"]))
    assert overview(c)["policy"]["dns"] != ["1.1.1.1", "1.0.0.1"]


def test_admin_password_is_required_and_checked(web):
    c, _ = web
    r = c.post("/api/fw/rules", json={"name": "x", "src_zone": "machines", "dst_zone": "wan"}, headers=H)
    assert r.status_code == 401 and "admin password" in r.json()["error"].lower()          # none typed, and no admin window open
    r = call(c, "POST", "/api/fw/dns", servers=["8.8.8.8"], admin_password="not-the-admin-password")
    assert r.status_code in (400, 401, 403) and "admin password" in r.json()["error"].lower()
    assert overview(c)["policy"]["dns"] != ["8.8.8.8"]


def test_mistakes_are_refused_with_a_sentence(web):
    c, _ = web
    bad = [("/api/fw/zones", dict(id="wan", name="x", subnet="10.9.0.0/24")), ("/api/fw/zones", dict(id="ok1", name="x", subnet="8.8.8.0/24")), ("/api/fw/zones", dict(id="ok2", name="x", subnet="10.77.0.0/25")),
           ("/api/fw/rules", dict(name="x", src_zone="wan", dst_zone="lan", src="any", dst="any", service="all", action="allow")), ("/api/fw/rules", dict(name="x", src_zone="machines", dst_zone="wan", src="nope", dst="any", service="all", action="allow")),
           ("/api/fw/rules", dict(name="x", src_zone="machines", dst_zone="wan", src="any", dst="any", service="all", action="maybe")), ("/api/fw/objects/address", dict(name="x", type="host", value="not-an-ip", members=[])),
           ("/api/fw/objects/service", dict(name="x", type="single", entries=[{"proto": "tcp", "ports": "70000"}], members=[])), ("/api/fw/dns", dict(servers=["not-an-ip"])),
           ("/api/fw/nat", dict(kind="dnat", name="x", in_zone="wan", service="https", to="any", src="any"))]
    for url, body in bad:
        r = call(c, "POST", url, **body)
        assert r.status_code == 400 and r.json()["error"], (url, body, r.text)
    assert call(c, "PATCH", "/api/fw/rules/nope", enabled=False).status_code == 400
    assert len(overview(c)["policy"]["rules"]) == 1                                         # nothing slipped in


def test_role_profile_over_http_shows_up_as_locked_rules(web):
    c, core = web
    ok(call(c, "POST", "/api/fw/zones", id="finance", name="Finance", subnet="10.78.0.0/24", intra="allow", internet=False, dhcp=True, lock=True, host={"dhcp": True, "dns": True, "ping": True}, note=""))
    a = ok(call(c, "POST", "/api/fw/objects/address", name="Intranet", type="host", value="192.168.1.20", members=[], note=""))["id"]
    ok(call(c, "POST", "/api/roles", name="accounts", label="Accounts", kind="user", machine="none", template="", sites=[], restrict=True, allow=[], mem_mb=0, cpus=0, software=[], folders=[], idle_s=0, max_s=0,
            net={"zone": "finance", "internet": "web", "peers": "role", "local": [{"dst": a, "service": "smb", "zone": "lan"}]}, admin_password=ADM))
    gen = [r for r in overview(c)["generated"] if r["origin"] == "role:accounts"]
    assert {r["id"] for r in gen} >= {"role-accounts-web", "role-accounts-noweb", "role-accounts-lan0", "role-accounts-p0", "role-accounts-p1", "role-accounts-p2"}
    r = call(c, "PATCH", "/api/roles/accounts", net={"zone": "nowhere"})
    assert r.status_code == 400
    ok(call(c, "PATCH", "/api/roles/accounts", net={}))
    assert not [r for r in overview(c)["generated"] if r["origin"] == "role:accounts"]
