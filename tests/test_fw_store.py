"""The firewall as the administrator uses it: changes need the admin password, are checked before they are kept, can be undone, and role profiles
turn into rules and into machine addresses."""
import json
import threading
import time

import pytest
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from test_console_api import site            # noqa: F401  (fixture)
from test_portal_api import H, post
from vmos.fw import compile as C, model as M


def get(c, url):
    r = c.get(url, headers=H)
    assert r.status_code == 200, r.text
    return r.json()


def patch(c, url, **body):
    return c.patch(url, json=body, headers=H)


def test_a_fresh_install_has_one_zone_with_internet_and_nothing_else(site):
    app, op, core, g = site
    d = get(op, "/api/fw")
    assert [z["id"] for z in d["policy"]["zones"]] == ["machines"]
    assert [r["name"] for r in d["policy"]["rules"]] == ["Machines may use the Internet"] and d["generated"] == []
    assert d["overview"]["live"] is False and d["policy"]["zones"][0]["intra"] == "allow"


def test_changes_need_the_admin_password_and_bad_ones_change_nothing(site):
    app, op, core, g = site
    r = post(op, "/api/fw/zones", id="dmz", name="DMZ", subnet="10.50.0.0/24", admin_password="wrong-password")
    assert r.status_code == 401
    assert len(get(op, "/api/fw")["policy"]["zones"]) == 1
    r = post(op, "/api/fw/zones", id="dmz", name="DMZ", subnet="10.77.0.128/25", admin_password=ADM)
    assert r.status_code == 400 and "overlaps" in r.json()["error"]
    r = post(op, "/api/fw/zones", id="dmz", name="DMZ", subnet="10.50.0.0/24", intra="deny", admin_password=ADM)
    assert r.status_code == 200, r.text
    pol = get(op, "/api/fw")["policy"]
    assert [z["id"] for z in pol["zones"]] == ["machines", "dmz"]
    assert any(r["src_zone"] == "dmz" and r["dst_zone"] == "wan" for r in pol["rules"])        # a new zone can use the Internet unless told otherwise
    assert any(n["kind"] == "masquerade" and n["src_zone"] == "dmz" for n in pol["nat"])


def test_a_zone_cannot_collide_with_the_phone_vpn_hub(site):
    """The phone-VPN hub (vmoshub0, see phonevpn.py) always owns 10.78.0.0/24. A zone must never be created or edited onto
    that subnet -- but a policy that already has one (from before this check existed) must still load, and must still be
    fixable or removable, rather than locking up the whole Share & network page."""
    app, op, core, g = site
    r = post(op, "/api/fw/zones", id="dmz", name="DMZ", subnet="10.78.0.0/24", admin_password=ADM)
    assert r.status_code == 400 and "10.78.0.0/24" in r.json()["error"] and "reserved" in r.json()["error"]

    # simulate a zone that was already stored this way (as could happen before this check existed): a plain write straight
    # to the vault's key-value store, bypassing save_zone()/clean() entirely, the way the already-broken data really got there
    pol = core.fw.policy()
    pol["zones"].append({"id": "dmz", "name": "DMZ", "kind": "bridge", "subnet": "10.78.0.0/24", "dhcp": True, "intra": "allow", "lock": True,
                          "host": {"dhcp": True, "dns": True, "ping": True}, "note": ""})
    core.fw.ix.kv_set("fw:policy", json.dumps(pol))

    # reading the policy (every Share & network tab) must still work -- this is the regression the live incident was about
    d = get(op, "/api/fw")
    assert [z["id"] for z in d["policy"]["zones"]] == ["machines", "dmz"]

    # editing it to a valid subnet (self-heal) works
    r = patch(op, "/api/fw/zones/dmz", name="DMZ", subnet="10.60.0.0/24", intra="allow", dhcp=True, lock=True, host={"dhcp": True, "dns": True, "ping": True}, note="", admin_password=ADM)
    assert r.status_code == 200, r.text
    assert next(z for z in get(op, "/api/fw")["policy"]["zones"] if z["id"] == "dmz")["subnet"] == "10.60.0.0/24"

    # re-break it the same way, and confirm deleting it (the other remediation path) also works without a subnet re-edit
    pol = core.fw.policy()
    pol["zones"][-1]["subnet"] = "10.78.0.0/24"
    core.fw.ix.kv_set("fw:policy", json.dumps(pol))
    r = post(op, "/api/fw/zones/dmz/delete", admin_password=ADM)
    assert r.status_code == 200, r.text
    assert [z["id"] for z in get(op, "/api/fw")["policy"]["zones"]] == ["machines"]


def test_rules_objects_and_the_reasons_things_cannot_be_removed(site):
    app, op, core, g = site
    r = post(op, "/api/fw/objects/address", name="Office printer", type="host", value="192.168.1.50", admin_password=ADM)
    assert r.status_code == 200, r.text
    aid = r.json()["id"]
    r = post(op, "/api/fw/rules", name="Print", src_zone="machines", dst_zone="lan", dst=aid, service="all", action="allow", admin_password=ADM)
    assert r.status_code == 200, r.text
    rid = r.json()["id"]
    r = post(op, f"/api/fw/objects/address/{aid}/delete", admin_password=ADM)
    assert r.status_code == 400 and "still used by the rule “Print”" in r.json()["error"]
    r = post(op, "/api/fw/rules", name="Bad", src_zone="machines", dst_zone="lan", dst="nonexistent", service="all", action="allow", admin_password=ADM)
    assert r.status_code == 400 and "does not exist" in r.json()["error"]
    r = post(op, "/api/fw/objects/address", name="Oops", type="host", value="999.1.1.1", admin_password=ADM)
    assert r.status_code == 400 and "not an IP address" in r.json()["error"]
    assert post(op, f"/api/fw/rules/{rid}/move", to=0, admin_password=ADM).status_code == 200
    assert get(op, "/api/fw")["policy"]["rules"][0]["id"] == rid
    assert post(op, f"/api/fw/rules/{rid}/delete", admin_password=ADM).status_code == 200
    assert post(op, f"/api/fw/objects/address/{aid}/delete", admin_password=ADM).status_code == 200
    assert post(op, "/api/fw/objects/address/private/delete", admin_password=ADM).status_code == 400            # built-in


def test_history_and_rollback(site):
    app, op, core, g = site
    post(op, "/api/fw/zones", id="dmz", name="DMZ", subnet="10.50.0.0/24", admin_password=ADM)
    post(op, "/api/fw/objects/address", name="X", type="host", value="10.1.1.1", admin_password=ADM)
    h = get(op, "/api/fw/history")["history"]
    assert [x["action"] for x in h] == ["address.create", "zone.create"]
    assert post(op, "/api/fw/rollback", n=h[1]["n"], admin_password=ADM).status_code == 200
    pol = get(op, "/api/fw")["policy"]
    assert [a["name"] for a in pol["addresses"] if not a.get("system")] == [] and len(pol["zones"]) == 2
    assert get(op, "/api/fw/history")["history"][0]["action"] == "rollback"
    assert post(op, "/api/fw/rollback", n=999, admin_password=ADM).status_code == 400


def test_a_roles_network_profile_becomes_rules_and_the_test_page_agrees(site):
    app, op, core, g = site
    r = post(op, "/api/roles", name="contractor", label="Contractor", machine="none", net={"internet": "web", "peers": "none", "local": []}, admin_password=ADM)
    assert r.status_code == 200, r.text
    assert r.json()["net"]["internet"] == "web" and r.json()["net"]["zone"] == "machines"
    u = core.create_user("bob", "Bob-Pass-2026!xyz", "contractor", ADM)
    vm = core.create_vm("Bob PC", 0.02, 512, 1, owner=u["id"])
    other = core.create_vm("Spare", 0.02, 512, 1)
    core.fw.sync_machines()
    d = get(op, "/api/fw")
    names = [r["name"] for r in d["generated"]]
    assert "Role contractor: web only" in names and "Role contractor: keep away from other machines" in names
    ms = {m["vid"]: m for m in core.fw.machines()}
    assert ms[vm["id"]]["role"] == "contractor" and ms[other["id"]]["role"] == ""
    assert ms[vm["id"]]["ip"] != ms[other["id"]]["ip"] and ms[vm["id"]]["mac"].startswith("52:54:00:")
    bob, spare = ms[vm["id"]]["ip"], ms[other["id"]]["ip"]
    allow = post(op, "/api/fw/test", src=bob, dst="93.184.216.34", proto="tcp", port=443).json()
    assert allow["allowed"] and allow["rule"]["origin"] == "role:contractor"
    deny = post(op, "/api/fw/test", src=bob, dst="93.184.216.34", proto="tcp", port=22).json()
    assert deny["verdict"] == "deny"
    peer = post(op, "/api/fw/test", src=bob, dst=spare, proto="tcp", port=80).json()
    assert not peer["allowed"] and "keep away" in peer["rule"]["name"]
    assert post(op, "/api/fw/test", src=spare, dst="93.184.216.34", proto="tcp", port=22).json()["allowed"]          # someone without the role is unaffected
    r = patch(op, "/api/roles/contractor", net={"zone": "nowhere"}, admin_password=ADM)
    assert r.status_code == 400
    assert post(op, "/api/fw/zones/machines/delete", admin_password=ADM).status_code == 400                      # the only zone cannot go; and roles use it


def test_a_zone_a_role_uses_cannot_be_removed_until_the_role_changes(site):
    app, op, core, g = site
    post(op, "/api/fw/zones", id="guests", name="Guests", subnet="10.79.0.0/24", admin_password=ADM)
    assert post(op, "/api/roles", name="visitor", label="Visitor", machine="none", net={"zone": "guests", "internet": "all"}, admin_password=ADM).status_code == 200
    r = post(op, "/api/fw/zones/guests/delete", admin_password=ADM)
    assert r.status_code == 400 and "the role “Visitor”" in r.json()["error"]
    assert patch(op, "/api/roles/visitor", net={"zone": "machines", "internet": "all"}, admin_password=ADM).status_code == 200
    assert post(op, "/api/fw/zones/guests/delete", admin_password=ADM).status_code == 200


def test_a_machine_can_be_placed_in_another_zone_by_hand(site):
    app, op, core, g = site
    post(op, "/api/fw/zones", id="lab", name="Lab", subnet="10.80.0.0/24", admin_password=ADM)
    vm = core.create_vm("Lab PC", 0.02, 512, 1)
    core.fw.sync_machines()
    assert core.fw.machines()[-1]["zone"] == "machines"
    assert post(op, f"/api/fw/machines/{vm['id']}/zone", zone="lab", admin_password=ADM).status_code == 200
    m = [x for x in core.fw.machines() if x["vid"] == vm["id"]][0]
    assert m["zone"] == "lab" and m["ip"].startswith("10.80.0.") and m["pin"]
    core.delete_vm(vm["id"], ADM)
    assert vm["id"] not in [x["vid"] for x in core.fw.machines()]


# ---- the conversation with the root helper ---------------------------------------------------------------------------------

class FakeHelper(threading.Thread):
    """Plays the part of vmos-fw.service: answers every desired.json, ok or not."""

    def __init__(self, cfg, ok=True, error=""):
        super().__init__(daemon=True)
        self.cfg, self.ok, self.error, self.seen, self.stop = cfg, ok, error, [], threading.Event()
        cfg.fw_in.mkdir(parents=True, exist_ok=True); cfg.fw_run.mkdir(parents=True, exist_ok=True)

    def run(self):
        last = 0
        while not self.stop.is_set():
            try:
                d = json.loads((self.cfg.fw_in / "desired.json").read_text())
            except (OSError, ValueError):
                d = None
            if d and d["version"] != last:
                last = d["version"]
                self.seen.append(d)
                (self.cfg.fw_run / "result.json").write_text(json.dumps({"version": last, "ok": self.ok, "error": self.error, "at": time.time()}))
            time.sleep(0.02)


@pytest.fixture
def live(site, tmp_path):
    app, op, core, g = site
    cfg = core.cfg
    cfg.net_mode = "tap"; cfg.fw_in = tmp_path / "fw-in"; cfg.fw_run = tmp_path / "fw-run"; cfg.fw_wait_s = 3
    helper = FakeHelper(cfg)
    helper.start()
    yield op, core, helper
    helper.stop.set()


def test_a_change_is_sent_to_the_helper_and_kept_only_when_it_works(live):
    op, core, helper = live
    assert post(op, "/api/fw/zones", id="dmz", name="DMZ", subnet="10.50.0.0/24", admin_password=ADM).status_code == 200
    assert [z["id"] for z in helper.seen[-1]["state"]["policy"]["zones"]] == ["machines", "dmz"]
    helper.ok, helper.error = False, "nft: syntax error somewhere"
    r = post(op, "/api/fw/objects/address", name="Y", type="host", value="10.1.1.2", admin_password=ADM)
    assert r.status_code == 400 and "nothing was changed" in r.json()["error"] and "syntax error" in r.json()["error"]
    assert not [a for a in get(op, "/api/fw")["policy"]["addresses"] if a["name"] == "Y"]
    tried, back = helper.seen[-2]["state"]["policy"]["addresses"], helper.seen[-1]["state"]["policy"]["addresses"]
    assert any(a["name"] == "Y" for a in tried) and not any(a["name"] == "Y" for a in back)                  # it asked the helper to go back


def test_no_answer_from_the_helper_is_reported_not_hidden(live):
    op, core, helper = live
    helper.stop.set(); time.sleep(0.1)
    r = post(op, "/api/fw/objects/address", name="Z", type="host", value="10.1.1.3", admin_password=ADM)
    assert r.status_code == 400 and "did not answer" in r.json()["error"]
    assert not [a for a in get(op, "/api/fw")["policy"]["addresses"] if a["name"] == "Z"]


def test_starting_a_machine_gives_it_its_own_port_on_its_zones_bridge(live):
    op, core, helper = live
    cmds = []

    class R:
        returncode, stdout, stderr = 0, "", ""
    core.fw.run = lambda args, inp=None, timeout=15: (cmds.append(args), R())[1]
    vm = core.create_vm("Port PC", 0.02, 512, 1)
    netdev, note = core.fw.attach(vm["id"])
    assert note == "" and netdev["ifname"] == "vt" + vm["id"] and netdev["mac"] == C.mac_for(vm["id"])
    assert ["ip", "link", "set", "vt" + vm["id"], "master", "vmz-machines"] in cmds
    assert any(c[:4] == ["ip", "tuntap", "add", "dev"] for c in cmds)
    sent = helper.seen[-1]["state"]
    assert any(m["vid"] == vm["id"] and m["ip"] == core.fw.machines()[-1]["ip"] for m in sent["machines"])           # the helper knew about it before the machine started
    helper.ok, helper.error = False, "boom"
    core.fw.applied = None
    vm2 = core.create_vm("Port PC 2", 0.02, 512, 1)
    netdev, note = core.fw.attach(vm2["id"])
    assert netdev is None and "without network access" in note
