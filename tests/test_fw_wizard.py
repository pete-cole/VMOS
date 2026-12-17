"""The guided set-ups of Share & network ("Start here"): every scenario turns plain answers into rules that really do what the words say, a preview changes nothing, the real change is
one line of history, and a set-up can be changed, switched off and removed. Plus the part for computers outside VMOS that reach Active Directory."""
import json

import pytest

from conftest import ADM
from test_console_api import site            # noqa: F401  (fixture)
from test_portal_api import H, post
from vmos import dirmodel as D
from vmos.fw import compile as C, wizard as W, wizrun

KINDS = {"text", "choice", "multi", "machine", "machines", "zone", "zones", "service", "address", "bool", "number", "person", "computers"}


def wiz(op):
    r = op.get("/api/fw/wizard", headers=H)
    assert r.status_code == 200, r.text
    return r.json()


def plan(op, scenario, answers, setup=None):
    return post(op, "/api/fw/wizard/plan", scenario=scenario, answers=answers, setup=setup)


def apply(op, scenario, answers, setup=None, pw=ADM):
    return post(op, "/api/fw/wizard/apply", scenario=scenario, answers=answers, setup=setup, admin_password=pw)


def pol(op):
    return op.get("/api/fw", headers=H).json()["policy"]


@pytest.fixture
def lab(site):
    """A site with three machines (the first exists already) and, for the directory scenario, a directory zone and a directory that is set up."""
    app, op, core, g = site
    a = core.create_vm("App server", 0.02, 512, 1)["id"]
    d = core.create_vm("Database", 0.02, 512, 1)["id"]
    return app, op, core, {"g": g, "app": a, "db": d}


def with_directory(op, core):
    r = post(op, "/api/fw/zones", id="directory", name="Directory", subnet="10.90.0.0/28", host={"dhcp": True, "dns": False, "ping": True}, internet=False, admin_password=ADM)
    assert r.status_code == 200, r.text
    c = core.directory.conf()
    core.directory.save({**c, "enabled": True, "ready": True, "demo": False, "domain": "lab.local", "netbios": "LAB", "host": "dc1", "zone": "directory", "zone_new": False, "ip": "10.90.0.2"})
    core.fw.ix.kv_set(f"net:{D.DIR_VID}", json.dumps({"zone": "directory", "ip": "10.90.0.2", "mac": C.mac_for(D.DIR_VID), "pin": True, "fixed": True}))


# ---- the catalog is sound ---------------------------------------------------------------------------------------------------------------------------
def test_the_catalog_is_complete_and_every_question_is_one_the_page_can_ask():
    groups = {g[0] for g in W.GROUPS}
    ids = set()
    for s in W.SCENARIOS:
        assert s["id"] not in ids and s["group"] in groups and s["title"] and s["blurb"], s["id"]
        ids.add(s["id"])
        if s.get("tab"):
            assert s["id"] not in W.BUILDERS and not s.get("steps")
            continue
        assert (s["id"] in W.BUILDERS) != bool(s.get("action")), s["id"]
        keys = set()
        for st in s["steps"]:
            assert st["title"] and st["id"], s["id"]
            for f in st["fields"]:
                assert f["kind"] in KINDS and f["label"] and f["key"] not in keys, (s["id"], f["key"])
                keys.add(f["key"])
                if f["kind"] in ("choice", "multi"):
                    assert len(f["options"]) >= 2 and all(len(o) == 3 for o in f["options"])
        if not s.get("action"):
            assert s["steps"][0]["id"] == "name"
    assert set(W.BUILDERS) <= ids and set(wizrun.ACTIONS) == {s['id'] for s in W.SCENARIOS if s.get('action')}
    for g in groups:
        assert any(s["group"] == g for s in W.SCENARIOS), g


# ---- every scenario: the preview says what will happen, checks it, and changes nothing --------------------------------------------------------------
def cases(m):
    g, a, d = m["g"], m["app"], m["db"]
    return {
        "web": {"name": "App web", "machine": a, "level": "web", "restrict": True, "zone_mode": "own"},
        "web-all-keep": {"name": "Web any", "machine": a, "level": "all", "restrict": False, "zone_mode": "keep", "_scenario": "web"},
        "db": {"name": "App and DB", "app": a, "db": d, "dbtype": "postgres", "web": "web"},
        "one-host": {"name": "Only the database", "machine": a, "target_kind": "machine", "target_machine": d, "service": "mysql", "zone_mode": "own"},
        "one-host-lan": {"name": "Only the NAS", "machine": a, "target_kind": "lan", "target": "192.168.1.20", "service": "smb", "zone_mode": "own", "_scenario": "one-host"},
        "no-web": {"name": "Offline", "machine": a, "level": "all", "window": "weekend", "zone_mode": "own"},
        "files": {"name": "Shares", "from_kind": "machine", "from_machine": g, "to_machine": a, "ping": True, "_pre": "apart"},
        "remote": {"name": "Admin access", "machine": a, "service": "ssh", "from": ["lan"], "lan_port": 2222, "only_from": "192.168.1.50"},
        "publish": {"name": "Public site", "machine": a, "service": "https", "from": "wan", "ext_port": 8443},
        "isolate": {"name": "Guests", "intra": "deny", "who_in": ["machines"], "in_service": "ssh", "out": "web"},
        "zones-talk": {"name": "Talk", "from_zone": "machines", "to_zone": "apart", "service": "https", "both": False, "_pre": "apart"},
        "cut-off": {"name": "Cut off", "machines": [a], "reason": "Looks infected"},
        "other-rule": {"name": "Block ping", "kind": "rule", "src_zone": "machines", "dst_zone": "wan", "service": "ping", "action": "deny", "when": "work", "log": True, "_scenario": "other"},
        "other-forward": {"name": "My forward", "kind": "forward", "fwd_machine": a, "fwd_from": "lan", "service": "http", "ext_port": 8080, "_scenario": "other"},
        "other-share": {"name": "Share", "kind": "share", "src_zone": "machines", "service": "web", "_scenario": "other"},
    }


def ensure_zone(op, zid="apart"):
    r = post(op, "/api/fw/zones", id=zid, name="Apart", subnet="10.91.0.0/24", intra="allow", internet=False, admin_password=ADM)
    assert r.status_code == 200, r.text


def test_every_scenario_previews_in_words_checks_itself_and_changes_nothing(lab):
    app, op, core, m = lab
    ensure_zone(op)
    before = pol(op)
    n_hist = len(op.get("/api/fw/history", headers=H).json()["history"])
    for key, ans in cases(m).items():
        ans = dict(ans)
        sc = ans.pop("_scenario", key)
        ans.pop("_pre", None)
        r = plan(op, sc, ans)
        assert r.status_code == 200, (key, r.text)
        p = r.json()
        assert p["will"] and all(isinstance(x, str) for x in p["will"]), key
        assert all(c["ok"] for c in p["checks"]), (key, [c for c in p["checks"] if not c["ok"]])
        assert p["name"] == ans["name"]
    assert pol(op) == before and len(op.get("/api/fw/history", headers=H).json()["history"]) == n_hist        # nothing was changed


def test_the_real_change_is_one_history_line_and_the_checks_hold_afterwards(lab):
    app, op, core, m = lab
    ensure_zone(op)
    hist = lambda: len(op.get("/api/fw/history", headers=H).json()["history"])  # noqa: E731
    for key, ans in cases(m).items():
        ans = dict(ans)
        sc = ans.pop("_scenario", key)
        ans.pop("_pre", None)
        h = hist()
        r = apply(op, sc, ans)
        assert r.status_code == 200, (key, r.text)
        d = r.json()
        assert d["setup"]["scenario"] == sc and all(c["ok"] for c in d["checks"]), (key, d["checks"])
        assert hist() == h + 1, key                                                                   # one change of the firewall, one line of history
    sets = op.get("/api/fw/setups", headers=H).json()["setups"]
    assert len(sets) == len(cases(m))
    p = pol(op)
    for s in sets:                                                                                    # everything a set-up made is in the policy, and nothing else has its prefix
        for k in ("rules", "nat"):
            have = {x["id"] for x in p[k] if x["id"].startswith("wz" + s["id"])}
            assert have == set(s["made"][k]), (s["name"], k)
        assert s["lines"] and s["title"]


def test_changing_the_real_policy_needs_the_admin_password_and_a_preview_does_not(lab):
    app, op, core, m = lab
    ans = {"name": "App web", "machine": m["app"], "level": "web", "restrict": True, "zone_mode": "keep"}
    assert apply(op, "web", ans, pw="wrong-password").status_code == 401
    assert apply(op, "web", ans, pw="").status_code in (400, 401)
    assert pol(op)["setups"] == []
    assert plan(op, "web", ans).status_code == 200                                                    # the preview is only a question


@pytest.mark.parametrize("scenario,answers,words", [
    ("web", {"name": "", "machine": "x"}, "Name"),
    ("web", {"name": "A", "machine": "nonexistent", "level": "web"}, "Pick"),
    ("db", {"name": "A", "app": "same", "db": "same", "dbtype": "mysql"}, "Pick"),
    ("one-host", {"name": "A", "machine": "m", "target_kind": "lan", "target": "8.8.8.8", "service": "all", "zone_mode": "keep"}, "private network"),
    ("cut-off", {"name": "A", "machines": []}, "Tick"),
    ("remote", {"name": "A", "machine": "m", "service": "rdp", "from": []}, "at least one"),
    ("other", {"name": "A", "kind": "rule", "src_zone": "nowhere", "dst_zone": "wan", "service": "all"}, "Pick"),
    ("nonexistent", {"name": "A"}, "does not exist"),
])
def test_answers_that_cannot_work_are_told_in_words_not_errors(lab, scenario, answers, words):
    app, op, core, m = lab
    if answers.get("machine") == "m":
        answers = {**answers, "machine": m["app"]}
    if answers.get("app") == "same":
        answers = {**answers, "app": m["app"], "db": m["app"]}
        words = "different"
    r = plan(op, scenario, answers)
    assert r.status_code == 400 and r.json()["error"] and "Traceback" not in r.text, r.text
    assert words.lower() in r.json()["error"].lower(), r.json()["error"]


def test_the_database_scenario_lets_the_app_reach_the_database_and_nothing_else(lab):
    app, op, core, m = lab
    ensure_zone(op)
    post(op, f"/api/fw/machines/{m['db']}/zone", zone="apart", admin_password=ADM)
    r = apply(op, "db", {"name": "App and DB", "app": m["app"], "db": m["db"], "dbtype": "mysql", "web": "none"})
    assert r.status_code == 200, r.text
    ctx = wiz(op)["context"]
    ip = {x["vid"]: x["ip"] for x in ctx["machines"]}
    t = lambda dst, port: op.post("/api/fw/test", json={"src": ip[m["app"]], "dst": ip[m["db"]], "proto": "tcp", "port": port}, headers=H).json()["allowed"]  # noqa: E731
    assert t(ip[m["db"]], 3306) is True and t(ip[m["db"]], 5432) is False and t(ip[m["db"]], 3389) is False


def test_a_machine_is_moved_into_its_own_zone_when_it_is_asleep(lab):
    app, op, core, m = lab
    r = apply(op, "web", {"name": "Web for the app", "machine": m["app"], "level": "web", "restrict": True, "zone_mode": "own"})
    assert r.status_code == 200, r.text
    d = r.json()
    assert [x["vid"] for x in d["moved"]] == [m["app"]] and d["pending"] == []
    mach = {x["vid"]: x for x in wiz(op)["context"]["machines"]}
    assert mach[m["app"]]["zone"] != "machines" and mach[m["app"]]["zone"] in {z["id"] for z in pol(op)["zones"]}
    assert all(c["ok"] for c in d["checks"])


def test_changing_a_set_up_keeps_its_zone_and_replaces_its_rules(lab):
    app, op, core, m = lab
    r = apply(op, "web", {"name": "Web for the app", "machine": m["app"], "level": "web", "restrict": True, "zone_mode": "own"}).json()
    sid = r["setup"]["id"]
    zones = [z["id"] for z in pol(op)["zones"]]
    r = apply(op, "web", {"name": "Web for the app", "machine": m["app"], "level": "all", "restrict": False, "zone_mode": "own"}, setup=sid)
    assert r.status_code == 200, r.text
    assert [z["id"] for z in pol(op)["zones"]] == zones                                              # no second zone
    s = [x for x in pol(op)["setups"] if x["id"] == sid]
    assert len(s) == 1 and s[0]["answers"]["level"] == "all" and len(pol(op)["setups"]) == 1
    rules = [x for x in pol(op)["rules"] if x["id"].startswith("wz" + sid)]
    assert len(rules) == 1 and rules[0]["service"] == "all"                                           # the old "block the rest" rules are gone
    assert apply(op, "db", {"name": "x"}, setup=sid).status_code == 400                              # a set-up cannot be turned into another kind


def test_a_set_up_can_be_switched_off_and_on_and_removed(lab):
    app, op, core, m = lab
    sid = apply(op, "cut-off", {"name": "Cut off", "machines": [m["app"]]}).json()["setup"]["id"]
    mine = lambda: [r for r in pol(op)["rules"] if r["id"].startswith("wz" + sid)]  # noqa: E731
    assert mine() and all(r["enabled"] and r["pin"] and r["action"] == "deny" for r in mine())
    assert post(op, f"/api/fw/setups/{sid}/toggle", enabled=False, admin_password="nope").status_code == 401
    assert post(op, f"/api/fw/setups/{sid}/toggle", enabled=False, admin_password=ADM).status_code == 200
    assert not any(r["enabled"] for r in mine())
    t = op.post(f"/api/fw/setups/{sid}/test", headers=H).json()["checks"]
    assert t and not any(c["ok"] for c in t)                                                         # switched off: the machine is no longer cut off, so the check says so
    assert post(op, f"/api/fw/setups/{sid}/toggle", enabled=True, admin_password=ADM).status_code == 200
    assert all(c["ok"] for c in op.post(f"/api/fw/setups/{sid}/test", headers=H).json()["checks"])
    assert post(op, f"/api/fw/setups/{sid}/delete", admin_password=ADM).status_code == 200
    assert mine() == [] and pol(op)["setups"] == []


def test_the_firewall_history_can_undo_a_set_up(lab):
    app, op, core, m = lab
    ensure_zone(op)
    h0 = op.get("/api/fw/history", headers=H).json()["history"]
    apply(op, "cut-off", {"name": "Cut off", "machines": [m["app"]]})
    h1 = op.get("/api/fw/history", headers=H).json()["history"]
    assert len(h1) == len(h0) + 1 and "setup" in h1[0]["action"]
    r = post(op, "/api/fw/rollback", n=h0[0]["n"], admin_password=ADM)
    assert r.status_code == 200, r.text
    assert pol(op)["setups"] == []


def test_remote_access_vpn_turns_it_on_makes_the_first_device_and_shows_it_once(lab):
    app, op, core, m = lab
    r = apply(op, "vpn-people", {"name": "Remote access", "endpoint": "vpn.example.com", "port": 51820, "zones": ["machines"], "route": "split", "device": "Anna phone", "person": ""})
    assert r.status_code == 200, r.text
    d = r.json()
    dev = d["extras"]["vpn_device"]
    assert dev["config"].startswith("[Interface]") and dev["qr"].startswith("data:image") and dev["filename"]
    p = pol(op)
    assert p["vpn"]["enabled"] and p["vpn"]["endpoint"] == "vpn.example.com" and [x["name"] for x in p["vpn"]["devices"]] == ["Anna phone"]
    assert any(x["src_zone"] == "vpn" and x["dst_zone"] == "machines" for x in p["rules"])
    assert "config" not in str(op.get("/api/fw/setups", headers=H).json())                           # the private key is not kept with the set-up


# ---- Active Directory for computers outside VMOS ---------------------------------------------------------------------------------------------------
def test_outside_computers_need_a_directory_first(lab):
    app, op, core, m = lab
    r = plan(op, "ad-outside", {"name": "Outside", "lan": True, "mode": "listed", "computers": ["PC|192.168.1.50|windows"]})
    assert r.status_code == 400 and "Active Directory" in r.json()["error"]
    info = op.get("/api/fw/outside", headers=H).json()
    assert info["directory"] is False and info["instructions"] is None and info["setup"] is None


def test_only_the_listed_computers_reach_the_directory_and_the_page_says_what_to_type(lab):
    app, op, core, m = lab
    with_directory(op, core)
    ans = {"name": "Office PCs", "lan": True, "vpn": False, "mode": "listed", "computers": ["Front desk|192.168.1.50|windows", "Anna Mac|192.168.1.51|mac"]}
    p = plan(op, "ad-outside", ans).json()
    assert all(c["ok"] for c in p["checks"]) and len(p["checks"]) == 3 and "outside-guide" in p["extras"]
    r = apply(op, "ad-outside", ans)
    assert r.status_code == 200, r.text
    ok = lambda src, port=389: op.post("/api/fw/test", json={"src": src, "dst": "10.90.0.2", "proto": "tcp", "port": port}, headers=H).json()["allowed"]  # noqa: E731
    assert ok("192.168.1.50") and ok("192.168.1.51") and ok("192.168.1.50", 88) and not ok("192.168.1.99") and not ok("192.168.1.50", 3389)
    info = op.get("/api/fw/outside", headers=H).json()
    assert [c["name"] for c in info["computers"]] == ["Front desk", "Anna Mac"] and info["setup"]["mode"] == "listed"
    ins = info["instructions"]
    assert ins["subnet"] == "10.90.0.0/28" and ins["dc_ip"] == "10.90.0.2" and ins["domain"] == "lab.local"
    win = "\n".join(s["code"] for s in ins["windows"])
    assert "route -p add 10.90.0.0 mask 255.255.255.240" in win and 'Add-DnsClientNrptRule -Namespace ".lab.local" -NameServers "10.90.0.2"' in win and "Add-Computer" in win
    assert "ip route add 10.90.0.0/28 via" in "\n".join(s["code"] for s in ins["linux"]) and "realm join" in "\n".join(s["code"] for s in ins["linux"])
    assert "networksetup -setadditionalroutes" in "\n".join(s["code"] for s in ins["mac"]) and "dsconfigad" in "\n".join(s["code"] for s in ins["mac"])
    assert apply(op, "ad-outside", ans).status_code == 400                                           # it is set up once; it is changed from My set-ups


def test_computers_are_added_and_removed_and_the_rules_follow(lab):
    app, op, core, m = lab
    with_directory(op, core)
    apply(op, "ad-outside", {"name": "Office PCs", "lan": True, "vpn": False, "mode": "listed", "computers": ["Front desk|192.168.1.50|windows"]})
    ok = lambda src: op.post("/api/fw/test", json={"src": src, "dst": "10.90.0.2", "proto": "tcp", "port": 389}, headers=H).json()["allowed"]  # noqa: E731
    assert not ok("192.168.1.77")
    r = post(op, "/api/fw/outside", op="add", name="Laptop", ip="192.168.1.77", os="linux", admin_password=ADM)
    assert r.status_code == 200, r.text
    assert ok("192.168.1.77")
    assert post(op, "/api/fw/outside", op="add", name="Dup", ip="192.168.1.77", os="linux", admin_password=ADM).status_code == 400
    assert post(op, "/api/fw/outside", op="add", name="Bad", ip="8.8.8.8", os="linux", admin_password=ADM).status_code == 400
    assert post(op, "/api/fw/outside", op="add", name="Bad", ip="192.168.1.80", os="linux", admin_password="nope").status_code == 401
    assert post(op, "/api/fw/outside", op="remove", ip="192.168.1.77", admin_password=ADM).status_code == 200
    assert not ok("192.168.1.77") and ok("192.168.1.50")
    r = post(op, "/api/fw/outside", op="remove", ip="192.168.1.50", admin_password=ADM)
    assert r.status_code == 400 and "last computer" in r.json()["error"]
    r = post(op, "/api/fw/outside", op="access", mode="any", admin_password=ADM)
    assert r.status_code == 200 and ok("192.168.1.99")                                               # now any computer on the network may


def test_vpn_people_reach_the_directory_only_if_the_vpn_is_on(lab):
    app, op, core, m = lab
    with_directory(op, core)
    r = plan(op, "ad-outside", {"name": "Outside", "lan": False, "vpn": True, "mode": "any", "computers": []})
    assert r.status_code == 400 and "VPN" in r.json()["error"]
    apply(op, "vpn-people", {"name": "Remote access", "endpoint": "vpn.example.com", "port": 51820, "zones": [], "route": "split", "device": "Phone"})
    r = apply(op, "ad-outside", {"name": "Outside", "lan": False, "vpn": True, "mode": "any", "computers": []})
    assert r.status_code == 200, r.text
    assert any(x["src_zone"] == "vpn" and x["dst_zone"] == "directory" and x["service"] == "ad" for x in pol(op)["rules"])


def test_a_database_in_the_same_zone_as_its_app_is_given_a_zone_of_its_own(lab):
    app, op, core, m = lab
    p = plan(op, "db", {"name": "Shop", "app": m["app"], "db": m["db"], "dbtype": "mysql", "web": "none"}).json()
    assert any("new zone" in w for w in p["will"]) and [x["vid"] for x in p["moves"]] == [m["db"]] and all(c["ok"] for c in p["checks"]) and len(p["checks"]) == 2
    r = apply(op, "db", {"name": "Shop", "app": m["app"], "db": m["db"], "dbtype": "mysql", "web": "none"}).json()
    ip = {x["vid"]: x for x in wiz(op)["context"]["machines"]}
    assert ip[m["db"]]["zone"] != ip[m["app"]]["zone"] and [x["vid"] for x in r["moved"]] == [m["db"]]
    t = lambda port: op.post("/api/fw/test", json={"src": ip[m["app"]]["ip"], "dst": ip[m["db"]]["ip"], "proto": "tcp", "port": port}, headers=H).json()["allowed"]  # noqa: E731
    assert t(3306) and not t(3389) and not t(22)
    p = plan(op, "db", {"name": "Shop 2", "app": m["app"], "db": m["g"], "dbtype": "mysql", "web": "none", "private": "keep"}).json()
    assert any("same zone" in w for w in p["warnings"])                                               # told, when the person chose to leave it where it is


def test_changing_something_that_already_exists_uses_the_same_friendly_steps(lab):
    app, op, core, m = lab
    r = plan(op, "vpn-add-device", {"device": "Phone"})
    assert r.status_code == 400 and "switched off" in r.json()["error"]
    r = plan(op, "vpn-settings", {"enabled": True, "endpoint": "", "port": 51820})
    assert r.status_code == 400 and "public name" in r.json()["error"]
    before = pol(op)["vpn"]
    r = plan(op, "vpn-settings", {"enabled": True, "endpoint": "vpn.example.com", "port": 51820, "route": "split"})
    assert r.status_code == 200 and "Remote access will be on." in r.json()["will"] and pol(op)["vpn"] == before
    assert apply(op, "vpn-settings", {"enabled": True, "endpoint": "vpn.example.com", "port": 51820, "route": "split"}, pw="wrong").status_code == 401
    assert apply(op, "vpn-settings", {"enabled": True, "endpoint": "vpn.example.com", "port": 51820, "route": "full"}).status_code == 200
    assert pol(op)["vpn"]["enabled"] and pol(op)["vpn"]["route"] == "full"
    d = apply(op, "vpn-add-device", {"device": "Anna phone", "person": ""}).json()
    assert d["extras"]["vpn_device"]["qr"].startswith("data:image") and [x["name"] for x in pol(op)["vpn"]["devices"]] == ["Anna phone"]
    ensure_zone(op)
    assert plan(op, "move-machine", {"machine": m["app"], "zone": "machines"}).status_code == 400            # already there
    assert apply(op, "move-machine", {"machine": m["app"], "zone": "apart"}).status_code == 200
    assert {x["vid"]: x["zone"] for x in wiz(op)["context"]["machines"]}[m["app"]] == "apart"
    assert pol(op)["setups"] == []                                                                    # these are not kept as set-ups: they change what already exists
