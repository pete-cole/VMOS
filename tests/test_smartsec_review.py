"""SmartSecurity: the faults that two independent reviews found before it was first released (one reviewer hunting bugs, one playing the attacker), each kept here as a test so that it
cannot come back. They fall into three groups:

  * a healthy machine cut off, or many at once (housekeeping taken for an attack is in test_smartsec.py; here: listed addresses seen from outside, connections left over in the server's
    table, the Business Continuity Brake, alerts that never aged, a watcher called silent on a machine that was simply off);
  * one machine misleading the others (the shared watch list, the names of addresses), or a stranger using the machines' doors;
  * things that must not break or be lost (reports of any shape, damaged records, counting, restarts, Quiet Swap).
"""
import json
import time

import pytest

from conftest import ADM
from smartsim import MB, Clock, World
from test_console_api import site            # noqa: F401,F811  (fixture)
from test_smartsec import LAB_DNS, ODD, PS, WEAK, WORD, enrol, lab, report      # noqa: F401,F811  (lab is a fixture)
from vmos.fw.apply import Applier
from vmos.fw.store import parse_conntrack
from vmos.smartsec import baseline as B, rules as R, service as S
from vmos.smartsec.service import assess, plan_from

FEODO = "abuse.ch Feodo Tracker (botnet control server)"
ON = S.GUARDS


def line(src, dst, sport=50000, dport=80, state="ESTABLISHED", out=180, inn=120, proto="tcp", flag="[ASSURED]"):
    return f"{proto}      6 431999 {state} src={src} dst={dst} sport={sport} dport={dport} packets=3 bytes={out} {'[UNREPLIED] ' if state == 'SYN_SENT' else ''}src={dst} dst=198.51.100.200 sport={dport} dport={sport} packets=2 bytes={inn} {flag} mark=0 use=1"


def table_of(sm, text):
    sm.flows = lambda: parse_conntrack(text() if callable(text) else text)


def open_alert(sm, vid):
    return next((f for f in sm.flags() if f["vid"] == vid and not f["closed"]), None)


def many(core, sm, n):
    more = [core.create_vm(f"PC {i}", 0.01, 64, 1)["id"] for i in range(n)]
    return more, {v: core.fw.ensure(v)["ip"] for v in more}


# ---- a healthy machine cut off, or many at once -----------------------------------------------------------------------------------------------------------
def test_one_packet_from_every_machine_to_a_listed_address_cuts_nobody_off(lab):
    """Any web page can make a browser open a connection to any address (an image is enough). If that alone cut a machine off, one e-mailed link would switch a business off."""
    _, _, core, sm, a, b = lab
    more, ips = many(core, sm, 10)
    ips.update({a: core.fw.ensure(a)["ip"], b: core.fw.ensure(b)["ip"]})
    sm.set_cfg(ADM, {"learn_hours": 0})
    sm.intel.st["ioc_ips"] = {"203.0.113.9": FEODO}
    table_of(sm, "")
    sm.observe_flows()                                                                           # (the first look only takes stock)
    table_of(sm, "\n".join(line(ip, "203.0.113.9", dport=8080, state="SYN_SENT", flag="") for ip in ips.values()))
    sm.observe_flows()
    assert not [v for v in ips if sm.is_quarantined(v)]
    f = open_alert(sm, a)
    assert f and f["state"] == "suspicious" and f["rules"] == ["ioc-ip"] and "web page" in f["reasons"][0]["text"]       # everybody is told; nobody is cut off
    # ...and answered, with bytes, at every look for an hour: still a warning (a page left open in a browser tab does exactly that)
    table_of(sm, "\n".join(line(ip, "203.0.113.9", sport=50001, dport=8080, out=90_000, inn=4_000_000) for ip in ips.values()))
    for _ in range(4):
        sm.last_flow = 0
        sm.observe_flows()
    assert not [v for v in ips if sm.is_quarantined(v)]


def test_a_list_that_names_this_servers_own_addresses_or_a_name_server_is_not_believed(lab):
    _, _, core, sm, a, b = lab
    ip = core.fw.ensure(a)["ip"]
    gw = ".".join(ip.split(".")[:3]) + ".1"
    from vmos.smartsec import intel as I
    assert I.parse_iplist(f"# list\n{gw}\n127.0.0.1\n0.0.0.0\n192.168.1.1\n8.8.8.8\n1.1.1.1\n203.0.113.9\n") == ["203.0.113.9"]      # only real addresses on the Internet are kept at all
    sm.intel.st["ioc_ips"] = {gw: FEODO, "8.8.8.8": FEODO, "9.9.9.9": FEODO}                      # (as if an older list, or a tampered one, had them)
    tok, _ = enrol(sm, core, a)
    table_of(sm, "")
    sm.observe_flows()
    table_of(sm, "\n".join([line(ip, gw, dport=53, proto="udp"), line(ip, "8.8.8.8", dport=53, proto="udp", sport=50002), line(ip, "9.9.9.9", dport=53, proto="udp", sport=50003)]))
    sm.observe_flows()
    report(sm, tok, ip, conns=[{"proc": "svchost.exe", "path": "C:\\Windows\\System32\\svchost.exe", "dst": d, "port": 53, "signed": True} for d in ("8.8.8.8", "9.9.9.9")])
    assert sm.status_of(a) == "ok" and not sm.is_quarantined(a) and open_alert(sm, a) is None
    assert "9.9.9.9" in sm._never() and gw in sm._never()                                         # the name server this installation asks, and the zone's own address


def test_connections_left_in_the_table_are_not_held_against_a_machine_that_was_let_out(lab):
    """The server keeps an established connection in its table for days after the machine stopped using it. What was open when a machine was let back out says nothing new."""
    _, _, core, sm, a, b = lab
    ip = core.fw.ensure(a)["ip"]
    table_of(sm, "")
    sm.observe_flows()
    sweep = "\n".join(line(ip, f"10.9.{i}.7", sport=41000 + i, dport=445) for i in range(25))      # 25 other computers on file-sharing ports, on other networks: a sweep
    table_of(sm, sweep)
    sm.observe_flows()
    assert sm.is_quarantined(a) and "lateral-sweep" in open_alert(sm, a)["rules"]
    sm.release(ADM, a)                                                                            # the administrator has looked, and lets it out (not "this is normal": it was not)
    for _ in range(3):                                                                            # the very same lines are still in the table at the next looks
        sm.last_flow = 0
        sm.observe_flows()
    assert not sm.is_quarantined(a) and sm.status_of(a) == "ok" and open_alert(sm, a) is None and sm.f_flow.get(a) == []
    table_of(sm, sweep + "\n" + "\n".join(line(ip, f"10.9.{i}.7", sport=43000 + i, dport=445) for i in range(25)))       # it does it AGAIN, with new connections: that is seen
    sm.observe_flows()
    assert "lateral-sweep" in open_alert(sm, a)["rules"] and not sm.is_quarantined(a)             # (held: let out once for exactly this, so it warns and waits for a person)


def test_a_deleted_machine_is_no_longer_quarantined_and_its_address_is_free_for_the_next_one(lab):
    _, _, core, sm, a, b = lab
    tok, ip = enrol(sm, core, a)
    table_of(sm, "")
    sm.observe_flows()
    report(sm, tok, ip, **WORD)
    assert sm.is_quarantined(a) and ip in sm.firewall_plan()["isolated"] and f"vt{a}" in sm.firewall_plan()["isolated_taps"]
    core._purge_vm(a)
    assert not sm.is_quarantined(a) and sm.firewall_plan() == {"isolated": [], "isolated_macs": [], "isolated_taps": []}
    assert core.index.kv_get(f"smart:m:{a}") is None and open_alert(sm, a) is None and "deleted" in next(f for f in sm.flags() if f["vid"] == a)["why_closed"]
    assert core.fw.state()["secluded"]["isolated"] == []                                          # what the firewall is handed
    new = core.create_vm("New desk", 0.01, 64, 1)["id"]
    nip = core.fw.ensure(new)["ip"]
    assert nip not in sm.firewall_plan()["isolated"]
    table_of(sm, line(nip, "203.0.113.9", dport=6667, out=5_000_000))                             # whoever had this address before left a connection in the server's table (to an attack-tool port, even)
    for _ in range(3):
        sm.last_flow = 0
        sm.observe_flows()
    assert sm.status_of(new) == "ok" and not sm.is_quarantined(new) and open_alert(sm, new) is None      # ...and is not blamed for what was left in the table, nor cut off
    # a quarantine entry for a machine that no longer exists (an older record) is never handed to the firewall
    assert plan_from([{"vid": "0123456789", "ip": "10.77.0.99", "mac": "52:54:00:00:00:99"}, {"no": "vid"}, "junk", {"vid": new, "ip": nip, "mac": "52:54:00:00:00:01"}], None, {new}) == \
        {"isolated": [nip], "isolated_macs": ["52:54:00:00:00:01"], "isolated_taps": [f"vt{new}"]}


def test_the_business_continuity_brake_does_not_let_one_more_through_every_hour(lab):
    _, _, core, sm, a, b = lab
    more, _ = many(core, sm, 13)
    sm.set_cfg(ADM, {"features": {"herd_immunity": False}})
    clock = Clock(time.time())
    sm.now = clock
    toks = {v: enrol(sm, core, v) for v in [a, b] + more}
    limit = max(2, -(-len(sm._watched()) // 4))
    for v, (tok, ip) in toks.items():                                                             # the same strong sign on fifteen machines within minutes: an attack, or a new piece of business software
        report(sm, tok, ip, **WORD)
    cut = [v for v in toks if sm.is_quarantined(v)]
    assert len(cut) == limit < len(toks)
    held = [v for v in toks if not sm.is_quarantined(v)]
    assert all("Business Continuity Brake" in open_alert(sm, v)["why"] and open_alert(sm, v)["state"] == "critical" for v in held)
    for hours in range(1, 9):                                                                     # a working day goes by, and every machine keeps reporting the same thing
        clock.t += 3600
        for v in held:
            report(sm, *toks[v], **WORD)
        sm.last_flow = 0
        sm.observe_flows()
        assert len([v for v in toks if sm.is_quarantined(v)]) == limit, hours                    # nobody else is cut off because time passed: the others wait for a person
    assert "waiting for your decision" in sm.overview()["brake"]
    # the administrator decides: it is the new accounting software. Taught for all machines, the brake lets go and nobody is flagged for it again
    sm.dismiss(ADM, open_alert(sm, cut[0])["id"], learn=True, scope="all")
    for v in cut[1:]:
        sm.release(ADM, v)
    assert sm.overview()["brake"] == ""
    clock.t += 300
    for v in held:
        report(sm, *toks[v], **WORD)
    assert not [v for v in toks if sm.is_quarantined(v)]
    assert all(sm._decide(v)["state"] == "ok" for v in held)                                     # taught for all machines: it is not a sign on any of them any more


def test_what_a_machine_did_all_through_its_learning_time_never_cuts_it_off_afterwards(lab):
    """Not only the strong signs: a nightly script that wipes a log and stops a protection service scores 60 to 62 points, which is neither a small oddity nor "strong"."""
    _, _, core, sm, a, b = lab
    clock = Clock(time.time())
    sm.now = clock
    sm.set_cfg(ADM, {"learn_hours": 48})
    tok, ip = enrol(sm, core, a)
    night = dict(cmds=[{"proc": "cmd.exe", "cmd": "wevtutil cl Application"}, {"proc": "cmd.exe", "cmd": "net stop windefend"}])
    for _ in range(2):
        report(sm, tok, ip, **night)
        clock.t += 86400
    m = sm._m(a)
    assert not sm.is_quarantined(a) and len(m["base"]["held"]) == 2
    clock.t += 86400                                                                              # the learning time is over
    report(sm, tok, ip, **night)
    assert not sm.is_quarantined(a) and "already did this before" in open_alert(sm, a)["why"]
    report(sm, tok, ip, cmds=night["cmds"] + [{"proc": "cmd.exe", "cmd": "bcdedit /set {default} recoveryenabled no"}])      # something NEW and strong on top does act
    assert sm.is_quarantined(a)


def test_a_machine_is_not_judged_for_ever_on_its_last_report(lab):
    _, _, core, sm, a, b = lab
    clock = Clock(time.time())
    sm.now = clock
    tok, ip = enrol(sm, core, a)
    table_of(sm, "")
    report(sm, tok, ip, cmds=[{"proc": "powershell.exe", "cmd": "powershell -enc " + "QQBB" * 15}])      # Friday evening: one 52-point sign, then the machine is switched off
    f = open_alert(sm, a)
    assert f["state"] == "suspicious"
    first = f["updated"]
    for _ in range(40):                                                                           # the weekend: the server looks every 30 seconds, the machine says nothing more
        clock.t += 300
        sm.last_flow = 0
        sm.tick()
    assert sm._decide(a)["state"] == "ok"                                                         # after an hour the old report no longer counts...
    assert open_alert(sm, a)["updated"] == first                                                  # ...the alert did not keep itself alive by repeating itself...
    for _ in range(40):
        clock.t += 600
        sm.last_flow = 0
        sm.tick()
    assert open_alert(sm, a) is None and "six hours" in next(x for x in sm.flags() if x["vid"] == a)["why_closed"] and sm.status_of(a) == "ok"      # ...and closes by itself
    report(sm, tok, ip, cmds=[{"proc": "cmd.exe", "cmd": "net user helpdesk2 Pw12345! /add"}])    # Monday: one unrelated sign (60 points). Friday's is not added to it
    assert not sm.is_quarantined(a) and open_alert(sm, a)["rules"] == ["cmd:add-admin"]


def test_what_was_seen_during_a_maintenance_window_does_not_cut_the_machine_off_when_the_window_ends(lab):
    _, _, core, sm, a, b = lab
    clock = Clock(time.time())
    sm.now = clock
    sm.set_cfg(ADM, {"maintenance_hours": 0.25})
    tok, ip = enrol(sm, core, a)
    table_of(sm, "")
    report(sm, tok, ip, **WORD)                                                                   # IT is installing something: Word starting PowerShell is seen, and only warned about
    assert not sm.is_quarantined(a) and "maintenance window" in open_alert(sm, a)["why"]
    clock.t += 20 * 60                                                                            # the window is over, nothing new was reported
    assert not sm.calm()
    sm.last_flow = 0
    sm.tick()
    assert not sm.is_quarantined(a) and open_alert(sm, a)["state"] == "critical"                  # still shown, still serious, still waiting for a person
    report(sm, tok, ip, **WORD)                                                                   # the same thing AFTER the window is new, and acts
    assert sm.is_quarantined(a)


def test_a_watcher_is_only_called_silent_when_its_machine_has_been_running_all_that_time(lab, monkeypatch):
    _, _, core, sm, a, b = lab
    w = World(sm, core)
    w.enrol(a)
    up = {"on": True}
    monkeypatch.setattr(core, "is_running", lambda vid: up["on"])
    w.send(a, "chrome.exe", "203.0.113.7", 2000, 9000, host="www.example.org")
    w.step(300)
    up["on"] = False                                                                              # switched off for the night: 14 hours without a word
    for _ in range(4):
        w.step(3 * 3600 + 1800, report=False)
    up["on"] = True                                                                               # morning: it starts, uses the network, and its watcher needs a few minutes
    for _ in range(3):
        w.send(a, "chrome.exe", "203.0.113.7", 2000, 9000, host="www.example.org")
        w.step(300, report=False)
    assert "pol:watcher-silent" not in w.rules(a) and w.state(a) == "ok" and not sm.machines()[[m["vid"] for m in sm.machines()].index(a)]["silent"]
    for _ in range(3):                                                                            # running and on the network for 25 minutes now, and still nothing from the watcher: that IS a sign
        w.send(a, "chrome.exe", "203.0.113.7", 2000, 9000, host="www.example.org")
        w.step(300, report=False)
    assert "pol:watcher-silent" in w.rules(a) and w.state(a) == "suspicious"


def test_a_silent_watcher_is_never_learned_as_normal_nor_taught_away(lab, monkeypatch):
    """Whoever switches a watcher off must not be able to have that called "normal": not by doing it during the learning time, and not through "this is normal for us"."""
    _, _, core, sm, a, b = lab
    w = World(sm, core, learn_hours=48)
    w.enrol(a)
    monkeypatch.setattr(core, "is_running", lambda vid: True)
    for _ in range(6):
        w.send(a, "chrome.exe", "203.0.113.7", 2000, 9000, host="www.example.org")
        w.step(300, report=False)
    assert "pol:watcher-silent" in w.rules(a)                                                     # shown even though the machine is still learning
    m = sm._m(a)
    assert m["base"]["held"] == [] and m["base"]["weak"] == {}
    f = open_alert(sm, a)
    assert f["teach"] == []                                                                       # there is nothing here that can be taught
    sm.dismiss(ADM, f["id"], learn=True, scope="all")
    for _ in range(3 * 12 * 24):                                                                  # three days on, long after the learning time
        w.send(a, "chrome.exe", "203.0.113.7", 2000, 9000, host="www.example.org")
        w.step(300, report=False)
    assert "pol:watcher-silent" in w.rules(a)


def test_small_points_never_push_a_sign_over_a_line_it_did_not_reach():
    f = lambda rule, pts, strong=False: R.F(rule, "egress_guard", pts, "t", ["f"], strong=strong, sig_parts=(rule,))      # noqa: E731
    assert not assess([f("lateral-fan", 62, True)], "balanced")["isolate"]
    assert not assess([f("lateral-fan", 62, True), f("cmd:ps-hidden", 22)], "balanced")["isolate"]                      # 62 + half of 22 would be 73: over the line of 70, by small change
    assert not assess([f("pol:more-than-needed", 66, True), f("odd-port", 14), f("boot-unknown", 14), f("random-name", 22)], "balanced")["isolate"]
    assert assess([f("lateral-fan", 62, True), f("beacon", 30)], "balanced")["isolate"]                                  # a strong sign and another REAL sign of a different kind
    assert assess([f("office-shell", 78, True)], "balanced")["isolate"]                                                  # a strong sign that reaches the line by itself
    assert not assess([f("cmd:encoded-ps", 52), f("cmd:ps-hidden", 22), f("odd-port", 14)], "balanced")["isolate"]       # one real sign and small change
    assert assess([f("cmd:encoded-ps", 52), f("cmd:cradle", 62)], "balanced")["isolate"]                                 # two real signs, well over the line together (62 + 26 = 88)
    assert assess([f("cmd:encoded-ps", 52)], "strict")["isolate"] and not assess([f("herd-ip", 38)], "strict", heightened=True)["isolate"]


# ---- the quarantine is really in force, or the page says that it is not ------------------------------------------------------------------------------------------
def test_a_quarantine_the_firewall_did_not_apply_is_said_so_and_tried_again(lab, monkeypatch):
    _, _, core, sm, a, b = lab
    clock = Clock(time.time())
    sm.now = clock
    sent, calls, answer = [], [], {"r": {"ok": False, "error": "The address service refused its settings: bad option at line 12", "version": 3}}
    monkeypatch.setattr(core.mail, "send", lambda to, subj, text, **k: sent.append(text))
    monkeypatch.setattr(type(core.fw), "live", property(lambda self: True))
    monkeypatch.setattr(core.fw, "republish", lambda: calls.append(1) or dict(answer["r"]))
    sm.set_cfg(ADM, {"notify_email": "it@example.com"})
    tok, ip = enrol(sm, core, a)
    report(sm, tok, ip, **WORD)
    assert sm.is_quarantined(a) and sm.enforced is False and "refused its settings" in sm.enforce_error
    o = sm.overview()
    assert o["enforced"] is False and "refused" in o["enforce_error"]
    assert "NOT confirmed" in sent[0]                                                              # the e-mail does not claim what did not happen
    events = [e["event"] for e in core.audit.read(50)]
    assert "smart.firewall_failed" in events
    n = len(calls)
    for _ in range(10):                                                                           # the scheduler ticks every five seconds: the firewall is not asked again at every tick...
        clock.t += 5
        sm._tick()
    assert len(calls) - n <= 2
    clock.t += 60
    answer["r"] = {"ok": True, "version": 4, "secluded": {"quarantined": 1}}                       # ...but it is asked again, and when it works the page says so
    sm._tick()
    assert sm.enforced is True and sm.enforce_error == "" and sm.overview()["enforced"] is True
    assert "smart.firewall_ok" in [e["event"] for e in core.audit.read(50)]


def test_the_firewall_helper_cuts_off_first_whatever_else_in_the_plan_fails(lab, tmp_path):
    _, _, core, sm, a, b = lab
    tok, ip = enrol(sm, core, a)
    report(sm, tok, ip, **WORD)
    state = core.fw.state()
    assert state["secluded"]["isolated"] == [ip] and state["secluded"]["isolated_taps"] == [f"vt{a}"]
    ind, run = tmp_path / "in", tmp_path / "run"
    ind.mkdir()
    (ind / "desired.json").write_text(json.dumps({"version": 7, "state": {**state, "vpn_keys": {}}}))
    steps = []

    class Rec(Applier):
        def bridges(self, built): steps.append("bridges")                                        # noqa: E704
        def firewall(self, built): steps.append("firewall")                                      # noqa: E704

        def dns(self, built, dns):
            steps.append("dns")
            raise RuntimeError("The name service refused its settings: bad option at line 12")

        def secluded(self, plan, web):
            steps.append("cut off")
            return {"quarantined": len(plan["isolated"])}
    res = Rec(indir=ind, rundir=run, systemd=False).apply()
    assert steps[0] == "cut off" and res["secluded"] == {"quarantined": 1} and not res["ok"] and "name service" in res["error"]

    class Broken(Rec):
        def secluded(self, plan, web):
            raise RuntimeError("nft: Operation not permitted")
    res = Broken(indir=ind, rundir=run, systemd=False).apply()
    assert not res["ok"] and "Operation not permitted" in res["secluded_error"] and "secluded" not in res


# ---- one machine misleading the others ---------------------------------------------------------------------------------------------------------------------------
EXPLORER = "C:\\Windows\\explorer.exe"


def test_a_name_a_watcher_gives_for_an_address_only_counts_when_the_servers_own_look_up_agrees(lab):
    """The watcher runs inside the machine. A machine that was taken over can call a thief's address "Microsoft". So the server looks the name up itself: it only counts when that
    look-up leads to the same neighbourhood of addresses."""
    _, _, core, sm, a, b = lab
    LAB_DNS.update({"smtp.office365.com": ["52.96.7.7", "52.97.133.2"], "outlook.office365.com": ["52.96.9.1"]})
    tok, ip = enrol(sm, core, a)
    thief, real = "198.51.100.77", "52.96.200.9"
    lie = {"proc": "explorer.exe", "path": EXPLORER, "dst": thief, "port": 443, "host": "smtp.office365.com", "signed": True}
    report(sm, tok, ip, conns=[lie], names={thief: "smtp.office365.com", "198.51.100.78": "login.microsoftonline.com"})
    assert sm._names(a) == {} and sm._place(a, thief) == "net:198.51.100"                         # not believed: the address is judged as the address it is
    assert "never-net-unnamed" in open_alert(sm, a)["rules"] if open_alert(sm, a) else sm._m(a)["f_sensor"][0]["rule"] == "never-net-unnamed"      # and Explorer there is NOT "talking to Microsoft"
    assert sm._m(a)["sensor"]["unchecked"] == 2
    # an honest name: the same service, another address of it in the same neighbourhood (the big services answer with a different address each time)
    report(sm, tok, ip, conns=[{"proc": "explorer.exe", "path": EXPLORER, "dst": real, "port": 443, "host": "outlook.office365.com", "signed": True}])
    assert sm._names(a)[real][0] == "outlook.office365.com" and sm._place(a, real) == "n:office365.com" and sm._m(a)["sensor"]["unchecked"] == 0
    assert not [f for f in sm._m(a)["f_sensor"] if f["rule"].startswith("never-net")]
    # a name that does not exist at all, and one whose look-up fails: not believed either
    LAB_DNS["broken.example.org"] = None
    report(sm, tok, ip, names={"203.0.113.5": "no-such-name.example.org", "203.0.113.6": "broken.example.org"})
    assert set(sm._names(a)) == {real}


def test_one_machines_word_about_a_name_is_never_used_for_another_machine(lab):
    _, _, core, sm, a, b = lab
    LAB_DNS.update({"download.windowsupdate.com": ["13.107.4.50"], "cdn.evil-example.top": ["13.107.4.50"]})       # (even a name that really does lead there)
    tok_a, ip_a = enrol(sm, core, a)
    report(sm, tok_a, ip_a, names={"13.107.4.50": "cdn.evil-example.top", "13.107.9.9": "download.windowsupdate.com"})
    assert sm._place(a, "13.107.4.50") == "n:evil-example.top"                                    # what A's watcher said (and the look-up confirmed) holds for A...
    assert sm._place(b, "13.107.4.50") == "net:13.107.4" and sm._place(b, "13.107.9.9") == "net:13.107.9"      # ...and for nobody else: B is judged on what B's own watcher says, or on the address
    tok_b, ip_b = enrol(sm, core, b)
    report(sm, tok_b, ip_b, conns=[{"proc": "explorer.exe", "path": EXPLORER, "dst": "13.107.4.50", "port": 443, "host": "download.windowsupdate.com", "signed": True}])
    assert sm.status_of(b) == "ok" and sm._place(b, "13.107.4.50") == "n:windowsupdate.com"       # B's ordinary Windows traffic is not turned into "Explorer talking to evil-example.top"


def test_a_report_cannot_make_the_server_look_up_names_without_end(lab):
    _, _, core, sm, a, b = lab
    asked = []
    sm.resolve = lambda name: asked.append(name) or []
    tok, ip = enrol(sm, core, a)
    report(sm, tok, ip, names={f"203.0.{i // 250}.{i % 250 + 1}": f"host{i}.example.org" for i in range(600)})
    assert len(asked) <= S.LOOKUPS_PER_REPORT
    n = len(asked)
    again = {f"203.0.{int(h[4:-12]) // 250}.{int(h[4:-12]) % 250 + 1}": h for h in asked}
    report(sm, tok, ip, names=again)
    assert len(asked) == n                                                                        # what was asked a moment ago is not asked again


def test_the_shared_watch_list_takes_only_the_address_a_finding_is_about_never_text_from_a_report(lab):
    """One machine that was taken over must not be able to put the addresses the business needs (its mail, its name servers) on the list every other machine is checked against."""
    _, _, core, sm, a, b = lab
    tok_a, ip_a = enrol(sm, core, a)
    tok_b, ip_b = enrol(sm, core, b)
    report(sm, tok_b, ip_b, conns=[{"proc": "outlook.exe", "path": "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "dst": d, "port": 443, "signed": True} for d in ("52.96.0.10", "13.107.42.14", "142.250.72.14")])
    assert sm.status_of(b) == "ok"
    report(sm, tok_a, ip_a, conns=[{"proc": "csrss.exe", "path": "C:\\Windows\\System32\\csrss.exe", "dst": "203.0.113.50", "port": 443, "host": "1.1.1.1 8.8.8.8 52.96.0.10 13.107.42.14 142.250.72.14", "signed": True},
                                   {"proc": "csrss.exe 52.96.0.10", "path": "C:\\Windows\\System32\\csrss.exe", "dst": "8.8.8.8", "port": 443, "signed": True},
                                   {"proc": "winlogon.exe", "path": "C:\\Windows\\System32\\winlogon.exe", "dst": "9.9.9.9", "port": 443, "signed": True}])
    assert sm.is_quarantined(a)                                                                   # the liar is cut off (a system program on the Internet)...
    deny = sm._j("smart:deny", {})
    assert set(deny) == {"203.0.113.50"}                                                          # ...and the list holds the one address its finding was about: not the text, not a public name server, not the installation's own
    assert open_alert(sm, a)["herd"]["ips"] == ["203.0.113.50"]
    assert sm.status_of(b) == "ok" and open_alert(sm, b) is None                                  # the machine that uses those addresses every day hears nothing


def test_an_address_the_healthy_machines_deal_with_every_day_is_not_put_on_the_watch_list(lab):
    _, _, core, sm, a, b = lab
    w = World(sm, core)
    w.enrol(a)
    w.enrol(b)
    for day in range(16):                                                                         # B has sent its nightly backup to 203.0.113.90 for more than two weeks: one of its own places
        w.send(b, "backup.exe", "203.0.113.90", 20 * MB, 1 * MB, signed=True)
        w.step(300)
        w.step(86400 - 300)
    assert S.P.is_known(sm.ps.get(b)["m"], "net:203.0.113", w.clock.t) and w.state(b) == "ok"
    w.report(a, conns=[{"proc": "winlogon.exe", "path": "C:\\Windows\\System32\\winlogon.exe", "dst": "203.0.113.90", "port": 443, "signed": True},
                       {"proc": "csrss.exe", "path": "C:\\Windows\\System32\\csrss.exe", "dst": "198.51.100.66", "port": 443, "signed": True}])
    assert sm.is_quarantined(a) and open_alert(sm, a)["herd"]["ips"] == ["198.51.100.66"]         # the address only the infected machine used goes on the list; the backup server's does not
    assert w.state(b) == "ok"


def test_the_machines_doors_do_not_answer_what_was_passed_on_by_a_tunnel_or_a_proxy(lab):
    """Behind a tunnel the web server takes a visitor's address from a header the visitor's side wrote. The doors of the machines are for machines that reach the server directly."""
    app, op, core, sm, a, b = lab
    from fastapi.testclient import TestClient
    from test_portal_api import H
    anon = TestClient(app)
    sm._watched_real = sm._watched
    sm._watched = lambda: [dict(w, ip="testclient") for w in sm._watched_real()]
    c = sm.new_code(ADM, a, "https://192.168.1.10:8443")
    for hdr in ({"X-Forwarded-For": "10.77.0.11"}, {"Forwarded": "for=10.77.0.11"}, {"CF-Connecting-IP": "203.0.113.5"}, {"X-Real-IP": "10.77.0.11"}, {"Via": "1.1 tunnel"}):
        assert anon.get(f"/smart/sensor/windows/{c['code']}", headers=hdr).status_code == 403, hdr
        r = anon.post("/smart/enrol", json={"code": c["code"]}, headers={**H, **hdr})
        assert r.status_code == 403 and "public address" in r.json()["error"], hdr
    sm.hits.clear()
    en = anon.post("/smart/enrol", json={"code": c["code"]}, headers=H).json()                     # directly: fine (and the code was not used up by the refused tries)
    auth = {**H, "Authorization": f"Bearer {en['id']}.{en['secret']}"}
    assert anon.post("/smart/report", json={"procs": []}, headers={**auth, "X-Forwarded-For": "10.77.0.11"}).status_code == 403
    sm._limit_real = sm._limit
    assert anon.post("/smart/report", json={"procs": []}, headers=auth).status_code == 200
    assert anon.post("/smart/report", json={"procs": []}, headers=auth).status_code == 429        # too soon: said so, so that the watcher keeps what it saw and sends it again


def test_nothing_a_stranger_sends_is_read_before_the_stranger_has_proved_who_it_is(lab, monkeypatch):
    app, op, core, sm, a, b = lab
    from fastapi.testclient import TestClient
    from test_portal_api import H
    import vmos.smartapi as API
    anon = TestClient(app)
    parsed = []
    real = json.loads
    monkeypatch.setattr(json, "loads", lambda s, *x, **k: parsed.append(len(s)) or real(s, *x, **k))
    big = b"[" * (API.MAX_BODY - 10)
    n = len(parsed)
    r = anon.post("/smart/report", content=big, headers={**H, "Authorization": "Bearer made-up.secret", "Content-Type": "application/json"})
    assert r.status_code == 401 and not [x for x in parsed[n:] if x > 100_000]                    # refused on the key; the megabyte that came with it was never parsed
    r = anon.post("/smart/enrol", content=b'{"code": "' + b"A" * 200_000 + b'"}', headers={**H, "Content-Type": "application/json"})
    assert r.status_code == 413 and not [x for x in parsed[n:] if x > 100_000]                    # the enrolment door takes one code: a few hundred bytes
    assert API.MAX_ENROL <= 4096 and API.MAX_BODY <= 1 << 20


# ---- "this is normal for us" ---------------------------------------------------------------------------------------------------------------------------------------------
def test_this_is_normal_for_us_teaches_what_was_shown_never_a_sign_only_an_attack_makes_and_can_be_taken_back(lab):
    app, op, core, sm, a, b = lab
    from test_portal_api import H
    tok_a, ip_a = enrol(sm, core, a)
    tok_b, ip_b = enrol(sm, core, b)
    many_cmds = [{"proc": "powershell.exe", "cmd": "powershell -enc " + "".join(chr(71 + (i * 7 + j * 3) % 19) for j in range(48))} for i in range(18)]       # eighteen different encoded commands (52 points each)
    decoy = [{"name": "Passwords - backup.txt", "what": "changed"}]
    report(sm, tok_a, ip_a, cmds=many_cmds, decoys=decoy)
    f = open_alert(sm, a)
    assert sm.is_quarantined(a) and f["n"] == 19 and len(f["reasons"]) == S.MAX_REASONS
    assert len(f["teach"]) == S.MAX_REASONS - 1 and all(t["rule"] == "cmd:encoded-ps" for t in f["teach"])           # what can be taught: exactly the shown ones, without the rewritten decoy
    sm.release(ADM, a, learn=True, scope="all")
    taught = sm._j("smart:all", [])
    assert len(taught) == S.MAX_REASONS - 1                                                       # not the other eleven the administrator never saw
    report(sm, tok_b, ip_b, decoys=decoy)
    assert sm.is_quarantined(b)                                                                   # another machine's decoy being rewritten was not taught away for everybody
    pic = op.get(f"/api/smart/machine/{a}/picture").json()
    assert len(pic["taught_all"]) == S.MAX_REASONS - 1 and "encoded" in pic["taught_all"][0]["text"] and pic["taught"] == []
    sig = pic["taught_all"][0]["sig"]
    assert op.post("/api/smart/untaught", json={"admin_password": "wrong", "sig": sig}, headers=H).status_code in (400, 401, 403)
    assert op.post("/api/smart/untaught", json={"admin_password": ADM, "sig": sig}, headers=H).json() == {"ok": True, "was": True}
    assert sig not in sm._j("smart:all", []) and len(op.get(f"/api/smart/machine/{a}/picture").json()["taught_all"]) == S.MAX_REASONS - 2
    # for one machine only
    report(sm, tok_a, ip_a, cmds=[{"proc": "cmd.exe", "cmd": "wevtutil cl Application"}])
    fid = open_alert(sm, a)["id"]
    sm.dismiss(ADM, fid, learn=True, scope="machine")
    mine = sm.picture(a)["taught"]
    assert len(mine) == 1 and mine[0]["rule"] == "cmd:log-clear"
    report(sm, tok_a, ip_a, cmds=[{"proc": "cmd.exe", "cmd": "wevtutil cl Application"}])
    assert sm.status_of(a) == "ok"
    assert sm.untaught(ADM, mine[0]["sig"], a)["was"] and sm.picture(a)["taught"] == []
    report(sm, tok_a, ip_a, cmds=[{"proc": "cmd.exe", "cmd": "wevtutil cl Application"}])
    assert open_alert(sm, a)["rules"] == ["cmd:log-clear"]                                        # taken back: flagged again


def test_a_decoy_that_was_touched_does_not_cut_the_machine_off_again_the_moment_it_is_let_out(lab):
    _, _, core, sm, a, b = lab
    tok, ip = enrol(sm, core, a)
    decoy = [{"name": "Passwords - backup.txt", "what": "changed"}]
    report(sm, tok, ip, decoys=decoy)
    assert sm.is_quarantined(a)
    sm.release(ADM, a)                                                                            # looked at, cleaned, let out
    report(sm, tok, ip, decoys=decoy)                                                             # a watcher that still reports the same changed file (an older one, or one that could not put it back)
    assert not sm.is_quarantined(a) and sm.status_of(a) == "ok"
    report(sm, tok, ip, decoys=decoy + [{"name": "Payroll 2026 (confidential).csv", "what": "renamed"}])
    assert sm.is_quarantined(a)                                                                   # ANOTHER decoy touched: the tripwire works
    sm.release(ADM, a)
    report(sm, tok, ip)                                                                           # the watcher has set them again: nothing to report
    assert sm._m(a).get("decoy_seen") == []
    report(sm, tok, ip, decoys=decoy)
    assert sm.is_quarantined(a)                                                                   # and the first decoy, changed again after that, counts again
    assert sm._j("smart:all", []) == [] and sm._m(a)["base"]["approved"] == []                    # at no point was the decoy "taught"


# ---- watcher installed again -----------------------------------------------------------------------------------------------------------------------------------------------
def test_installing_the_watcher_again_starts_no_new_learning_time_and_calls_nothing_new_always_there(lab):
    """ "The watcher went silent: install it again" is exactly what is done after something removed it. Whatever did that must not get two fresh days of "only warn", nor have what it
    planted meanwhile taken for what the machine always had."""
    _, _, core, sm, a, b = lab
    clock = Clock(time.time())
    sm.now = clock
    sm.set_cfg(ADM, {"learn_hours": 48})
    tok, ip = enrol(sm, core, a)
    report(sm, tok, ip, persist=[{"kind": "task", "name": "Backup nightly", "path": "C:\\Program Files\\Backup\\run.exe"}])
    clock.t += 3 * 86400
    assert not S.B.learning(sm._m(a)["base"], clock.t, 48)
    tok2, _ = enrol(sm, core, a)                                                                  # installed again, with a new one-time code
    assert tok2 != tok and not S.B.learning(sm._m(a)["base"], clock.t, 48) and sm._m(a)["sensor"]["again"] == 1
    with pytest.raises(S.SmartError):
        sm.report(tok, ip, {})                                                                    # the old key no longer works
    implant = {"kind": "task", "name": "Updater qx7", "path": "powershell -w hidden -enc AAAA C:\\Users\\a\\AppData\\Roaming\\u.ps1"}
    report(sm, tok2, ip, persist=[{"kind": "task", "name": "Backup nightly", "path": "C:\\Program Files\\Backup\\run.exe"}, implant], **WORD)
    assert sm.is_quarantined(a)                                                                   # not learning: the strong sign acts
    assert "new-persist" in open_alert(sm, a)["rules"] and "task|updater qx7" not in sm._m(a)["base"]["persist"]      # and the planted start-up item is new, not "always there"


# ---- things that must not break or be lost ---------------------------------------------------------------------------------------------------------------------------------
def test_no_shape_of_report_is_an_error_and_the_rest_of_it_still_counts(lab):
    app, op, core, sm, a, b = lab
    from fastapi.testclient import TestClient
    from test_portal_api import H
    anon = TestClient(app)
    sm._watched_real = sm._watched
    sm._watched = lambda: [dict(w, ip="testclient") for w in sm._watched_real()]
    c = sm.new_code(ADM, a, "https://192.168.1.10:8443")
    sm.hits.clear()
    en = anon.post("/smart/enrol", json={"code": c["code"]}, headers=H).json()
    auth = {**H, "Authorization": f"Bearer {en['id']}.{en['secret']}", "Content-Type": "application/json"}
    sm._limit = lambda *a, **k: True
    odd = ['{"decoys": {"name": "x", "what": "changed"}}', '{"procs": 7, "conns": "x", "cmds": {"a": 1}, "socks": 5, "dns": 1, "persist": true, "names": [1]}', '{"boot": Infinity, "uptime": NaN}', '{"uptime": 1e999}',
           '{"conns": [{"port": 1e400, "dst": "203.0.113.9"}]}', '{"files": {"renamed_per_min": 1e999, "new_ext": 5}}', '{"rate": {"spawn_per_min": -Infinity}}', '{"sampled": ' + "9" * 400 + '}',
           '{"socks": [{"l": 1e999}, {"l": -5}, {"l": "x"}]}', '{"host": {"a": 1}, "os": [1, 2], "sensor": 5}', '{"procs": [{"name": 5, "path": [], "cmd": {"x": 1}, "parent": null}]}']
    for body in odd:
        r = anon.post("/smart/report", content=body.encode(), headers=auth)
        assert r.status_code == 200, (body[:50], r.status_code, r.text[:100])
    assert sm.status_of(a) == "ok"
    # ...and a report with one odd part is not thrown away with what else it says
    r = anon.post("/smart/report", content=b'{"procs": 7, "uptime": 1e999, "decoys": [{"name": "Passwords - backup.txt", "what": "changed"}]}', headers=auth)
    assert r.status_code == 200 and sm.is_quarantined(a)


def test_records_that_are_damaged_or_from_another_version_never_stop_the_unlock_the_firewall_or_the_look(lab):
    _, _, core, sm, a, b = lab
    ix = core.index
    ix.kv_set(f"smart:m:{a}", json.dumps({"status": 5, "score": "x"}))                              # no "sensor", no "base", wrong kinds
    ix.kv_set(f"smart:m:{b}", '"just a string"')
    ix.kv_set("smart:iso", json.dumps([{"ip": "10.77.0.50"}, "junk", 7, {"vid": b, "ip": core.fw.ensure(b)["ip"], "mac": "52:54:00:00:00:02"}]))
    ix.kv_set("smart:flags", json.dumps([{"id": "x1"}, "junk", {"id": "x2", "vid": a, "reasons": "none", "closed": "no"}]))
    ix.kv_set("smart:intel", '"not an object"')
    ix.kv_set("smart:deny", json.dumps(["a", "list"]))
    ix.kv_set("smart:all", '{"not": "a list"}')
    ix.kv_set("smart:codes", "[1, 2]")
    again = S.Smart(core)                                                                          # what unlocking does
    assert again.firewall_plan()["isolated"] == [core.fw.ensure(b)["ip"]] and again.is_quarantined(b)     # the entry that IS good still counts: that machine stays cut off
    assert core.fw.state()["secluded"]["isolated"] == [core.fw.ensure(b)["ip"]]                    # every firewall plan passes through here
    again.flows = lambda: []
    again.observe_flows()
    again.tick()
    o = again.overview()
    assert {m["vid"] for m in o["machines"]} >= {a, b} and isinstance(o["flags"], list)
    assert again._m(a)["base"]["held"] == [] and again._m(a)["sensor"] == {} and again._m(a)["status"] == "ok"
    tok, ip = enrol(again, core, a)
    assert report(again, tok, ip, **WORD)["ok"]


def test_if_smartsecurity_cannot_start_the_unlock_goes_on_and_the_quarantined_stay_cut_off(lab, monkeypatch):
    _, _, core, sm, a, b = lab
    tok, ip = enrol(sm, core, a)
    report(sm, tok, ip, **WORD)
    assert sm.is_quarantined(a)
    core.smart = None                                                                             # as after an unlock in which SmartSecurity itself could not start
    sec = core.fw.state()["secluded"]
    assert sec["isolated"] == [ip] and sec["isolated_taps"] == [f"vt{a}"]
    core.smart = sm


def conns(ip, n, each):
    return [{"proto": "tcp", "src": ip, "dst": f"203.0.{(i >> 8) & 255}.{i & 255}", "sport": str(20000 + i), "dport": "443", "bytes_out": each, "bytes_in": 1000} for i in range(n)]


def sent(sm, vid):
    return sum(e["wo"] for e in sm.ft.get(vid, {}).values())


def test_what_did_not_move_is_never_counted_as_sent(lab):
    _, _, core, sm, a, b = lab
    ip = core.fw.ensure(a)["ip"]
    watched = {ip: {"vid": a, "ip": ip}}
    table = conns(ip, 6500, 2 * MB)                                                               # 6,500 long-lived connections that each moved 2 MB in their lives, and nothing more from here on
    sm._account(table, watched, 1000.0)
    assert sent(sm, a) == 0                                                                       # the first look at a machine only takes stock
    for t in (1030.0, 1060.0, 1090.0):
        sm._account(table, watched, t)
        assert sent(sm, a) == 0 and len(sm.ft[a]) == 6500, t                                      # live connections are never dropped and "found again" with their whole lives
    sm._account(table[:3000], watched, 1120.0)                                                    # 3,500 of them close: only those may be forgotten
    sm._account(table[:3000] + conns(ip, 3200, 1000)[3000:], watched, 1150.0)
    assert sent(sm, a) == 200 * 1000
    # two conversations the table cannot tell apart (two pings to one address) are one line here, added up and then compared
    ipb = core.fw.ensure(b)["ip"]
    wb = {ipb: {"vid": b, "ip": ipb}}
    one = {"proto": "icmp", "src": ipb, "dst": "203.0.113.7", "sport": "", "dport": "", "bytes_out": 50 * MB, "bytes_in": 50 * MB}
    two = {"proto": "icmp", "src": ipb, "dst": "203.0.113.7", "sport": "", "dport": "", "bytes_out": 84, "bytes_in": 84}
    sm._account([one, two], wb, 2000.0)
    for t in (2030.0, 2060.0, 2090.0, 2120.0):
        sm._account([one, two], wb, t)
    assert sent(sm, b) == 0
    sm._account([one, dict(two, bytes_out=84 + 4096)], wb, 2150.0)
    assert sent(sm, b) == 4096


def test_a_machine_first_watched_later_does_not_have_its_connections_whole_lives_counted_as_this_five_minutes(lab):
    _, _, core, sm, a, b = lab
    ip = core.fw.ensure(a)["ip"]
    sm._account([], {}, 1000.0)                                                                   # SmartSecurity has been running: its first look is long over
    week = [{"proto": "tcp", "src": ip, "dst": "203.0.113.7", "sport": "40000", "dport": "443", "bytes_out": 900 * MB, "bytes_in": 5 * MB}]      # a backup connection that has been open for a week
    sm._account(week, {ip: {"vid": a, "ip": ip}}, 1030.0)                                         # the machine is watched from now (taken off the "leave out" list, or just given this address)
    assert sent(sm, a) == 0 and sm.ft[a]["tcp|40000|203.0.113.7|443"].get("old") == 1
    week[0]["bytes_out"] += 3 * MB
    sm._account(week, {ip: {"vid": a, "ip": ip}}, 1060.0)
    assert sent(sm, a) == 3 * MB                                                                  # what it moves from now on is counted


def test_what_decides_about_a_machine_later_is_on_disk_within_seconds(lab, monkeypatch):
    _, _, core, sm, a, b = lab
    clock = Clock(time.time())
    sm.now = clock
    sm.set_cfg(ADM, {"learn_hours": 48})
    saves = []
    real = core.index.save
    monkeypatch.setattr(core.index, "save", lambda *x, **k: saves.append(json.loads(core.index.kv_get(f"smart:m:{a}") or "{}")) or real(*x, **k))
    tok, ip = enrol(sm, core, a)
    table_of(sm, "")
    n = len(saves)
    report(sm, tok, ip, cmds=[{"proc": "cmd.exe", "cmd": "wevtutil cl Application"}])              # a sign that is held (62 points, during the learning time)
    assert sm._m(a)["base"]["held"] and sm._dirty == "now"
    clock.t += 5
    sm.tick()                                                                                     # the next tick of the scheduler, five seconds later
    assert len(saves) > n and saves[-1]["base"]["held"] == sm._m(a)["base"]["held"]
    clock.t += 3 * 86400
    n = len(saves)
    report(sm, tok, ip)                                                                           # the learning time ends: what it learned is this machine's normal from now on
    clock.t += 5
    sm.tick()
    assert sm._m(a)["base"]["graduated"] and len(saves) > n and saves[-1]["base"]["graduated"] is True
    fid = open_alert(sm, a)["id"] if open_alert(sm, a) else None
    if fid:
        n = len(saves)
        sm.ack(fid)                                                                               # "seen": written down with the next flush, so the pop-up does not come back after a restart
        clock.t += S.FLUSH_EVERY + 1
        sm.tick()
        assert len(saves) > n


def test_an_open_alert_never_falls_off_the_end_of_the_list(lab):
    _, _, core, sm, a, b = lab
    tok, ip = enrol(sm, core, a)
    report(sm, tok, ip, **WORD)
    fid = open_alert(sm, a)["id"]
    with sm.mu:
        fl = sm.flags()
        for i in range(200):                                                                      # two hundred newer alerts, all closed since
            fl.insert(0, {"id": f"c{i:04d}", "vid": b, "name": "Accounts", "at": 1.0 + i, "updated": 1.0 + i, "closed": 2.0 + i, "why_closed": "x", "isolated": False, "state": "suspicious", "reasons": [], "recommended": []})
        sm._put_flags(fl)
    kept = sm.flags()
    assert len(kept) == S.MAX_FLAGS and any(f["id"] == fid and not f["closed"] and f["isolated"] for f in kept)
    assert sm.is_quarantined(a) and sm._decide(a)["flag"] == fid                                  # so the machine is not "found" and quarantined all over again


def test_small_things_a_start_time_that_wobbles_and_a_machine_left_out_for_a_while(lab):
    _, _, core, sm, a, b = lab
    tok, ip = enrol(sm, core, a)
    base = time.time() - 7200
    for wobble in (0.0, 0.31, -0.4, 0.07, 1.9):                                                   # a watcher that works its start time out afresh at each run
        report(sm, tok, ip, boot=base + wobble)
    assert sm._m(a)["base"]["boots"] == 1
    report(sm, tok, ip, boot=base + 3600)
    assert sm._m(a)["base"]["boots"] == 2
    # a machine that is only left out of SmartSecurity for now keeps what was learned about it; one that is deleted does not
    sm.ps.get(a)["m"] = S.P.new_profile(time.time())
    sm.ps.touch(a)
    sm.set_cfg(ADM, {"exclude": [a]})
    sm.last_fleet = 0
    sm.tick()
    assert a in sm.ps.known() and sm.ps.get(a)["m"] is not None
    sm.set_cfg(ADM, {"exclude": []})
    core._purge_vm(a)
    assert a not in sm.ps.known()


# ---- Quiet Swap ------------------------------------------------------------------------------------------------------------------------------------------------------------
def swap_ready(lab):
    _, _, core, sm, a, b = lab
    core.snapshot(a)
    time.sleep(1.1)
    tok, ip = enrol(sm, core, a)
    report(sm, tok, ip, **WORD)
    f = open_alert(sm, a)
    sm._upd_flag(f["id"], since_clean=time.time() + 1200)
    return core, sm, a, sm._flag_by(f["id"])


def test_a_roll_back_that_never_finishes_is_not_reported_as_done_and_the_machine_stays_cut_off(lab, monkeypatch):
    core, sm, a, f = swap_ready(lab)
    clock = [time.time()]
    sm.now = lambda: clock[0]
    monkeypatch.setattr(core, "restore_start", lambda vid, sid: {"status": "running"})
    monkeypatch.setattr(core, "roll_status", lambda vid: {"status": "running", "pct": 40})        # a very large disk: 40% after six hours
    monkeypatch.setattr(S.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + 1800))         # (the test's clock runs instead of waiting)
    plan = sm.swap_plan(a, f["since_clean"])
    assert plan["possible"], plan
    job = {"state": "running", "strategy": "restore", "steps": [], "started": clock[0], "auto": False}
    sm.jobs[f["id"]] = job
    sm._swap_run(a, f["id"], plan, job)
    sw = sm._flag_by(f["id"])["swap"]
    assert sw["state"] == "failed" and "did not finish" in sw["why"] and sm.is_quarantined(a) and f["id"] not in sm.jobs
    assert not [s for s in sw["steps"] if "back to a clean state" in s["text"]]


def test_a_swap_that_cannot_start_leaves_no_copies_behind_and_a_second_try_uses_the_copy_that_is_there(lab, monkeypatch):
    core, sm, a, f = swap_ready(lab)
    before = len(core.index.vms())
    plan = sm.swap_plan(a, f["since_clean"])
    core._rolling["other"] = {"status": "running", "finished": 0}                                   # another machine is being rolled back: this one cannot start now
    for _ in range(3):                                                                            # the automatic try, then the administrator presses the button twice more
        job = {"state": "running", "strategy": "restore", "steps": [], "started": time.time(), "auto": False}
        sm._swap_run(a, f["id"], plan, job)
        assert sm._flag_by(f["id"])["swap"]["state"] == "failed" and "rolled back right now" in sm._flag_by(f["id"])["swap"]["why"]
    assert len(core.index.vms()) == before and len(sm.iso()) == 1                                 # no "quarantined evidence" machines piling up
    core._rolling.clear()
    fails = {"n": 0}
    real = core.restore_start

    def once(vid, sid):                                                                           # it starts copying, then the roll-back itself refuses once
        if not fails["n"]:
            fails["n"] = 1
            raise RuntimeError("the disk is busy")
        return real(vid, sid)
    monkeypatch.setattr(core, "restore_start", once)
    assert sm.swap(ADM, a, f["id"])["state"] == "running"
    end = time.time() + 30
    while time.time() < end and f["id"] in sm.jobs:
        time.sleep(0.2)
    sw = sm._flag_by(f["id"])["swap"]
    assert sw["state"] == "failed" and sw.get("evidence") and len(core.index.vms()) == before + 1
    assert sm.swap(ADM, a, f["id"])["state"] == "running"                                         # pressed again: the copy made the first time is used, not a second one
    end = time.time() + 60
    while time.time() < end and f["id"] in sm.jobs:
        time.sleep(0.2)
    sw2 = sm._flag_by(f["id"])["swap"]
    assert sw2["state"] == "done" and sw2["evidence"] == sw["evidence"] and len(core.index.vms()) == before + 1 and not sm.is_quarantined(a)
    assert any("made earlier" in s["text"] for s in sw2["steps"])


def test_a_swap_that_was_running_when_yado_one_stopped_can_be_started_again(lab):
    core, sm, a, f = swap_ready(lab)
    sm._upd_flag(f["id"], swap={"state": "running", "strategy": "restore", "steps": [], "started": time.time() - 500})      # what is on disk after a restart in the middle of a swap
    again = S.Smart(core)
    again.sync_mail = True
    again.flows = lambda: []
    again.tick()                                                                                  # the first tick after unlocking
    sw = again._flag_by(f["id"])["swap"]
    assert sw["state"] == "failed" and "restarted" in sw["why"] and again.is_quarantined(a)
    assert again.swap(ADM, a, f["id"])["state"] == "running"                                      # so the button works again (it used to answer "running" for ever)
    end = time.time() + 60
    while time.time() < end and f["id"] in again.jobs:
        time.sleep(0.2)
    assert again._flag_by(f["id"])["swap"]["state"] == "done"


def test_one_quarantine_is_announced_once_however_often_the_machine_is_looked_at_meanwhile(lab, monkeypatch):
    _, _, core, sm, a, b = lab
    sent, swaps = [], []
    monkeypatch.setattr(core.mail, "send", lambda to, subj, text, **k: sent.append(subj))
    sm.set_cfg(ADM, {"notify_email": "it@example.com", "features": {"quiet_swap": "auto"}})
    monkeypatch.setattr(sm, "swap", lambda *x, **k: swaps.append(1) or {"state": "impossible"})
    tok, ip = enrol(sm, core, a)
    real = sm._republish

    def slow():                                                                                   # while the firewall is at work, the 30-second look comes round and decides about the same machine again
        sm._republish = real
        sm._decide(a)
        sm._decide(a)
        real()
    sm._republish = slow
    report(sm, tok, ip, **WORD)
    assert sm.is_quarantined(a)
    assert len([s for s in sent if "was quarantined" in s]) == 1 and len(swaps) == 1
    assert len([e for e in core.audit.read(100) if e["event"] == "smart.quarantine"]) == 1
    sm.quarantine(a, open_alert(sm, a)["id"])                                                     # and asked for outright a second time: nothing is announced again
    assert len([s for s in sent if "was quarantined" in s]) == 1 and len(swaps) == 1


def test_reports_and_the_servers_own_look_can_run_at_the_same_moment(lab):
    """The server counts connections in one thread while watchers' reports arrive in others. Both go through the same table: neither may trip over the other."""
    import threading
    _, _, core, sm, a, b = lab
    w = World(sm, core)
    w.enrol(a)
    for i in range(400):
        w.send(a, "chrome.exe", f"203.0.{i % 200}.7", 2000, 9000, key=i)
    errors, stop = [], threading.Event()

    def look():
        t = w.clock.t
        while not stop.is_set():
            t += 30
            try:
                table = [dict(c, bytes_out=c["bytes_out"] + int(t)) for c in w.table()][:200 + int(t) % 200]      # the table changes size all the time
                sm._account(table, {w.ip[a]: {"vid": a, "ip": w.ip[a]}}, t)
            except Exception as e:  # noqa: BLE001
                errors.append(repr(e))
    th = threading.Thread(target=look)
    th.start()
    try:
        for _ in range(60):
            try:
                w.report(a)
            except Exception as e:  # noqa: BLE001
                errors.append(repr(e))
    finally:
        stop.set()
        th.join()
    assert errors == []


# ---- alerts: a one-off goes away by itself, a question waits for its answer ----------------------------------------------------------------------------------------------
def test_the_same_thing_every_night_is_one_alert_that_waits_not_a_new_one_each_night(lab):
    _, _, core, sm, a, b = lab
    clock = Clock(time.time())
    sm.now = clock
    tok, ip = enrol(sm, core, a)
    table_of(sm, "")
    night = dict(cmds=[{"proc": "cmd.exe", "cmd": "net user svc-report Pw12345! /add"}])           # a nightly job that makes an account (60 points: a warning)
    ids = []
    for n in range(4):
        report(sm, tok, ip, **night)
        ids.append(open_alert(sm, a)["id"])
        for _ in range(48):                                                                       # the rest of the night and the morning: nobody looks, nothing more is seen
            clock.t += 1800
            sm.last_flow = 0
            sm.tick()
    assert len(set(ids)) == 1 and len([f for f in sm.flags() if f["vid"] == a]) == 1              # the same alert came back each time
    f = open_alert(sm, a)
    assert f is not None and f["again"] == 2 and f["sticky"]                                      # the first night it closed by itself; when it came back it stayed, and has waited ever since
    sm.dismiss(ADM, f["id"], learn=True)
    report(sm, tok, ip, **night)
    assert open_alert(sm, a) is None and sm.status_of(a) == "ok"


def test_a_question_about_an_amount_does_not_vanish_before_anybody_has_seen_it(lab):
    _, _, core, sm, a, b = lab
    w = World(sm, core)
    w.enrol(a)
    for _ in range(12 * 24 * 4):                                                                  # four ordinary days
        w.send(a, "chrome.exe", "151.101.1.69", 300_000, 4 * MB, host="www.example.org")
        w.step(300)
    w.send(a, "chrome.exe", "198.51.100.200", 400 * MB, 2 * MB, host="send.transfer-example.com")  # at two in the morning: 400 MB to a place it never sent to
    w.step(300)
    f = open_alert(sm, a)
    assert f["rules"] == ["pol:new-place"] and f["sticky"] and f["state"] == "suspicious"
    for _ in range(12 * 30):                                                                      # thirty hours later it is still there to be answered
        w.send(a, "chrome.exe", "151.101.1.69", 300_000, 4 * MB, host="www.example.org")
        w.step(300)
    assert open_alert(sm, a)["id"] == f["id"]
    sm.ack(f["id"])                                                                               # once it has been seen (and not answered), it closes by itself like any other
    for _ in range(12 * 7):
        w.step(300)
    assert open_alert(sm, a) is None


def test_a_name_service_that_does_not_answer_holds_up_no_report(lab, monkeypatch):
    import threading
    _, _, core, sm, a, b = lab
    gate, asked = threading.Event(), []

    def slow(name):                                                                                # the server's own look-ups hang (its name server is down)
        asked.append(name)
        gate.wait(30)
        return ["13.107.4.50"]
    sm.resolve = slow
    monkeypatch.setattr(S, "NAME_WAIT", 0.5)
    tok, ip = enrol(sm, core, a)
    t0 = time.monotonic()
    report(sm, tok, ip, conns=[{"proc": "explorer.exe", "path": EXPLORER, "dst": "13.107.4.50", "port": 443, "host": "download.windowsupdate.com", "signed": True}])
    assert time.monotonic() - t0 < 5                                                               # the report is taken all the same, a moment later
    assert sm._names(a) == {} and sm._m(a)["sensor"]["unchecked"] == 1                             # the name is simply not believed yet: the address is judged as an address
    assert not sm.is_quarantined(a)
    gate.set()                                                                                     # the name server is back
    end = time.time() + 10
    while time.time() < end and sm._pending:
        time.sleep(0.05)
    report(sm, tok, ip, conns=[{"proc": "explorer.exe", "path": EXPLORER, "dst": "13.107.4.50", "port": 443, "host": "download.windowsupdate.com", "signed": True}])
    assert sm._names(a)["13.107.4.50"][0] == "download.windowsupdate.com" and asked == ["download.windowsupdate.com"] and sm.names_ok is True
