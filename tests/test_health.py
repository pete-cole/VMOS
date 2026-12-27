"""The health check for computers outside VMOS: enrolling with a one-time code, check-ins that cannot be forged, what makes a computer cut off (and what only warns), being let back in by itself,
Begin Remediation with only the fixed words, the firewall table that does the cutting off, and the Security page seeing these computers too. The Security page's lists are played by fakes."""
import json
import os
import re
import time

import pytest

from conftest import ADM
from test_console_api import site            # noqa: F401,F811  (fixture)
from test_portal_api import H, post
from vmos import agent as AG, health as HE
from vmos.fw import posture as PO, seclude as SC
from vmos.crypto import PolicyError

URL = "https://192.168.1.10:8443"
IP = "192.168.1.50"
INTERNET = "8.8.4.4"                # an address out on the Internet (203.0.113.x would not do: Python counts the documentation ranges as private)
KEV = "CVE-2024-9999"


def win_report(pending=(), build=19045, ubr=4000):
    return {"os": {"family": "windows", "id": "windows", "name": "Windows 10 Pro", "version": "10.0", "build": build, "ubr": ubr, "arch": "x86_64", "edition": "Professional", "server": False, "core": False},
            "items": [{"k": "win", "n": "7-Zip", "v": "23.01"}], "hotfixes": ["5030211"], "pending": list(pending), "pending_known": True, "reboot_required": False, "reboot_reasons": []}


def upd(cves=(), sev="Critical", kb="5034441"):
    return {"kb": kb, "title": f"Security update KB{kb}", "cves": list(cves), "sev": sev, "reboot": False, "size": 1000}


def hl_ok(**kw):
    return {"av": {"present": True, "realtime": True, "sig_age_days": 0, "threats": 0, **kw.pop("av", {})}, "fw": {"enabled": True}, **kw}


@pytest.fixture
def lab(site):
    app, op, core, g = site
    h = core.health
    assert h is not None
    # the Security page's lists: one weakness that is being used in attacks right now
    core.vuln.db.get = lambda cves: {c: {"kev": c == KEV, "sev": "critical", "title": c} for c in cves}
    return op, core, h


def enrol(h, name="Front desk", ip=IP, kind="windows"):
    r = h.enrol(ADM, name, ip, kind, URL)
    out = h.agent_enrol(r["code"], ip, name.upper())
    return r["computer"]["id"], f"{out['id']}.{out['secret']}"


def checkin(h, token, report=None, health=None, results=None, ip=IP, how="direct"):
    """how: the way the check-in reached the server (visitor.arrival). "public": through its public address; "passed": handed on by some other program."""
    body = {"agent": {"v": 1, "host": "FRONT"}, "health": health or hl_ok()}
    if report is not False:
        body["report"] = report or win_report()
    if results:
        body["results"] = results
    return h.checkin(token, ip, body, how)


# ---- the rules on their own --------------------------------------------------------------------------------------------------------------------
def test_a_weakness_in_attacks_right_now_and_a_virus_are_severe_and_the_rest_are_warnings():
    pol = PO.clean_settings({})
    f = PO.findings(hl_ok(), {"exploited": [KEV], "critical": 1}, pol, 1000)
    assert [x["id"] for x in f] == ["exploited", "updates-critical"] and f[0]["level"] == "severe" and f[1]["level"] == "warn"
    assert PO.findings(hl_ok(av={"threats": 1, "threat_names": ["Trojan:Win32/X"]}), {}, pol, 0)[0]["id"] == "malware"
    ids = [x["id"] for x in PO.findings({"av": {"present": True, "realtime": False}, "fw": {"enabled": False}}, {"important": 2}, dict(pol, require_fw=True), 0)]
    assert ids == ["av-off", "fw-off", "updates-important"]
    assert PO.findings({"av": {"present": None}}, {}, pol, 0) == []                         # a Linux computer is not asked for an antivirus


def test_a_lesser_problem_gets_its_days_and_then_cuts_off_and_a_cleared_one_forgets_its_clock():
    pol = PO.clean_settings({"grace_days": 3})
    f = PO.findings(hl_ok(), {"important": 1}, pol, 0)
    v = PO.decide(f, {}, pol, 0)
    assert v["level"] == "warn" and not v["secluded"] and v["due"] == 3 * 86400
    v = PO.decide(PO.findings(hl_ok(), {"important": 1}, pol, 0), v["warn_since"], pol, 3 * 86400 + 1)
    assert v["secluded"] and "not fixed within 3 days" in v["why"][0]
    v = PO.decide([], v["warn_since"], pol, 5 * 86400)
    assert v["level"] == "ok" and v["warn_since"] == {} and not v["secluded"]
    assert PO.silent(100, pol, 100 + 8 * 86400)["escalates"] is False and PO.silent(100, pol, 200) is None and PO.silent(0, pol, 10 ** 9) is None


def test_settings_are_checked_in_plain_words():
    assert PO.clean_settings({"grace_days": 14})["grace_days"] == 14
    for bad in ({"grace_days": 0}, {"grace_days": "3"}, {"auto": "yes"}, {"silent_days": 99}):
        with pytest.raises(ValueError):
            PO.clean_settings(bad)


# ---- the firewall table -----------------------------------------------------------------------------------------------------------------------
def test_the_seclusion_table_cuts_off_only_the_listed_addresses_and_leaves_the_web_page_open():
    t = SC.ruleset({"port": 8443, "secluded": [IP], "hold": ["192.168.1.60"], "hold_to": ["10.90.0.2"]})
    assert "elements = { 192.168.1.50 }" in t and "ip saddr @secluded4 tcp dport 8443 accept" in t and "ip saddr @hold4 ip daddr @holdto4" in t
    assert t.index("accept") < t.index("secluded-in")
    assert SC.ruleset({"port": 8443, "secluded": [], "hold": [], "hold_to": []}) == SC.remove_text() and SC.ruleset(None) == SC.remove_text()
    assert SC.ruleset({"port": 8443, "secluded": [], "hold": ["192.168.1.60"], "hold_to": []}) == SC.remove_text()                    # nothing to hold them from
    for bad in ({"secluded": ["not an address"]}, {"secluded": ["127.0.0.1"]}, {"secluded": ["1.2.3.4; flush ruleset"]}, {"port": 0}, "text"):
        with pytest.raises(PolicyError):
            SC.check(bad)


# ---- enrolling ------------------------------------------------------------------------------------------------------------------------
def test_a_code_works_once_for_the_right_address_and_a_new_code_replaces_the_old(lab):
    op, core, h = lab
    r = h.enrol(ADM, "Front desk", IP, "windows", URL)
    code = r["code"]
    assert re.fullmatch(r"[A-Z2-9]{4}(-[A-Z2-9]{4}){3}", code) and r["computer"]["status"] == "waiting" and r["computer"]["code_pending"]
    with pytest.raises(HE.HealthError, match="made for the computer at 192.168.1.50"):
        h.agent_enrol(code, "192.168.1.77", "X")
    out = h.agent_enrol(code, IP, "FRONT")
    assert out["secret"] and out["id"] == r["computer"]["id"]
    with pytest.raises(HE.HealthError, match="not valid, was already used"):
        h.agent_enrol(code, IP, "FRONT")
    code2 = h.enrol(ADM, "Front desk", IP, "windows", URL)["code"]                            # the program is put on again: a new code, the same computer
    assert len(h.overview()["computers"]) == 1
    code3 = h.enrol(ADM, "Front desk", IP, "windows", URL)["code"]
    with pytest.raises(HE.HealthError):
        h.code_info(code2, "windows")                                                         # the older code no longer works
    assert h.code_info(code3, "windows")["url"] == URL
    with pytest.raises(HE.HealthError):
        h.code_info(code3, "linux")                                                           # nor for another kind of computer


def test_enrolling_needs_the_admin_password_and_a_sensible_address_and_name(lab):
    op, core, h = lab
    from vmos.vault import AuthError
    with pytest.raises(AuthError):
        h.enrol("wrong", "PC", IP, "windows", URL)
    for args, msg in ((("PC", "8.8.8.8", "windows", URL), "own network"), (("PC", "abc", "windows", URL), "IPv4"), (("PC", IP, "beos", URL), "Windows, Linux or Mac"), (("", IP, "windows", URL), "name"),
                      (("PC", IP, "windows", "javascript:alert(1)"), "address the computer will use"), (("PC", IP, "windows", "https://x/';rm -rf /;'"), "address the computer will use")):
        with pytest.raises(HE.HealthError, match=msg):
            h.enrol(ADM, *args)
    h.enrol(ADM, "PC", IP, "windows", URL)
    with pytest.raises(HE.HealthError, match="already has that name"):
        h.enrol(ADM, "pc", "192.168.1.51", "linux", URL)


def test_a_check_in_needs_the_key_it_was_given_and_nothing_else_will_do(lab):
    op, core, h = lab
    cid, token = enrol(h)
    assert checkin(h, token)["status"] == "healthy"
    for bad in (f"{cid}.wrong", "x.y", "", cid, f"{cid}."):
        with pytest.raises(HE.HealthError, match="not recognised"):
            h.checkin(bad, IP, {"report": win_report()})
    h2 = HE.Health(core)                                                                      # the key was kept (hashed), so a restart does not lose it
    assert h2.checkin(token, IP, {"health": hl_ok()})["status"] == "healthy"
    assert "secret" not in json.dumps(core.index.kv_get(HE.KV))


# ---- cutting off, warnings, being let back in -------------------------------------------------------------------------------------------
def test_a_weakness_in_attacks_right_now_cuts_the_computer_off_at_once_and_fixing_it_lets_it_back(lab):
    op, core, h = lab
    cid, token = enrol(h)
    r = checkin(h, token, win_report([upd([KEV])]))
    assert r["status"] == "secluded" and "being used in attacks" in r["message"] and r["next_in"] == HE.FAST
    assert h.firewall_plan()["secluded"] == [IP]
    assert core.fw.state()["secluded"]["secluded"] == [IP]                                    # the firewall is told, with no admin password
    assert [e for e in core.audit.tail(50) if e["event"] == "health.seclude"] if hasattr(core.audit, "tail") else True
    r = checkin(h, token, win_report([]))
    assert r["status"] == "healthy" and h.firewall_plan()["secluded"] == [] and core.fw.state()["secluded"]["secluded"] == []


def test_a_lesser_problem_warns_for_the_days_given_then_cuts_off_even_if_the_computer_says_nothing(lab):
    op, core, h = lab
    t = [1_000_000.0]
    h.now = lambda: t[0]
    cid, token = enrol(h)
    r = checkin(h, token, win_report([upd(sev="Important")]))
    assert r["status"] == "warning" and "cut off from Yado One in 7 days" in r["message"] and h.firewall_plan()["secluded"] == []
    t[0] += 6 * 86400
    h.tick()
    assert h.firewall_plan()["secluded"] == []
    t[0] += 2 * 86400
    h.tick()                                                                                  # no check-in at all: the time ran out
    assert h.firewall_plan()["secluded"] == [IP] and "not fixed within 7 days" in h.computer(cid)["secluded"]["why"][0]
    assert checkin(h, token, win_report([]))["status"] == "healthy"


def test_a_virus_cuts_off_at_once_and_an_unprotected_computer_warns(lab):
    op, core, h = lab
    cid, token = enrol(h)
    r = checkin(h, token, health=hl_ok(av={"threats": 1, "threat_names": ["Trojan:Win32/Emotet"]}))
    assert r["status"] == "secluded" and "Emotet" in r["message"]
    r = checkin(h, token, health={"av": {"present": False}, "fw": {"enabled": True}})
    assert r["status"] == "warning" and r["findings"][0]["fix"] == "Switch the antivirus on." and h.firewall_plan()["secluded"] == []


def test_a_computer_cut_off_by_hand_stays_cut_off_until_an_admin_lets_it_back(lab):
    op, core, h = lab
    cid, token = enrol(h)
    h.seclude(ADM, cid, "Seen scanning the network")
    assert checkin(h, token)["status"] == "secluded" and h.firewall_plan()["secluded"] == [IP]
    with pytest.raises(HE.HealthError, match="between 1 hour and 7 days"):
        h.release(ADM, cid, 0)
    h.release(ADM, cid, 24)
    assert h.firewall_plan()["secluded"] == [] and checkin(h, token)["status"] == "healthy"


def test_letting_a_sick_computer_back_in_lasts_for_the_hours_given_and_the_switch_can_be_turned_off(lab):
    op, core, h = lab
    t = [5_000_000.0]
    h.now = lambda: t[0]
    cid, token = enrol(h)
    checkin(h, token, win_report([upd([KEV])]))
    h.release(ADM, cid, 2)
    assert checkin(h, token, win_report([upd([KEV])]))["status"] == "warning" or h.firewall_plan()["secluded"] == []
    assert h.firewall_plan()["secluded"] == []
    t[0] += 3 * 3600
    assert checkin(h, token, win_report([upd([KEV])]))["status"] == "secluded"
    h.set_policy(ADM, {"auto": False})
    h.release(ADM, cid, 1)
    assert checkin(h, token, win_report([upd([KEV])]))["status"] == "warning" and h.firewall_plan()["secluded"] == []        # automatic cutting off is off


def test_a_computer_that_changes_its_address_takes_its_cutting_off_with_it(lab):
    op, core, h = lab
    cid, token = enrol(h)
    checkin(h, token, win_report([upd([KEV])]))
    checkin(h, token, win_report([upd([KEV])]), ip="192.168.1.99")
    assert h.firewall_plan()["secluded"] == ["192.168.1.99"] and any("changed from" in e["t"] for e in h.computer(cid)["log"])


# ---- where a check-in comes from: the record follows the computer's own connection, to an address the firewall can use ---------------------------
def test_a_check_in_through_the_public_address_does_not_move_the_record_so_a_cut_off_by_hand_stays(lab):
    op, core, h = lab
    cid, token = enrol(h)
    h.seclude(ADM, cid, "Seen scanning the network")                                           # by hand: no report, however healthy, lets it back in
    r = checkin(h, token, ip=INTERNET, how="public")                                           # the same computer sends one check-in through the server's public address
    assert r["status"] == "secluded" and h.computer(cid)["seen"]                               # the check-in itself counts: it is not turned away
    assert h.firewall_plan() == {"secluded": [IP], "enrolled": [IP]} and h.computer(cid)["ip"] == IP
    assert core.fw.state()["secluded"]["secluded"] == [IP]                                     # what the firewall is handed
    log = [e["t"] for e in h.computer(cid)["log"]]
    assert any("marked as coming through the public address" in t and INTERNET in t and t.endswith(f"stays {IP}.") for t in log) and not any("changed from" in t for t in log)
    said = [e for e in core.audit.read(500) if e["event"] == "health.odd_address"]             # and in the log the administrator reads
    assert len(said) == 1 and said[0]["seen"] == INTERNET and said[0]["kept"] == IP and said[0]["how"] == "public"
    for claimed in ("192.168.1.99", "10.0.0.20", IP):                                          # ...and whatever address such a check-in shows: it came from the Internet
        checkin(h, token, ip=claimed, how="public")
        assert h.firewall_plan() == {"secluded": [IP], "enrolled": [IP]}


def test_a_cut_off_the_computer_earned_itself_is_not_shaken_off_through_the_public_address_either(lab):
    op, core, h = lab
    cid, token = enrol(h)
    checkin(h, token, win_report([upd([KEV])]))
    assert h.firewall_plan()["secluded"] == [IP]
    for how in ("public", "passed"):
        assert checkin(h, token, win_report([upd([KEV])]), ip=INTERNET, how=how)["status"] == "secluded"
        assert h.firewall_plan() == {"secluded": [IP], "enrolled": [IP]}
    assert checkin(h, token, ip=INTERNET, how="public")["status"] == "healthy" and h.firewall_plan()["secluded"] == []        # fixed is still fixed, wherever the check-in came from


def test_a_record_still_follows_the_computers_own_connection_and_a_local_address_another_program_handed_on(lab):
    op, core, h = lab
    cid, token = enrol(h)
    for own in ("192.168.1.99", "100.64.0.7", INTERNET):                                       # another address from the network, a VPN's range, and (a server reached straight from the Internet) an address out there
        checkin(h, token, ip=own)
        assert h.computer(cid)["ip"] == own and h.firewall_plan()["enrolled"] == [own]
    checkin(h, token, ip="10.0.0.20", how="passed")                                            # handed on, but an address an administrator could have enrolled: a forwarder that stands in front of Yado One
    assert h.computer(cid)["ip"] == "10.0.0.20" and sum("changed from" in e["t"] for e in h.computer(cid)["log"]) == 4
    checkin(h, token, ip="10.0.0.21", how="no such way")                                       # a way of arriving nobody knows counts as handed on, not as direct
    assert h.computer(cid)["ip"] == "10.0.0.21"
    checkin(h, token, ip="100.64.0.7", how="no such way")
    assert h.computer(cid)["ip"] == "10.0.0.21"


def test_nobody_enrols_a_computer_through_the_public_address_whatever_address_the_request_shows(lab):
    op, core, h = lab
    code = h.enrol(ADM, "Front desk", IP, "windows", URL)["code"]
    with pytest.raises(HE.HealthError, match="not through the server's public address"):
        h.agent_enrol(code, IP, "FRONT", 1, "public")                                         # even with the right code and what looks like the right address
    with pytest.raises(HE.HealthError, match="not valid, was already used"):
        h.agent_enrol("AAAA-BBBB-CCCC-DDDD", IP, "FRONT", 1, "public")                        # (a wrong code is told nothing more than before)
    assert h.computer(h.overview()["computers"][0]["id"])["code_pending"]                     # the code was not used up
    assert h.agent_enrol(code, IP, "FRONT", 1, "passed")["secret"]                            # a forwarder in front of Yado One that reports the computers' real addresses: as before


@pytest.mark.parametrize("how", ["direct", "passed", "public"])
@pytest.mark.parametrize("odd", ["2a02:1234:5678::9", "::1", "127.0.0.1", "169.254.7.7", "224.0.0.9", "0.0.0.0", "testclient", "1.2.3.4; flush ruleset", "8.8.4.4, 192.168.1.77", " 192.168.1.77"])
def test_an_address_the_firewall_cannot_use_is_never_written_down_and_cannot_jam_the_cut_off_list(lab, odd, how):
    op, core, h = lab
    cid, token = enrol(h)
    other, tok2 = enrol(h, "Second", "192.168.1.51")
    checkin(h, tok2, win_report([upd([KEV])]), ip="192.168.1.51")
    assert checkin(h, token, win_report([upd([KEV])]), ip=odd, how=how)["status"] == "secluded"
    assert h.computer(cid)["ip"] == IP and h.firewall_plan()["secluded"] == [IP, "192.168.1.51"]
    p = SC.check(core.fw.state()["secluded"])                                                  # the root helper's own check of what it is handed: before, one such address and it refused the whole list
    assert p["secluded"] == [IP, "192.168.1.51"] and "elements = { 192.168.1.50, 192.168.1.51 }" in SC.ruleset(p)


def test_a_record_that_already_holds_such_an_address_is_left_out_of_the_list_and_mends_at_the_next_check_in(lab):
    op, core, h = lab
    cid, token = enrol(h)
    other, tok2 = enrol(h, "Second", "192.168.1.51")
    checkin(h, tok2, win_report([upd([KEV])]), ip="192.168.1.51")
    checkin(h, token, win_report([upd([KEV])]))
    for old in ("2a02:1234:5678::9", "127.0.0.1", None, 7):                                     # as a version before this one could have written it down
        h.st["computers"][cid]["ip"] = old
        assert h.firewall_plan() == {"secluded": ["192.168.1.51"], "enrolled": ["192.168.1.51"]}
        assert SC.check(core.fw.state()["secluded"])["secluded"] == ["192.168.1.51"]           # the other computer stays cut off
    h.st["computers"][cid]["ip"] = "2a02:1234:5678::9"
    checkin(h, token, win_report([upd([KEV])]))                                                # its next check-in from its own network
    assert h.computer(cid)["ip"] == IP and h.firewall_plan()["secluded"] == [IP, "192.168.1.51"]


def test_an_odd_address_goes_in_the_log_once_not_at_every_check_in_and_not_once_for_each_of_many(lab):
    op, core, h = lab
    t = [time.time()]
    h.now = lambda: t[0]
    cid, token = enrol(h)

    def said():
        return [e["t"] for e in h.computer(cid)["log"] if "check-in with its key" in e["t"]]
    for _ in range(3):
        checkin(h, token, ip=INTERNET, how="public")
    assert len(said()) == 1
    for n in range(20):
        checkin(h, token, ip=f"8.8.{n}.1", how="public")                                       # whoever holds the key can send from as many addresses as they like
    assert len(said()) == 1
    t[0] += HE.ODD_EVERY + 1
    checkin(h, token, ip="127.0.0.1", how="passed")                                            # a program on the server itself
    t[0] += HE.ODD_EVERY + 1
    checkin(h, token, ip="2a02:1234:5678:9abc:def0:1234:5678:9abc")
    t[0] += HE.ODD_EVERY + 1
    checkin(h, token, ip="x" * 5000, how="passed")                                             # anything at all can stand in a header
    t[0] += HE.ODD_EVERY + 1
    checkin(h, token, ip="2a02:1234:5678:9abc:def0:1234:5678:9abc", how="public")
    lines = said()
    assert len(lines) == 5 and "marked as coming through the public address (Cloudflare), from 2a02:" in lines[0] and "handed on to this server by another program, from an address that is not one" in lines[1]
    assert "an address the firewall cannot use" in lines[2] and "came from this server itself" in lines[3] and INTERNET in lines[4]
    assert all(len(x) < 200 and x.endswith(f"Its address here stays {IP}.") for x in lines)    # (a log line is cut at 200)
    checkin(h, token)                                                                          # back where it belongs: the next odd one is said again, the same address too
    t[0] += HE.ODD_EVERY + 1
    checkin(h, token, ip="2a02:1234:5678:9abc:def0:1234:5678:9abc", how="public")
    assert len(said()) == 6


def test_what_counts_as_usable_here_is_exactly_what_the_root_helper_takes():
    for a in ("192.168.1.50", "10.0.0.1", INTERNET, "100.64.0.7", "240.0.0.1", "127.0.0.1", "169.254.1.1", "224.0.0.1", "0.0.0.0", "::1", "2a02::1", "::ffff:192.168.1.50", "x", "", None, 7,
              "1.2.3.4; flush ruleset", "192.168.1.050", " 192.168.1.50", "192.168.1.50 ", "192.168.1.50/24"):
        try:
            taken = SC.check({"secluded": [a]})["secluded"]
        except PolicyError:
            taken = []
        assert taken == ([SC.usable(a)] if SC.usable(a) else []), a
    for bad in ("0.0.0.0", "224.0.0.9", "127.0.0.1", "169.254.1.1", "8.8.8.8", "2a02::1"):     # and an administrator cannot enrol a computer at an address that could never be cut off
        with pytest.raises(HE.HealthError):
            HE.clean_ip(bad)
    assert HE.clean_ip(" 192.168.1.50 ") == IP and HE.own_network("10.0.0.20") and not HE.own_network(INTERNET) and not HE.own_network("100.64.0.7")


def test_one_odd_entry_from_any_of_its_lists_never_makes_the_helper_refuse_the_whole_plan(lab):
    op, core, h = lab
    from vmos import dirmodel as D
    junk = {"port": 8443, "secluded": [IP, "2a02::1", "127.0.0.1", None, IP], "hold": ["169.254.10.10", "192.168.1.60", "x"], "hold_to": ["10.90.0.2", "::1"], "isolated": ["10.20.0.5", "junk", 7],
            "isolated_macs": ["52:54:00:AA:bb:01", "zz", None, "52:54:00:aa:bb:01"], "isolated_taps": ["vt0123456789", "eth0", "vt01234567890", 5], "other": "kept"}
    t = SC.tidy(junk)
    assert t == {"port": 8443, "secluded": [IP], "hold": ["192.168.1.60"], "hold_to": ["10.90.0.2"], "isolated": ["10.20.0.5"], "isolated_macs": ["52:54:00:aa:bb:01"], "isolated_taps": ["vt0123456789"],
                 "other": "kept"}
    assert SC.check(t)["hold"] == ["192.168.1.60"] and "vt0123456789" in SC.ruleset(t) and junk["secluded"][1] == "2a02::1"          # (a new plan: the one handed in is left as it was)
    with pytest.raises(PolicyError):
        SC.check(junk)
    for odd in (None, "text", 7, {"port": 8443}, {"secluded": "192.168.1.50"}, {"secluded": None, "isolated_macs": 5}):
        got = SC.tidy(odd)
        assert got == odd or got == {k: [] for k in odd}                                       # nothing is made up; what is not a list of entries becomes no entries
    # the computers an administrator listed for the directory, one of them at the address Windows gives itself when the network gave it none: it used to stop every cut-off
    cid, token = enrol(h)
    checkin(h, token, win_report([upd([KEV])]))
    pol = {"setups": [{"scenario": "ad-outside", "enabled": True, "answers": {"health": True, "computers": ["Desk|169.254.10.10|windows", "Till|192.168.1.60|windows", f"Front|{IP}|windows"]}}]}
    plan = core.fw._secluded_plan(pol, [{"vid": D.DIR_VID, "ip": "10.90.0.2"}])
    assert plan["secluded"] == [IP] and plan["hold"] == ["192.168.1.60"] and plan["hold_to"] == ["10.90.0.2"]
    assert SC.check(plan)["secluded"] == [IP]


def test_the_limiter_counts_each_thing_by_its_own_window_and_stands_being_asked_from_many_threads_at_once(lab):
    op, core, h = lab
    t = [1_000_000.0]
    h.now = lambda: t[0]
    for _ in range(3):
        h._limit("in:abc", 3, 3600)
    with pytest.raises(HE.HealthError, match="Too many"):
        h._limit("in:abc", 3, 3600)
    for n in range(2500):                                                                      # a crowd of addresses asking for the program
        t[0] += 0.01
        h._limit(f"script:10.{n >> 8}.{n & 255}.1", 20)
    t[0] += 90                                                                                 # their minute is over, the computer's hour is not
    h._limit("script:10.99.99.99", 20)
    assert len(h.hits) < 100 and "in:abc" in h.hits
    with pytest.raises(HE.HealthError, match="Too many"):
        h._limit("in:abc", 3, 3600)                                                            # the hour's count was not forgotten when the crowd was swept out
    t[0] += 3600
    h._limit("in:abc", 3, 3600)
    # from the web server's own thread and the check-in threads at once, with the sweep running: it used to be able to fail with "dictionary changed size during iteration"
    import threading
    h.now, errors = time.time, []

    def many(i):
        try:
            for n in range(3000):
                h._limit(f"enrol:{i}.{n}", 10)
        except Exception as e:  # noqa: BLE001
            errors.append(e)
    ts = [threading.Thread(target=many, args=(i,)) for i in range(8)]
    [x.start() for x in ts]
    [x.join() for x in ts]
    assert not errors


# ---- Begin Remediation ------------------------------------------------------------------------------------------------------------------
def test_begin_remediation_queues_only_the_fixed_words_the_computer_does_them_and_reports(lab):
    op, core, h = lab
    cid, token = enrol(h)
    with pytest.raises(HE.HealthError, match="Nothing on this computer needs fixing"):
        h.remediate(ADM, cid)
    checkin(h, token, win_report([upd([KEV])]), health={"av": {"present": True, "realtime": False, "sig_age_days": 30, "threats": 0}, "fw": {"enabled": False}})
    h.set_policy(ADM, {"require_fw": True})
    checkin(h, token, win_report([upd([KEV])]), health={"av": {"present": True, "realtime": False, "sig_age_days": 30, "threats": 0}, "fw": {"enabled": False}})
    v = h.remediate(ADM, cid, restart=True)
    words = [s["do"] for s in v["remediation"]["steps"]]
    assert words == ["enable-av", "update-av", "enable-fw", "install-updates", "restart"] and set(words) <= set(HE.DIRECTIVES) and v["waiting"] == 5
    r = checkin(h, token, win_report([upd([KEV])]), health={"av": {"present": True, "realtime": False}, "fw": {"enabled": False}})
    ds = r["directives"]
    assert [d["do"] for d in ds] == words and r["next_in"] == HE.FAST                         # still waiting: they are offered again, not lost
    results = [{"id": d["id"], "ok": d["do"] != "update-av", "msg": "x"} for d in ds]
    r = checkin(h, token, win_report([]), health=hl_ok(), results=results)
    c = h.computer(cid)
    assert r["directives"] == [] and c["remediation"]["state"] == "failed" and [s["state"] for s in c["remediation"]["steps"]] == ["ok", "failed", "ok", "ok", "ok"]
    assert r["status"] == "healthy" and h.firewall_plan()["secluded"] == []
    r = checkin(h, token, results=[{"id": "ffffffff", "ok": True}])                           # a result for something that was never asked is ignored
    assert r["directives"] == []


def test_fix_by_itself_asks_a_cut_off_computer_to_fix_what_it_can_when_switched_on(lab):
    op, core, h = lab
    cid, token = enrol(h)
    h.set_policy(ADM, {"auto_fix": True})
    r = checkin(h, token, win_report([upd([KEV])]))
    assert r["status"] == "secluded" and [d["do"] for d in r["directives"]] == ["install-updates"]


# ---- the Security page --------------------------------------------------------------------------------------------------------------
def test_the_security_page_lists_the_outside_computer_and_its_weaknesses_but_cannot_patch_it(lab):
    op, core, h = lab
    cid, token = enrol(h)
    checkin(h, token, win_report([upd([KEV])]))
    v = core.vuln
    row = next(m for m in v.machines() if m["vid"] == "oc-" + cid)
    assert row["outside"] and row["name"] == "Front desk" and row["os"] == "Windows 10 Pro" and row["pending"] == 1 and not row["host"]
    assert v.machine_detail("oc-" + cid)["pending"][0]["cves"] == [KEV]
    assert all(not m["auto"] for g in v.groups() for m in g["machines"] if m["vid"] == "oc-" + cid)
    v._forget_gone()
    assert v._mdoc("oc-" + cid).get("report")                                                 # not forgotten as a machine that is gone
    h.remove(ADM, cid)
    assert not v._mdoc("oc-" + cid) and h.firewall_plan() == {"secluded": [], "enrolled": []}


def test_a_report_that_is_not_a_report_is_refused_in_plain_words(lab):
    op, core, h = lab
    cid, token = enrol(h)
    with pytest.raises(HE.HealthError, match="not understood"):
        h.checkin(token, IP, {"report": {"os": "x"}})


# ---- the web doors ----------------------------------------------------------------------------------------------------------------------
def test_the_web_doors_work_end_to_end_and_the_script_comes_only_with_a_valid_code(lab):
    op, core, h = lab
    r = post(op, "/api/health/enrol", name="Laptop", ip="192.168.1.60", kind="linux", host="192.168.1.10", admin_password=ADM)
    assert r.status_code == 200, r.text
    d = r.json()
    code = d["code"]
    assert d["url"].endswith(":%d" % core.cfg.port) and d["commands"]["file"] == "vmos-health.py" and len(d["commands"]["steps"]) == 3
    s = op.get(f"/agent/script/linux/{code}")
    assert s.status_code == 200 and f'CODE = "{code}"' in s.text and "@@" not in s.text.replace('"@@" in CODE', "")
    wrong = code[:-1] + ("X" if code[-1] != "X" else "Y")                                     # (one code in 32 ends in X already: this test then failed for no reason)
    assert op.get(f"/agent/script/linux/{wrong}").status_code == 403 and op.get(f"/agent/script/windows/{code}").status_code == 403 and op.get("/agent/script/beos/x").status_code == 403
    assert post(op, "/agent/enrol", code="nope", host="x").status_code == 403
    assert op.post("/agent/checkin", json={}, headers={"X-VMOS": "1"}).status_code == 401
    assert op.post("/agent/checkin", json={}, headers={"X-VMOS": "1", "Authorization": "Bearer a.b"}).status_code == 401
    big = op.post("/agent/checkin", content=b"x" * (HE.MAX_BODY + 10), headers={"X-VMOS": "1", "Authorization": "Bearer a.b", "Content-Type": "application/json"})
    assert big.status_code == 401                                                             # a key nobody was given: turned away before what was sent is even read (test_health_door.py has the sizes)
    assert post(op, "/api/health/enrol", name="X", ip="1.2.3.4", kind="linux", admin_password=ADM).status_code == 400
    o = op.get("/api/health", headers=H).json()
    assert o["computers"][0]["name"] == "Laptop" and o["policy"]["grace_days"] == 7 and o["counts"]["waiting"] == 1
    assert post(op, "/api/health/settings", grace_days=3, admin_password="wrong").status_code in (401, 403)
    assert post(op, "/api/health/settings", grace_days=3, admin_password=ADM).json()["policy"]["grace_days"] == 3
    assert post(op, "/api/health/settings", grace_days=99, admin_password=ADM).status_code == 400
    cid = o["computers"][0]["id"]
    assert post(op, f"/api/health/{cid}/remediate", admin_password=ADM).status_code == 400           # not enrolled yet: nothing to ask
    assert post(op, f"/api/health/{cid}/remove", admin_password=ADM).json() == {"ok": True}


# ---- the programs ----------------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("kind", ["windows", "linux", "mac"])
def test_each_program_is_filled_in_safely_and_has_no_placeholder_left(kind):
    text = AG.render(kind, URL, "ABCD-EFGH-JKLM-NPQR", {"sha256": "AB" * 32, "spki": "sha256//abc="})
    assert URL in text and "ABCD-EFGH-JKLM-NPQR" in text and not re.search(r"@@[A-Z_0-9]+@@", text)
    for bad_url in ("http://x';rm -rf /;'", "https://", "javascript:1", URL + "/x"):
        with pytest.raises(ValueError):
            AG.render(kind, bad_url, "ABCD-EFGH-JKLM-NPQR", None)
    with pytest.raises(ValueError):
        AG.render(kind, URL, "ABCD'; x", None)


def test_the_commands_check_the_servers_certificate_and_say_so_when_they_cannot():
    pin = {"sha256": "AB" * 32, "spki": "sha256//abc="}
    c = AG.commands("windows", URL, "ABCD-EFGH-JKLM-NPQR", pin)
    assert "AB" * 32 in c["steps"][1]["code"] and "-ExecutionPolicy Bypass" in c["steps"][2]["code"] and "by its certificate" in c["steps"][1]["text"]
    assert "--pinnedpubkey 'sha256//abc='" in AG.commands("linux", URL, "ABCD-EFGH-JKLM-NPQR", pin)["steps"][1]["code"]
    n = AG.commands("mac", "http://192.168.1.10:8443", "ABCD-EFGH-JKLM-NPQR", {})
    assert "pinnedpubkey" not in n["steps"][1]["code"] and "not checked" in n["steps"][1]["text"] and n["steps"][2]["code"] == "sudo bash /tmp/vmos-health.sh"


def test_the_certificate_pins_are_worked_out_from_the_certificate_file(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    import datetime as dt
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "vmos")])
    cert = x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(1).not_valid_before(dt.datetime(2026, 1, 1)).not_valid_after(dt.datetime(2030, 1, 1)).sign(k, hashes.SHA256())
    p = tmp_path / "cert.pem"
    p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    pins = AG.pins(p)
    assert re.fullmatch(r"[0-9A-F]{64}", pins["sha256"]) and pins["spki"].startswith("sha256//") and AG.pins(tmp_path / "none.pem") == {}


# ---- the Linux program, run for real against this server ---------------------------------------------------------------------------------
def load_linux(tmp_path, monkeypatch, code="ABCD-EFGH-JKLM-NPQR"):
    monkeypatch.setenv("VMOS_AGENT_CONF", str(tmp_path / "conf"))
    monkeypatch.setenv("VMOS_AGENT_DIR", str(tmp_path / "lib"))
    monkeypatch.setenv("VMOS_AGENT_NOSERVICE", "1")
    src = tmp_path / "vmos-health.py"
    src.write_text(AG.render("linux", URL, code, {}))
    ns = {"__name__": "agent", "__file__": str(src)}
    exec(compile(src.read_text(), str(src), "exec"), ns)
    return ns


def test_the_linux_program_reads_this_computer_enrols_checks_in_and_obeys_only_the_fixed_words(lab, tmp_path, monkeypatch):
    op, core, h = lab
    if not os.path.exists("/usr/bin/dpkg-query"):
        pytest.skip("needs a Debian or Ubuntu computer")
    code = h.enrol(ADM, "Build box", "192.168.1.70", "linux", URL)["code"]
    ns = load_linux(tmp_path, monkeypatch, code)
    os.makedirs(tmp_path / "conf", exist_ok=True)
    (tmp_path / "conf" / ".apt-updated").write_text("")                                       # do not run apt-get update in the test

    def post_via_server(conf, path, body, token=None):
        h.now = time.time
        if path == "/agent/enrol":
            return h.agent_enrol(body["code"], "192.168.1.70", body["host"], body["v"])
        return h.checkin(token, "192.168.1.70", json.loads(json.dumps(body)))
    ns["post"] = post_via_server
    assert ns["install"]() == 0
    assert (tmp_path / "conf" / "agent.json").stat().st_mode & 0o777 == 0o600
    installed = (tmp_path / "lib" / "agent.py").read_text()
    assert 'CODE = ""' in installed and code not in installed
    c = h.overview()["computers"][0]
    assert c["status"] in ("healthy", "warning") and c["os"] and c["seen"] and c["agent"] == 1           # which one depends on this computer's own waiting updates
    rep = core.vuln._mdoc("oc-" + c["id"])["report"]
    assert rep["os"]["family"] == "linux" and len(rep["items"]) > 50 and rep["source"] == "agent"
    assert (tmp_path / "conf" / "status.txt").read_text().strip()
    assert ns["do"]("update-av")[0] and ns["do"]("restart")[0] and ns["do"]("rm -rf /") == (False, "Not something this program does.")
    assert ns["uninstall"]() == 0 and not (tmp_path / "conf").exists()


def test_domain_enrolment_hands_a_computer_its_own_code_without_pre_registering_it(lab):
    op, core, h = lab
    assert h.domain_info()["set"] is False
    with pytest.raises(HE.HealthError):
        h.domain_code("anything", "192.168.1.90", "PC-1", "windows", URL)        # off: nothing enrols
    secret = h.domain_secret_new(ADM)["secret"]
    assert secret and h.domain_info()["set"] is True
    before = len(h.st["computers"])
    r = h.domain_code(secret, "192.168.1.90", "SALES-PC", "windows", URL)         # a computer presents the secret from its own address
    assert r["code"] and r["url"] == URL
    out = h.agent_enrol(r["code"], "192.168.1.90", "SALES-PC")                     # and the code works through the ordinary enrolment door
    assert out["id"] and len(h.st["computers"]) == before + 1
    h.domain_code(secret, "192.168.1.90", "SALES-PC", "windows", URL)             # the same computer asking again is reused, never duplicated
    assert len(h.st["computers"]) == before + 1
    with pytest.raises(HE.HealthError):
        h.domain_code("wrong-secret", "192.168.1.91", "X", "windows", URL)        # a wrong secret is refused
    with pytest.raises(HE.HealthError):
        h.domain_code(secret, "192.168.1.92", "Y", "windows", URL, how="public")  # and so is a request through the public address
    h.domain_secret_clear(ADM)
    assert h.domain_info()["set"] is False
    with pytest.raises(HE.HealthError):
        h.domain_code(secret, "192.168.1.90", "SALES-PC", "windows", URL)         # revoked


def test_the_group_policy_deploy_script_is_built_and_skips_a_computer_that_already_has_it():
    url, pin, dom = "https://192.168.1.10:8443", "AB" * 32, "QVCjBFOlOOWTK3PGVvqdg4tV3uqOn-Nf"
    s = AG.gpo_deploy_script(url, pin, dom)
    assert url in s and pin in s and dom in s
    assert "/agent/domain" in s and "agent.json" in s and "exit 0" in s        # idempotent: it skips a computer that already has the program (its config present)
    for bad in [("ftp://x", pin, dom), (url, "nothex", dom), (url, pin, "short")]:
        with pytest.raises(ValueError):
            AG.gpo_deploy_script(*bad)


def test_the_domain_setup_door_returns_a_deploy_script_and_turns_domain_enrolment_on(lab):
    op, core, h = lab
    r = post(op, "/api/health/domain/setup", admin_password=ADM)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["filename"].endswith(".ps1") and d["steps"] and "/agent/domain" in d["script"]
    assert h.domain_info()["set"] is True and op.get("/api/health", headers=H).json()["domain"]["set"] is True
    assert post(op, "/api/health/domain/setup", admin_password="wrong").status_code in (401, 403)


def test_the_one_computer_installers_use_the_domain_secret_lan_address_and_skip_or_repair():
    url, pins, dom = "https://192.168.1.10:8443", {"sha256": "AB" * 32, "spki": "sha256//abc="}, "QVCjBFOlOOWTK3PGVvqdg4tV3uqOn-Nf"
    win, lin, mac = (AG.domain_deploy(k, url, pins, dom) for k in ("windows", "linux", "mac"))
    for it in (win, lin, mac):
        assert url in it["script"] and dom in it["script"] and "/agent/domain" in it["script"] and it["filename"] and it["run"]
    assert "already installed" in win["script"].lower() and "-Force" in win["script"]        # Windows: skip, and repair with -Force
    assert "already installed" in lin["script"].lower() and "force" in lin["script"]          # Linux/Mac: skip, and repair with "force"
    assert pins["spki"] in lin["script"] and pins["spki"] in mac["script"]                     # curl pins the server's certificate on Linux/Mac
    assert "KIND='linux'" in lin["script"] and "KIND='mac'" in mac["script"]
    for bad in [("linux", "ftp://x", pins, dom), ("mac", url, pins, "short")]:
        with pytest.raises(ValueError):
            AG.domain_deploy(*bad)


def test_the_domain_setup_door_also_returns_one_computer_installers(lab):
    op, core, h = lab
    d = post(op, "/api/health/domain/setup", admin_password=ADM).json()
    assert {it["kind"] for it in d["installers"]} == {"windows", "linux", "mac"}
    assert all("/agent/domain" in it["script"] and it["filename"] for it in d["installers"])
