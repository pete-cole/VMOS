"""The vulnerability service from the point of view of the administrator: real vault, real index, real helper protocol, pretend operating systems and a pretend Internet."""
import datetime as dt
import time

import pytest
from fastapi.testclient import TestClient

import vulnkit as K
from conftest import ADM, VOL
from vmos.api import create_app
from vmos.core import VMOS, VMOSError
from vmos.vault import AuthError
from vmos.vuln import notify as N
from vulnkit import NOON
from vmos.vuln.service import HOST, VulnError



def names(group):
    return [m["name"] for m in group["machines"]]


# --------------------------------------------------------------------------------------------------------- the first look
def test_the_first_check_reads_the_awake_machine_finds_what_is_known_and_tells_the_administrator_once(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.open(a)
    j = lab.run(lambda: lab.svc.check("awake"))
    assert j["state"] == "done", j
    gs = lab.svc.groups()
    assert [g["cve"] for g in gs] == ["CVE-2024-0001", "CVE-2024-0002"]                                      # being exploited first
    g = gs[0]
    assert g["kev"] and g["sev"] == "high" and names(g) == ["Alpha", "This server (VMOS)"] and g["fixable"]
    m = g["machines"][0]
    assert (m["software"], m["have"], m["fixed"], m["how"], m["state"], m["auto"]) == ("openssl (libssl3, openssl)", "3.0.2-0ubuntu1.12", "3.0.2-0ubuntu1.18", "apt", "open", True)
    assert gs[1]["machines"][0]["how"] == "none" and not gs[1]["fixable"]                                    # nobody has published a fix for curl yet
    notes = lab.svc._get("notes", [])
    assert len(notes) == 1 and notes[0]["title"] == "First check: 2 known weaknesses on 2 machines, 1 being exploited in attacks"
    assert "Alpha and This server (VMOS) have openssl 3.0.2-0ubuntu1.12 installed" in notes[0]["body"] and "attackers are already exploiting it" in notes[0]["body"] and "Fixed in 3.0.2-0ubuntu1.18" in notes[0]["body"]
    s = lab.svc.summary()
    assert (s["cves"], s["exploited"], s["fixable"], s["machines"], s["scanned"], s["level"], s["unread"]) == (2, 1, 1, 1, 1, "act", 1) and s["sev"]["high"] >= 1
    j = lab.run(lambda: lab.svc.check("awake"))                                                              # again: nothing new, nobody is nagged
    assert j["state"] == "done" and len(lab.svc._get("notes", [])) == 1 and lab.svc._get("runs", [])[0]["new"] == 0


def test_the_run_records_how_each_source_did_and_odd_answers_are_never_all_clear(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.open(a)
    lab.run(lambda: lab.svc.check("awake"))
    run = lab.svc._get("runs", [])[0]
    assert run["feeds"]["kev"]["ok"] and run["feeds"]["osv"]["ok"] and run["feeds"]["epss"]["ok"] and "msrc" not in run["feeds"] and "nvd" not in run["feeds"]            # nothing on Windows yet: those sources are not needed
    fs = {f["id"]: f for f in lab.svc.feed_status()}
    assert fs["kev"]["ok"] and fs["kev"]["last_ok"] and fs["osv"]["relevant"] and not fs["msrc"]["relevant"] and not fs["nvd"]["relevant"] and lab.svc.overview()["db"]["kev"] == 2
    assert lab.svc.summary()["data_age_h"] is not None


def test_cancel_works_in_the_middle_of_the_advisory_step_and_nothing_is_lost(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.open(a)
    asked = {"n": 0}
    many = [f"UBUNTU-CVE-2024-9{i:03d}" for i in range(30)]                                                 # more than one round of 24, so there is a "middle"
    lab.http.st["records"].update({i: dict(K.OSV_CVE, id=i, aliases=[i.replace("UBUNTU-", "")]) for i in many})
    lab.http.st["hits"]["openssl"] = many

    def cancelling(ans):
        def f(url, body):
            asked["n"] += 1
            lab.svc.cancel()                                                                                # the administrator presses Cancel while the advisories are being read
            return ans(url, body)
        return f
    lab.http.routes = [(sub, cancelling(ans) if sub == "api.osv.dev/v1/vulns/" else ans) for sub, ans in lab.http.routes]
    j = lab.run(lambda: lab.svc.check("awake"))
    assert j["state"] == "cancelled" and asked["n"] >= 1
    assert [s["state"] for s in j["steps"] if "OSV" in s["name"]] == ["failed"] and [s["text"] for s in j["steps"] if "OSV" in s["name"]] == ["Cancelled"]
    assert not lab.svc.job_view()["error"] and lab.svc.c.bay_hold is None                                  # the machine bay is free again
    assert asked["n"] == 24 and len(lab.svc.db.meta("osv:pending")) == 7                                    # one round was read, the rest is written down for the next check


def test_when_every_source_is_down_the_stored_knowledge_is_still_used_and_the_check_is_retried_in_an_hour(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.open(a)
    lab.run(lambda: lab.svc.check("awake"))
    first = lab.svc.db.meta("last_check", 0)
    lab.clock.advance(86400)
    lab.http.st["down"] |= {"osv", "kev"}
    lab.svc.db.set_meta("status:epss", {})                                                                  # also let the likelihood source be asked again
    lab.http.st["down"].add("epss")
    j = lab.run(lambda: lab.svc.check("awake", kind="daily"))
    assert j["state"] == "done" and len(lab.svc.groups()) == 2                                                # what was known is still known
    run = lab.svc._get("runs", [])[0]
    assert not run["feeds"]["kev"]["ok"] and not run["feeds"]["osv"]["ok"]
    assert lab.svc.db.meta("last_check", 0) == first and lab.svc.retry_at > lab.clock()                         # not marked as done
    st = {f["id"]: f for f in lab.svc.feed_status()}
    assert st["kev"]["ok"] is False and st["kev"]["error"] and st["kev"]["last_ok"] > 0


# ---------------------------------------------------------------------------------------- a CVE that appears overnight
def test_a_cve_published_overnight_is_reported_for_machines_that_are_switched_off(lab):
    a = lab.machine("Alpha", K.SimLinux())
    b = lab.machine("Bravo", K.SimLinux())
    c = lab.machine("Charlie", K.SimLinux())
    lab.open(a)
    j = lab.run(lambda: lab.svc.check("all", admin_pw=ADM))
    assert j["state"] == "done", j
    assert [lab.state(x) for x in (a, b, c)] == ["active", "dormant", "dormant"]                               # everything is back as it was
    assert lab.core.runtime.active == a
    assert lab.rt.starts == [(a, "boot"), (b, "boot"), (c, "boot"), (a, "resume")]                             # Alpha was frozen while the others were read, then thawed
    assert {m["vid"]: m["cover"] for m in lab.svc.machines() if not m["host"]} == {a: "ok", b: "ok", c: "ok"}
    before = len(lab.svc._get("notes", []))
    lab.http.st["hits"]["bash"] = ["USN-9001-1"]                                                              # overnight: a new advisory for bash
    lab.http.st["records"]["USN-9001-1"] = K.usn("USN-9001-1", "CVE-2024-9001", "bash", "5.1-6ubuntu1.2")
    lab.clock.advance(86400 + 600)                                                                              # the next morning
    lab.svc.tick()
    j = lab.wait()
    assert j["state"] == "done" and j["detail"]["scope"] == "auto"
    assert lab.core.runtime.active == a and [lab.state(x) for x in (b, c)] == ["dormant", "dormant"]            # a machine was awake, so nobody was woken or frozen
    g = next(g for g in lab.svc.groups() if g["cve"] == "CVE-2024-9001")
    assert names(g) == ["Alpha", "Bravo", "Charlie", "This server (VMOS)"] and g["published_today"] and g["new"]
    notes = lab.svc._get("notes", [])
    assert len(notes) == before + 1
    n = notes[0]
    assert n["title"] == "1 new weakness on 4 machines" and "Alpha, Bravo, Charlie and This server (VMOS) have bash 5.1-6ubuntu1.1 installed" in n["body"] and "published in the last two days" in n["body"]
    assert n["machines"] == ["Alpha", "Bravo", "Charlie", "This server (VMOS)"] and n["cves"] == ["CVE-2024-9001"] and not n["read"]
    assert lab.svc.summary()["new"] >= 1


def test_the_daily_check_wakes_the_others_only_when_nothing_is_awake_and_puts_everything_back(lab):
    a = lab.machine("Alpha", K.SimLinux())
    b = lab.machine("Bravo", K.SimLinux())
    lab.svc.tick()
    j = lab.wait()
    assert j["state"] == "done" and j["detail"]["scope"] == "auto"
    assert lab.core.runtime.active is None and [lab.state(x) for x in (a, b)] == ["dormant", "dormant"]
    assert {m["vid"]: m["cover"] for m in lab.svc.machines() if not m["host"]} == {a: "ok", b: "ok"}
    assert lab.rt.machines[a].restarts == 0
    lab.svc.save_settings(ADM, {"rolling": False})
    lab.clock.advance(86400 + 3600 * 12)
    lab.svc.tick()
    j = lab.wait()
    assert lab.rt.starts.count((a, "boot")) == 1                                                                # rolling switched off: not woken again
    assert j["state"] == "done" and j["detail"]["scope"] == "auto"


def test_a_suspended_machine_is_frozen_again_and_a_dormant_one_is_switched_off_again(lab):
    a = lab.machine("Alpha", K.SimLinux())
    b = lab.machine("Bravo", K.SimLinux())
    lab.open(a)
    lab.core.open_vm(b)                                                                                         # Alpha is now suspended, Bravo awake
    lab.core.suspend_active()
    assert [lab.state(x) for x in (a, b)] == ["suspended", "suspended"]
    j = lab.run(lambda: lab.svc.check("all", admin_pw=ADM))
    assert j["state"] == "done" and [lab.state(x) for x in (a, b)] == ["suspended", "suspended"] and lab.core.runtime.active is None
    assert {m["cover"] for m in lab.svc.machines() if not m["host"]} == {"ok"}


def test_checking_all_machines_needs_the_password_and_never_freezes_a_persons_private_machine(lab):
    a = lab.machine("Alpha", K.SimLinux())
    with pytest.raises(VulnError, match="password"):
        lab.svc.check("all")
    with pytest.raises(AuthError):
        lab.svc.check("all", admin_pw="wrong-Admin-1!zz")
    assert lab.svc.job is None
    bob = lab.core.create_user("bob", "Bob-Pass-2026!xyz", "user", ADM)
    p = lab.machine("Bob PC", K.SimLinux(), owner=bob["id"])
    assert lab.core.accounts.keyed(p)
    j = lab.run(lambda: lab.svc.check("all", admin_pw=ADM))
    assert j["state"] == "done" and j["result"] is not None
    cover = {m["vid"]: m for m in lab.svc.machines() if not m["host"]}
    assert cover[a]["cover"] == "ok" and cover[p]["cover"] == "private" and "Belongs to one person" in cover[p]["why"]
    assert not any(v == p for v, _ in lab.rt.starts)                           # never switched on
    assert [lab.state(a)] == ["dormant"]
    with pytest.raises(VulnError, match="belongs to one person"):
        lab.svc.scan(p, admin_pw=ADM)
    lab.rt.vm = p                                                                                              # pretend Bob is working on his machine right now
    with pytest.raises(VulnError, match="Bob PC.*person who is using it"):
        lab.svc.check("all", admin_pw=ADM)
    with pytest.raises(VulnError, match="person who is using it"):
        lab.svc.scan(a, admin_pw=ADM)
    assert lab.svc.job_view()["state"] != "running"
    lab.rt.vm = None


def test_while_the_check_uses_the_machine_bay_nobody_can_pull_a_machine_away_from_it(lab):
    a = lab.machine("Alpha", K.SimLinux())
    b = lab.machine("Bravo", K.SimLinux())
    gate = lab.rt.machines[b].gate = __import__("threading").Event()
    lab.svc.check("all", admin_pw=ADM)
    end = time.time() + 6
    while not (lab.core.bay_hold and lab.core.bay_hold.get("vid")) and time.time() < end:      # the disks are tried first (they cannot be read here), then a machine is started
        time.sleep(0.01)
    assert lab.core.bay_hold and lab.core.bay_hold["vid"] in (a, b)
    other = a if lab.core.bay_hold["vid"] == b else b
    for act in (lambda: lab.core.open_vm(other), lambda: lab.core.suspend_active(), lambda: lab.core.stop_active(), lambda: lab.core.shutdown_active()):
        with pytest.raises(VMOSError, match="security check is using the machine bay"):
            act()
    with pytest.raises(VulnError, match="still running"):
        lab.svc.check("awake")
    gate.set()
    j = lab.wait()
    assert j["state"] == "done" and lab.core.bay_hold is None
    lab.core.open_vm(a)                                                                                         # free again


def test_a_machine_without_a_working_helper_is_reported_and_does_not_stop_the_others(lab):
    a = lab.machine("Alpha", K.SimLinux())
    b = lab.machine("Bravo", K.SimLinux())
    c = lab.machine("Charlie", K.SimLinux())
    lab.rt.machines[b].fail_scan = "disk is read-only"
    lab.svc.wait["boot_first"] = 1
    j = lab.run(lambda: lab.svc.check("all", admin_pw=ADM))
    assert j["state"] == "done"
    cover = {m["vid"]: m for m in lab.svc.machines() if not m["host"]}
    assert cover[a]["cover"] == "ok" and cover[c]["cover"] == "ok" and cover[b]["cover"] == "failed" and "disk is read-only" in cover[b]["why"]
    assert lab.svc._get("runs", [])[0]["machines"]["failed"] == 1 and [lab.state(x) for x in (a, b, c)] == ["dormant"] * 3
    assert lab.svc.backoff[b] > lab.clock()                                                                      # not hammered every half minute


def test_an_old_helper_is_named_as_the_problem(lab, monkeypatch):
    monkeypatch.setattr(K.ga, "CAPS", [])                                     # the machine's helper greets the host like version 1 did: it can only move files
    monkeypatch.setattr(K.ga, "VERSION", 1)
    a = lab.machine("Alpha", K.SimLinux())
    lab.open(a)
    assert lab.core.agent.info["caps"] == [] and lab.core.agent.info["v"] == 1
    j = lab.run(lambda: lab.svc.check("awake"))
    m = next(m for m in lab.svc.machines() if m["vid"] == a)
    assert m["cover"] == "failed" and "old version" in m["why"] and "Help" in m["why"]


def test_cancelling_stops_between_machines_and_still_puts_things_back(lab):
    a = lab.machine("Alpha", K.SimLinux())
    b = lab.machine("Bravo", K.SimLinux())
    gate = lab.rt.machines[a].gate = __import__("threading").Event()
    lab.svc.check("all", admin_pw=ADM)
    end = time.time() + 6
    while not lab.core.bay_hold and time.time() < end:
        time.sleep(0.01)
    lab.svc.cancel()
    gate.set()
    j = lab.wait()
    assert j["state"] == "cancelled" and lab.core.bay_hold is None and lab.core.runtime.active is None and [lab.state(x) for x in (a, b)] == ["dormant", "dormant"]
    with pytest.raises(VulnError, match="Nothing is running"):
        lab.svc.cancel()


# -------------------------------------------------------------------------------------------------------- the schedule
def test_when_the_daily_check_is_due(lab):
    s = lab.svc
    s.started = lab.clock()
    assert not s._due()                                                                                          # just opened: give it a moment
    s.started = lab.clock() - 100
    assert s._due()                                                                                              # never run: first time
    s.save_settings(ADM, {"hour": 6})
    day = dt.datetime(2026, 12, 9, 7, 30).timestamp()                                                            # checked at 07:30 today, after the 06:00 slot
    s.db.set_meta("last_check", day)
    for hh, mm, expect in ((9, 0, False), (23, 59, False), (None, None, None)):
        if hh is None:
            break
        lab.clock.set(dt.datetime(2026, 12, 9, hh, mm).timestamp())
        assert s._due() is expect, (hh, mm)
    lab.clock.set(dt.datetime(2026, 12, 10, 5, 59).timestamp())
    assert s._due() is False                                                                                     # tomorrow's slot has not come yet
    lab.clock.set(dt.datetime(2026, 12, 10, 6, 0).timestamp())
    assert s._due() is True                                                                                      # and now it has
    lab.clock.set(dt.datetime(2026, 12, 12, 3, 0).timestamp())
    assert s._due() is True                                                                                      # the server was off for days: still catches up once
    s.retry_at = lab.clock() + 3600
    assert s._due() is False                                                                                     # after a total failure: wait an hour
    lab.clock.advance(3601)
    assert s._due() is True
    slot = dt.datetime(2026, 12, 12, 6, 0).timestamp()
    lab.clock.set(slot)
    s.db.set_meta("last_check", slot)
    assert s._due() is False                                                                                     # a check that ran exactly at the slot has covered it
    s.db.set_meta("last_check", slot - 1)
    assert s._due() is True
    s.save_settings(ADM, {"daily": False})
    assert s._due() is False


def test_the_next_check_time_follows_the_chosen_hour_and_the_switch(lab):
    s = lab.svc
    s.save_settings(ADM, {"hour": 5})
    n = dt.datetime.fromtimestamp(s.next_check())
    assert n.hour == 5 and n.minute == 0 and 0 < s.next_check() - lab.clock() <= 86400
    s.save_settings(ADM, {"daily": False})
    s.started = lab.clock() - 5000
    assert not s._due() and s.summary()["next_check"] == 0
    for bad in (24, -1, True, "3", 3.5):
        with pytest.raises(VulnError):
            s.save_settings(ADM, {"hour": bad})
