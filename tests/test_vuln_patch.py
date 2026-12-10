"""Patching from the administrator's point of view: one click on one machine, one click on all, and the proof afterwards that the machine really is fixed."""
import pytest

import vulnkit as K
from conftest import ADM
from vmos.vuln.service import VulnError
from vmos.vault import AuthError


def open_cves(lab, vid):
    d = lab.svc._mdoc(vid)
    return sorted({f["cve"] for f in d.get("findings", []) if f["state"] == "open"} if d.get("findings") and "state" in d["findings"][0] else {f["cve"] for f in d.get("findings", [])})


def nz(tally):
    return {k: v for k, v in tally.items() if v}


def history(lab):
    return lab.svc._get("history", [])


def pkg(sim, name):
    return sim.pkgs[name]["v"]


def test_one_click_on_the_awake_machine_installs_the_update_and_then_proves_it(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.open(a)
    lab.run(lambda: lab.svc.check("awake"))
    prev = lab.svc.plan_preview([a])
    row = prev["machines"][0]
    assert row["plan"]["debs"] == ["libssl3", "openssl"] and row["plan"]["cves"] == ["CVE-2024-0001"] and not row["plan"]["empty"] and row["awake"]
    assert row["plan"]["nofix_n"] == 1                                                                           # curl has no fix yet: said so, not hidden
    assert prev["work"] == 1 and prev["wakes"] == 0 and prev["packages"] == 2
    sim = lab.rt.machines[a]
    j = lab.run(lambda: lab.svc.patch(ADM, [a]))
    assert j["state"] == "done", j
    assert pkg(sim, "openssl") == "3.0.2-0ubuntu1.18" and pkg(sim, "libssl3") == "3.0.2-0ubuntu1.18" and pkg(sim, "curl") == "7.81.0-1ubuntu1.14"
    r = j["result"]["machines"][0]
    assert r["ok"] and nz(r["tally"]) == {"fixed": 1} and r["restore_point"] and not r["restarted"] and r["error"] == "", r
    assert [x["cve"] for x in r["results"]] == ["CVE-2024-0001"] and r["results"][0]["status"] == "fixed"
    g = {g["cve"] for g in lab.svc.groups() if any(m["vid"] == a for m in g["machines"])}
    assert g == {"CVE-2024-0002"}                                                                                # the stored picture was updated from a fresh read, not from the patch's own claim
    assert history(lab)[0]["vid"] == a and history(lab)[0]["ok"]
    snaps = lab.core.snapshots(a)
    assert any(s["kind"] == "pre-patch" for s in snaps)
    assert lab.core.runtime.active == a and lab.core.bay_hold is None
    ev = [e["event"] for e in lab.core.audit.read(80)]
    assert "vuln.patch" in ev and "vuln.patch.done" in ev
    assert not any(isinstance(n, dict) and n.get("kind") == "patched" for n in lab.out.sent)                    # good news is not sent out


def test_patch_everything_wakes_the_sleeping_machines_and_puts_them_back(lab):
    a = lab.machine("Alpha", K.SimLinux())
    b = lab.machine("Bravo", K.SimLinux())
    c = lab.machine("Charlie", K.SimLinux())
    lab.open(a)
    lab.run(lambda: lab.svc.check("all", admin_pw=ADM))
    prev = lab.svc.plan_preview()
    assert prev["work"] == 3 and prev["wakes"] == 2 and prev["awake"] == "Alpha"
    j = lab.run(lambda: lab.svc.patch(ADM), timeout=60)
    assert j["state"] == "done", j
    assert j["result"]["fixed"] == 3 and j["result"]["problems"] == 0 and j["result"]["still"] == 0
    assert all(pkg(lab.rt.machines[x], "openssl") == "3.0.2-0ubuntu1.18" for x in (a, b, c))
    assert [lab.state(x) for x in (a, b, c)] == ["active", "dormant", "dormant"] and lab.core.runtime.active == a
    assert [h["name"] for h in history(lab)][:3] == ["Charlie", "Bravo", "Alpha"]                              # newest first; the awake machine went first
    assert lab.svc.summary()["fixable"] == 0
    j = lab.svc._get("notes", [])[0]
    assert j["kind"] == "patched" and j["title"].startswith("Patched 3 machines: 3 fixed")
    assert not any(isinstance(n, dict) and n.get("kind") == "patched" for n in lab.out.sent)                    # all went well: nobody is bothered


def test_a_machine_that_cannot_install_is_reported_honestly_and_the_others_still_get_their_patches(lab):
    a = lab.machine("Alpha", K.SimLinux())
    b = lab.machine("Bravo", K.SimLinux())
    lab.rt.machines[b].fail_install = True
    lab.open(a)
    lab.run(lambda: lab.svc.check("all", admin_pw=ADM))
    lab.svc.save_settings(ADM, {"email": {"on": True, "to": ["admin@example.org"], "host": "mail.example.org", "port": 587, "security": "starttls", "user": "", "password": "", "sender": "vmos@example.org"}})
    j = lab.run(lambda: lab.svc.patch(ADM), timeout=60)
    assert j["state"] == "done"
    res = {r["name"]: r for r in j["result"]["machines"]}
    assert res["Alpha"]["ok"] and not res["Bravo"]["ok"] and "package manager" in res["Bravo"]["error"].lower(), res
    assert pkg(lab.rt.machines[b], "openssl") == "3.0.2-0ubuntu1.12" and lab.state(b) == "dormant"
    g = next(g for g in lab.svc.groups() if g["cve"] == "CVE-2024-0001")
    assert [m["name"] for m in g["machines"] if m["state"] == "open"] == ["Bravo", "This server (VMOS)"]
    n = lab.svc._get("notes", [])[0]
    assert n["kind"] == "patched" and n["sev"] == "high" and "1 had problems" in n["title"]
    assert any(isinstance(x, dict) and x.get("kind") == "patched" for x in lab.out.sent)                          # trouble is sent out


def test_when_the_repository_has_nothing_newer_the_machine_is_still_reported_as_vulnerable(lab):
    sim = K.SimLinux(repo={})
    a = lab.machine("Alpha", sim)
    lab.open(a)
    lab.run(lambda: lab.svc.check("awake"))
    j = lab.run(lambda: lab.svc.patch(ADM, [a], restore_point=False))
    r = j["result"]["machines"][0]
    assert j["state"] == "done" and not r["ok"] and r["tally"].get("still") == 1 and "still there" in r["error"]
    assert [x["status"] for x in r["results"]] == ["still"] and r["restore_point"] is None
    assert any(g["cve"] == "CVE-2024-0001" for g in lab.svc.groups())                                          # never marked fixed because the install "ran"


def test_a_machine_without_internet_gets_a_plain_explanation(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.rt.machines[a].offline = True
    lab.open(a)
    lab.run(lambda: lab.svc.check("awake"))
    j = lab.run(lambda: lab.svc.patch(ADM, [a], restore_point=False))
    r = j["result"]["machines"][0]
    assert not r["ok"] and "internet" in r["error"].lower()


def test_a_new_kernel_needs_a_restart_and_is_only_fixed_after_the_machine_has_really_restarted(lab):
    lab.http.st["hits"]["linux"] = ["USN-9100-1"]
    lab.http.st["records"]["USN-9100-1"] = K.usn("USN-9100-1", "CVE-2024-9100", "linux", "5.15.0-92.102")
    a = lab.machine("Alpha", K.SimLinux())
    sim = lab.rt.machines[a]
    lab.open(a)
    lab.run(lambda: lab.svc.check("awake"))
    assert any(g["cve"] == "CVE-2024-9100" for g in lab.svc.groups())
    j = lab.run(lambda: lab.svc.patch(ADM, [a], cves=["CVE-2024-9100"], restart=False, restore_point=False))
    r = j["result"]["machines"][0]
    assert r["ok"] and nz(r["tally"]) == {"restart": 1} and r["restart_needed"] and not r["restarted"] and sim.restarts == 0
    assert sim.kernel == "5.15.0-91-generic"
    g = next(g for g in lab.svc.groups() if g["cve"] == "CVE-2024-9100")
    assert g["machines"][0]["state"] == "restart"                                                               # installed, but not protected until the restart
    assert lab.svc.summary()["restart"] >= 1
    j = lab.run(lambda: lab.svc.restart_machine(ADM, a), timeout=40)
    assert j["state"] == "done" and sim.restarts == 1 and sim.kernel == "5.15.0-92-generic"
    assert not any(g["cve"] == "CVE-2024-9100" for g in lab.svc.groups())                                        # now it really is fixed


def test_patching_with_restart_does_it_all_and_checks_again_after_the_restart(lab):
    lab.http.st["hits"]["linux"] = ["USN-9100-1"]
    lab.http.st["records"]["USN-9100-1"] = K.usn("USN-9100-1", "CVE-2024-9100", "linux", "5.15.0-92.102")
    a = lab.machine("Alpha", K.SimLinux())
    sim = lab.rt.machines[a]
    lab.open(a)
    lab.run(lambda: lab.svc.check("awake"))
    j = lab.run(lambda: lab.svc.patch(ADM, [a], restart=True, restore_point=False), timeout=40)
    r = j["result"]["machines"][0]
    assert j["state"] == "done" and r["ok"] and r["restarted"] and nz(r["tally"]) == {"fixed": 2} and sim.restarts == 1 and sim.kernel == "5.15.0-92-generic"
    assert not r["restart_needed"]
    assert lab.core.runtime.active == a and lab.core.agent.connected


def test_windows_gets_its_update_by_kb_number_and_is_checked_by_build_number_after_the_restart(lab):
    w = lab.machine("Web", K.SimWindows())
    sim = lab.rt.machines[w]
    lab.open(w)
    lab.run(lambda: lab.svc.check("awake"))
    gs = {g["cve"]: g for g in lab.svc.groups()}
    assert "CVE-2024-0004" in gs and gs["CVE-2024-0004"]["machines"][0]["how"] == "windows-update" and gs["CVE-2024-0004"]["machines"][0]["kb"] == "5044277" and gs["CVE-2024-0004"]["machines"][0]["fixed"] == "10.0.17763.6532"
    assert gs["CVE-2024-0004"]["kev"]
    row = lab.svc.plan_preview([w])["machines"][0]["plan"]
    assert row["kbs"] == ["5044277"] and row["debs"] == []
    j = lab.run(lambda: lab.svc.patch(ADM, [w], restart=False, restore_point=False), timeout=40)
    r = j["result"]["machines"][0]
    assert r["ok"] and nz(r["tally"]) == {"restart": 1} and sim.ubr == 5122                                         # installed but the build is the old one until the restart
    j = lab.run(lambda: lab.svc.restart_machine(ADM, w), timeout=40)
    assert j["state"] == "done" and sim.ubr == 6532
    assert "CVE-2024-0004" not in {g["cve"] for g in lab.svc.groups()}


def test_windows_without_a_pending_update_cannot_be_patched_automatically_and_says_so(lab):
    sim = K.SimWindows()
    sim.pending = []
    w = lab.machine("Web", sim)
    lab.open(w)
    lab.run(lambda: lab.svc.check("awake"))
    row = lab.svc.plan_preview([w])["machines"][0]
    assert row["plan"]["empty"] and row["skip"].startswith("Nothing here can be installed automatically") and row["plan"]["manual_n"] >= 1
    g = next(g for g in lab.svc.groups() if g["cve"] == "CVE-2024-0004")
    assert g["machines"][0]["how"] == "manual" and not g["machines"][0]["auto"] and "not offering KB5044277" in g["machines"][0]["note"] and not g["fixable"]
    with pytest.raises(VulnError, match="nothing to patch automatically"):
        lab.svc.patch(ADM, [w])


def test_patching_needs_the_administrator_password_and_something_to_do(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.open(a)
    with pytest.raises(VulnError, match="nothing to patch"):
        lab.svc.patch(ADM)                                                                                      # not read yet: nothing known
    lab.run(lambda: lab.svc.check("awake"))
    with pytest.raises(AuthError):
        lab.svc.patch("wrong-Admin-1!zz", [a])
    with pytest.raises(AuthError):
        lab.svc.patch("", [a])
    assert lab.svc.job_view()["state"] != "running"
    assert pkg(lab.rt.machines[a], "openssl") == "3.0.2-0ubuntu1.12"


def test_nobody_can_lock_the_vault_while_patches_are_installed(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.open(a)
    lab.run(lambda: lab.svc.check("awake"))
    gate = lab.rt.machines[a].gate = __import__("threading").Event()
    lab.svc.patch(ADM, [a], restore_point=False)
    import time
    end = time.time() + 6
    while not lab.core.bay_hold and time.time() < end:
        time.sleep(0.01)
    with pytest.raises(Exception, match="Patches are being installed"):
        lab.core.lock()
    gate.set()
    lab.wait()


def test_cancelling_a_patch_run_between_machines_leaves_the_rest_untouched(lab):
    a = lab.machine("Alpha", K.SimLinux())
    b = lab.machine("Bravo", K.SimLinux())
    lab.open(a)
    lab.run(lambda: lab.svc.check("all", admin_pw=ADM))
    gate = lab.rt.machines[a].gate = __import__("threading").Event()
    lab.svc.patch(ADM, restore_point=False)
    import time
    end = time.time() + 6
    while not lab.core.bay_hold and time.time() < end:
        time.sleep(0.01)
    lab.svc.cancel()
    gate.set()
    j = lab.wait(40)
    assert j["state"] == "cancelled" and lab.core.bay_hold is None
    assert pkg(lab.rt.machines[b], "openssl") == "3.0.2-0ubuntu1.12" and lab.state(b) == "dormant"


def test_windows_update_may_offer_a_newer_update_that_replaces_the_one_in_the_bulletin(lab):
    sim = K.SimWindows(kb="5045000")                                                                            # the bulletin names KB5044277; this machine is offered the cumulative KB5045000 that includes it
    w = lab.machine("Web", sim)
    lab.open(w)
    lab.run(lambda: lab.svc.check("awake"))
    g = next(g for g in lab.svc.groups() if g["cve"] == "CVE-2024-0004")
    assert g["machines"][0]["how"] == "windows-update" and g["machines"][0]["kb"] == "5045000" and g["fixable"]
    assert lab.svc.plan_preview([w])["machines"][0]["plan"]["kbs"] == ["5045000"]
    j = lab.run(lambda: lab.svc.patch(ADM, [w], restart=True, restore_point=False), timeout=40)
    r = j["result"]["machines"][0]
    assert j["state"] == "done" and r["ok"] and r["restarted"] and nz(r["tally"]) == {"fixed": 1} and sim.ubr == 6532
    assert "CVE-2024-0004" not in {g["cve"] for g in lab.svc.groups()}
