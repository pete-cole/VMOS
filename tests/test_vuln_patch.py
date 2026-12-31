"""Patching from the administrator's point of view: one click on one machine, one click on all, and the proof afterwards that the machine really is fixed.
A Linux machine is switched off, its own package manager runs on its disk from outside, the disk is read again, and a machine that had been open is started again.
(Windows is updated by a job on its disk: tests/test_winjob_run.py. Real disks: tests/test_vuln_outside.py.)"""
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


def test_one_click_on_the_awake_machine_shuts_it_down_installs_the_update_proves_it_and_starts_it_again(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.open(a)
    lab.run(lambda: lab.svc.check("awake"))
    prev = lab.svc.plan_preview([a])
    row = prev["machines"][0]
    assert row["plan"]["debs"] == ["libssl3", "openssl"] and row["plan"]["cves"] == ["CVE-2024-0001"] and not row["plan"]["empty"] and row["awake"] and row["how"] == "disk"
    assert row["plan"]["nofix_n"] == 1                                                                           # curl has no fix yet: said so, not hidden
    assert prev["work"] == 1 and prev["shutdowns"] == 1 and prev["packages"] == 2
    sim = lab.rt.machines[a]
    j = lab.run(lambda: lab.svc.patch(ADM, [a]))
    assert j["state"] == "done", j
    assert pkg(sim, "openssl") == "3.0.2-0ubuntu1.18" and pkg(sim, "libssl3") == "3.0.2-0ubuntu1.18" and pkg(sim, "curl") == "7.81.0-1ubuntu1.14"
    r = j["result"]["machines"][0]
    assert r["ok"] and r["how"] == "disk" and nz(r["tally"]) == {"fixed": 1} and r["restore_point"] and r["restarted"] and r["error"] == "", r      # it had been open, so it is open again
    assert [x["cve"] for x in r["results"]] == ["CVE-2024-0001"] and r["results"][0]["status"] == "fixed"
    g = {g["cve"] for g in lab.svc.groups() if any(m["vid"] == a for m in g["machines"])}
    assert g == {"CVE-2024-0002"}                                                                                # the stored picture was updated from a fresh read, not from the patch's own claim
    assert history(lab)[0]["vid"] == a and history(lab)[0]["ok"]
    assert any(s["kind"] == "pre-patch" for s in lab.core.snapshots(a))
    assert lab.core.runtime.active == a and lab.core.bay_hold is None and lab.rt.starts == [(a, "boot"), (a, "boot")]
    ev = [e["event"] for e in lab.core.audit.read(80)]
    assert "vuln.patch" in ev and "vuln.patch.done" in ev
    assert not any(isinstance(n, dict) and n.get("kind") == "patched" for n in lab.out.sent)                    # good news is not sent out


def test_patch_everything_updates_the_sleeping_machines_without_starting_them(lab):
    a = lab.machine("Alpha", K.SimLinux())
    b = lab.machine("Bravo", K.SimLinux())
    c = lab.machine("Charlie", K.SimLinux())
    lab.open(a)
    lab.run(lambda: lab.svc.check("awake"))
    prev = lab.svc.plan_preview()
    assert prev["work"] == 3 and prev["shutdowns"] == 1 and prev["awake"] == "Alpha"
    j = lab.run(lambda: lab.svc.patch(ADM), timeout=60)
    assert j["state"] == "done", j
    assert j["result"]["fixed"] == 3 and j["result"]["problems"] == 0 and j["result"]["still"] == 0
    assert all(pkg(lab.rt.machines[x], "openssl") == "3.0.2-0ubuntu1.18" for x in (a, b, c))
    assert [lab.state(x) for x in (a, b, c)] == ["active", "dormant", "dormant"] and lab.core.runtime.active == a
    assert lab.rt.starts == [(a, "boot"), (a, "boot")]                                                          # only the one that was open was started again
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
    lab.run(lambda: lab.svc.check("awake"))
    lab.svc.save_settings(ADM, {"email": {"on": True, "to": ["admin@example.org"], "host": "mail.example.org", "port": 587, "security": "starttls", "user": "", "password": "", "sender": "vmos@example.org"}})
    j = lab.run(lambda: lab.svc.patch(ADM), timeout=60)
    assert j["state"] == "done"
    res = {r["name"]: r for r in j["result"]["machines"]}
    assert res["Alpha"]["ok"] and not res["Bravo"]["ok"] and "package manager" in res["Bravo"]["error"].lower(), res
    assert pkg(lab.rt.machines[b], "openssl") == "3.0.2-0ubuntu1.12" and lab.state(b) == "dormant"
    g = next(g for g in lab.svc.groups() if g["cve"] == "CVE-2024-0001")
    assert [m["name"] for m in g["machines"] if m["state"] == "open"] == ["Bravo", "This server (Yado One)"]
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


def test_a_new_kernel_arrives_with_the_package_that_brings_it_and_the_open_machine_comes_back_on_it(lab):
    lab.http.st["hits"]["linux"] = ["USN-9100-1"]
    lab.http.st["records"]["USN-9100-1"] = K.usn("USN-9100-1", "CVE-2024-9100", "linux", "5.15.0-92.102")
    a = lab.machine("Alpha", K.SimLinux())
    sim = lab.rt.machines[a]
    lab.open(a)
    lab.run(lambda: lab.svc.check("awake"))
    assert any(g["cve"] == "CVE-2024-9100" for g in lab.svc.groups())
    assert sim.kernel == "5.15.0-91-generic"
    j = lab.run(lambda: lab.svc.patch(ADM, [a], restore_point=False), timeout=40)
    r = j["result"]["machines"][0]
    assert j["state"] == "done" and r["ok"] and r["restarted"] and nz(r["tally"]) == {"fixed": 2} and not r["restart_needed"], r
    assert any(c[:2] == ["apt-get", "dist-upgrade"] for c in sim.log) and not any("--only-upgrade" in " ".join(c) for c in sim.log)      # a full upgrade: the new kernel is a NEW package, which only that brings in
    assert sim.kernel == "5.15.0-92-generic" and lab.core.runtime.active == a                                    # started again by VMOS after the update
    assert not any(g["cve"] == "CVE-2024-9100" for g in lab.svc.groups())                                       # now it really is fixed


def test_restarting_a_machine_shuts_it_down_properly_and_starts_it_again(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.open(a)
    j = lab.run(lambda: lab.svc.restart_machine(ADM, a), timeout=40)
    assert j["state"] == "done" and lab.core.runtime.active == a and lab.rt.starts == [(a, "boot"), (a, "boot")]


def test_patching_needs_the_administrator_password_and_something_to_do(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.open(a)
    with pytest.raises(VulnError, match="nothing to patch"):
        lab.svc.patch(ADM)                                                                                      # not read yet: nothing known
    lab.run(lambda: lab.svc.check("awake"))
    with pytest.raises(VulnError, match="cannot be approved by phone"):
        lab.svc.patch(None, [a], kb_choices=[{"kb": "5001234", "reject": True}], approved=True)            # a phone approval never carries a decision on a flagged update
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
    lab.run(lambda: lab.svc.check("awake"))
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


def test_host_security_packages_are_apt_fixes_without_the_kernel(lab):
    from vmos.vuln.service import HOST
    lab.svc._save_m(HOST, {"findings": [
        {"cve": "CVE-2024-0901", "how": "apt", "pkgs": ["openssl", "libc6"]},
        {"cve": "CVE-2024-0902", "how": "apt", "pkgs": ["linux-image-generic", "openssl"]},   # kernel: left out (needs a reboot, done deliberately)
        {"cve": "CVE-2024-0903", "how": "none", "pkgs": ["somelib"]},                          # no standard fix: left out
    ]})
    assert lab.svc.host_security_packages() == ["libc6", "openssl"]


def test_the_host_row_splits_one_click_fixes_from_kernel_fixes(lab):
    import time
    from vmos.vuln.service import HOST
    rep = {"at": int(time.time()), "os": {"family": "linux", "name": "Ubuntu", "kernel": ""}, "items": [], "pending": [],
           "dropped": 0, "reboot_required": False, "reboot_reasons": [], "hotfixes": [], "pending_known": [], "kernel": {}}
    lab.svc._save_m(HOST, {"name": "This server (Yado One)", "report": rep, "findings": [
        {"cve": "CVE-2024-0901", "how": "apt", "pkgs": ["openssl"]},                  # non-kernel -> one-click
        {"cve": "CVE-2024-0902", "how": "apt", "pkgs": ["linux-image-generic"]},      # kernel only -> needs a reboot
        {"cve": "CVE-2024-0903", "how": "apt", "pkgs": ["libc6", "linux-modules"]},   # has a non-kernel package -> one-click
        {"cve": "CVE-2024-0904", "how": "none", "pkgs": ["somelib"]},                 # no standard fix
    ]})
    host = next(r for r in lab.svc._build_machines(lab.svc.targets()) if r["host"])
    assert host["fixable_std"] == 2 and host["fixable_kernel"] == 1 and host["fixable_now"] == 3 and host["open"] == 4
