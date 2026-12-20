"""Patching means patching, a fix that appears later is told, and several machines are read at once without starting over.
(The pretend machines and the fake Internet are in vulnkit.py.)"""
import threading
import time

import vulnkit as K
from vmos.vuln import db as D


def fix_notes(lab):
    return [n for n in lab.svc._get("notes", []) if n.get("kind") == "fix"]


# ------------------------------------------------------------------------------------------------------------ patching is a full upgrade
def test_the_commands_for_this_server_are_a_full_upgrade_and_never_name_a_kernels_own_versioned_packages(lab):
    pk = lambda n, v, s=None: {"k": "deb", "n": n, "v": v, "s": s or n, "sv": v, "a": "amd64"}
    items = [pk(n, "5.15.0-1005.6", "linux-azure") for n in ("linux-azure-tools-5.15.0-1005", "linux-azure-headers-5.15.0-1005")] + [pk("linux-image-5.15.0-1005-azure", "5.15.0-1005.6", "linux-azure")]
    lab.svc.host_inventory = lambda: K.linux_report(items, kernel="5.15.0-1005-azure")
    lab.http.st["hits"] = {"linux-azure": ["USN-9300-1"]}
    lab.http.st["records"]["USN-9300-1"] = K.usn("USN-9300-1", "CVE-2024-9300", "linux-azure", "5.15.0-1070.77")
    lab.run(lambda: lab.svc.check("awake"))
    h = lab.svc.host_commands()
    assert h["commands"][:2] == ["sudo apt-get update", "sudo apt-get dist-upgrade"], h
    assert not any("--only-upgrade" in c or "linux-azure-tools-5.15.0-1005" in c for c in h["commands"])         # apt can never "upgrade" a package whose name holds its version
    assert h["commands"][-1].startswith("sudo reboot") and h["kernel"]                                           # a new kernel only takes over after a restart


def test_a_newer_kernel_already_installed_needs_only_the_restart(lab):
    inv = K.linux_report([{"k": "deb", "n": "bash", "v": "5.1-6ubuntu1.1", "s": "bash", "sv": "5.1-6ubuntu1.1", "a": "amd64"}], kernel="5.15.0-1005-azure")
    inv["kernel"] = {"running": "5.15.0-1005-azure", "newest": "5.15.0-1070-azure"}
    lab.svc.host_inventory = lambda: inv
    lab.http.st["hits"] = {}
    lab.run(lambda: lab.svc.check("awake"))
    h = lab.svc.host_commands()
    assert h["restart"] and h["commands"] == [] or h["commands"][-1].startswith("sudo reboot")


def test_a_machines_patch_runs_a_full_upgrade_on_its_disk(lab):
    m = lab.core.maint
    cmds = m.apt_commands(["openssl"])
    assert cmds[0].endswith("apt-get update -q") and "apt-get dist-upgrade -y -q" in cmds[1] and "--only-upgrade" not in cmds[1]
    assert "--only-upgrade" in m.apt_commands(["openssl"], full=False)[1]


# ------------------------------------------------------------------------------------------------------------ a fix that did not exist before
def test_a_fix_that_is_published_later_is_told_once_with_the_way_to_apply_it(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.run(lambda: lab.svc.check("awake"))
    assert fix_notes(lab) == []                                                                                   # curl's weakness had no fix: nothing to say yet
    rec = dict(K.OSV_CVE, modified="2026-12-10T08:00:00Z", affected=[{"package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "curl"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "7.81.0-1ubuntu1.16"}]}]}])
    lab.http.st["records"]["UBUNTU-CVE-2024-0002"] = rec
    lab.clock.advance(21 * 3600)
    lab.run(lambda: lab.svc.check("awake"))
    ns = fix_notes(lab)
    assert len(ns) == 1, lab.svc._get("notes", [])
    n = ns[0]
    assert n["cves"] == ["CVE-2024-0002"] and n["vids"] == [a] and "use the update commands shown for this server" in n["body"] and "7.81.0-1ubuntu1.16" in n["body"] and "Alpha" in n["body"] and "Yado One can install it" in n["body"]
    lab.clock.advance(21 * 3600)
    lab.run(lambda: lab.svc.check("awake"))
    assert len(fix_notes(lab)) == 1                                                                               # told once, not at every check


# ------------------------------------------------------------------------------------------------------------ only what changed is matched again
def test_a_machine_read_again_is_matched_only_for_what_changed(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.run(lambda: lab.svc.check("awake"))
    asked = []
    real = lab.svc.db.rules
    lab.svc.db.rules = lambda kind, key: (asked.append((kind, key)), real(kind, key))[1]
    rev = lab.svc._rev
    lab.svc.rematch()
    assert asked == [] and lab.svc._rev == rev                                                                    # same packages, same advisories: nothing asked, nothing written again
    lab.svc.db.put_rules("osv", "pkg", "Ubuntu:22.04:LTS|curl", "CVE-2024-0777", [{"r": [{"si": "0"}]}])
    lab.svc.rematch()
    assert asked == [("pkg", "Ubuntu:22.04:LTS|curl")]                                                            # a new advisory for curl: curl is matched again, nothing else
    assert any(f["cve"] == "CVE-2024-0777" for f in lab.svc._mdoc(a)["findings"])


def test_what_was_looked_up_about_a_cve_is_kept_until_that_cve_is_written(lab):
    db = lab.svc.db
    db.put_cve("CVE-2030-0001", "osv", title="first")
    assert db.get(["CVE-2030-0001"])["CVE-2030-0001"]["title"] == "first"
    calls = []
    real = db._q
    db._q = lambda sql, *a: (calls.append(sql), real(sql, *a))[1]
    assert db.get(["CVE-2030-0001"])["CVE-2030-0001"]["title"] == "first" and calls == []                         # kept: the database was not asked again
    db.put_cve("CVE-2030-0001", "osv", title="second")
    assert db.get(["CVE-2030-0001"])["CVE-2030-0001"]["title"] == "second"
    db.put_flags("CVE-2030-0001", kev=1)
    assert db.get(["CVE-2030-0001"])["CVE-2030-0001"]["kev"] is True
    assert D.MC_MAX > 1000


def test_a_machines_page_carries_the_most_urgent_weaknesses_not_every_one(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.run(lambda: lab.svc.check("awake"))
    d = lab.svc.machine_detail(a, findings=1)
    assert len(d["findings"]) == 1 and d["findings_total"] == 2 and d["findings"][0]["kev"]                       # the one being exploited comes first
    assert len(lab.svc.machine_detail(a)["findings"]) == 2


# ------------------------------------------------------------------------------------------------------------ several machines at once
def test_several_machines_are_read_at_the_same_time_and_all_are_stored(lab):
    lab.svc.parallel = 3
    vids = [lab.machine(f"M{i}", K.SimLinux()) for i in range(3)]
    gate = threading.Event()
    seen, running = [], []
    for v in vids:
        sim = lab.rt.machines[v]
        sim.gate = gate
        orig = sim.scan

        def scan(orig=orig):
            running.append(1)
            seen.append(len(running))
            try:
                return orig()
            finally:
                running.pop()
        sim.scan = scan
    lab.svc.check("awake")
    end = time.time() + 20
    while len(running) < 3 and time.time() < end:
        time.sleep(0.02)
    assert len(running) == 3, "the three disks were not being read at the same time"
    gate.set()
    j = lab.wait()
    assert j["state"] == "done" and j["result"]["machines"]["read"] == 3, j
    assert all(lab.svc._mdoc(v).get("report") for v in vids)
    assert {t["vid"] for t in lab.svc.targets()} >= set(vids)


def test_a_machine_asked_for_while_others_are_being_read_joins_them_and_one_asked_late_is_read_next(lab):
    lab.svc.parallel = 2
    a, b = lab.machine("Alpha", K.SimLinux()), lab.machine("Beta", K.SimLinux())
    gate = threading.Event()
    lab.rt.machines[a].gate = gate
    r1 = lab.svc.scan(a)
    time.sleep(0.2)
    assert "joined" not in r1
    r2 = lab.svc.scan(b)                                                                                          # no "still running" error: it is read alongside
    assert r2.get("joined") and r2["job"] == r1["job"]
    assert lab.core.bay_hold and {a, b} <= set(lab.core.bay_hold["vids"])                                         # both are held while their disks are read
    gate.set()
    j = lab.wait()
    assert j["state"] == "done" and lab.svc._mdoc(a).get("report") and lab.svc._mdoc(b).get("report")


def test_a_request_that_comes_after_the_disks_were_read_is_queued_not_refused(lab):
    a, b = lab.machine("Alpha", K.SimLinux()), lab.machine("Beta", K.SimLinux())
    hold = threading.Event()
    real = lab.svc.refresh_feeds
    lab.svc.refresh_feeds = lambda job=None, **kw: (hold.wait(20), real(job, **kw))[1]
    lab.svc.scan(a)
    end = time.time() + 20
    while time.time() < end and not (lab.svc.job and lab.svc.job.get("reading") is False):
        time.sleep(0.02)
    r = lab.svc.scan(b)
    assert r.get("queued") and not r.get("joined")
    hold.set()
    end = time.time() + 30
    while time.time() < end and not (lab.svc._mdoc(b).get("report") and lab.svc.job and lab.svc.job["state"] != "running"):
        time.sleep(0.05)
    assert lab.svc._mdoc(b).get("report"), lab.svc.job_view()
