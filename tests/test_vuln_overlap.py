"""One check used to read every disk, and only then start the downloads. Now the downloads for what is already known start at once and go on while the disks are read; if they
are still going when the disks are done, what was just read is matched with what is known so far and shows at once; and a source is never read twice in one check."""
import threading
import time

import vulnkit as K


def until(cond, t=20):
    end = time.time() + t
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.01)
    return False


def named(j, text):
    return [s for s in j["steps"] if text in s["name"]]


def test_the_downloads_start_while_a_disk_is_still_being_read(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.open(a)
    gate = lab.rt.machines[a].gate = threading.Event()                           # the disk read waits until the test says
    lab.svc.check("awake")
    assert until(lambda: lab.http.count("known_exploited") >= 1 and lab.http.count("querybatch") >= 1)
    j = lab.svc.job_view()
    assert j["state"] == "running" and named(j, "Alpha")[0]["state"] == "running"        # the disk is still being read, and the downloads for this server are already done or under way
    gate.set()
    j = lab.wait()
    assert j["state"] == "done"
    asked = [(q["package"]["name"], q["version"]) for u, b, _ in lab.http.calls if "querybatch" in u for q in b["queries"]]
    assert lab.http.count("known_exploited") == 1 and len(asked) == len(set(asked))       # and nothing was asked twice
    assert [g["cve"] for g in lab.svc.groups()] == ["CVE-2024-0001", "CVE-2024-0002"]


def test_the_second_look_only_asks_about_what_the_disks_turned_up(lab):
    sim = K.SimLinux(pkgs=dict(K.SimLinux.default_pkgs(), zlib1g={"v": "1:1.2.11", "s": "zlib", "sv": "1:1.2.11", "a": "amd64"}))
    a = lab.machine("Alpha", sim)
    lab.open(a)
    j = lab.run(lambda: lab.svc.check("awake"))
    assert j["state"] == "done"
    bodies = [b for u, b, _ in lab.http.calls if "querybatch" in u]
    names = [{q["package"]["name"] for q in b["queries"]} for b in bodies]
    assert len(names) == 2 and "openssl" in names[0] and "zlib" not in names[0]       # first this server's packages, while the disk is read
    assert "zlib" in names[1] and "openssl" not in names[1] and "curl" not in names[1]    # then only what the disk added: nothing is asked twice
    assert lab.http.count("known_exploited") == 1
    assert lab.svc._get("runs", [])[0]["feeds"]["osv"]["ok"]


def test_a_source_that_failed_is_not_asked_a_second_time_in_the_same_check(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.open(a)
    lab.http.st["down"].add("kev")
    j = lab.run(lambda: lab.svc.check("awake"))
    assert j["state"] == "done"
    assert lab.http.count("cisa.gov") == 1                                           # (the catalogue's own mirror is tried inside that one reading)
    run = lab.svc._get("runs", [])[0]
    assert not run["feeds"]["kev"]["ok"] and run["feeds"]["osv"]["ok"]


def test_what_was_just_read_shows_before_the_downloads_are_finished(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.open(a)
    lab.run(lambda: lab.svc.check("awake"))                                      # everything is known now
    s = lab.svc
    s._save_m(a, dict(s._mdoc(a), findings=[]))                                  # as if this machine had just come back from a disk with new packages
    assert not any(a in [m["vid"] for m in g["machines"]] for g in s.groups())
    lab.clock.advance(21 * 3600)                                                 # old enough for the packages to be asked about again ...
    lab.http.st["hits"]["bash"] = ["UBUNTU-CVE-2024-7777"]                       # ... and OSV now has one more advisory
    lab.http.st["records"]["UBUNTU-CVE-2024-7777"] = dict(K.OSV_CVE, id="UBUNTU-CVE-2024-7777", aliases=["CVE-2024-7777"])
    hold = threading.Event()
    real = dict(lab.http.routes)["api.osv.dev/v1/vulns/"]
    lab.http.routes = [(sub, (lambda url, body: (hold.wait(20), real(url, body))[1]) if sub == "api.osv.dev/v1/vulns/" else ans) for sub, ans in lab.http.routes]
    lab.svc.check("awake")
    try:
        assert until(lambda: (lab.svc.job_view() or {}).get("data_rev", 0) >= 1)
        j = lab.svc.job_view()
        assert j["state"] == "running" and named(j, "OSV")[0]["state"] == "running"       # the advisory download is still going ...
        assert named(j, "Matching what was just read against what is already known")[0]["state"] == "done"
        assert a in [m["vid"] for g in s.groups() for m in g["machines"]]               # ... yet the weaknesses of this machine are already on the page
    finally:
        hold.set()
    j = lab.wait()
    assert j["state"] == "done" and j["data_rev"] == 2
    assert "CVE-2024-7777" in [g["cve"] for g in s.groups()]                            # and the new advisory is there at the end


def test_when_the_downloads_are_already_done_there_is_no_extra_matching(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.open(a)
    gate = lab.rt.machines[a].gate = threading.Event()
    lab.svc.check("awake")
    assert until(lambda: any(s["state"] == "done" for s in named(lab.svc.job_view(), "OSV")))          # the downloads finish first, while the disk is slow
    assert until(lambda: not any(t.name == "vmos-vuln-feeds" for t in threading.enumerate()))
    gate.set()
    j = lab.wait()
    assert j["state"] == "done" and j["data_rev"] == 1 and not named(j, "Matching what was just read")


def test_cancelling_stops_the_downloads_that_were_going_on_beside_the_disks(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.open(a)
    gate = lab.rt.machines[a].gate = threading.Event()
    hold = threading.Event()
    lab.http.routes = [(sub, (lambda url, body, ans=ans: (hold.wait(20), ans(url, body))[1]) if sub == "known_exploited" else ans) for sub, ans in lab.http.routes]      # the first download hangs
    lab.svc.check("awake")
    assert until(lambda: lab.http.count("known_exploited") >= 1)
    lab.svc.cancel()
    threading.Timer(0.3, lambda: (hold.set(), gate.set())).start()
    j = lab.wait()
    assert j["state"] == "cancelled"
    assert until(lambda: not any(t.name == "vmos-vuln-feeds" for t in threading.enumerate()), 10)
    assert lab.svc.c.bay_hold is None
    j2 = lab.run(lambda: lab.svc.check("awake"))                                  # and the next check starts clean
    assert j2["state"] == "done"
