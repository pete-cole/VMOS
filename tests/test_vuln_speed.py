"""The Security page asks for the whole list every time it is opened and again every 20 seconds. The list is built once and kept until something it is made from changes, and is sent already written out."""
import json
import threading

import vulnkit as K
from conftest import ADM
from vulnkit import H


def seen(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.open(a)
    j = lab.run(lambda: lab.svc.check("awake"))
    assert j["state"] == "done", j
    return a


def plain(o):
    o = json.loads(json.dumps(o, default=str))
    o.pop("now", None)
    return o


def test_the_list_is_built_once_and_kept(lab):
    seen(lab)
    s = lab.svc
    assert s.groups() is s.groups() and s.machines() is s.machines()
    built = []
    real = s._build_groups
    s._build_groups = lambda: built.append(1) or real()
    for _ in range(5):
        s.summary(), s.overview(), s.overview_json()
    assert built == []                                                        # nothing changed, so nothing was built again


def test_what_the_page_gets_is_what_overview_says(lab):
    seen(lab)
    s = lab.svc
    assert plain(json.loads(s.overview_json())) == plain(s.overview())
    r = lab.cl.get("/api/vuln", headers=H)
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    assert plain(r.json())["cves"] == plain(s.overview())["cves"] and len(r.json()["cves"]) == 2


def test_a_change_to_a_weakness_or_what_is_known_about_it_shows_at_once(lab):
    a = seen(lab)
    s = lab.svc
    before = s.groups()
    assert next(g for g in before if g["cve"] == "CVE-2024-0002")["open"] == 2
    s.ignore(ADM, "CVE-2024-0002", a, days=7, reason="not reachable")
    after = s.groups()
    assert after is not before
    g = next(g for g in after if g["cve"] == "CVE-2024-0002")
    assert g["ignored"] == 1 and g["open"] == 1
    s.db.put_cve("CVE-2024-0002", "nvd", title="A brand new title", sev="critical", score=9.8)
    g = next(g for g in s.groups() if g["cve"] == "CVE-2024-0002")
    assert g["title"] == "A brand new title" and g["sev"] == "critical"
    s.db.put_flags("CVE-2024-0002", kev=1)
    assert next(g for g in s.groups() if g["cve"] == "CVE-2024-0002")["kev"] is True
    s.unignore(ADM, "CVE-2024-0002", a)
    assert next(g for g in s.groups() if g["cve"] == "CVE-2024-0002")["ignored"] == 0
    assert next(m for m in json.loads(s.overview_json())["machines"] if m["vid"] == a)["open"] >= 1


def test_a_machine_that_comes_or_goes_or_changes_shows_at_once(lab):
    a = seen(lab)
    s = lab.svc
    ms = s.machines()
    assert [m["name"] for m in ms if not m["host"]] == ["Alpha"]
    lab.core.create_vm("Bravo", 0.01, 512, 1)
    assert sorted(m["name"] for m in s.machines() if not m["host"]) == ["Alpha", "Bravo"]
    lab.core.index.set_state(a, "dormant")
    assert next(m for m in s.machines() if m["vid"] == a)["state"] == "dormant"
    assert next(m for m in json.loads(s.overview_json())["machines"] if m["vid"] == a)["state"] == "dormant"


def test_new_today_wears_off_when_time_passes(lab):
    seen(lab)
    s = lab.svc
    assert all(g["new"] for g in s.groups())
    lab.clock.advance(2 * 86400)
    assert not any(g["new"] for g in s.groups())


def test_the_counts_are_kept_until_something_is_written(lab):
    s = lab.svc
    n = s.db.stats()["cves"]
    runs = []
    real = s.db._q
    s.db._q = lambda *a: runs.append(a) or real(*a)
    assert s.db.stats()["cves"] == n and s.db.stats()["cves"] == n
    assert runs == []
    s.db.put_cve("CVE-2030-0001", "nvd", title="x", sev="low", score=1.0)
    assert s.db.stats()["cves"] == n + 1 and runs
    s.db.put_rules("osv", "deb", "libfoo", "CVE-2030-0001", [{"fixed": "1.0"}])
    runs.clear()
    assert s.db.stats()["rules"] >= 1 and runs
    s.db.stats()["cves"] = -5                                                 # what the caller does to its copy is its own
    assert s.db.stats()["cves"] == n + 1


def test_many_people_asking_at_once_build_it_once(lab):
    seen(lab)
    s = lab.svc
    s.db.put_cve("CVE-2030-0002", "nvd", title="x", sev="low", score=1.0)         # the list is out of date now
    built = []
    real = s._build_groups

    def slow():
        built.append(1)
        threading.Event().wait(0.3)
        return real()
    s._build_groups = slow
    got = []
    ts = [threading.Thread(target=lambda: got.append(s.groups())) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(built) == 1 and len(got) == 8 and all(g is got[0] for g in got)


def test_telling_the_administrator_does_not_change_the_list_that_is_kept(lab):
    seen(lab)
    s = lab.svc
    gs = s.groups()
    before = json.dumps(gs, sort_keys=True)
    prev = {m["vid"] for m in s.machines()}
    a = next(m["vid"] for m in s.machines() if not m["host"])
    fresh = {a: s._mdoc(a)["findings"]}                                                    # news about one machine only, though two machines have these weaknesses
    assert fresh[a] and any(len(g["machines"]) == 2 for g in gs)
    s._announce(fresh, False, prev, {"steps": [], "log": [], "pct": 0})
    assert json.dumps(gs, sort_keys=True) == before                                      # the list that was kept still has every machine in it
    assert json.dumps(s.groups(), sort_keys=True) == before
