"""Watching the directory server for new trouble: outdated programs, flaws Ubuntu lists with no fix yet (the exposure window), and attack signs in Samba's logs.
The network is replaced by a fake fetcher, so none of this needs the Internet."""
import json
import lzma

from vmos import dirsec
from vmos.dirsec import Monitor

MANIFEST = {"suite": "resolute", "packages": [
    {"n": "samba", "v": "2:4.23.6+dfsg-1ubuntu2.4", "s": "samba"}, {"n": "python3-samba", "v": "2:4.23.6+dfsg-1ubuntu2.4", "s": "samba"},
    {"n": "bash", "v": "5.2-1", "s": "bash"}, {"n": "krb5-user", "v": "1.21-1", "s": "krb5"}],
    "cves": {"samba": ["CVE-2026-100001"]}}


def pkgs(**v):
    return "".join(f"Package: {n}\nVersion: {ver}\n\n" for n, ver in v.items())


def archive(security=None, updates=None):
    """A fake Ubuntu archive: Packages.xz per pocket (main only; universe is empty)."""
    files = {}
    for pocket, content in (("-security", security or {}), ("-updates", updates or {})):
        files[f"http://archive.ubuntu.com/ubuntu/dists/resolute{pocket}/main/binary-amd64/Packages.xz"] = lzma.compress(pkgs(**content).encode())
    return files


def fetcher(files, calls=None):
    def f(url, limit=0, timeout=0):
        if calls is not None:
            calls.append(url)
        if url in files:
            return files[url]
        raise OSError("no route")
    return f


def test_a_newer_samba_in_the_security_pocket_is_urgent():
    m = Monitor(fetcher(archive(security={"samba": "2:4.23.14+dfsg-1ubuntu1", "python3-samba": "2:4.23.14+dfsg-1ubuntu1"}, updates={"bash": "5.2-2"})), now=lambda: 1000)
    u = m.check_updates(MANIFEST)
    assert u["error"] == "" and u["checked"] == 1000 and u["count"] == 3 and u["security_count"] == 2
    assert {x["name"] for x in u["urgent"]} == {"samba", "python3-samba"}                   # security fixes to the sign-in software do not wait for the update hour


def test_an_ordinary_update_is_not_urgent():
    m = Monitor(fetcher(archive(updates={"bash": "5.2-2"})))
    u = m.check_updates(MANIFEST)
    assert u["count"] == 1 and u["security_count"] == 0 and u["urgent"] == []


def test_a_non_samba_security_fix_is_counted_but_not_urgent():
    m = Monitor(fetcher(archive(security={"bash": "5.2-3"})))
    u = m.check_updates(MANIFEST)
    assert u["security_count"] == 1 and u["urgent"] == []


def test_nothing_newer_means_nothing_to_do():
    u = Monitor(fetcher(archive(security={"samba": "2:4.23.6+dfsg-1ubuntu2.4"}))).check_updates(MANIFEST)
    assert u["count"] == 0 and u["urgent"] == [] and u["error"] == ""


def test_an_unreachable_archive_is_an_error_in_words_and_keeps_the_last_answer():
    m = Monitor(fetcher({}), now=lambda: 5)
    m.updates = {"checked": 1, "outdated": [{"name": "x"}], "urgent": [], "error": "", "count": 1}
    u = m.check_updates(MANIFEST)
    assert u["error"].startswith("Could not check for updates") and u["checked"] == 5 and u["outdated"] == [{"name": "x"}]


def test_corrupt_package_lists_are_survived():
    files = {k: b"not xz data" for k in archive()}
    assert Monitor(fetcher(files)).check_updates(MANIFEST)["error"]


def cve(cid, status="needed", priority="high", src="samba", desc="A flaw.", release="resolute", published="2026-12-10T10:00:00Z", cvss=8.8):
    return {"id": cid, "priority": priority, "description": desc, "published": published, "cvss3": cvss,
            "packages": [{"name": src, "statuses": [{"release_codename": release, "status": status}]}]}


def api(by_src):
    def f(url, limit=0, timeout=0):
        assert url.startswith(dirsec.UBUNTU_API + "?")
        q = dict(x.split("=") for x in url.split("?", 1)[1].split("&") if not x.startswith("status"))
        src = q["package"]
        if src not in by_src:
            return json.dumps({"cves": []}).encode()
        return json.dumps({"cves": by_src[src]}).encode()
    return f


def test_exposure_lists_flaws_without_a_fix_worst_first():
    m = Monitor(api({"samba": [cve("CVE-2026-110538", priority="critical"), cve("CVE-2026-120972", priority="medium", published="2026-12-11T00:00:00Z"), cve("CVE-2026-0001", priority="low")],
                     "krb5": [cve("CVE-2026-130000", priority="high", src="krb5", published="2026-12-12T00:00:00Z")]}), now=lambda: 77)
    r = m.check_exposure(MANIFEST)
    ids = [a["id"] for a in r["items"]]
    assert ids == ["cve:CVE-2026-110538", "cve:CVE-2026-130000", "cve:CVE-2026-120972"] and r["checked"] == 77 and r["error"] == ""     # critical, high, then warn; low is dropped
    assert r["items"][0]["cve"] == "CVE-2026-110538" and r["items"][0]["status"] == "needed" and r["items"][0]["package"] == "samba"


def test_exposure_skips_flaws_already_fixed_in_the_image_and_those_for_other_releases():
    m = Monitor(api({"samba": [cve("CVE-2026-100001"),                                 # the manifest says the image already has this fix
                               cve("CVE-2026-0002", release="noble"),                       # another Ubuntu release
                               cve("CVE-2026-0003", status="released"),                    # fixed in the archive: that is the update check's job
                               cve("not-a-cve"), cve("CVE-2026-0004")]}))
    assert [a["id"] for a in m.check_exposure(MANIFEST)["items"]] == ["cve:CVE-2026-0004"]


def test_exposure_asks_only_about_programs_the_image_has():
    calls = []
    m = Monitor(lambda url, limit=0, timeout=0: (calls.append(url), json.dumps({"cves": []}).encode())[1])
    m.check_exposure(MANIFEST)
    asked = sorted({u.split("package=")[1].split("&")[0] for u in calls})
    assert asked == ["krb5", "samba"]


def test_exposure_failure_is_reported_not_raised():
    def broken(url, limit=0, timeout=0):
        raise OSError("down")
    r = Monitor(broken).check_exposure(MANIFEST)
    assert r["items"] == [] and r["error"].startswith("Could not read Ubuntu's security list")


# ---- the audit log -------------------------------------------------------------------------------------------------------------------
def fails(n, ip="10.0.0.9", t="2026-12-17T10:00:00"):
    return [{"event": 4625, "remote": ip, "user": f"u{i}", "t": t} for i in range(n)]


def test_password_guessing_from_one_address_is_an_alert():
    out = Monitor.judge_events(fails(12), [])
    assert len(out) == 1 and out[0]["id"] == "guess:10.0.0.9" and out[0]["level"] == "high" and "12 failed sign-ins" in out[0]["title"]
    assert Monitor.judge_events(fails(9), []) == []
    assert Monitor.judge_events(fails(5) + fails(5, ip="10.0.0.10"), []) == []                       # spread over addresses: each is below the line


def test_old_events_are_not_judged_twice():
    assert Monitor.judge_events(fails(12, t="2026-12-17T09:00:00"), [], since="2026-12-17T09:30:00") == []


def test_a_remote_change_of_the_directory_settings_is_critical_and_names_the_flaw():
    ch = [{"t": "2026-12-17T10:01:00", "remote": "10.0.0.9", "ok": True, "dn": "@MODULES", "type": "modify"}]
    out = Monitor.judge_events([], ch)
    assert len(out) == 1 and out[0]["level"] == "critical" and out[0]["cve"] == "CVE-2026-110538" and "Pause access" in out[0]["fix"]
    local = [{**ch[0], "remote": ""}]                                                               # made on the server itself: not an attack
    refused = [{**ch[0], "ok": False}]                                                              # refused: nothing happened
    assert Monitor.judge_events([], local) == [] and Monitor.judge_events([], refused) == []


def test_a_powerful_group_changed_from_the_network_is_flagged():
    ch = [{"t": "t1", "remote": "10.0.0.9", "ok": True, "dn": "CN=mallory,CN=Users,DC=lab,DC=local", "type": "groupChange", "group": "CN=Domain Admins,CN=Users,DC=lab,DC=local", "action": "Added"}]
    out = Monitor.judge_events([], ch)
    assert len(out) == 1 and out[0]["level"] == "high" and "10.0.0.9" in out[0]["title"]
    other = [{**ch[0], "group": "CN=Lab-Admins,CN=Users,DC=lab,DC=local"}]
    assert Monitor.judge_events([], other) == []


def test_the_fetcher_refuses_oversized_answers(monkeypatch):
    class R:
        def __init__(self, n):
            self.n = n

        def read(self, k):
            return b"x" * min(self.n, k)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False
    monkeypatch.setattr(dirsec.urllib.request, "urlopen", lambda req, timeout=0: R(5000))
    import pytest
    with pytest.raises(ValueError):
        dirsec.fetch("http://x/", limit=100)
    assert len(dirsec.fetch("http://x/", limit=10000)) == 5000
