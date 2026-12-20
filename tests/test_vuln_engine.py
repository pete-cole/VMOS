import itertools
import re
import shutil
import subprocess
import time

import pytest

from vmos.vuln import aliases as A, cvss, inventory as I, match as M, versions as V
from vmos.vuln.db import VulnDB
from vmos.vuln.net import FeedError
from vmos.vuln.sources import epss, kev, msrc, nvd, osv

import vulnkit as K


# ---------------------------------------------------------------------------------------------------------------- versions
DPKG = [("1.0~rc1", "1.0", -1), ("1.0", "1.0+b1", -1), ("2:1.0", "1.9", 1), ("1.0-1", "1.0-1ubuntu1", -1), ("3.0.2-0ubuntu1.12", "3.0.2-0ubuntu1.15", -1), ("1.0-1~bpo11+1", "1.0-1", -1), ("1.0", "1.0-0", 0),
        ("1.0a", "1.0", 1), ("1.2.10", "1.2.9", 1), ("1:2.34-0ubuntu3", "2.35", 1), ("1.0-1", "1.0-1", 0), ("5.15.0-91.101", "5.15.0-92.102", -1), ("7.81.0-1ubuntu1.14", "7.81.0-1ubuntu1.9", 1)]


@pytest.mark.parametrize("a,b,want", DPKG)
def test_dpkg_order_follows_debian_policy(a, b, want):
    assert V.dpkg(a, b) == want and V.dpkg(b, a) == -want


@pytest.mark.skipif(not shutil.which("dpkg"), reason="needs dpkg")
def test_dpkg_order_agrees_with_the_real_dpkg_on_awkward_versions():
    import random
    rnd = random.Random(11)
    bits = ["0", "1", "2", "10", "9", "01", "a", "b", "rc", "~", "~rc1", "+b1", "ubuntu1", "ubuntu2", "1.2", "3.0.2", "-", "."]
    mk = lambda: (rnd.choice(["", "", "1:", "2:"])) + "".join(rnd.choice(bits) for _ in range(rnd.randint(1, 6)))
    ok = lambda v: re.match(r"^(\d+:)?\d[A-Za-z0-9.+~\-]*$", v) and not v.endswith("-")
    n = 0
    for _ in range(1200):
        a, b = mk(), mk()
        if not (ok(a) and ok(b)):
            continue
        n += 1
        want = [x for op, x in (("lt", -1), ("eq", 0), ("gt", 1)) if subprocess.run(["dpkg", "--compare-versions", a, op, b], capture_output=True).returncode == 0]
        assert want == [V.dpkg(a, b)], (a, b)
    assert n > 100


GEN = [("1.1.1w", "1.1.1", 1), ("1.0-rc1", "1.0", -1), ("1.0", "1.0.0", 0), ("1.0.1", "1.0a", 1), ("8.0.1", "8.0.10", -1), ("v2.4.58", "2.4.57", 1), ("120.0.6099.130", "120.0.6099.109", 1),
       ("7.0.0-beta.2", "7.0.0-rc.1", -1), ("2024.2", "2024.10", -1), ("1.2.3+build5", "1.2.3", 0), ("23.01", "22.01", 1)]


@pytest.mark.parametrize("a,b,want", GEN)
def test_plain_version_order(a, b, want):
    assert V.generic(a, b) == want and V.generic(b, a) == -want


def test_builds_compare_number_by_number_and_ranges_have_open_ends():
    assert V.build("10.0.17763.5329", "10.0.17763.6532") == -1 and V.build("10.0.17763", "10.0.17763.0") == 0 and V.build("10.0.17763.10", "10.0.17763.9") == 1
    assert V.in_range("generic", "1.5", {"si": "1.0", "ee": "2.0"}) and not V.in_range("generic", "2.0", {"si": "1.0", "ee": "2.0"}) and V.in_range("generic", "2.0", {"ei": "2.0"})
    assert not V.in_range("generic", "1.0", {"se": "1.0"}) and V.in_range("generic", "0.1", {})
    assert V.compare("dpkg", "1.0~1", "1.0") == -1 and V.compare("nonsense-kind", "2", "10") == -1          # an unknown kind compares as plain versions


# ----------------------------------------------------------------------------------------------------------------- cvss
def test_cvss_scores_match_the_published_calculator():
    for vec, want in (("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8), ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0), ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
                      ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N", 5.4), ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1), ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0)):
        assert cvss.score3(vec) == want, vec
    assert cvss.score3("junk") is None and cvss.score3("CVSS:3.1/AV:X") is None and cvss.score3(None) is None
    assert [cvss.severity(x) for x in (9.8, 7.0, 4.0, 0.1, 0, None)] == ["critical", "high", "medium", "low", "unknown", "unknown"]
    assert cvss.word("Important") == "high" and cvss.word("Moderate") == "medium" and cvss.word("negligible") == "low" and cvss.word("weird") == "unknown"


# ------------------------------------------------------------------------------------------------------------ inventory
def test_a_report_is_cleaned_sorted_and_counted():
    rep = I.clean_report(K.linux_report(), now=1000.0)
    assert rep["at"] == 1000.0 and [i["n"] for i in rep["items"]] == ["bash", "curl", "libssl3", "openssl"] and rep["dropped"] == 0 and len(rep["fp"]) == 16
    assert I.clean_report(K.linux_report(), now=2.0)["fp"] == rep["fp"]                                         # the same software has the same fingerprint, whenever it was read
    r2 = K.linux_report(); r2["items"][0]["v"] = "3.0.2-0ubuntu1.15"
    assert I.clean_report(r2)["fp"] != rep["fp"]


@pytest.mark.parametrize("bad", [{"k": "deb", "n": "bad;rm -rf /", "v": "1"}, {"k": "deb", "n": "UPPER", "v": "1"}, {"k": "deb", "n": "ok", "v": "1;2"}, {"k": "deb", "n": "ok", "v": ""}, {"k": "nope", "n": "a", "v": "1"},
                                 {"k": "win", "n": "", "v": "1"}, {"k": "win", "n": "x", "v": "$(id)"}, {"k": "deb", "n": "ok", "v": "1", "s": "bad name", "sv": "1"}, 5, "text", None, [], {"n": "a", "v": "1"}])
def test_a_hostile_item_is_dropped_not_repaired(bad):
    rep = I.clean_report({"os": {"family": "linux", "id": "ubuntu", "version": "22.04"}, "items": [bad, {"k": "win", "n": "Good", "v": "1.0"}]})
    assert [i["n"] for i in rep["items"]] == ["Good"] and rep["dropped"] == 1


def test_names_lose_control_and_direction_characters_and_everything_is_capped():
    rep = I.clean_report({"os": {"family": "linux", "id": "ubuntu", "version": "22.04", "name": "Ub\x00untu‮ 22"}, "items": [{"k": "win", "n": "a‮b\nc" + "x" * 500, "v": "1.0", "p": "P" * 500}] + [{"k": "win", "n": f"n{i}", "v": "1"} for i in range(I.MAX_ITEMS + 50)]})
    assert rep["os"]["name"] == "Ub untu 22" and "‮" not in rep["items"][0]["n"] + rep["items"][1]["n"] and all(len(i["n"]) <= 160 and len(i.get("p", "")) <= 100 for i in rep["items"])
    assert len(rep["items"]) == I.MAX_ITEMS and rep["dropped"] >= 50


@pytest.mark.parametrize("raw", [None, [], "x", {}, {"os": {}, "items": []}, {"os": {"family": "plan9"}, "items": []}, {"os": {"family": "linux"}, "items": "x"}])
def test_something_that_is_not_a_report_is_refused(raw):
    with pytest.raises(ValueError):
        I.clean_report(raw)


def test_pending_windows_updates_keep_only_well_formed_cves_and_kbs():
    rep = I.clean_report(dict(K.windows_report(), pending=[{"kb": "KB5044277", "title": "2026-12 Cumulative Update", "cves": ["CVE-2024-0004", "cve-2024-1", "CVE-2024-12345678", "<script>"], "reboot": True},
                                                           {"kb": "12", "title": "bad kb"}, {"kb": "", "title": ""}, {"kb": "5044278", "title": "ok", "cves": "CVE-2024-0004"}]))
    assert [(u["kb"], u["cves"]) for u in rep["pending"]] == [("5044277", ["CVE-2024-0004"]), ("5044278", [])]
    assert rep["hotfixes"] == ["5034127"] and I.clean_report(dict(K.windows_report(), hotfixes=["KB5034127", "kb1", "x", "5034127"]))["hotfixes"] == ["5034127"]


def test_the_ecosystem_names_osv_uses():
    f = lambda i, v: I.osv_ecosystem({"family": "linux", "id": i, "version": v})
    assert f("ubuntu", "22.04") == "Ubuntu:22.04:LTS" and f("ubuntu", "24.04") == "Ubuntu:24.04:LTS" and f("ubuntu", "23.10") == "Ubuntu:23.10" and f("ubuntu", "21.04") == "Ubuntu:21.04" and f("ubuntu", "rolling") is None
    assert f("debian", "12") == "Debian:12" and f("debian", "") is None and f("fedora", "39") is None and I.osv_ecosystem({"family": "windows"}) is None
    assert I.summary(None) == {"scanned": False} and I.summary(I.clean_report(K.linux_report()))["items"] == 4


# ------------------------------------------------------------------------------------------------------------- aliases
def test_known_programs_get_their_public_names_and_the_administrators_entries_win():
    f = lambda n, k="win": A.cpe_of({"k": k, "n": n, "v": "1"})
    assert f("Google Chrome") == ("google", "chrome") and f("Mozilla Firefox (x64 en-US)") == ("mozilla", "firefox") and f("7-Zip 23.01 (x64 edition)") == ("7-zip", "7-zip") and f("Notepad++ (64-bit x64)") == ("notepad-plus-plus", "notepad++")
    assert f("Some Unknown Tool") is None and f("Microsoft .NET Runtime - 8.0.1 (x64)") is None and f("Update for Windows (KB1)") is None and f("Git", "win") == ("git-scm", "git")
    assert f(".NET Runtime", "dotnet") == ("microsoft", ".net") and f("ASP.NET Core Runtime", "dotnet") == ("microsoft", "asp.net_core") and f(".NET SDK", "dotnet") is None and f("x", "deb") is None and f("x", "dotnetfx") is None
    extra = [{"match": "some unknown", "vendor": "Acme", "product": "Tool"}]
    assert A.cpe_of({"k": "win", "n": "Some Unknown Tool", "v": "1"}, extra) == ("acme", "tool") and A.cpe_of({"k": "win", "n": "Google Chrome", "v": "1"}, [{"match": "chrome", "vendor": "x", "product": "y"}]) == ("x", "y")
    assert A.cpe_of({"k": "win", "n": "Some Unknown Tool", "v": "1"}, [{"match": "some", "vendor": "bad vendor", "product": "p"}]) is None
    assert A.clean_pair("Google:Chrome") == ("google", "chrome") and A.clean_pair("a b:c") is None and A.clean_pair("nocolon") is None and A.clean_pair("a:b:c") is None


def test_cpe_strings_round_trip_with_escapes():
    assert A.cpe_escape("notepad++") == r"notepad\+\+" and A.cpe_split(r"cpe:2.3:a:notepad-plus-plus:notepad\+\+:8.5.8:*:*:*:*:*:*:*") == ("a", "notepad-plus-plus", "notepad++", "8.5.8")
    assert A.cpe_split("cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*") == ("a", "google", "chrome", "*") and A.cpe_split("not a cpe") is None and A.cpe_split("cpe:2.2:a:x:y:1") is None


# ------------------------------------------------------------------------------------------------------------ database
def test_the_database_merges_what_sources_say_and_prefers_the_better_source_per_field():
    db = VulnDB(":memory:")
    db.put_cve("CVE-2024-1", "osv", title="osv title", summary="osv summary", sev="medium", published="2026-12-02")
    db.put_cve("CVE-2024-1", "nvd", title="", summary="nvd summary", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", published="2026-12-01", refs=["https://a"])
    db.put_cve("CVE-2024-1", "msrc", title="msrc title", sev="important")
    db.put_flags("CVE-2024-1", kev=1, kev_due="2026-12-23")
    c = db.get(["CVE-2024-1", "CVE-NOPE"])["CVE-2024-1"]
    assert (c["score"], c["sev"], c["title"], c["summary"], c["published"], c["kev"], c["kev_due"], c["srcs"], c["refs"]) == (9.8, "critical", "msrc title", "nvd summary", "2026-12-01", True, "2026-12-23", ["msrc", "nvd", "osv"], ["https://a"])
    assert "CVE-NOPE" not in db.get(["CVE-NOPE"]) and db.get([]) == {}
    db.put_flags("CVE-2024-2", epss=0.5, epss_pct=0.9)
    assert db.get(["CVE-2024-2"])["CVE-2024-2"]["epss"] == 0.5 and db.get(["CVE-2024-2"])["CVE-2024-2"]["kev"] is False


def test_rules_are_replaced_per_source_and_dropped_with_their_cve_and_kev_flags_can_be_withdrawn():
    db = VulnDB(":memory:")
    db.put_rules("osv", "pkg", "k", "CVE-1", [{"a": 1}, {"a": 2}]); db.put_rules("nvd", "pkg", "k", "CVE-1", [{"b": 1}])
    assert len(db.rules("pkg", "k")) == 3
    db.put_rules("osv", "pkg", "k", "CVE-1", [{"a": 3}])
    assert sorted(s for _, _, s in [(c, o, tuple(sp.items())) for c, o, sp in db.rules("pkg", "k")]) == [(("a", 3),), (("b", 1),)]
    db.put_cve("CVE-1", "osv", title="t"); db.drop("osv", "CVE-1")
    assert [o for _, o, _ in db.rules("pkg", "k")] == ["nvd"] and "CVE-1" not in db.get(["CVE-1"]) and db.rule_keys("pkg") == {"k"}
    db.put_flags("CVE-A", kev=1); db.put_flags("CVE-B", kev=1); db.clear_kev(["CVE-A"])
    assert db.get(["CVE-A"])["CVE-A"]["kev"] and not db.get(["CVE-B"])["CVE-B"]["kev"] and db.stats()["kev"] == 1


def test_probes_expire_and_meta_survives_reopening(tmp_path):
    p = tmp_path / "sub" / "v.db"
    db = VulnDB(p); db.mark_probe("osv", "x", at=time.time() - 100)
    assert db.probed("osv", "x", 200) and not db.probed("osv", "x", 50) and not db.probed("osv", "y", 1e9)
    db.set_meta("k", {"a": [1]}); db.close()
    assert VulnDB(p).meta("k") == {"a": [1]} and VulnDB(p).meta("none", 7) == 7 and oct(p.stat().st_mode & 0o777) == "0o600"


# -------------------------------------------------------------------------------------------------------------- sources
def test_kev_marks_exploited_vulnerabilities_and_forgets_withdrawn_ones():
    db, http = VulnDB(":memory:"), K.FakeHttp([("known_exploited", K.KEV)])
    db.put_flags("CVE-2020-0001", kev=1)
    r = kev.update(db, http)
    assert r["ok"] and r["n"] == 2
    c = db.get(["CVE-2024-0001", "CVE-2024-0004", "CVE-2020-0001"])
    assert c["CVE-2024-0001"]["kev"] and c["CVE-2024-0001"]["kev_due"] == "2026-12-23" and c["CVE-2024-0004"]["ransom"] and not c["CVE-2020-0001"]["kev"] and c["CVE-2024-0001"]["title"] == "OpenSSL Buffer Overflow"


def test_kev_falls_back_to_the_github_copy_and_distrusts_odd_answers():
    db = VulnDB(":memory:")
    http = K.FakeHttp([("www.cisa.gov", FeedError("The server answered 503.")), ("raw.githubusercontent.com", K.KEV)])
    assert kev.update(db, http)["ok"] and http.count("cisa.gov") == 1 and http.count("githubusercontent") == 1
    for bad in ({}, {"vulnerabilities": []}, {"vulnerabilities": "x"}, [], {"vulnerabilities": [{"cveID": "nope"}, 5]}):
        r = kev.update(db, K.FakeHttp([("known_exploited", bad)]))
        assert not r["ok"] and "nothing was changed" in r["error"]
    assert db.stats()["kev"] == 2                                                                              # a bad answer must not wipe the flags we have
    assert not kev.update(db, K.FakeHttp([("known_exploited", FeedError("nope"))]))["ok"]


def test_osv_asks_once_per_day_fetches_each_record_once_and_stores_rules_per_release():
    db = VulnDB(":memory:")
    http = K.FakeHttp([("querybatch", K.osv_answer), ("vulns/USN-9000-1", K.OSV_USN), ("vulns/UBUNTU-CVE-2024-0002", K.OSV_CVE)])
    qs = [("Ubuntu:22.04:LTS", "openssl", "3.0.2-0ubuntu1.12"), ("Ubuntu:22.04:LTS", "curl", "7.81.0-1ubuntu1.14")]
    r = osv.update(db, http, queries=qs)
    assert r["ok"] and http.count("querybatch") == 1 and http.count("/vulns/") == 2
    body = http.calls[0][1]["queries"]
    assert {"package": {"name": "openssl", "ecosystem": "Ubuntu:22.04:LTS"}, "version": "3.0.2-0ubuntu1.12"} in body and len(body) == 2
    assert [(c, s["fixed"]) for c, _, s in db.rules("pkg", "Ubuntu:22.04:LTS|openssl")] == [("CVE-2024-0001", "3.0.2-0ubuntu1.18")] and db.rules("pkg", "Ubuntu:20.04:LTS|openssl") and db.rules("pkg", "Ubuntu:22.04:LTS|curl")
    c = db.get(["CVE-2024-0001", "CVE-2024-0002"])
    assert c["CVE-2024-0001"]["sev"] == "high" and c["CVE-2024-0002"]["score"] == 7.5 and "ubuntu.com" in c["CVE-2024-0001"]["refs"][0]
    again = osv.update(db, http, queries=qs)                                                                    # within a day: nothing is asked again
    assert again["ok"] and again["n"] == 0 and http.count("querybatch") == 1
    forced = osv.update(db, http, queries=qs, force=True)                                                       # asked again, but a record that has not changed is not fetched again
    assert forced["ok"] and http.count("querybatch") == 2 and http.count("/vulns/") == 2


def test_osv_follows_pages_ignores_junk_and_survives_a_failed_record():
    db = VulnDB(":memory:")
    pages = iter([{"results": [{"vulns": [{"id": "USN-1-1", "modified": "m"}], "next_page_token": "T"}]}, {"results": [{"vulns": [{"id": "USN-1-2", "modified": "m"}, {"id": "bad id!", "modified": "m"}]}]}])
    rec = lambda i: {"id": i, "aliases": ["CVE-2024-7000"], "modified": "m", "affected": [{"package": {"ecosystem": "Debian:12", "name": "zlib"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:1.2.13-2"}]}]}]}
    http = K.FakeHttp([("querybatch", lambda u, b: next(pages)), ("vulns/USN-1-1", FeedError("The server answered 500.")), ("vulns/USN-1-2", rec("USN-1-2"))])
    r = osv.update(db, http, queries=[("Debian:12", "zlib", "1:1.2.11"), ("bad eco", "x", "1"), ("Debian:12", "bad name", "1")])
    assert r["ok"] and "1 request" in r["warn"] and http.calls[1][1]["queries"][0]["page_token"] == "T" and db.rules("pkg", "Debian:12|zlib")
    assert not osv.update(db, K.FakeHttp([("querybatch", FeedError("Could not reach the source."))]), queries=[("Debian:12", "zlib", "9")])["ok"]
    odd = osv.update(db, K.FakeHttp([("querybatch", {"results": "x"})]), queries=[("Debian:12", "zlib", "8")])
    assert odd["ok"] is False and "does not understand" in odd["error"]                                       # an answer of the wrong shape is a failure, never "nothing found"
    assert osv.update(db, K.FakeHttp(), queries=[])["ok"]


def _osv_world(n):
    """One package with n advisories, each of which can be read."""
    ids = [f"USN-1-{i:02d}" for i in range(n)]
    rec = lambda u, b: {"id": u.rsplit("/", 1)[1], "aliases": ["CVE-2024-7000"], "modified": "m", "affected": [{"package": {"ecosystem": "Debian:12", "name": "zlib"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:1.2.13-2"}]}]}]}
    return K.FakeHttp([("querybatch", {"results": [{"vulns": [{"id": i, "modified": "m"} for i in ids]}]}), ("vulns/", rec)]), ids


ZLIB = [("Debian:12", "zlib", "1:1.2.11")]


def test_osv_reads_for_a_limited_time_and_the_next_check_carries_on():
    db = VulnDB(":memory:")
    many = osv.BATCH + 6
    http, _ = _osv_world(many)
    tick = itertools.count()
    r = osv.update(db, http, queries=ZLIB, budget=2.5, clock=lambda: next(tick))                               # time is up after the first round
    assert r["ok"] and r["partial"] and "6 still to read" in r["note"] and http.count("/vulns/") == osv.BATCH and len(db.meta("osv:pending")) == 6
    r = osv.update(db, http, queries=ZLIB)                                                                   # nobody is asked again, the rest is read
    assert r["ok"] and not r.get("partial") and http.count("querybatch") == 1 and http.count("/vulns/") == many and db.meta("osv:pending") == {}
    assert "nothing new" in osv.update(db, http, queries=ZLIB)["note"]


def test_osv_stopping_half_way_loses_nothing_and_does_not_mark_unanswered_packages_as_asked():
    class Stop(Exception):
        pass
    db = VulnDB(":memory:")
    many = osv.BATCH + 6
    http, _ = _osv_world(many)

    def stop_in_the_second_round():
        if len(http.calls) > osv.BATCH:
            raise Stop()
    with pytest.raises(Stop):
        osv.update(db, http, queries=ZLIB, stop=stop_in_the_second_round)
    assert 6 <= len(db.meta("osv:pending")) <= many and db.probed(osv.PROBE, "|".join(ZLIB[0]), 3600)           # the package was asked, and what is left is written down (a stop is heard within one request, not at the end of a round)
    r = osv.update(db, http, queries=ZLIB)
    assert r["ok"] and http.count("querybatch") == 1 and http.count("/vulns/") >= many and db.meta("osv:pending") == {}

    db2, http2 = VulnDB(":memory:"), _osv_world(3)[0]
    n = itertools.count()

    def stop_before_the_answer():
        if next(n) >= 1:
            raise Stop()
    with pytest.raises(Stop):
        osv.update(db2, http2, queries=ZLIB, stop=stop_before_the_answer)
    assert not db2.probed(osv.PROBE, "|".join(ZLIB[0]), 3600)                                                    # never answered: asked again next time
    assert osv.update(db2, http2, queries=ZLIB)["ok"] and http2.count("/vulns/") == 3


def test_osv_asks_again_once_about_packages_marked_as_asked_by_the_old_version_that_lost_their_advisories():
    db = VulnDB(":memory:")
    db.mark_probe("osv", "|".join(ZLIB[0]))                                                                  # what the old check wrote before it was stopped
    http, _ = _osv_world(5)
    r = osv.update(db, http, queries=ZLIB)
    assert r["ok"] and http.count("querybatch") == 1 and http.count("/vulns/") == 5


def test_osv_shows_how_far_it_has_got():
    db = VulnDB(":memory:")
    http, _ = _osv_world(30)
    said, tick = [], itertools.count(0, 3)
    osv.update(db, http, queries=ZLIB, say=lambda t, f: said.append((t, f)), clock=lambda: next(tick))
    assert said[0][0].startswith("Asking OSV about packages 1 to 1 of 1") and [t for t, _ in said][-1] == "Reading advisory 30 of 30" and said[-1][1] == 1.0


def test_osv_an_advisory_that_is_gone_is_dropped_and_one_that_keeps_failing_is_given_up_on():
    db = VulnDB(":memory:")
    ids = [{"id": "USN-1-1", "modified": "m"}, {"id": "USN-1-2", "modified": "m"}]
    http = K.FakeHttp([("querybatch", {"results": [{"vulns": ids}]}), ("vulns/USN-1-1", FeedError("The server answered 404.")), ("vulns/USN-1-2", FeedError("The server answered 500."))])
    r = osv.update(db, http, queries=ZLIB)
    assert r["ok"] and r["partial"] and "2 request" in r["warn"] and list(db.meta("osv:pending")) == ["USN-1-2"]
    assert not osv.update(db, http, queries=ZLIB)["ok"] and list(db.meta("osv:pending")) == ["USN-1-2"]         # a run that only fails says so, and the advisory is tried again
    assert not osv.update(db, http, queries=ZLIB)["ok"] and db.meta("osv:pending") == {}                        # third failure: given up, so later checks are not held up by it
    assert "nothing new" in osv.update(db, http, queries=ZLIB)["note"]


def test_osv_withdrawn_records_lose_their_rules_and_a_record_without_a_cve_keeps_its_own_name():
    db = VulnDB(":memory:")
    base = {"id": "USN-2-1", "aliases": ["CVE-2024-8000"], "affected": [{"package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "bash"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.1-7"}]}]}]}
    assert osv.parse(base, db) == 1 and db.rules("pkg", "Ubuntu:22.04:LTS|bash")
    osv.parse(dict(base, withdrawn="2026-12-09T00:00:00Z"), db)
    assert db.rules("pkg", "Ubuntu:22.04:LTS|bash") == []
    nocve = dict(base, id="USN-3-1", aliases=[])
    assert osv.parse(nocve, db) == 1 and [c for c, _, _ in db.rules("pkg", "Ubuntu:22.04:LTS|bash")] == ["USN-3-1"]
    assert osv.parse({"id": "x"}, db) == 0 and osv.parse({"id": "USN-4-1", "affected": [{"package": {"ecosystem": "PyPI", "name": "x"}, "ranges": []}]}, db) == 0
    open_ended = {"id": "UBUNTU-CVE-2024-8100", "affected": [{"package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "gcc"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}
    osv.parse(open_ended, db)
    assert db.rules("pkg", "Ubuntu:22.04:LTS|gcc")[0][0] == "CVE-2024-8100" and db.rules("pkg", "Ubuntu:22.04:LTS|gcc")[0][2]["r"] == [{"si": "0"}]


def test_nvd_reads_products_in_full_first_then_only_what_changed_and_keeps_only_our_product():
    db, http = VulnDB(":memory:"), K.FakeHttp([("cves/2.0", K.NVD_CHROME)], pace={})
    t0 = 1_800_000_000.0
    r = nvd.update(db, http, products=[("google", "chrome")], now=t0)
    assert r["ok"] and r["n"] == 1 and "lastModStartDate" not in http.calls[0][0] and "virtualMatchString=cpe:2.3:a:google:chrome&" in http.calls[0][0] and "noRejected" in http.calls[0][0]
    assert db.rules("cpe", "google:chrome")[0][2] == {"ee": "121.0.6167.85"} and not db.rules("cpe", "google:chrome_other")
    c = db.get(["CVE-2024-0003", "CVE-2024-0099"])
    assert c["CVE-2024-0003"]["score"] == 8.8 and c["CVE-2024-0003"]["title"].startswith("Use after free in Chrome") and c["CVE-2024-0003"]["refs"] == ["https://chromereleases.googleblog.com/x"] and "CVE-2024-0099" not in c
    assert http.pace["services.nvd.nist.gov"] == nvd.PACE_NO_KEY
    nvd.update(db, http, products=[("google", "chrome")], now=t0 + 86400, api_key="K")
    assert "lastModStartDate=" in http.calls[1][0] and "lastModEndDate=" in http.calls[1][0] and http.calls[1][2] == {"apiKey": "K"} and http.pace["services.nvd.nist.gov"] == nvd.PACE_KEY
    nvd.update(db, http, products=[("google", "chrome")], now=t0 + 200 * 86400)
    assert "lastModStartDate" not in http.calls[2][0]                                                          # too long ago for a "changed since" question: read in full again


def test_nvd_escapes_odd_product_names_pages_through_results_and_reports_failures():
    db = VulnDB(":memory:")
    pages = {0: dict(K.NVD_CHROME, totalResults=3, vulnerabilities=K.NVD_CHROME["vulnerabilities"][:1]), 1: dict(K.NVD_CHROME, totalResults=3, startIndex=1, vulnerabilities=[{"cve": dict(K.NVD_CHROME["vulnerabilities"][0]["cve"], id="CVE-2024-0010")}]), 2: dict(K.NVD_CHROME, totalResults=3, vulnerabilities=[])}
    http = K.FakeHttp([("startIndex=0", pages[0]), ("startIndex=1", pages[1]), ("startIndex=2", pages[2])])
    assert nvd.update(db, http, products=[("google", "chrome")], now=1.8e9)["n"] == 2
    http2 = K.FakeHttp([("cves", K.NVD_CHROME)])
    nvd.update(db, http2, products=[("notepad-plus-plus", "notepad++")], now=1.8e9)
    assert "notepad-plus-plus:notepad%5C%2B%5C%2B&" in http2.calls[0][0]            # a plus sign left bare would be read as a space
    bad = nvd.update(db, K.FakeHttp([("cves", {"nothing": 1})]), products=[("a", "b")])
    assert not bad["ok"] and "shape" in bad["error"] and db.meta("nvd:seed:a:b") is None                      # a product that could not be read is retried next time
    mixed = nvd.update(db, K.FakeHttp([("chrome", K.NVD_CHROME), ("firefox", FeedError("The server answered 503."))]), products=[("google", "chrome"), ("mozilla", "firefox")], now=1.8e9)
    assert mixed["ok"] and "mozilla:firefox" in mixed["warn"]
    assert nvd.update(db, K.FakeHttp(), products=[])["ok"]


def test_nvd_cpe_specs_cover_ranges_exact_versions_and_all_versions():
    c = {"configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:v:p:*:*:*:*:*:*:*:*", "versionStartIncluding": "1.0", "versionEndIncluding": "1.5"},
                                                     {"vulnerable": True, "criteria": "cpe:2.3:a:v:p:2.0:*:*:*:*:*:*:*"}, {"vulnerable": True, "criteria": "cpe:2.3:a:v:p:*:*:*:*:*:*:*:*"},
                                                     {"vulnerable": True, "criteria": "cpe:2.3:a:v:p:-:*:*:*:*:*:*:*"}, {"vulnerable": False, "criteria": "cpe:2.3:o:v:p:3:*:*:*:*:*:*:*"},
                                                     {"vulnerable": True, "criteria": "cpe:2.3:o:v:p:3:*:*:*:*:*:*:*"}], "children": []}], "children": []}]}
    assert nvd._specs(c, "v", "p") == [{"si": "1.0", "ei": "1.5"}, {"v": "2.0"}, {"any": True}]
    assert M.cpe_hit({"si": "1.0", "ei": "1.5"}, "1.5") == "" and M.cpe_hit({"si": "1.0", "ei": "1.5"}, "1.6") is None and M.cpe_hit({"v": "2.0"}, "2.0") == "" and M.cpe_hit({"v": "2.0"}, "2.1") is None and M.cpe_hit({"any": True}, "9") == ""
    assert M.cpe_hit({"ee": "5.0"}, "4.9") == "5.0"


def test_msrc_reads_fixed_builds_for_windows_and_dotnet_and_ignores_the_rest():
    db = VulnDB(":memory:")
    http = K.FakeHttp([("cvrf/v3.0/updates", K.MSRC_INDEX), ("cvrf/2026-Dec", K.MSRC_DOC), ("cvrf/2026-Nov", FeedError("The server answered 404."))])
    r = msrc.update(db, http, months=2, now=1_796_800_000.0)                                                   # 9 December 2026
    assert r["ok"] and r["n"] == 2 and "2026-Nov" in r["warn"] and http.calls[0][2] == {"Accept": "application/json"}
    assert db.rules("win", "17763|server") == [("CVE-2024-0004", "msrc", {"fix": 6532, "kb": "5044277"})] and db.rules("win", "17763|client")[0][2]["kb"] == "5044278"
    assert db.rules("dotnet", "8.0") == [("CVE-2024-0005", "msrc", {"fixed": "8.0.11"})] and db.rule_keys("dotnet") == {"8.0"}
    c = db.get(["CVE-2024-0004", "CVE-2024-0005", "CVE-2024-0006"])
    assert c["CVE-2024-0004"]["score"] == 9.8 and "IIS" in c["CVE-2024-0004"]["title"] and "<p>" not in c["CVE-2024-0004"]["summary"] and "CVE-2024-0006" not in c
    n = http.count("cvrf/2026-Dec")
    msrc.update(db, http, months=2, now=1_796_800_000.0)
    assert http.count("cvrf/2026-Dec") == n                                                                     # a document that has not been revised is not downloaded again


def test_msrc_calls_a_document_it_cannot_understand_a_problem_not_all_clear():
    db = VulnDB(":memory:")
    now = 1_796_800_000.0
    odd = {"Vulnerability": [{"CVE": f"CVE-2026-{1000 + i}", "Title": {"Value": "t"}, "Remediations": [{"Description": {"Value": "1"}, "ProductID": ["1"], "Fix": "10.0.17763.1"}]} for i in range(30)], "ProductTree": {"FullProductName": [{"ProductID": "1", "Value": "Windows Server 2019"}]}}
    r = msrc.update(db, K.FakeHttp([("updates", K.MSRC_INDEX), ("cvrf/2026-Dec", odd)]), months=1, now=now)
    assert not r["ok"] and "none could be understood" in r["error"]
    assert not msrc.update(db, K.FakeHttp([("updates", {"value": "x"})]), months=1, now=now)["ok"] and not msrc.update(db, K.FakeHttp([("updates", FeedError("down"))]), months=1, now=now)["ok"]
    assert not msrc.update(db, K.FakeHttp([("updates", {"value": []})]), months=1, now=now)["ok"]
    assert not msrc.update(db, K.FakeHttp([("updates", K.MSRC_INDEX), ("cvrf/2026-Dec", {"nope": 1})]), months=1, now=now)["ok"]
    assert msrc.recent_ids(now, 3) == ["2026-Dec", "2026-Nov", "2026-Oct"] and msrc.recent_ids(1_769_000_000.0, 3) == ["2026-Jan", "2025-Dec", "2025-Nov"]


def test_epss_scores_are_stored_in_batches_and_odd_rows_skipped():
    db = VulnDB(":memory:")
    http = K.FakeHttp([("epss?cve=", K.EPSS)])
    r = epss.update(db, http, cves=["CVE-2024-0001", "CVE-2024-0003", "CVE-2024-0001"])
    assert r["ok"] and r["n"] == 2 and http.count("epss") == 1 and db.get(["CVE-2024-0001"])["CVE-2024-0001"]["epss"] == 0.91234
    many = [f"CVE-2024-{i:04d}" for i in range(200)]
    h2 = K.FakeHttp([("epss", {"data": [{"cve": "x", "epss": "bad", "percentile": "1"}, {"nope": 1}]})])
    assert epss.update(db, h2, cves=many)["n"] == 0 and h2.count("epss") == 3
    assert not epss.update(db, K.FakeHttp([("epss", {"data": "x"})]), cves=["CVE-2024-0001"])["ok"] and not epss.update(db, K.FakeHttp([("epss", FeedError("down"))]), cves=["CVE-2024-0001"])["ok"] and epss.update(db, h2, cves=[])["ok"]


# ---------------------------------------------------------------------------------------------------------------- matching
@pytest.fixture
def feeds():
    db = VulnDB(":memory:")
    http = K.FakeHttp([("querybatch", K.osv_answer), ("vulns/USN-9000-1", K.OSV_USN), ("vulns/UBUNTU-CVE-2024-0002", K.OSV_CVE), ("cves/2.0", K.NVD_CHROME), ("cvrf/v3.0/updates", K.MSRC_INDEX), ("cvrf/2026-Dec", K.MSRC_DOC), ("cvrf/2026-Nov", K.MSRC_DOC), ("known_exploited", K.KEV)])
    osv.update(db, http, queries=[("Ubuntu:22.04:LTS", "openssl", "3.0.2-0ubuntu1.12"), ("Ubuntu:22.04:LTS", "curl", "7.81.0-1ubuntu1.14")])
    nvd.update(db, http, products=[("google", "chrome")], now=1.8e9); msrc.update(db, http, months=2, now=1_796_800_000.0); kev.update(db, http)
    return db


def test_linux_packages_match_by_source_package_and_the_fix_is_the_distributions_version(feeds):
    f = M.findings_for(feeds, I.clean_report(K.linux_report()))
    by = {x["cve"]: x for x in f}
    assert set(by) == {"CVE-2024-0001", "CVE-2024-0002"}
    o = by["CVE-2024-0001"]
    assert (o["fixed"], o["how"], o["item"]["n"], o["item"]["pkgs"], o["pkgs"], o["srcs"]) == ("3.0.2-0ubuntu1.18", "apt", "openssl", ["libssl3", "openssl"], ["libssl3", "openssl"], ["osv"])    # one finding for the two packages built from one source
    assert by["CVE-2024-0002"]["how"] == "none" and by["CVE-2024-0002"]["fixed"] == ""                           # nobody has published a fix yet
    fixed = K.linux_report(); fixed["items"][0]["sv"] = fixed["items"][1]["sv"] = "3.0.2-0ubuntu1.18"
    assert [x["cve"] for x in M.findings_for(feeds, I.clean_report(fixed))] == ["CVE-2024-0002"]               # patched: gone
    other = K.linux_report(version="24.04")
    assert M.findings_for(feeds, I.clean_report(other)) == []                                                     # advisories for 22.04 say nothing about 24.04
    rhel = K.linux_report(); rhel["os"]["id"] = "fedora"
    assert M.findings_for(feeds, I.clean_report(rhel)) == []                                                      # no distribution feed for it: nothing is claimed


def test_an_older_kernel_that_is_installed_but_not_running_is_not_a_finding(feeds):
    feeds.put_rules("osv", "pkg", "Ubuntu:22.04:LTS|linux", "CVE-2024-0500", [{"r": [{"si": "0", "ee": "5.15.0-92.102"}], "fixed": "5.15.0-92.102"}])
    old = {"k": "deb", "n": "linux-image-5.15.0-91-generic", "v": "5.15.0-91.101", "s": "linux", "sv": "5.15.0-91.101", "i": 1}
    new = {"k": "deb", "n": "linux-image-5.15.0-92-generic", "v": "5.15.0-92.102", "s": "linux", "sv": "5.15.0-92.102"}
    rep = I.clean_report(K.linux_report(items=[old, new]))
    assert [i.get("i") for i in rep["items"]] == [1, None] and M.findings_for(feeds, rep) == []
    running_old = I.clean_report(K.linux_report(items=[dict(old, i=0), new]))
    assert [x["cve"] for x in M.findings_for(feeds, running_old)] == ["CVE-2024-0500"]                         # the same kernel, when it is the one running, is a finding


def test_programs_on_windows_match_by_public_name_and_range(feeds):
    f = M.findings_for(feeds, I.clean_report(K.windows_report()))
    c = [x for x in f if x["cve"] == "CVE-2024-0003"]
    assert len(c) == 1 and c[0]["item"]["n"] == "Google Chrome" and c[0]["fixed"] == "121.0.6167.85" and c[0]["how"] == "manual" and c[0]["srcs"] == ["nvd"]
    assert not [x for x in M.findings_for(feeds, I.clean_report(K.windows_report(chrome="121.0.6167.85"))) if x["cve"] == "CVE-2024-0003"]


def test_the_windows_build_and_dotnet_match_against_microsofts_fixed_builds(feeds):
    f = {x["cve"]: x for x in M.findings_for(feeds, I.clean_report(K.windows_report()))}
    w = f["CVE-2024-0004"]
    assert (w["item"]["k"], w["fixed"], w["kb"], w["how"], w["srcs"]) == ("os", "10.0.17763.6532", "5044277", "manual", ["msrc"]) and w["item"]["v"] == "10.0.17763.5122"      # Windows Update is not offering it to this machine: not claimed to be patchable
    assert "not offering KB5044277" in w["note"]
    upd = lambda kb, cves: {"kb": kb, "title": "Cumulative Update", "cves": cves, "sev": "Critical", "reboot": True, "size": 1}
    offered = {x["cve"]: x for x in M.findings_for(feeds, I.clean_report(K.windows_report(pending=[upd("5044277", [])])))}["CVE-2024-0004"]
    assert (offered["how"], offered["kb"], offered.get("note")) == ("windows-update", "5044277", None)                                                         # the very update the bulletin names is waiting
    newer = {x["cve"]: x for x in M.findings_for(feeds, I.clean_report(K.windows_report(pending=[upd("5045000", ["CVE-2024-0004"])])))}["CVE-2024-0004"]
    assert (newer["how"], newer["kb"]) == ("windows-update", "5045000")                                                                                       # a newer update that lists the CVE replaces it
    unrelated = {x["cve"]: x for x in M.findings_for(feeds, I.clean_report(K.windows_report(pending=[upd("5099999", ["CVE-2024-7777"])])))}
    assert unrelated["CVE-2024-0004"]["how"] == "manual" and unrelated["CVE-2024-7777"]["kb"] == "5099999" and unrelated["CVE-2024-7777"]["how"] == "windows-update"
    blind = K.windows_report(); blind["pending_known"] = False
    assert {x["cve"]: x for x in M.findings_for(feeds, I.clean_report(blind))}["CVE-2024-0004"]["how"] == "windows-update"                                         # Windows Update could not be asked: the bulletin's number is all there is
    assert f["CVE-2024-0005"]["fixed"] == "8.0.11" and f["CVE-2024-0005"]["item"]["n"] == ".NET Runtime" and f["CVE-2024-0005"]["how"] == "manual"
    assert "CVE-2024-0004" not in {x["cve"] for x in M.findings_for(feeds, I.clean_report(K.windows_report(ubr=6532)))}          # at or beyond the fixed build
    assert "CVE-2024-0005" not in {x["cve"] for x in M.findings_for(feeds, I.clean_report(K.windows_report(net="8.0.11")))}
    client = K.windows_report(); client["os"]["server"] = False
    assert [x["kb"] for x in M.findings_for(feeds, I.clean_report(client)) if x["cve"] == "CVE-2024-0004"] == ["5044278"]       # a client of the same build gets its own update
    assert "CVE-2024-0004" not in {x["cve"] for x in M.findings_for(feeds, I.clean_report(dict(K.windows_report(), os=dict(K.windows_report()["os"], build=19045))))}


def test_what_windows_says_is_missing_counts_and_merges_with_what_the_feeds_say(feeds):
    pend = [{"kb": "5044277", "title": "2026-12 Cumulative Update for Windows Server 2019", "cves": ["CVE-2024-0004", "CVE-2024-0777"], "reboot": True}]
    f = {x["cve"]: x for x in M.findings_for(feeds, I.clean_report(K.windows_report(pending=pend)))}
    assert sorted(f["CVE-2024-0004"]["srcs"]) == ["msrc", "wu"] and f["CVE-2024-0777"]["srcs"] == ["wu"] and f["CVE-2024-0777"]["kb"] == "5044277" and f["CVE-2024-0777"]["how"] == "windows-update"


def test_iis_findings_are_tagged_only_when_iis_is_installed(feeds):
    for iis, want in ((True, "IIS"), (False, "")):
        rep = I.clean_report(K.windows_report(iis=iis))
        fs = M.findings_for(feeds, rep)
        M.tag_components(fs, feeds.get([x["cve"] for x in fs]), rep)
        assert {x["cve"]: x["component"] for x in fs}["CVE-2024-0004"] == want
        assert {x["cve"]: x["component"] for x in fs}["CVE-2024-0003"] == ""


def test_two_sources_naming_different_fixes_leave_the_later_one(feeds):
    feeds.put_rules("osv", "pkg", "Ubuntu:22.04:LTS|openssl", "CVE-2024-0001", [{"r": [{"si": "0", "ee": "3.0.2-0ubuntu1.20"}], "fixed": "3.0.2-0ubuntu1.20"}])
    feeds.put_rules("nvd", "pkg", "Ubuntu:22.04:LTS|openssl", "CVE-2024-0001", [{"r": [{"si": "0", "ee": "3.0.2-0ubuntu1.19"}], "fixed": "3.0.2-0ubuntu1.19"}])
    f = [x for x in M.findings_for(feeds, I.clean_report(K.linux_report())) if x["cve"] == "CVE-2024-0001"]
    assert len(f) == 1 and f[0]["fixed"] == "3.0.2-0ubuntu1.20" and sorted(f[0]["srcs"]) == ["nvd", "osv"]
