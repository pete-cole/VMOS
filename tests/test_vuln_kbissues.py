"""Windows updates that are known to cause trouble: Microsoft's list of known issues and AskWoody's patch lists are read by the check (from pages written like the real ones, with made-up
problems), what the administrator adds by hand (patchmanagement.org has no feed), and what the page is told. A site that cannot be read, or whose page has changed, never stops a check and
never flags anything it did not understand."""
import vulnkit as K
from conftest import ADM
from vmos.vuln import net
from vmos.vuln.net import FeedError
from vmos.vuln.service import VulnError
from vmos.vuln.sources import askwoody, htmlkit, mshealth
from vmos.vuln.db import VulnDB
from vulnkit import H

import pytest


class Web:
    """Answers pages by address: a page is bytes, a mistake is an exception to raise."""
    def __init__(self, pages):
        self.pages, self.calls = dict(pages), []

    def get(self, url, headers=None, max_bytes=0):
        self.calls.append(url)
        for sub, a in self.pages.items():
            if sub in url:
                if isinstance(a, Exception):
                    raise a
                return a
        raise FeedError("The server answered 404.")


NOON = K.NOON


# ------------------------------------------------------------------------------------------------------------ reading a page
def test_a_page_is_read_for_its_tables_links_and_text_and_scripts_are_not_text():
    p = htmlkit.parse(K.MSHEALTH_HTML)
    assert len(p.tables) == 2 and "KB1234567" not in p.text and "IIS sites might return error 500" in p.text
    cell = p.tables[0][1][0]
    assert cell["bold"] == ["IIS sites might return error 500"] and ("#4001msgdesc", "IIS sites might return error 500") in cell["links"]
    assert p.tables[0][1][1]["text"].split("\n") == ["OS Build 17763.6532", "KB5044277", "2026-12-08"]
    assert htmlkit.parse(b"\x00\xff not html at all <<<").tables == [] and htmlkit.parse("").text == ""


# ------------------------------------------------------------------------------------------------------------ Microsoft
def test_microsoft_known_issues_become_problem_updates_open_ones_and_ones_that_are_fixed():
    got, why = mshealth.entries(K.MSHEALTH_HTML, mshealth.BASE + "status-x", "Windows Server 2019")
    assert why == "" and [(e["kb"], e["state"]) for e in got] == [("5044277", "open"), ("5040001", "fixed")]      # the details table below has no summary column and adds nothing
    o, f = got
    assert o["problem"].startswith("IIS sites might return error 500 — Some websites stop answering") and o["status"] == "Confirmed" and o["fixed_in"] == ""
    assert o["url"] == mshealth.BASE + "status-x#4001msgdesc" and o["listed"] == "2026-12-08" and o["updated"] == "2026-12-09" and o["site"] == mshealth.SITE and o["product"] == "Windows Server 2019"
    assert f["state"] == "fixed" and f["fixed_in"] == "5044290" and f["status"] == "Resolved"


def test_a_microsoft_page_that_has_changed_is_reported_and_one_with_no_problems_is_not():
    assert mshealth.entries(b"<html><body><p>Something else entirely, rewritten.</p></body></html>", "u", "p") == ([], "the page has no table of known issues")
    assert mshealth.entries(b"<html><body><p>There are currently no known issues for this release.</p></body></html>", "u", "p") == ([], "")
    empty = b"<table><tr><th>Summary</th><th>Originating update</th><th>Status</th></tr></table>"
    assert mshealth.entries(empty, "u", "p") == ([], "")


def test_each_windows_release_has_its_page_and_only_the_releases_in_use_are_read():
    assert mshealth.page_for(26100, True)[0] == "status-windows-server-2025" and mshealth.page_for(26100, False)[0] == "status-windows-11-24h2"
    assert mshealth.page_for(17763, True)[0] == mshealth.page_for(17763, False)[0] == "status-windows-10-1809-and-windows-server-2019"
    assert mshealth.page_for(20348, True)[0] == "status-windows-server-2022" and mshealth.page_for(12345, True) is None and mshealth.page_for("x", True) is None
    db, web = VulnDB(":memory:"), Web({"status-windows-server-2025": K.MSHEALTH_HTML})
    r = mshealth.update(db, web, builds=[(26100, True), (26100, True), (99999, True)], now=NOON)
    assert r["ok"] and len(web.calls) == 1 and web.calls[0].endswith("status-windows-server-2025")
    assert mshealth.update(db, web, builds=[(99999, True)], now=NOON)["ok"] and len(web.calls) == 1            # nothing to read for a release Microsoft has no page for


def test_a_failed_microsoft_page_keeps_what_was_read_before_and_says_so():
    db, web = VulnDB(":memory:"), Web({"status-windows-server-2025": K.MSHEALTH_HTML, "status-windows-server-2022": K.MSHEALTH_HTML})
    assert mshealth.update(db, web, builds=[(26100, True), (20348, True)], now=NOON)["n"] == 4
    web.pages["status-windows-server-2022"] = FeedError("Could not reach the source (no answer).")
    r = mshealth.update(db, web, builds=[(26100, True), (20348, True)], now=NOON + 60)
    assert r["ok"] and r["n"] == 4 and "Windows Server 2022" in r["warn"]                                   # the older reading of that page is kept
    web.pages["status-windows-server-2025"] = FeedError("The server answered 503.")
    r = mshealth.update(db, web, builds=[(26100, True), (20348, True)], now=NOON + 120)
    assert not r["ok"] and "could not read" in r["error"].lower() and r["n"] == 4
    web.pages["status-windows-server-2025"] = b"<html>changed</html>"
    r = mshealth.update(VulnDB(":memory:"), web, builds=[(26100, True)], now=NOON)
    assert not r["ok"] and "no table of known issues" in r["error"]                                          # and a page that has changed flags nothing at all


# ------------------------------------------------------------------------------------------------------------ AskWoody
def test_askwoody_patch_list_articles_are_found_on_the_list_page_and_other_links_are_not():
    posts = askwoody.posts_on(K.ASKWOODY_LIST, "https://www.askwoody.com/category/microsoft-windows-patches-security/")
    assert [u for u, _ in posts] == ["https://www.askwoody.com/2026/master-patch-listing-for-december-2026/", "https://www.askwoody.com/2026/ms-defcon-3-after-the-november-patches/",
                                     "https://www.askwoody.com/2023/master-patch-list-as-of-may-9-2023/"]
    bad = b'<a href="https://evil.example/2026/master-patch-list/">patch</a><a href="http://askwoody.com/2026/patch-day-notes/#c">patch day</a><a href="/about/">patch</a>'
    assert [u for u, _ in askwoody.posts_on(bad, "https://www.askwoody.com/tag/x/")] == ["https://www.askwoody.com/2026/patch-day-notes/"]


def test_only_sentences_that_name_an_update_and_say_it_is_a_problem_are_quoted():
    got, day = askwoody.problems_in(K.ASKWOODY_POST, "https://www.askwoody.com/2026/x/")
    assert day == "2026-12-09" and [(e["kb"], e["state"]) for e in got] == [("5044277", "open"), ("5044100", "open")]
    assert got[0]["problem"] == "Windows Server 2019 KB5044277 - several readers report IIS sites returning error 500 after the install." and got[0]["site"] == askwoody.SITE
    assert "0x800f0922" in got[1]["problem"] and got[1]["url"] == "https://www.askwoody.com/2026/x/" and got[0]["listed"] == "2026-12-09"
    kbs = {e["kb"] for e in got}
    assert "5044999" not in kbs and "5044200" not in kbs and "5000001" not in kbs                           # "no problems", "fixes the problem", and a list of seven updates


def test_askwoody_reads_the_newest_articles_and_ignores_old_ones_and_says_when_it_finds_nothing():
    db = VulnDB(":memory:")
    web = Web({"askwoody.com/category": K.ASKWOODY_LIST, "askwoody.com/2026/": K.ASKWOODY_POST, "askwoody.com/2023/": K.ASKWOODY_POST})
    r = askwoody.update(db, web, now=NOON)
    assert r["ok"] and r["n"] == 4 and not any("/2023/" in u for u in web.calls)                            # an article from 2023 is not even fetched
    old = K.ASKWOODY_POST.replace(b"2026-12-09", b"2026-03-01")                                              # and a recent-looking address with an old date is fetched and dropped
    one = Web({"askwoody.com/category": K.ASKWOODY_LIST, "askwoody.com/2026/master": K.ASKWOODY_POST, "askwoody.com/2026/ms-defcon": old})
    r = askwoody.update(VulnDB(":memory:"), one, now=NOON)
    assert r["ok"] and r["n"] == 2 and "1 recent patch list" in r["note"]
    saved = db.meta("kbissues:askwoody")
    assert [p["url"].split("/")[3] for p in saved["posts"]] == ["2026", "2026"] and len(saved["entries"]) == 4         # the 2023 article is not used
    assert askwoody.update(VulnDB(":memory:"), Web({"askwoody.com": b"<html>nothing</html>"}), now=NOON)["warn"].startswith("No patch-list article")
    r = askwoody.update(VulnDB(":memory:"), Web({"askwoody.com/category": K.ASKWOODY_LIST, "askwoody.com/2026/": FeedError("x"), "askwoody.com/2023/": FeedError("x")}), now=NOON)
    assert not r["ok"]
    assert not askwoody.update(VulnDB(":memory:"), Web({"askwoody.com": FeedError("Could not reach the source (no answer).")}), now=NOON)["ok"]
    refused = askwoody.update(VulnDB(":memory:"), Web({"askwoody.com": FeedError("The server answered 403.")}), now=NOON)                # the site refuses programs: said calmly, not an error
    assert refused["ok"] and refused["n"] == 0 and "refuses to be read by programs" in refused["note"] and "Microsoft" in refused["note"] and not refused.get("error")
    assert not askwoody.update(VulnDB(":memory:"), Web({"askwoody.com": FeedError("The server answered 503.")}), now=NOON)["ok"]            # a site that is merely down still is
    later = askwoody.update(VulnDB(":memory:"), Web({"askwoody.com/category": K.ASKWOODY_LIST, "askwoody.com/2026/": K.ASKWOODY_POST}), now=NOON + 200 * 86400)
    assert later["ok"] and later["n"] == 0 and "older than four months" in later["warn"]


# ------------------------------------------------------------------------------------------------------------ the check, end to end
def windows_checked(lab):
    w = lab.machine("Web", K.SimWindows())
    lab.open(w)
    assert lab.run(lambda: lab.svc.check("awake"))["state"] == "done"
    return w


def test_a_check_reads_both_sites_and_lists_the_problem_updates_with_where_they_are_listed(lab):
    windows_checked(lab)
    r = lab.svc.kb_issues()
    by = {(e["kb"], e["key"]): e for e in r["issues"]}
    assert set(by) == {("5044277", "mshealth"), ("5040001", "mshealth"), ("5044277", "askwoody"), ("5044100", "askwoody")}
    m, a, f = by[("5044277", "mshealth")], by[("5044277", "askwoody")], by[("5040001", "mshealth")]
    assert m["state"] == "open" and m["advice"] == "Skip this update." and m["site"] == mshealth.SITE and m["url"].startswith("https://learn.microsoft.com/") and m["url"].endswith("#4001msgdesc")
    assert a["url"] == "https://www.askwoody.com/2026/master-patch-listing-for-december-2026/" and a["advice"] == "Skip this update."
    assert f["state"] == "fixed" and f["advice"] == "Microsoft says KB5044290 fixes this. Install that update, not this one."
    assert [e["state"] for e in r["issues"]] == ["open", "open", "open", "fixed"]                            # what to skip comes first
    src = {s["id"]: s for s in r["sources"]}
    assert src["mshealth"]["ok"] and src["askwoody"]["ok"] and src["manual"]["auto"] is False and src["mshealth"]["n"] == 2


def test_nothing_is_read_for_the_sites_when_there_is_no_windows_machine_and_a_check_does_not_wait_for_them(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.open(a)
    lab.run(lambda: lab.svc.check("awake"))
    assert lab.http.count("learn.microsoft.com") == 0 and lab.http.count("askwoody.com") == 0 and lab.svc.kb_issues()["issues"] == []
    assert {s["id"]: s["relevant"] for s in lab.svc.feed_status()}["mshealth"] is False


def test_a_site_that_is_down_never_stops_the_check_and_what_was_read_before_stays(lab):
    windows_checked(lab)
    lab.clock.advance(86400)
    lab.http.st["down"] |= {"mshealth", "askwoody"}
    j = lab.run(lambda: lab.svc.check("awake"))
    assert j["state"] == "done"
    st = {s["id"]: s for s in lab.svc.feed_status()}
    assert st["mshealth"]["ok"] is False and st["askwoody"]["ok"] is False and st["kev"]["ok"]
    assert lab.svc.kb_issues()["issues"] and lab.svc.summary()["data_age_h"] is not None and lab.svc.summary()["data_age_h"] < 1        # not "the sources have not been reachable"
    lab.clock.advance(3 * 86400)
    lab.http.st["down"] |= {"mshealth", "askwoody"}
    lab.run(lambda: lab.svc.check("awake"))
    assert lab.svc.summary()["data_age_h"] < 1                                                              # the advice sources are not what the two-day warning is about


def test_a_changed_page_flags_nothing_and_the_sources_tab_says_why(lab):
    lab.http.st["mshealth"] = b"<html><body><h1>New design</h1><p>Different content.</p></body></html>"
    lab.http.st["askwoody_list"] = b"<html><body><p>Nothing here</p></body></html>"
    windows_checked(lab)
    assert lab.svc.kb_issues()["issues"] == []
    st = {s["id"]: s for s in lab.svc.feed_status()}
    assert st["mshealth"]["ok"] is False and "no table of known issues" in st["mshealth"]["error"] and "No patch-list article" in st["askwoody"]["warn"]


# ------------------------------------------------------------------------------------------------------------ what the administrator adds by hand
def test_the_administrator_can_add_and_remove_a_problem_update_from_patchmanagement_org(lab):
    r = lab.svc.kb_add(ADM, "kb5050001", "Fails with 0x800f0922 on domain controllers", "patchmanagement.org", "https://groups.google.com/g/patchmanagement/c/abc")
    assert r == {"ok": True}
    e = lab.svc.kb_issues()["issues"][0]
    assert (e["kb"], e["key"], e["state"], e["site"], e["advice"]) == ("5050001", "manual", "open", "patchmanagement.org", "Skip this update.") and e["url"] == "https://groups.google.com/g/patchmanagement/c/abc"
    assert lab.svc.kb_add(ADM, "KB5050001", "Same update, new words", "patchmanagement.org") and len(lab.svc.kb_issues()["issues"]) == 1       # one entry per update and site
    lab.svc.kb_add(ADM, "5050001", "Also listed here", "AskWoody")
    assert len(lab.svc.kb_issues()["issues"]) == 2
    lab.svc.kb_remove(ADM, "KB5050001", "AskWoody")
    assert [x["site"] for x in lab.svc.kb_issues()["issues"]] == ["patchmanagement.org"]
    lab.svc.kb_remove(ADM, "5050001")
    assert lab.svc.kb_issues()["issues"] == []


def test_what_is_added_by_hand_is_checked_and_needs_the_admin_password(lab):
    bad = [("", "x", "u"), ("KB12", "x", ""), ("not a kb", "x", ""), ("5050001", "   ", ""), ("5050001", "x", "http://plain.example/post"), ("5050001", "x", "javascript:alert(1)"),
           ("5050001", "x", "https://a b.example"), ("5050001", "x", "https://x.example/" + "a" * 500)]
    for kb, what, url in bad:
        with pytest.raises(VulnError):
            lab.svc.kb_add(ADM, kb, what, "patchmanagement.org", url)
    from vmos.vault import AuthError
    with pytest.raises(AuthError):
        lab.svc.kb_add("wrong password", "5050001", "x", "patchmanagement.org")
    with pytest.raises(AuthError):
        lab.svc.kb_remove("wrong password", "5050001")
    assert lab.svc.kb_issues()["issues"] == []


def test_listed_text_cannot_carry_markup_or_a_link_that_is_not_https(lab):
    lab.svc.db.set_meta("kbissues:askwoody", {"entries": [
        {"kb": "5050002", "problem": "<script>alert(1)</script>Breaks things", "site": "<b>x</b>", "url": "javascript:alert(1)", "state": "open"},
        {"kb": "<img>", "problem": "not a kb", "url": "", "state": "open"}, {"problem": "no kb at all"}, "not even a dict"]})
    got = lab.svc.kb_issues()["issues"]
    assert len(got) == 1 and "<" not in got[0]["problem"] + got[0]["site"] and got[0]["url"] == "" and got[0]["kb"] == "5050002"


def test_the_problem_update_list_is_served_to_the_page_and_changes_need_the_admin_password(lab):
    c = lab.cl
    assert c.get("/api/vuln/kbissues", headers=H).json()["issues"] == []
    r = c.post("/api/vuln/kbissues/add", json={"kb": "KB5050003", "problem": "Boot loop on some hardware", "site": "AskWoody", "url": "https://www.askwoody.com/2026/x/", "admin_password": ADM}, headers=H)
    assert r.status_code == 200 and c.get("/api/vuln/kbissues", headers=H).json()["issues"][0]["kb"] == "5050003"
    assert c.post("/api/vuln/kbissues/add", json={"kb": "KB5050004", "problem": "x", "admin_password": "no"}, headers=H).status_code in (401, 403)
    assert c.post("/api/vuln/kbissues/add", json={"kb": "KB5050004", "problem": "x", "url": "http://nope.example", "admin_password": ADM}, headers=H).status_code == 400
    r = c.post("/api/vuln/kbissues/remove", json={"kb": "KB5050003", "site": "AskWoody", "admin_password": ADM}, headers=H)
    assert r.status_code == 200 and c.get("/api/vuln/kbissues", headers=H).json()["issues"] == []
    from fastapi.testclient import TestClient
    assert TestClient(lab.app).get("/api/vuln/kbissues").status_code in (401, 403)                           # nobody who is not signed in sees it


def test_the_two_sites_are_on_the_list_of_addresses_a_check_may_use():
    assert {"learn.microsoft.com", "www.askwoody.com", "askwoody.com"} <= net.ALLOWED_HOSTS
    assert net._url_ok("https://learn.microsoft.com/en-us/windows/release-health/status-windows-server-2025", net.ALLOWED_HOSTS) and not net._url_ok("http://learn.microsoft.com/x", net.ALLOWED_HOSTS)
    assert not net._url_ok("https://patchmanagement.org/", net.ALLOWED_HOSTS)                                 # its archive is not read, so it is not on the list
