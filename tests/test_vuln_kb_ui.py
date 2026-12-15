"""Problem KBs on the page, in a real browser with the server's answers made up: the patch box flags an update that a site lists as a problem (what is wrong, where it is listed with a link,
the recommendation), asks for a tick before installing it, flags what a practice run offered and what was installed, and the Sources tab lists them and takes what the administrator adds by hand."""
import functools
import http.server
import json
import re
import threading
from pathlib import Path
from urllib.parse import urlparse

import pytest

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "vmos" / "static"
JS = Path(__file__).parent / "js"
MS, AW = "Microsoft Windows release health", "AskWoody patch list"


def issue(kb, key, state="open", **kw):
    base = {"kb": kb, "problem": "IIS sites might return error 500", "site": MS if key == "mshealth" else AW if key == "askwoody" else "patchmanagement.org", "key": key,
            "url": "https://learn.microsoft.com/en-us/windows/release-health/status-x#4001" if key == "mshealth" else "https://www.askwoody.com/2026/patch-list/" if key == "askwoody" else "",
            "state": state, "status": "Confirmed", "fixed_in": "", "product": "Windows Server 2019", "listed": "2026-12-08", "advice": "Skip this update."}
    return {**base, **kw}


ISSUES = [issue("5044277", "mshealth"), issue("5044277", "askwoody", problem="Several readers report IIS sites returning error 500 after the install."),
          issue("5040001", "mshealth", "fixed", problem="Printing might fail", status="Resolved", fixed_in="5044290", advice="Microsoft says KB5044290 fixes this. Install that update, not this one."),
          issue("5050001", "manual", problem="Fails with 0x800f0922", status="")]
PLAN = {"packages": 2, "machines": [{"vid": "w1", "name": "Web", "how": "job", "awake": False, "state": "dormant", "how_note": "", "skip": "",
                                     "plan": {"debs": [], "kbs": ["5044277", "5040001"], "cves": ["CVE-2024-0004"], "items": [], "manual_n": 0, "nofix_n": 0, "empty": False}}]}
PLAN_CLEAN = {"packages": 1, "machines": [{"vid": "w1", "name": "Web", "how": "job", "awake": False, "state": "dormant", "how_note": "", "skip": "",
                                           "plan": {"debs": [], "kbs": ["5099999"], "cves": ["CVE-2024-0004"], "items": [], "manual_n": 0, "nofix_n": 0, "empty": False}}]}


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.split("?")[0] == "/test/kb.html":
            body = (JS / "kb_page.html").read_bytes()
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            return
        if self.path.startswith("/static/"):
            self.path = self.path[7:]
        super().do_GET()


@pytest.fixture(scope="module")
def site():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(STATIC)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


class Server:
    def __init__(self, plan=PLAN, issues=ISSUES, kb_down=False):
        self.plan, self.issues, self.kb_down, self.calls = plan, list(issues), kb_down, []

    def handle(self, route):
        r = route.request
        u = urlparse(r.url)
        body = json.loads(r.post_data) if r.post_data else None
        self.calls.append({"method": r.method, "path": u.path, "body": body, "csrf": r.headers.get("x-vmos")})
        ok = lambda o, status=200: route.fulfill(status=status, content_type="application/json", body=json.dumps(o))          # noqa: E731
        if u.path == "/api/vuln/plan":
            return ok(self.plan)
        if u.path == "/api/vuln/kbissues" and r.method == "GET":
            return ok({"error": "down"}, 500) if self.kb_down else ok({"issues": self.issues, "sources": [], "sites": []})
        if u.path == "/api/vuln/kbissues/add":
            self.issues.insert(0, issue(re.sub(r"\D", "", body["kb"]), "manual", problem=body["problem"], site=body["site"], url=body["url"], status=""))
            return ok({"ok": True})
        if u.path == "/api/vuln/kbissues/remove":
            self.issues = [i for i in self.issues if not (i["kb"] == re.sub(r"\D", "", body["kb"]) and i["site"] == body["site"])]
            return ok({"ok": True})
        if u.path == "/api/vuln/patch":
            return ok({"job": True})
        return ok({}, 404)

    def posted(self, path):
        return [c for c in self.calls if c["method"] == "POST" and c["path"] == path]


@pytest.fixture()
def page(site):
    pw = pytest.importorskip("playwright.sync_api")
    p = pw.sync_playwright().start()
    try:
        b = p.chromium.launch()
    except Exception as e:                                  # pragma: no cover
        p.stop()
        pytest.skip(f"no browser: {e}")
    pg = b.new_page(viewport={"width": 1100, "height": 1000})
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))

    def start(srv):
        pg.route(re.compile(r".*/api/.*"), srv.handle)
        pg.goto(site + "/test/kb.html")
        pg.wait_for_function("window.ready === true")
    yield pg, start
    b.close(); p.stop()
    assert errors == []


def dialog(pg):
    return pg.locator("dialog[open]")


def test_the_patch_box_flags_each_listed_update_with_the_problem_where_it_is_listed_and_what_to_do(page):
    pg, start = page
    start(Server())
    pg.evaluate("() => window.openPatch()")
    pg.wait_for_selector("dialog[open] .prow")
    d = dialog(pg)
    assert d.locator(".chip.bad:has-text('Problem KB')").count() == 2 and d.locator(".chip.ok:has-text('Problem fixed')").count() == 1        # two sites list the first update; the printing problem is listed as fixed
    t = d.inner_text()
    assert "KB5044277" in t and "IIS sites might return error 500" in t and "Several readers report IIS sites returning error 500" in t
    assert t.count("Recommendation: Skip this update.") == 2 and "Recommendation: Microsoft says KB5044290 fixes this. Install that update, not this one." in t
    assert "Fails with 0x800f0922" not in t                                                    # an update that is not in this patch is not shown here
    ms = d.locator("a[href^='https://learn.microsoft.com/']")
    assert ms.count() == 2 and ms.first.get_attribute("target") == "_blank" and "noopener" in ms.first.get_attribute("rel") and ms.first.inner_text() == MS
    assert d.locator("a[href='https://www.askwoody.com/2026/patch-list/']").inner_text() == AW
    assert "Some of these updates are listed as having problems" in t and "VMOS cannot leave out a single update yet" in t and d.locator("a[href='https://patchmanagement.org/']").count() == 1


def test_installing_a_listed_update_needs_a_tick_but_a_practice_run_does_not(page):
    pg, start = page
    srv = Server()
    start(srv)
    pg.evaluate("() => window.openPatch()")
    pg.wait_for_selector("dialog[open] .prow")
    pg.fill("dialog[open] input[aria-label='Admin password']", "pw")
    pg.click("dialog[open] button:has-text('Patch Web')")
    pg.wait_for_selector(".toast.error:has-text('Tick the box')")
    assert srv.posted("/api/vuln/patch") == [] and dialog(pg).count() == 1 and pg.is_enabled("dialog[open] button:has-text('Patch Web')")      # nothing was sent, and it can be tried again
    pg.check("dialog[open] label:has-text('I have read the warnings') input")
    pg.click("dialog[open] button:has-text('Patch Web')")
    pg.wait_for_function("() => !document.querySelector('dialog[open]')")
    sent = srv.posted("/api/vuln/patch")
    assert len(sent) == 1 and sent[0]["body"]["dry_run"] is False and sent[0]["body"]["admin_password"] == "pw" and sent[0]["csrf"] == "1"
    pg.evaluate("() => window.openPatch()")
    pg.wait_for_selector("dialog[open] .prow")
    pg.fill("dialog[open] input[aria-label='Admin password']", "pw")
    pg.check("dialog[open] label:has-text('Practice run first') input")
    pg.click("dialog[open] button:has-text('Patch Web')")
    pg.wait_for_function("() => !document.querySelector('dialog[open]')")
    assert [c["body"]["dry_run"] for c in srv.posted("/api/vuln/patch")] == [False, True]


def test_an_update_nobody_lists_gets_no_warning_and_no_tick(page):
    pg, start = page
    srv = Server(plan=PLAN_CLEAN)
    start(srv)
    pg.evaluate("() => window.openPatch()")
    pg.wait_for_selector("dialog[open] .prow")
    t = dialog(pg).inner_text()
    assert "Problem KB" not in t and "listed as having problems" not in t and "I have read the warnings" not in t
    pg.fill("dialog[open] input[aria-label='Admin password']", "pw")
    pg.click("dialog[open] button:has-text('Patch Web')")
    pg.wait_for_function("() => !document.querySelector('dialog[open]')")
    assert len(srv.posted("/api/vuln/patch")) == 1


def test_when_the_list_cannot_be_asked_for_the_patch_box_still_opens_and_flags_nothing(page):
    pg, start = page
    start(Server(kb_down=True))
    pg.evaluate("() => window.openPatch()")
    pg.wait_for_selector("dialog[open] .prow")
    assert "Problem KB" not in dialog(pg).inner_text() and dialog(pg).locator("label:has-text('I have read the warnings')").count() == 0


def test_a_practice_run_and_what_was_installed_are_flagged_after_the_fact(page):
    pg, start = page
    start(Server())
    rec = {"practice": True, "machines": [{"vid": "w1", "name": "Web", "ok": True, "dry": True, "how": "job", "note": "Practice run: Windows says it would install 2 updates. Nothing was installed.", "results": [], "tally": {},
                                           "offered": [{"kb": "5044277", "title": "2026-12 Cumulative Update", "size": 1 << 30, "reboot": True}, {"kb": "5099999", "title": "Some other update", "size": 0, "reboot": False}]}]}
    pg.evaluate("(r) => window.showResults(r)", rec)
    pg.wait_for_selector("dialog[open] .note.bad")
    t = dialog(pg).inner_text()
    assert t.count("Problem KB") == 2 and "KB5099999" in t and t.count("Recommendation: Skip this update.") == 2
    pg.keyboard.press("Escape")
    done = {"practice": False, "machines": [{"vid": "w1", "name": "Web", "ok": True, "dry": False, "how": "job", "results": [], "tally": {"fixed": 0}, "installed": [{"n": "2026-12 Cumulative Update", "v": "5044277"}]}]}
    pg.evaluate("(r) => window.showResults(r)", done)
    pg.wait_for_selector("dialog[open] .note.bad")
    t = dialog(pg).inner_text()
    assert "This update is already installed. If the machine misbehaves, roll it back from Restore points." in t and "Skip this update." not in t


def settings(extra=None):
    d = {"settings": {"daily": True, "hour": 3, "restore_point": True, "restart_after": True, "min_notify": "low", "email": {}, "hook": {}, "aliases": [], "winjob_launcher": "auto"},
         "summary": {"data_age_h": 2, "next_check": 0}, "feeds": [{"id": "mshealth", "label": MS, "about": "x", "url": "https://learn.microsoft.com/", "covers": "Windows updates with a known problem", "relevant": True, "ok": True, "last_ok": 1, "n": 2, "note": "1 open problem", "error": "", "warn": ""}]}
    d.update(extra or {})
    return d


def test_the_sources_tab_lists_the_problem_updates_and_takes_one_added_by_hand(page):
    pg, start = page
    srv = Server()
    start(srv)
    pg.evaluate("(d) => window.showSources(d)", settings())
    pg.wait_for_selector(".card:has-text('Updates that are known to cause problems') .note.bad")
    card = pg.locator(".card:has-text('Updates that are known to cause problems')").first
    assert card.locator(".chip:has-text('Problem KB')").count() == 3 and card.locator(".chip:has-text('Problem fixed')").count() == 1
    assert card.locator("button:has-text('Remove')").count() == 1                                  # only what was added by hand can be taken off
    assert "patchmanagement.org is a mailing list with no feed to read" in card.inner_text()
    pg.fill("input[aria-label='KB number']", "KB5060001")
    pg.fill("input[aria-label='What goes wrong']", "Boot loop on some hardware")
    pg.fill("input[aria-label='Link to the report']", "https://groups.google.com/g/patchmanagement/c/abc")
    pg.click("button:has-text('Add to the list')")
    pg.fill("dialog[open] input[aria-label='Admin password']", "pw")
    pg.click("dialog[open] button:has-text('Approve')")
    pg.wait_for_selector(".card:has-text('Updates that are known to cause problems') :text('KB5060001')")
    sent = srv.posted("/api/vuln/kbissues/add")[0]["body"]
    assert sent == {"admin_password": "pw", "kb": "KB5060001", "problem": "Boot loop on some hardware", "site": "patchmanagement.org", "url": "https://groups.google.com/g/patchmanagement/c/abc"}
    assert pg.input_value("input[aria-label='KB number']") == ""
    pg.click(".card:has-text('Updates that are known to cause problems') button:has-text('Remove') >> nth=0")
    pg.fill("dialog[open] input[aria-label='Admin password']", "pw")
    pg.click("dialog[open] button:has-text('Approve')")
    pg.wait_for_function("() => !document.body.innerText.includes('Boot loop on some hardware')")
    assert srv.posted("/api/vuln/kbissues/remove")[0]["body"]["kb"] == "5060001" and srv.posted("/api/vuln/kbissues/remove")[0]["body"]["site"] == "patchmanagement.org"


def test_a_problem_is_not_made_clickable_when_its_address_is_not_a_web_address(page):
    pg, start = page
    start(Server(issues=[issue("5044277", "askwoody", url="javascript:alert(1)")]))
    pg.evaluate("() => window.openPatch()")
    pg.wait_for_selector("dialog[open] .prow")
    d = dialog(pg)
    assert d.locator("a[href^='javascript']").count() == 0 and AW in d.inner_text()
