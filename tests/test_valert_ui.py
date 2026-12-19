"""The pop-up on Home that says which machines have weaknesses that matter, in a real browser against the real program (a real vault and server on a local port; only the hypervisor is
pretend). The server's vulnerability summary is replaced by a made-up one, because what is being tested is what the page does with it: when it speaks up, that it never installs
anything, that "Review the patches" lands on the patch list that is already worked out, and that it fits a phone."""
import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import VOL, Site                                                  # noqa: E402

pytest.importorskip("playwright.sync_api")

NOW = 1_797_000_000
ALPHA = {"vid": "m1", "name": "Win11-Work", "host": False, "exploited": 1, "critical": 2, "high": 3, "fixable": 3}
BETA = {"vid": "m2", "name": "Ubuntu-Dev", "host": False, "exploited": 0, "critical": 0, "high": 4, "fixable": 4}
HOST = {"vid": "host", "name": "This server (Yado One)", "host": True, "exploited": 0, "critical": 1, "high": 0, "fixable": 0}


def alert(*rows, newest=NOW):
    ms = list(rows)
    fixable = [r for r in ms if r["fixable"]]
    return {"machines": ms, "total": len(ms), "newest": newest, "fixable": len(fixable), "patchable": [r["vid"] for r in fixable]}


PLAN = {"packages": 9, "machines": [
    {"vid": "m1", "name": "Win11-Work", "awake": False, "state": "stopped", "how": "job", "how_note": "", "skip": "", "plan": {"empty": False, "debs": [], "kbs": ["5044277"], "cves": ["CVE-2026-0001", "CVE-2026-0002"], "manual_n": 0, "nofix_n": 0}},
    {"vid": "m2", "name": "Ubuntu-Dev", "awake": False, "state": "stopped", "how": "disk", "how_note": "", "skip": "", "plan": {"empty": False, "debs": ["openssl", "libssl3", "curl"], "kbs": [], "cves": ["CVE-2026-0003"], "manual_n": 0, "nofix_n": 0}}]}


@pytest.fixture
def site(tmp_path):
    s = Site(tmp_path / "site", seed=True).start()
    yield s
    s.stop()


@pytest.fixture
def browser():
    pw = pytest.importorskip("playwright.sync_api")
    p = pw.sync_playwright().start()
    try:
        b = p.chromium.launch()
    except Exception as e:                                                      # pragma: no cover
        p.stop()
        pytest.skip(f"no browser: {e}")
    yield b
    b.close()
    p.stop()


class Console:
    """One browser window on the real site, with the vulnerability summary made up. `calls` lists the writes the page made."""

    def __init__(self, browser, site, al, width=1200, height=900, storage=None):
        self.al, self.calls = al, []
        self.ctx = browser.new_context(viewport={"width": width, "height": height}, ignore_https_errors=True)
        init = "try { localStorage.setItem('vmos.tour', 'done'); " + (f"localStorage.setItem('vmos.valert', {json.dumps(json.dumps(storage))});" if storage else "") + " } catch (e) {}"
        self.ctx.add_init_script(init)
        r = self.ctx.request.post(site.url + "/api/unlock", data=json.dumps({"volume_password": VOL}), headers={"X-VMOS": "1", "Content-Type": "application/json"})
        assert r.status == 200, r.text()
        self.pg = self.ctx.new_page()
        self.errors = []
        self.pg.on("pageerror", lambda e: self.errors.append(str(e)))
        self.pg.on("request", lambda rq: self.calls.append((rq.method, re.sub(r"^https?://[^/]+", "", rq.url).split("?")[0])) if rq.method != "GET" else None)
        self.pg.route("**/api/vuln/summary", self.summary)
        self.pg.route("**/api/vuln/plan", lambda route: route.fulfill(status=200, content_type="application/json", body=json.dumps(PLAN)))
        self.site = site

    def summary(self, route):
        resp = route.fetch()
        body = resp.json()
        body["alert"] = self.al
        route.fulfill(response=resp, body=json.dumps(body))

    def open(self, route="home"):
        self.pg.goto(f"{self.site.url}/#/{route}")
        return self

    def box(self):
        return self.pg.locator("dialog.valert[open]")

    def close(self):
        self.ctx.close()


def stored(c):
    return json.loads(c.pg.evaluate("localStorage.getItem('vmos.valert')") or "{}")


def test_it_names_the_machines_and_says_nothing_is_installed_until_approved(browser, site):
    c = Console(browser, site, alert(ALPHA, BETA)).open()
    c.box().wait_for(timeout=15000)
    t = c.box().inner_text()
    assert "Vulnerabilities found on 2 machines" in t and "Win11-Work" in t and "Ubuntu-Dev" in t
    assert "1 being exploited" in t and "2 critical" in t and "3 high" in t and "4 high" in t
    assert "Nothing is installed until you look at the list and approve it with your admin password" in t
    assert c.box().get_by_role("button", name="Review the patches").is_visible() and c.box().get_by_role("button", name="Later").is_visible()
    assert not [x for x in c.calls if x[0] == "POST" and "/api/vuln/patch" in x[1]] and not c.errors
    c.close()


def test_review_the_patches_goes_to_the_patch_list_and_installs_nothing(browser, site):
    c = Console(browser, site, alert(ALPHA, BETA)).open()
    c.box().wait_for(timeout=15000)
    c.box().get_by_role("button", name="Review the patches").click()
    c.pg.wait_for_url(re.compile(r"#/security"))
    d = c.pg.locator("dialog.modal[open]")
    d.wait_for(timeout=15000)
    t = d.inner_text()
    assert "Patch: 2 machines" in t and "Win11-Work" in t and "Ubuntu-Dev" in t and "openssl" in t and "KB5044277" in t
    assert "Admin password" in t                                                                      # approval is still the administrator's, with the password
    assert not [x for x in c.calls if x[0] == "POST" and "/api/vuln/patch" in x[1]]
    assert stored(c)["seen"] == NOW
    d.get_by_role("button", name="Cancel").click()
    assert not [x for x in c.calls if x[0] == "POST" and "/api/vuln/patch" in x[1]] and not c.errors
    c.close()


def test_later_is_remembered_for_a_day_but_something_newer_speaks_up_at_once(browser, site):
    c = Console(browser, site, alert(ALPHA)).open()
    c.box().wait_for(timeout=15000)
    assert "Vulnerabilities found on Win11-Work" in c.box().inner_text()
    c.box().get_by_role("button", name="Later").click()
    c.pg.wait_for_function("() => !document.querySelector('dialog.valert[open]')")
    st = stored(c)
    assert st["seen"] == NOW and st["until"] > NOW and not c.errors
    c.close()
    quiet = Console(browser, site, alert(ALPHA), storage={"seen": NOW, "until": 4_000_000_000}).open()
    quiet.pg.wait_for_selector(".page", timeout=15000)
    quiet.pg.wait_for_timeout(1500)
    assert quiet.box().count() == 0                                                                    # same weaknesses, told today: quiet
    quiet.close()
    newer = Console(browser, site, alert(ALPHA, newest=NOW + 60), storage={"seen": NOW, "until": 4_000_000_000}).open()
    newer.box().wait_for(timeout=15000)                                                                # a newer discovery does not wait for tomorrow
    newer.close()
    next_day = Console(browser, site, alert(ALPHA), storage={"seen": NOW, "until": 1}).open()
    next_day.box().wait_for(timeout=15000)                                                             # a day later it reminds, because they are still open
    next_day.close()


def test_it_stays_away_from_other_pages_and_from_an_empty_alert(browser, site):
    c = Console(browser, site, alert(ALPHA)).open("machines")
    c.pg.wait_for_selector(".page", timeout=15000)
    c.pg.wait_for_timeout(1500)
    assert c.box().count() == 0
    c.pg.evaluate("location.hash = '#/home'")
    c.box().wait_for(timeout=15000)                                                                    # arriving on Home is when it speaks
    c.close()
    e = Console(browser, site, alert()).open()
    e.pg.wait_for_selector(".page", timeout=15000)
    e.pg.wait_for_timeout(1500)
    assert e.box().count() == 0 and stored(e) == {}
    e.close()


def test_a_server_only_alert_opens_the_page_and_offers_no_patch_list(browser, site):
    c = Console(browser, site, alert(HOST)).open()
    c.box().wait_for(timeout=15000)
    t = c.box().inner_text()
    assert "Vulnerabilities found on This server (Yado One)" in t and "you run them" in t and "cannot install these by itself" in t
    c.box().get_by_role("button", name="Open Vulnerabilities").click()
    c.pg.wait_for_url(re.compile(r"#/security"))
    c.pg.wait_for_selector("#vtab-vulns", timeout=15000)
    c.pg.wait_for_timeout(800)
    assert c.pg.locator("dialog.modal[open]").count() == 0 and not c.errors
    c.close()


def test_a_long_list_shows_the_worst_and_counts_the_rest(browser, site):
    rows = [dict(BETA, vid=f"x{i}", name=f"Machine {i}") for i in range(8)]
    c = Console(browser, site, alert(*rows)).open()
    c.box().wait_for(timeout=15000)
    t = c.box().inner_text()
    assert "Vulnerabilities found on 8 machines" in t and "Machine 4" in t and "Machine 5" not in t and "and 3 more machines" in t
    c.close()


@pytest.mark.parametrize("width,height", [(390, 800), (1200, 900)])
def test_it_fits_a_phone_and_a_desktop(browser, site, width, height):
    c = Console(browser, site, alert(ALPHA, BETA, HOST), width=width, height=height).open()
    c.box().wait_for(timeout=15000)
    c.pg.wait_for_timeout(400)
    b = c.box().bounding_box()
    assert b["x"] >= 0 and b["x"] + b["width"] <= width and b["y"] >= 0 and b["y"] + b["height"] <= height
    for name in ("Later", "Review the patches"):
        r = c.box().get_by_role("button", name=name).bounding_box()
        assert r and r["x"] >= 0 and r["x"] + r["width"] <= width and r["y"] + r["height"] <= height
    assert c.pg.evaluate("document.documentElement.scrollWidth") <= width
    c.close()
