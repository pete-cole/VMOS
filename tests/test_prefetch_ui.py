"""Pages that open at once: the other screens are loaded while the browser is idle and when the pointer reaches their menu item, a screen's data is asked for when the pointer reaches
it (and used once), the program's own files are not sent again when nothing changed, and a person who asked their browser to save data gets none of the extra loading.
Real browser, real program (a real vault and server on a local port; only the hypervisor is pretend)."""
import json
import re
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import VOL, Site                                                  # noqa: E402

pytest.importorskip("playwright.sync_api")


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    s = Site(tmp_path_factory.mktemp("prefetch") / "site", seed=True).start()
    yield s
    s.stop()


@pytest.fixture(scope="module")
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


class Window:
    def __init__(self, browser, site, saveData=False, width=1200):
        self.ctx = browser.new_context(viewport={"width": width, "height": 900}, ignore_https_errors=True)
        self.ctx.add_init_script("try { localStorage.setItem('vmos.tour', 'done'); } catch (e) {}" + ("Object.defineProperty(navigator, 'connection', { value: { saveData: true } });" if saveData else ""))
        r = self.ctx.request.post(site.url + "/api/unlock", data=json.dumps({"volume_password": VOL}), headers={"X-VMOS": "1", "Content-Type": "application/json"})
        assert r.status == 200 or "already" in r.text().lower(), r.text()
        self.pg, self.site, self.asked, self.statuses, self.errors = self.ctx.new_page(), site, [], [], []
        self.pg.on("pageerror", lambda e: self.errors.append(str(e)))
        self.pg.on("request", lambda rq: self.asked.append((rq.method, re.sub(r"^https?://[^/]+", "", rq.url))))
        self.pg.on("response", lambda rs: self.statuses.append((re.sub(r"^https?://[^/]+", "", rs.url), rs.status, rs.headers.get("content-encoding", ""))))

    def open(self, route="home"):
        self.pg.goto(f"{self.site.url}/#/{route}")
        self.pg.wait_for_selector(".nav.on", timeout=15000)
        return self

    def count(self, method, path):
        return len([a for a in self.asked if a[0] == method and a[1].split("?")[0] == path])

    def modules(self):
        return {m.group(1) for _, u in self.asked for m in [re.match(r"/static/js/views/(\w+)\.js", u)] if m}

    def close(self):
        self.ctx.close()


def test_the_other_screens_are_loaded_while_the_browser_is_idle(browser, site):
    w = Window(browser, site).open("home")
    assert "security" not in w.modules()
    w.pg.wait_for_function("true")
    deadline = time.time() + 40
    while time.time() < deadline and not {"security", "machines", "help"} <= w.modules():
        w.pg.wait_for_timeout(300)
    assert {"security", "machines", "help"} <= w.modules(), w.modules()
    assert not w.errors, w.errors
    w.close()


def test_reaching_a_menu_item_loads_its_screen_and_data_at_once_and_opening_it_asks_for_nothing_again(browser, site):
    w = Window(browser, site).open("home")
    assert w.count("GET", "/api/vuln") == 0
    w.pg.hover("#nav-security")
    deadline = time.time() + 15
    while time.time() < deadline and w.count("GET", "/api/vuln") == 0:
        w.pg.wait_for_timeout(100)
    assert w.count("GET", "/api/vuln") == 1 and w.count("GET", "/api/vuln/job") == 1 and "security" in w.modules()
    w.pg.click("#nav-security")
    w.pg.wait_for_selector("#vtab-vulns", timeout=15000)
    w.pg.wait_for_function("document.querySelector('.vhead, .card') !== null")
    w.pg.wait_for_timeout(500)
    assert w.count("GET", "/api/vuln") == 1 and w.count("GET", "/api/vuln/job") == 1, w.asked        # the answer that was fetched ahead is what the screen used
    assert not w.errors, w.errors
    w.close()


def test_a_change_made_after_the_data_was_fetched_ahead_throws_it_away(browser, site):
    w = Window(browser, site).open("home")
    w.pg.hover("#nav-security")
    deadline = time.time() + 15
    while time.time() < deadline and w.count("GET", "/api/vuln") == 0:
        w.pg.wait_for_timeout(100)
    assert w.count("GET", "/api/vuln") == 1
    w.pg.evaluate("import('/static/js/api.js').then((m) => m.api('/api/vuln/notes/read', {}))")                 # any change
    w.pg.wait_for_function("true")
    w.pg.wait_for_timeout(400)
    w.pg.click("#nav-security")
    w.pg.wait_for_selector("#vtab-vulns", timeout=15000)
    deadline = time.time() + 15
    while time.time() < deadline and w.count("GET", "/api/vuln") < 2:
        w.pg.wait_for_timeout(100)
    assert w.count("GET", "/api/vuln") == 2, w.asked                                                              # asked again: the screen shows what is true now
    w.close()


def test_data_fetched_ahead_is_used_once_and_only_for_ten_seconds(browser, site):
    w = Window(browser, site).open("home")
    w.pg.evaluate("window.__api = import('/static/js/api.js')")
    w.pg.evaluate("window.__api.then((m) => m.prefetch('/api/vuln/summary'))")
    deadline = time.time() + 15
    while time.time() < deadline and w.count("GET", "/api/vuln/summary") < 1:
        w.pg.wait_for_timeout(100)
    n = w.count("GET", "/api/vuln/summary")
    w.pg.evaluate("window.__api.then((m) => m.api('/api/vuln/summary'))")                                       # within the time: the answer fetched ahead is used
    w.pg.wait_for_timeout(500)
    assert w.count("GET", "/api/vuln/summary") == n
    w.pg.evaluate("window.__api.then((m) => m.api('/api/vuln/summary'))")                                       # and only once
    w.pg.wait_for_timeout(500)
    assert w.count("GET", "/api/vuln/summary") == n + 1
    w.pg.evaluate("window.__api.then((m) => { m.prefetch('/api/vuln/job'); })")
    w.pg.wait_for_timeout(500)
    m = w.count("GET", "/api/vuln/job")
    w.pg.evaluate("(() => { const real = Date.now; Date.now = () => real() + 11000; })()")                      # ten seconds later: too old to trust
    w.pg.evaluate("window.__api.then((m) => m.api('/api/vuln/job'))")
    w.pg.wait_for_timeout(500)
    assert w.count("GET", "/api/vuln/job") == m + 1
    w.close()


def test_a_person_who_asked_for_less_data_gets_no_extra_loading(browser, site):
    w = Window(browser, site, saveData=True).open("home")
    w.pg.wait_for_timeout(6000)
    w.pg.hover("#nav-security")
    w.pg.wait_for_timeout(1000)
    assert "security" not in w.modules() and "machines" not in w.modules()
    assert w.count("GET", "/api/vuln") == 0 and w.count("GET", "/api/vuln/job") == 0
    w.pg.click("#nav-security")
    w.pg.wait_for_selector("#vtab-vulns", timeout=15000)
    assert not w.errors, w.errors
    w.close()


def test_the_programs_files_come_gzipped_and_a_second_visit_is_answered_with_not_changed(browser, site):
    w = Window(browser, site).open("home")
    first = {u: (s, e) for u, s, e in w.statuses}
    assert first["/static/js/main.js"][1] == "gzip" and first["/static/css/app.css"][1] == "gzip"
    w.statuses.clear()
    w.pg.reload()
    w.pg.wait_for_selector(".nav.on", timeout=15000)
    again = {u: s for u, s, _ in w.statuses}
    assert again["/static/js/main.js"] == 304 and again["/static/css/app.css"] == 304, again                      # asked, and told nothing changed
    assert again["/api/system/info"] == 200
    assert not w.errors, w.errors
    w.close()
