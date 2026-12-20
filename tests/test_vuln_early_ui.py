"""The Security page while a check is still running: a disk and a download can both be running at once, the heading follows the newest of them, and as soon as the check says it has
matched what it read (data_rev goes up) the page asks for the new answer and shows it, without waiting for the rest. Real browser, real program on made-up data; only the check's own
progress answers are scripted."""
import json
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import VOL, Site                                                  # noqa: E402

pytest.importorskip("playwright.sync_api")


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    s = Site(tmp_path_factory.mktemp("vearly") / "site", seed=True).start()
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


def step(name, state="running", text=""):
    return {"name": name, "state": state, "text": text, "at": 1_800_000_000}


def job(steps, rev=0, pct=30, state="running"):
    return {"id": "j1", "kind": "check", "title": "Checking for known weaknesses", "state": state, "started": 1_800_000_000, "finished": None, "steps": steps, "log": [], "pct": pct, "error": "",
            "detail": {}, "data_rev": rev, "result": None}


class Page:
    def __init__(self, browser, site):
        self.ctx = browser.new_context(viewport={"width": 1200, "height": 900}, ignore_https_errors=True)
        self.ctx.add_init_script("try { localStorage.setItem('vmos.tour', 'done'); } catch (e) {}")
        r = self.ctx.request.post(site.url + "/api/unlock", data=json.dumps({"volume_password": VOL}), headers={"X-VMOS": "1", "Content-Type": "application/json"})
        assert r.status == 200 or "already" in r.text().lower(), r.text()
        self.pg, self.site, self.errors, self.vuln_calls, self.script, self.polls = self.ctx.new_page(), site, [], 0, [], 0
        self.pg.on("pageerror", lambda e: self.errors.append(str(e)))
        self.pg.route("**/api/vuln/job", self._job)
        self.pg.route("**/api/vuln", self._vuln)

    def _job(self, route):
        j = self.script[min(self.polls, len(self.script) - 1)] if self.script else None
        self.polls += 1
        route.fulfill(status=200, content_type="application/json", body=json.dumps({"job": j}))

    def _vuln(self, route):
        if route.request.method == "GET" and route.request.url.split("?")[0].endswith("/api/vuln"):
            self.vuln_calls += 1
        route.continue_()

    def open(self):
        self.pg.goto(f"{self.site.url}/#/security")
        self.pg.wait_for_selector(".vhead", timeout=20000)
        return self

    def wait(self, fn, secs=20):
        end = time.time() + secs
        while time.time() < end:
            if fn():
                return True
            self.pg.wait_for_timeout(150)
        return False

    def close(self):
        self.ctx.close()


def test_the_heading_follows_the_newest_running_step_and_both_running_steps_show_their_text(browser, site):
    p = Page(browser, site)
    p.script = [job([step("Reading from its disk", "done", "Done"), step("Downloading CISA KEV", "running", "Reading advisory 24 of 786"), step("Reading Windows Server", "running", "Reading registry")], pct=40)]
    p.open()
    assert p.wait(lambda: p.pg.locator(".jobcard").count() == 1)
    head = p.pg.locator(".jobcard .hint").first.inner_text()
    assert head == "Reading registry", head                                           # the newest of the two running steps, not just the last one in the list
    items = p.pg.locator(".jobcard .jsteps li").all_inner_texts()
    assert any("Reading advisory 24 of 786" in t for t in items), items               # with two running at once each says what it is doing
    assert any("Reading registry" in t for t in items), items
    assert not p.errors, p.errors
    p.close()


def test_a_single_running_step_is_not_repeated_in_the_list(browser, site):
    p = Page(browser, site)
    p.script = [job([step("Reading from its disk", "done", "Done"), step("Downloading CISA KEV", "running", "Reading advisory 24 of 786")])]
    p.open()
    assert p.wait(lambda: p.pg.locator(".jobcard").count() == 1)
    assert p.pg.locator(".jobcard .hint").first.inner_text() == "Reading advisory 24 of 786"
    items = p.pg.locator(".jobcard .jsteps li").all_inner_texts()
    assert not any("Reading advisory 24 of 786" in t for t in items), items           # shown once, in the heading
    p.close()


def test_when_the_check_has_matched_what_it_read_the_page_loads_and_shows_the_new_answer(browser, site):
    p = Page(browser, site)
    run = [step("Reading from its disk", "done", "Done"), step("Downloading OSV.dev", "running", "Reading advisory 3 of 786")]
    p.script = [job(run, rev=0)] * 3 + [job(run + [step("Matching what was just read against what is already known", "done", "Done")], rev=1)]
    p.open()
    first = p.vuln_calls
    assert p.wait(lambda: p.polls >= 2)
    assert p.vuln_calls == first, "nothing new has been worked out yet, so the page does not ask again"
    assert p.wait(lambda: p.vuln_calls > first, 15), "data_rev went up and the page did not ask for the new answer"
    after = p.vuln_calls
    p.pg.wait_for_timeout(2500)                                                        # the number stays where it was, so it is asked for once, not on every poll
    assert p.vuln_calls == after, (first, after, p.vuln_calls)
    assert p.pg.locator(".jobcard").count() == 1                                        # the check is still shown running
    assert not p.errors, p.errors
    p.close()


def test_a_dialog_that_is_open_is_not_disturbed_by_the_early_answer(browser, site):
    p = Page(browser, site)
    run = [step("Reading from its disk", "done", "Done"), step("Downloading OSV.dev", "running", "Reading advisory 3 of 786")]
    p.script = [job(run, rev=0)] * 2 + [job(run, rev=1)]
    p.open()
    first = p.vuln_calls
    p.pg.evaluate("() => { const d = document.createElement('dialog'); d.id = 'probe'; d.textContent = 'open'; document.body.append(d); d.showModal(); }")
    assert p.wait(lambda: p.polls >= 4, 15)
    p.pg.wait_for_timeout(500)
    assert p.vuln_calls == first, "an open dialog must not be pulled out from under the person"
    assert p.pg.locator("#probe[open]").count() == 1
    p.close()


def test_the_page_says_when_advisory_details_are_still_being_read_in_the_background_and_when_that_stopped(browser, site):
    p = Page(browser, site)
    state = {"c": {"state": "running", "started": 1_800_000_000, "finished": 0, "left": 3200, "total": 4114, "text": "Reading advisory 64 of 3,200", "error": ""}}

    def vuln(route):
        if route.request.method == "GET" and route.request.url.split("?")[0].endswith("/api/vuln"):
            r = route.fetch()
            d = r.json()
            d["catchup"] = state["c"]
            route.fulfill(response=r, body=json.dumps(d), content_type="application/json")
        else:
            route.continue_()
    p.pg.route("**/api/vuln", vuln)
    p.open()
    p.pg.wait_for_selector("text=Still reading the details of")
    assert "advisories in the background" in p.pg.locator("main").inner_text() and "You can check, read or patch machines meanwhile" in p.pg.locator("main").inner_text()
    state["c"] = {"state": "error", "started": 1_800_000_000, "finished": 1_800_000_100, "left": 3000, "total": 4114, "text": "", "error": "The server answered 503."}
    p.pg.reload()
    p.pg.wait_for_selector("text=Reading the advisory details is paused")
    assert "The server answered 503. It tries again later." in p.pg.locator("main").inner_text()
    state["c"] = {"state": "done", "started": 1_800_000_000, "finished": 1_800_000_100, "left": 0, "total": 4114, "text": "", "error": ""}
    p.pg.reload()
    p.pg.wait_for_selector(".vhead")
    assert "in the background" not in p.pg.locator("main").inner_text()                  # nothing is said once it is done
    assert not p.errors, p.errors
    p.close()
