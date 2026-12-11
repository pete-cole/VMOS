"""The New machine dialog in a real browser: while the list of systems on the internet is still being scanned, nothing under the person's hands is rebuilt or moved
(the Name box used to flash and take the focus back from "Who is it for?" every second)."""
import functools
import http.server
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "vmos" / "static"
JS = Path(__file__).parent / "js"


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.split("?")[0] == "/test/newmachine.html":
            body = (JS / "newmachine_page.html").read_bytes()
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


@pytest.fixture()
def page(site):
    pw = pytest.importorskip("playwright.sync_api")
    p = pw.sync_playwright().start()
    try:
        b = p.chromium.launch()
    except Exception as e:                                       # pragma: no cover
        p.stop()
        pytest.skip(f"no browser: {e}")
    pg = b.new_context(viewport={"width": 1200, "height": 1000}).new_page()
    pg.set_default_timeout(8000)
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.goto(site + "/test/newmachine.html")
    pg.wait_for_function("window.ready === true")
    yield pg
    b.close()
    p.stop()
    assert errors == []


def to_the_name_step(pg, then=None):
    pg.evaluate("window.open_()")
    pg.get_by_role("radio", name="Download an operating system").click()
    pg.get_by_role("button", name="Something else").click()
    pg.get_by_label("Installer address").fill("https://example.org/installer.iso")
    pg.get_by_role("button", name="Continue").click()
    pg.get_by_role("radio", name="Linux, BSD and most modern systems").click()
    if then:
        pg.evaluate(then)
    pg.get_by_role("button", name="Continue").click()
    pg.wait_for_selector("#mname")


def scans(pg):
    return pg.evaluate("window.calls.filter(u => u.startsWith('/api/catalog')).length")


def test_the_name_box_is_not_rebuilt_while_the_list_of_systems_keeps_scanning(page):
    to_the_name_step(page)
    page.fill("#mname", "Debian 13 box")
    page.evaluate("document.querySelector('#mname').__same = true")
    before = scans(page)
    page.wait_for_function(f"window.calls.filter(u => u.startsWith('/api/catalog')).length >= {before + 3}", timeout=9000)         # three more rounds of the scan
    assert page.evaluate("document.querySelector('#mname').__same === true")                              # still the very same box, nothing was repainted
    assert page.input_value("#mname") == "Debian 13 box"


def test_who_is_it_for_can_be_chosen_while_the_scan_goes_on_and_keeps_the_focus(page):
    to_the_name_step(page)
    page.fill("#mname", "Debian 13 box")
    page.focus("#mowner")                                                                                 # the person goes to the box, as a click does
    page.select_option("#mowner", "u2")
    before = scans(page)
    page.wait_for_function(f"window.calls.filter(u => u.startsWith('/api/catalog')).length >= {before + 3}", timeout=9000)
    assert page.input_value("#mowner") == "u2"                                                             # the choice stayed
    assert page.evaluate("document.activeElement && document.activeElement.id") == "mowner"                # and the focus was not given back to Name
    assert page.input_value("#mname") == "Debian 13 box"
    assert page.get_by_text("A private machine has its own key").is_visible()
    page.select_option("#mowner", "")                                                                     # and it can be changed back
    assert page.input_value("#mowner") == ""


def test_the_name_box_gets_the_focus_when_the_step_first_appears(page):
    to_the_name_step(page)
    page.wait_for_function("document.activeElement && document.activeElement.id === 'mname'")


def test_a_box_chosen_the_moment_the_page_appears_is_not_taken_back_by_the_late_focus_on_name(page):
    to_the_name_step(page, then="new MutationObserver((_, o) => { const b = document.querySelector('#mowner'); if (b && document.querySelector('#mname')) { b.focus(); o.disconnect(); } }).observe(document.body, { childList: true, subtree: true })")        # goes to the box the instant the page is drawn, before Name's own focus would arrive
    page.wait_for_timeout(300)
    assert page.evaluate("document.activeElement && document.activeElement.id") == "mowner"
