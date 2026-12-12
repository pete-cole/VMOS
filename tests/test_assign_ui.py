"""Assigning a machine to a person from the Machines page, in a real browser with the server's answers made up: who can be chosen, the warning, the admin
password, the progress, the recovery code shown once, and what is said when it cannot be done."""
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
PEOPLE = [{"id": "u1", "name": "alice", "display": "Alice Adams", "disabled": 0}, {"id": "u2", "name": "bob", "display": "", "disabled": 0}, {"id": "u3", "name": "gone", "display": "", "disabled": 1}]


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.split("?")[0] == "/test/assign.html":
            body = (JS / "assign_page.html").read_bytes()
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
    def __init__(self):
        self.calls, self.polls, self.start_error = [], 0, None
        self.script = [{"status": "copying", "pct": 40}, {"status": "done", "pct": 100, "recovery_code": "ABCDEFGH-IJKLMNOP-QRSTUVWX-YZ234567"}]

    def handle(self, route):
        r = route.request
        u = urlparse(r.url)
        self.calls.append({"method": r.method, "path": u.path, "csrf": r.headers.get("x-vmos"), "body": json.loads(r.post_data) if r.method == "POST" and r.post_data else None})
        ok = lambda o, status=200: route.fulfill(status=status, content_type="application/json", body=json.dumps(o))          # noqa: E731
        if u.path == "/api/users":
            return ok({"users": PEOPLE, "sessions": []})
        if u.path == "/api/vms":
            return ok({"vms": [], "active": None, "last": None})
        if u.path == "/api/downloads":
            return ok({"jobs": []})
        m = re.fullmatch(r"/api/vms/(\w+)/assign", u.path)
        if m and r.method == "POST":
            if self.start_error:
                return ok({"error": self.start_error}, 400)
            return ok({"status": "copying", "pct": 0, "to_name": "alice"})
        if m and r.method == "GET":
            j = self.script[min(self.polls, len(self.script) - 1)]
            self.polls += 1
            return ok({**j, "to_name": "alice", "error": j.get("error", "")})
        if m and r.method == "DELETE":
            return ok({"ok": True})
        return ok({}, 404)


@pytest.fixture()
def page(site):
    pw = pytest.importorskip("playwright.sync_api")
    p = pw.sync_playwright().start()
    try:
        b = p.chromium.launch()
    except Exception as e:                                  # pragma: no cover
        p.stop()
        pytest.skip(f"no browser: {e}")
    pg = b.new_page(viewport={"width": 1100, "height": 900})
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    srv = Server()
    pg.route(re.compile(r".*/api/.*"), srv.handle)
    pg.goto(site + "/test/assign.html")
    pg.wait_for_function("window.ready === true")
    yield pg, srv
    b.close(); p.stop()
    assert errors == []


def card(pg, name):
    return pg.locator(".mcard", has=pg.locator(f"h3:text-is('{name}')"))


def menu_items(pg, name):
    c = card(pg, name)
    c.locator("button[aria-label='Machine menu']").click()
    items = pg.evaluate("() => [...document.querySelectorAll('body > [role=menu] [role=menuitem]')].filter(b => b.style.display !== 'none').map(b => b.textContent.trim())")      # the open menu sits on the page body, above every card
    pg.keyboard.press("Escape")
    pg.mouse.click(5, 5)
    return items


def approve(pg, pw="test-admin-pw"):
    pg.wait_for_selector("dialog[open] input[type=password]")
    pg.fill("dialog[open] input[type=password]", pw)
    pg.click("dialog[open] button:has-text('Approve')")


def open_assign(pg, name="Staged desk"):
    card(pg, name).locator("button[aria-label='Machine menu']").click()
    pg.locator("body > [role=menu] [role=menuitem]:has-text('Assign to a person')").click()


def test_only_machines_that_can_be_assigned_offer_it(page):
    pg, srv = page
    assert "Assign to a person…" in menu_items(pg, "Staged desk") and "Recover with a code…" not in menu_items(pg, "Staged desk")
    assert "Assign to a person…" not in menu_items(pg, "Alice PC") and "Recover with a code…" in menu_items(pg, "Alice PC")      # already someone's
    assert "Assign to a person…" not in menu_items(pg, "Gold image")                                                          # shared on purpose


def test_the_dialog_lists_people_who_can_sign_in_and_warns_what_the_operator_loses(page):
    pg, srv = page
    open_assign(pg)
    pg.wait_for_selector("dialog[open] #assign-who")
    assert pg.eval_on_selector_all("#assign-who option", "os => os.map(o => o.textContent)") == ["Alice Adams (alice)", "bob"]          # a disabled person is not offered
    assert pg.is_checked("#assign-rec")
    t = pg.inner_text("dialog[open]")
    assert "cannot open, watch, search" in t and "lost for good if they forget their password" in t and "Take any backup you want first" in t
    pg.click("dialog[open] button:has-text('Cancel')")
    assert not [c for c in srv.calls if c["method"] == "POST"]                                                                      # nothing was started


def test_assigning_asks_for_the_admin_password_shows_progress_and_the_recovery_code_once(page):
    pg, srv = page
    open_assign(pg)
    pg.select_option("#assign-who", "u2")
    pg.click("dialog[open] button:has-text('Assign')")
    approve(pg)
    pg.wait_for_selector("dialog[open] [role=progressbar]", state="visible")
    pg.wait_for_selector("dialog[open] .codebox", timeout=15000)
    t = pg.inner_text("dialog[open]")
    assert "now belongs to bob" in t and "ABCDEFGH-IJKLMNOP-QRSTUVWX-YZ234567" in t and "shown only now" in t
    start = [c for c in srv.calls if c["method"] == "POST" and c["path"] == "/api/vms/v1/assign"]
    assert len(start) == 1 and start[0]["csrf"] == "1"
    assert start[0]["body"] == {"user": "u2", "recovery": True, "admin_password": "test-admin-pw"}
    assert not pg.query_selector("dialog[open] button:has-text('Cancel')")                      # it cannot be abandoned half way: only Done is left
    pg.click("dialog[open] button:has-text('Done')")
    pg.wait_for_selector("dialog[open]", state="detached")
    for _ in range(40):
        if [c for c in srv.calls if c["method"] == "DELETE" and c["path"] == "/api/vms/v1/assign"]:
            break
        pg.wait_for_timeout(50)
    assert [c for c in srv.calls if c["method"] == "DELETE" and c["path"] == "/api/vms/v1/assign"]          # the finished job is cleared away


def test_no_recovery_code_is_asked_for_when_the_box_is_cleared(page):
    pg, srv = page
    srv.script = [{"status": "done", "pct": 100, "has_code": False}]
    open_assign(pg)
    pg.uncheck("#assign-rec")
    pg.click("dialog[open] button:has-text('Assign')")
    approve(pg)
    pg.wait_for_selector("dialog[open] button:has-text('Done')", timeout=15000)
    assert not pg.query_selector("dialog[open] .codebox")
    body = [c for c in srv.calls if c["method"] == "POST" and c["path"] == "/api/vms/v1/assign"][0]["body"]
    assert body["recovery"] is False and body["user"] == "u1"


def test_a_refusal_from_the_server_is_shown_and_the_dialog_stays_open_to_try_again(page):
    pg, srv = page
    srv.start_error = "That password is not right."
    open_assign(pg)
    pg.click("dialog[open] button:has-text('Assign')")
    approve(pg)
    pg.wait_for_selector(".toast:has-text('not right')", timeout=5000)
    assert pg.is_visible("dialog[open] #assign-who") and pg.is_enabled("#assign-who") and pg.is_visible("dialog[open] button:has-text('Assign')")


def test_a_failed_sealing_says_so_and_can_be_closed(page):
    pg, srv = page
    srv.script = [{"status": "error", "pct": 63, "error": "The machine could not be sealed for that person. Nothing was changed. Ask your administrator to try again."}]
    open_assign(pg)
    pg.click("dialog[open] button:has-text('Assign')")
    approve(pg)
    pg.wait_for_selector("dialog[open] .chip.bad", timeout=15000)
    assert "Nothing was changed" in pg.inner_text("dialog[open]") and not pg.query_selector("dialog[open] .codebox")
    pg.click("dialog[open] button:has-text('Close')")
    pg.wait_for_selector("dialog[open]", state="detached")


def test_a_machine_that_is_awake_or_frozen_is_not_opened_for_assignment(page):
    pg, srv = page
    open_assign(pg, "Frozen box")
    pg.wait_for_selector(".toast:has-text('frozen')")
    assert not pg.query_selector("dialog[open]")
    pg.goto(pg.url + "?active=v1")
    pg.wait_for_function("window.ready === true")
    open_assign(pg, "Staged desk")
    pg.wait_for_selector(".toast:has-text('Switch the machine off')")
    assert not pg.query_selector("dialog[open]") and not [c for c in srv.calls if c["path"] == "/api/users"]


def test_a_machine_being_sealed_shows_it_and_offers_no_start_button(page):
    pg, srv = page
    c = card(pg, "Being sealed")
    assert "Handing over" in c.inner_text() and "41%" in c.inner_text() and "bob" in c.inner_text()
    assert not c.locator("button:has-text('Start')").count()
