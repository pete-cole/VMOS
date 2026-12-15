"""Rolling back from the Restore points page, in a real browser with the server's answers made up: the page shows the step, how far, how long is left, keeps the Restore buttons
off while it runs, finds a rollback that was already running, and says what happened at the end."""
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
STEPS = [{"id": i, "label": a, "about": b} for i, a, b in (("check", "Checking the saved changes", "Read and checked first."), ("keep", "Keeping the disk as it is now", "So it can be undone."), ("write", "Putting the old contents back", "The long part."),
                                                          ("flush", "Making sure it is all on the drive", "Almost there."), ("index", "Updating the file list", "Last step."))]
SNAPS = [{"id": f"s{i}", "created": 1_800_000_000 - i * 3600, "kind": k, "protected": False} for i, k in enumerate(("auto", "pre-patch", "manual", "auto"))]


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.split("?")[0] == "/test/restore.html":
            body = (JS / "restore_page.html").read_bytes()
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


def job(**kw):
    base = {"status": "running", "vm": "v1", "vm_name": "Server 2025", "sid": "s1", "step": "check", "done": 0, "total": 1, "pct": 0, "eta": None, "error": "", "elapsed": 3, "steps": STEPS}
    return {**base, **kw}


class Server:
    def __init__(self):
        self.calls, self.polls = [], 0
        self.script = []                                    # what GET .../rollback answers, one after the other (the last one stays)
        self.start_error = None

    def handle(self, route):
        r = route.request
        u = urlparse(r.url)
        self.calls.append({"method": r.method, "path": u.path, "csrf": r.headers.get("x-vmos")})
        ok = lambda o, status=200: route.fulfill(status=status, content_type="application/json", body=json.dumps(o))          # noqa: E731
        if u.path == "/api/vms":
            return ok({"vms": [{"id": "v1", "name": "Server 2025", "state": "dormant", "private": False}, {"id": "v2", "name": "Desk", "state": "dormant", "private": False}], "active": None, "last": None})
        if re.fullmatch(r"/api/vms/\w+/snapshots", u.path):
            return ok({"snapshots": SNAPS})
        if re.fullmatch(r"/api/vms/v[2-9]/rollback", u.path):
            return ok({"job": None})
        if u.path == "/api/vms/v1/rollback" and r.method == "GET":
            j = self.script[min(self.polls, len(self.script) - 1)] if self.script else None
            self.polls += 1
            return ok({"job": j})
        if u.path == "/api/vms/v1/snapshots/s1/rollback" and r.method == "POST":
            if self.start_error:
                return ok({"error": self.start_error}, 400)
            self.script = self.script or [job(pct=2)]
            return ok({"job": job()})
        if u.path == "/api/vms/v1/rollback/clear" or u.path == "/api/vms/v1/open":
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
    pg = b.new_page(viewport={"width": 1100, "height": 1000})
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))

    def start(srv):
        pg.route(re.compile(r".*/api/.*"), srv.handle)
        pg.goto(site + "/test/restore.html")
        pg.wait_for_function("window.ready === true")
    yield pg, start
    b.close(); p.stop()
    assert errors == []


def text(pg, sel=".roll"):
    return pg.inner_text(sel)


def test_the_estimate_is_said_in_plain_words(page):
    pg, start = page
    start(Server())
    got = pg.evaluate("() => [null, 5, 60, 300, 3000, 5400, 7200, 9000].map((s) => window.fmt.left(s))")
    assert got == ["Working out how long this takes…", "A few more seconds", "About a minute left", "About 5 minutes left", "About 50 minutes left", "About 1 h 30 min left", "About 2 h left", "About 2 h 30 min left"]
    assert pg.evaluate("() => [0, 45, 60, 192, 3725, 7260].map((s) => window.fmt.span(s))") == ["0 s", "45 s", "1 min 0 s", "3 min 12 s", "1 h 2 min", "2 h 1 min"]


def test_nothing_is_shown_when_nothing_is_being_rolled_back(page):
    pg, start = page
    start(Server())
    pg.wait_for_selector(".slot button:has-text('Restore')")
    assert not pg.query_selector(".card.roll") and pg.is_enabled(".slot button:has-text('Restore') >> nth=0")


def test_a_rollback_shows_its_steps_how_far_and_how_long_is_left_then_offers_to_start_the_machine(page):
    pg, start = page
    srv = Server()
    start(srv)
    pg.wait_for_selector(".slot button:has-text('Restore')")
    srv.script = [job(pct=4), job(step="check", pct=20, eta=None, elapsed=6),
                  job(step="write", pct=55, eta=300, elapsed=140), job(status="done", step="done", pct=100, eta=0, elapsed=245)]
    pg.click(".slot button:has-text('Restore') >> nth=1")
    pg.wait_for_selector("dialog[open]")
    assert "how far it has got and how long is left" in pg.inner_text("dialog[open]")
    pg.click("dialog[open] button:has-text('Restore')")
    pg.wait_for_selector(".card.roll [role=progressbar]")
    assert [c for c in srv.calls if c["method"] == "POST" and c["path"] == "/api/vms/v1/snapshots/s1/rollback"][0]["csrf"] == "1"
    pg.wait_for_selector(".roll:has-text('Working out how long this takes')", timeout=10000)
    assert "Rolling back Server 2025" in text(pg) and "Checking the saved changes" in text(pg)
    assert pg.is_disabled(".slot button:has-text('Restore') >> nth=0")                      # nothing else can be started meanwhile
    pg.wait_for_selector(".roll:has-text('About 5 minutes left')", timeout=10000)
    t = text(pg)
    assert "55%" in t and "2 min 20 s so far" in t and "cannot be started until this is finished" in t and "You can leave this page" in t
    assert pg.get_attribute(".roll [role=progressbar]", "aria-valuenow") == "55"
    assert pg.eval_on_selector_all(".roll .steps li", "ls => ls.map(l => l.className)") == ["done", "done", "now", "", ""]          # what is finished, what is happening, what is still to come
    assert pg.get_attribute(".roll .steps li.now", "aria-current") == "step" and "The long part." in text(pg, ".roll .steps li.now")
    pg.wait_for_selector(".roll:has-text('is back at that moment')", timeout=10000)
    t = text(pg)
    assert "The rollback took 4 min 5 s" in t and "can be started now" in t
    assert pg.is_enabled(".slot button:has-text('Restore') >> nth=0")
    pg.click(".roll button:has-text('Start Server 2025')")
    pg.wait_for_selector(".card.roll", state="detached")
    for _ in range(40):
        if any(c["path"] == "/api/vms/v1/rollback/clear" for c in srv.calls) and any(c["path"] == "/api/vms/v1/open" for c in srv.calls):
            break
        pg.wait_for_timeout(50)
    assert any(c["path"] == "/api/vms/v1/rollback/clear" for c in srv.calls) and any(c["path"] == "/api/vms/v1/open" for c in srv.calls)


def test_a_rollback_that_was_already_running_is_found_again_when_the_page_is_opened(page):
    pg, start = page
    srv = Server()
    srv.script = [job(step="write", pct=61, eta=80, elapsed=500)]
    start(srv)
    pg.wait_for_selector(".roll:has-text('About a minute left')", timeout=10000)
    assert "61%" in text(pg) and "8 min 20 s so far" in text(pg)
    assert pg.is_disabled(".slot button:has-text('Restore') >> nth=0")
    pg.click("button:has-text('Desk')")                                                    # another machine: nothing is shown for it
    pg.wait_for_selector(".card.roll", state="detached")


def test_a_failed_rollback_says_why_and_can_be_closed(page):
    pg, start = page
    srv = Server()
    srv.script = [job(status="error", error="A saved change in this restore point failed its check, so the restore point is damaged. Nothing on the disk was changed.", elapsed=12)]
    start(srv)
    pg.wait_for_selector(".card.roll.error")
    assert "did not finish" in text(pg) and "Nothing on the disk was changed" in text(pg)
    assert pg.is_enabled(".slot button:has-text('Restore') >> nth=0")
    pg.click(".roll button:has-text('Close')")
    pg.wait_for_selector(".card.roll", state="detached")
    assert any(c["path"] == "/api/vms/v1/rollback/clear" for c in srv.calls)


def test_a_refusal_when_starting_is_shown_and_no_panel_appears(page):
    pg, start = page
    srv = Server()
    srv.start_error = "Another machine is being rolled back. Wait for it to finish."
    start(srv)
    pg.wait_for_selector(".slot button:has-text('Restore')")
    pg.click(".slot button:has-text('Restore') >> nth=1")
    pg.click("dialog[open] button:has-text('Restore')")
    pg.wait_for_selector(".toast:has-text('Another machine is being rolled back')", timeout=5000)
    assert not pg.query_selector(".card.roll")
