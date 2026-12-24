"""account.js in a real browser: the "Your two passwords" card (nothing else to check there beyond what test_dir_people_ui.py's admin-password
flow already exercises for other pages) and the activity log's wording of backup events. Backing up and archiving this server's own configuration
moved to the Backup and Disaster Recovery page -- see test_sysbackup_ui.py -- so this file now only covers what is still here."""
import functools
import http.server
import json
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "vmos" / "static"
JS = Path(__file__).parent / "js"
GB = 1 << 30
NOW = 1_800_000_000


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.split("?")[0] == "/test/account.html":
            body = (JS / "account_page.html").read_bytes()
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            return
        super().do_GET()


@pytest.fixture(scope="module")
def site():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(STATIC)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def open_page(site, events=()):
    pw = pytest.importorskip("playwright.sync_api")
    ctx = pw.sync_playwright().start()
    try:
        b = ctx.chromium.launch()
    except Exception as e:                                  # pragma: no cover
        ctx.stop()
        pytest.skip(f"no browser: {e}")
    pg = b.new_context(viewport={"width": 1100, "height": 1000}).new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))

    def handle(route):
        u = route.request.url
        if u.endswith("/api/audit"): out = {"events": list(events), "chain_ok": True}
        else: out = {}
        route.fulfill(status=200, content_type="application/json", body=json.dumps(out))
    pg.route("**/api/**", handle)
    pg.goto(site + "/test/account.html")
    pg.wait_for_function("window.ready === true")
    return pg, b, ctx, errors


@pytest.fixture()
def opened(site):
    made = []

    def make(events=()):
        r = open_page(site, events)
        made.append(r)
        return r[0]
    yield make
    for pg, b, ctx, errors in made:
        assert errors == []
        b.close()
        ctx.stop()


def test_the_passwords_card_points_at_the_new_page_for_backups(opened):
    pg = opened()
    t = pg.locator("#root").inner_text()
    assert "Your two passwords" in t
    assert "Backup and Disaster Recovery" in t                                    # the old Backups/Archive Backups cards moved there


def test_the_activity_log_words_a_skipped_a_tidied_and_a_failed_backup_event(opened):
    ev = [{"ts": NOW - 30, "event": "backup.skipped", "why": "There is not enough room for a backup: it needs about 6 GB."},
          {"ts": NOW - 20, "event": "backup.tidied", "removed": 3, "freed": 5 * GB, "skipped": "", "keep_days": 14},
          {"ts": NOW - 10, "event": "backup.tidy_failed", "err": "disk full"}]
    pg = opened(ev)
    pg.get_by_text("Show activity").click()
    pg.fill("dialog.modal.admin input[type=password]", "admin-pw-1")
    pg.click("dialog.modal.admin .mf .btn.admin")
    pg.wait_for_selector(".ev")
    t = pg.locator(".tl").inner_text()
    assert "weekly backup was not made" in t and "not enough room" in t
    assert "merged into the next one (3 removed" in t
    assert "Tidying old backups stopped: disk full" in t
    assert "backup.tidied" not in t and "backup.skipped" not in t
