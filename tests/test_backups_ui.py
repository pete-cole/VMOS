"""The Backups card in a real browser, with the server's answers made up: a set that was never finished is marked, the restore commands list the sets oldest first up to the
last finished one, and the activity log words the three new backup events."""
import functools
import http.server
import json
import threading
from pathlib import Path
from urllib.parse import urlparse

import pytest

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "vmos" / "static"
JS = Path(__file__).parent / "js"
GB = 1 << 30
NOW = 1_800_000_000


def sets(*rows):
    """Newest first, as the server lists them: (name, complete)."""
    return [{"name": n, "size": GB * (i + 1), "mtime": NOW - i * 3600, "complete": c} for i, (n, c) in enumerate(rows)]


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.split("?")[0] == "/test/backups.html":
            body = (JS / "backups_page.html").read_bytes()
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            return
        super().do_GET()


@pytest.fixture(scope="module")
def site():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(STATIC)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


DEST = {"id": "system", "name": "This server's main drive", "kind": "system", "mount": "", "eligible": True, "why_not": "", "selected": False}


def archive_status(**over):
    return {"destination": "", "last": 0, "due": False, "cleanup_due": False, "uncovered": [], "job": {"running": False, "error": "", "name": "", "started": 0, "finished": 0}, **over}


def open_page(site, listing, events=(), archive=None, destinations=None):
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
        u = urlparse(route.request.url)
        if u.path == "/api/backups": out = {"backups": listing}
        elif u.path == "/api/audit": out = {"events": list(events), "chain_ok": True}
        elif u.path == "/api/backuparchive/status": out = archive if archive is not None else archive_status()
        elif u.path == "/api/backuparchive/destinations": out = {"destinations": destinations if destinations is not None else [DEST]}
        else: out = {}
        route.fulfill(status=200, content_type="application/json", body=json.dumps(out))
    pg.route("**/api/**", handle)
    pg.goto(site + "/test/backups.html")
    pg.wait_for_function("window.ready === true")
    return pg, b, ctx, errors


@pytest.fixture()
def opened(site):
    made = []

    def make(listing, events=(), archive=None, destinations=None):
        r = open_page(site, listing, events, archive, destinations)
        made.append(r)
        return r[0]
    yield make
    for pg, b, ctx, errors in made:
        assert errors == []
        b.close()
        ctx.stop()


def test_a_set_that_was_never_finished_says_so_and_the_finished_ones_do_not(opened):
    pg = opened(sets(("20261216-211842-098", False), ("20261216-195456-939", True)))
    pg.wait_for_selector(".libitem")
    items = pg.locator(".libitem").all_inner_texts()
    assert len(items) == 2
    assert "unfinished" in items[0] and "merged into the next backup" in items[0]
    assert "unfinished" not in items[1]


def test_the_card_says_once_a_week_and_two_weeks_are_kept(opened):
    pg = opened(sets(("20261216-195456-939", True)))
    pg.wait_for_selector(".libitem")
    t = pg.locator("#root").inner_text()
    assert "once a week" in t and "last two weeks" in t


def test_the_restore_commands_list_the_sets_oldest_first_and_stop_at_the_last_finished_one(opened):
    pg = opened(sets(("20261216-211842-098", False), ("20261216-195456-939", True), ("20261209-195456-686", True), ("20261209-195017-026", True)))
    pg.wait_for_selector(".libitem")
    pg.get_by_text("Advanced: use a terminal instead").click()
    cmd = pg.locator(".codebox").inner_text()
    a, b, c = (cmd.index(n) for n in ("20261209-195017-026", "20261209-195456-686", "20261216-195456-939"))
    assert a < b < c
    assert "20261216-211842-098" not in cmd                                          # the unfinished one is last, so it cannot end the chain


def test_an_unfinished_set_in_the_middle_is_still_listed_because_a_later_finished_set_follows_it(opened):
    pg = opened(sets(("20261216-195456-939", True), ("20261216-190000-001", False), ("20261209-195456-686", True)))
    pg.wait_for_selector(".libitem")
    pg.get_by_text("Advanced: use a terminal instead").click()
    cmd = pg.locator(".codebox").inner_text()
    assert cmd.index("20261209-195456-686") < cmd.index("20261216-190000-001") < cmd.index("20261216-195456-939")


def test_with_no_finished_set_there_are_no_restore_commands(opened):
    pg = opened(sets(("20261216-211842-098", False)))
    pg.wait_for_selector(".libitem")
    pg.get_by_text("Advanced: use a terminal instead").click()
    pg.wait_for_selector(".toast, #toasts *")
    assert "no finished backup" in pg.locator("#toasts").inner_text()
    assert pg.locator(".codebox").count() == 0


def test_archive_backups_destination_picker_lists_the_system_drive(opened):
    pg = opened(sets(("20261216-195456-939", True)))
    pg.wait_for_selector("select")
    opts = pg.locator("select option").all_inner_texts()
    assert any("This server's main drive" in o for o in opts)
    assert "Choose a destination to turn this on." in pg.locator("#root").inner_text()


def test_archive_backups_warns_about_machines_with_no_other_coverage(opened):
    pg = opened(sets(("20261216-195456-939", True)), archive=archive_status(destination="system", uncovered=["dev-box"]))
    pg.wait_for_selector(".libitem")
    t = pg.locator("#root").inner_text()
    assert "Not backed up anywhere else" in t and "dev-box" in t


def test_archive_backups_cleanup_reminder_can_be_dismissed(opened):
    pg = opened(sets(("20261216-195456-939", True)), archive=archive_status(destination="system", cleanup_due=True))
    pg.wait_for_selector(".libitem")
    assert "Time to review old backup archives" in pg.locator("#root").inner_text()
    acked = []
    pg.route("**/api/backuparchive/cleanup-ack", lambda route: (acked.append(1), route.fulfill(status=200, content_type="application/json", body="{}")))
    pg.get_by_text("Remind me in 3 months").click()
    pg.wait_for_timeout(300)
    assert acked == [1]


def test_the_activity_log_words_a_skipped_a_tidied_and_a_failed_backup_event(opened):
    ev = [{"ts": NOW - 30, "event": "backup.skipped", "why": "There is not enough room for a backup: it needs about 6 GB."},
          {"ts": NOW - 20, "event": "backup.tidied", "removed": 3, "freed": 5 * GB, "skipped": "", "keep_days": 14},
          {"ts": NOW - 10, "event": "backup.tidy_failed", "err": "disk full"}]
    pg = opened(sets(("20261216-195456-939", True)), ev)
    pg.get_by_text("Show activity").click()
    pg.fill("dialog.modal.admin input[type=password]", "admin-pw-1")
    pg.click("dialog.modal.admin .mf .btn.admin")
    pg.wait_for_selector(".ev")
    t = pg.locator(".tl").inner_text()
    assert "weekly backup was not made" in t and "not enough room" in t
    assert "merged into the next one (3 removed" in t
    assert "Tidying old backups stopped: disk full" in t
    assert "backup.tidied" not in t and "backup.skipped" not in t
