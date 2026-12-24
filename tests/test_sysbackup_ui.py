"""YadoOne System Backup and DR, and Archive System Backups -- the two cards moved onto the Backup and Disaster Recovery page from the old
"Passwords & backups" tab on Security and Vulnerabilities -- in a real browser, with the server's answers made up: a set that was never finished
is marked, the restore commands list the sets oldest first up to the last finished one, archiving shows a progress bar and can be cancelled, and
Manage archives lists and deletes a remote archive."""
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
        if self.path.split("?")[0] == "/test/sysbackup.html":
            body = (JS / "sysbackup_page.html").read_bytes()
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
    job = {"status": "idle", "error": "", "name": "", "started": 0, "finished": 0, "pct": None, "running": False}
    job.update(over.pop("job", {}))
    return {"destination": "", "last": 0, "due": False, "cleanup_due": False, "uncovered": [], "job": job, **over}


def open_page(site, listing, archive=None, destinations=None, run_routes=None):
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
        if run_routes and u.path in run_routes:
            run_routes[u.path](route)
            return
        if u.path == "/api/backups": out = {"backups": listing}
        elif u.path == "/api/backuparchive/status": out = archive if archive is not None else archive_status()
        elif u.path == "/api/backuparchive/destinations": out = {"destinations": destinations if destinations is not None else [DEST]}
        else: out = {}
        route.fulfill(status=200, content_type="application/json", body=json.dumps(out))
    pg.route("**/api/**", handle)
    pg.goto(site + "/test/sysbackup.html")
    pg.wait_for_function("window.ready === true")
    return pg, b, ctx, errors


@pytest.fixture()
def opened(site):
    made = []

    def make(listing, archive=None, destinations=None, run_routes=None):
        r = open_page(site, listing, archive, destinations, run_routes)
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


def test_the_card_is_named_yadoone_system_backup_and_dr_and_says_once_a_week(opened):
    pg = opened(sets(("20261216-195456-939", True)))
    pg.wait_for_selector(".libitem")
    t = pg.locator("#root").inner_text()
    assert "YadoOne System Backup and DR" in t
    assert "once a week" in t and "last two weeks" in t


def test_the_restore_commands_list_the_sets_oldest_first_and_stop_at_the_last_finished_one(opened):
    pg = opened(sets(("20261216-211842-098", False), ("20261216-195456-939", True), ("20261209-195456-686", True), ("20261209-195017-026", True)))
    pg.wait_for_selector(".libitem")
    pg.get_by_text("Email terminal command for DR use").click()
    cmd = pg.locator(".codebox").inner_text()
    a, b, c = (cmd.index(n) for n in ("20261209-195017-026", "20261209-195456-686", "20261216-195456-939"))
    assert a < b < c
    assert "20261216-211842-098" not in cmd                                          # the unfinished one is last, so it cannot end the chain


def test_with_no_finished_set_there_are_no_restore_commands(opened):
    pg = opened(sets(("20261216-211842-098", False)))
    pg.wait_for_selector(".libitem")
    pg.get_by_text("Email terminal command for DR use").click()
    pg.wait_for_selector(".toast, #toasts *")
    assert "no finished backup" in pg.locator("#toasts").inner_text()
    assert pg.locator(".codebox").count() == 0


def test_emailing_the_runbook_needs_an_address_first(opened):
    pg = opened(sets(("20261216-195456-939", True)))
    pg.wait_for_selector(".libitem")
    pg.get_by_text("Email terminal command for DR use").click()
    pg.wait_for_selector(".codebox")
    pg.get_by_role("button", name="Send").click()
    pg.wait_for_selector(".toast, #toasts *")
    assert "Enter an e-mail address first" in pg.locator("#toasts").inner_text()
    assert pg.locator("input[aria-label='Admin password']").count() == 0               # no admin prompt without an address


def test_emailing_the_runbook_asks_for_the_admin_password_then_sends_it(opened):
    posted = []

    def email_route(route):
        posted.append(json.loads(route.request.post_data or "{}"))
        route.fulfill(status=200, content_type="application/json", body=json.dumps({"ok": True}))

    pg = opened(sets(("20261216-195456-939", True)), run_routes={"/api/backup/dr-runbook/email": email_route})
    pg.wait_for_selector(".libitem")
    pg.get_by_text("Email terminal command for DR use").click()
    pg.wait_for_selector(".codebox")
    pg.fill("input[type=email]", "ops@example.com")
    pg.get_by_role("button", name="Send").click()
    pg.wait_for_selector("input[aria-label='Admin password']")
    pg.fill("input[aria-label='Admin password']", "Whatever-Pw-1!")
    pg.click("button:has-text('Approve')")
    pg.wait_for_function("document.querySelector('#toasts') && document.querySelector('#toasts').innerText.includes('Sent to')")
    assert "Sent to ops@example.com" in pg.locator("#toasts").inner_text()
    assert posted and posted[0]["to"] == "ops@example.com" and posted[0]["admin_password"] == "Whatever-Pw-1!"


def test_emailing_the_runbook_shows_the_servers_own_error(opened):
    def email_route(route):
        route.fulfill(status=400, content_type="application/json", body=json.dumps({"error": "Mail is not set up yet."}))

    pg = opened(sets(("20261216-195456-939", True)), run_routes={"/api/backup/dr-runbook/email": email_route})
    pg.wait_for_selector(".libitem")
    pg.get_by_text("Email terminal command for DR use").click()
    pg.wait_for_selector(".codebox")
    pg.fill("input[type=email]", "ops@example.com")
    pg.get_by_role("button", name="Send").click()
    pg.wait_for_selector("input[aria-label='Admin password']")
    pg.fill("input[aria-label='Admin password']", "Whatever-Pw-1!")
    pg.click("button:has-text('Approve')")
    pg.wait_for_selector(".toast, #toasts *")
    assert "Mail is not set up yet." in pg.locator("#toasts").inner_text()


def test_the_card_is_named_archive_system_backups_and_lists_the_system_drive(opened):
    pg = opened(sets(("20261216-195456-939", True)))
    pg.wait_for_selector("select")
    t = pg.locator("#root").inner_text()
    assert "Archive System Backups" in t
    opts = pg.locator("select option").all_inner_texts()
    assert any("This server's main drive" in o for o in opts)
    assert "Choose a destination to turn this on." in t


def test_archive_warns_about_machines_with_no_other_coverage(opened):
    pg = opened(sets(("20261216-195456-939", True)), archive=archive_status(destination="system", uncovered=["dev-box"]))
    pg.wait_for_selector(".libitem")
    t = pg.locator("#root").inner_text()
    assert "Not backed up anywhere else" in t and "dev-box" in t


def test_archive_cleanup_reminder_can_be_dismissed(opened):
    pg = opened(sets(("20261216-195456-939", True)), archive=archive_status(destination="system", cleanup_due=True))
    pg.wait_for_selector(".libitem")
    assert "Time to review old backup archives" in pg.locator("#root").inner_text()
    acked = []
    pg.route("**/api/backuparchive/cleanup-ack", lambda route: (acked.append(1), route.fulfill(status=200, content_type="application/json", body="{}")))
    pg.get_by_text("Remind me in 3 months").click()
    pg.wait_for_timeout(300)
    assert acked == [1]


def test_archiving_shows_a_progress_bar_and_then_a_cancel_button_works(opened):
    """Pressing "Archive now" polls the status endpoint; while it is running the page shows a percentage and a Cancel button rather than the
    plain disabled "Archiving..." label it used to. Cancelling calls the cancel endpoint and the bar disappears once the job is no longer
    running -- the server side of "the destination is cleaned up" is covered in tests/test_backuparchive.py; this only checks the page asks for
    it and reacts to the status flipping to "cancelled"."""
    calls = {"run": 0, "cancel": 0, "polls": 0}
    state = {"job": {"status": "idle", "error": "", "name": "", "started": 0, "finished": 0, "pct": None, "running": False}}

    def run(route):
        calls["run"] += 1
        state["job"] = {"status": "running", "error": "", "name": "", "started": NOW, "finished": 0, "pct": 10, "running": True}
        route.fulfill(status=200, content_type="application/json", body=json.dumps({k: v for k, v in state["job"].items()}))

    def cancel(route):
        calls["cancel"] += 1
        state["job"]["status"] = "cancelled"
        state["job"]["running"] = False
        route.fulfill(status=200, content_type="application/json", body=json.dumps({"ok": True}))

    def status(route):
        calls["polls"] += 1
        route.fulfill(status=200, content_type="application/json", body=json.dumps(archive_status(destination="system", job=state["job"])))

    pg = opened(sets(("20261216-195456-939", True)), archive=archive_status(destination="system"),
                run_routes={"/api/backuparchive/run": run, "/api/backuparchive/status": status, "/api/backuparchive/cancel": cancel})
    pg.wait_for_selector("text=Archive now")
    pg.get_by_text("Archive now", exact=True).click()
    pg.wait_for_selector("dialog[open] input[type=password]")                         # archiveNow() asks for the admin password first
    pg.fill("dialog[open] input[type=password]", "admin-pw-1")
    pg.keyboard.press("Enter")
    pg.wait_for_selector("[role=progressbar]")
    assert "10%" in pg.locator("#root").inner_text()
    assert calls["run"] == 1

    pg.get_by_role("button", name="Cancel").click()
    pg.wait_for_selector("dialog[open]:has-text('Cancel this archive')")              # cancelArchive() confirms, then also asks for the admin password
    pg.get_by_role("button", name="Cancel archive").click()
    pg.wait_for_selector("dialog[open] input[type=password]")
    pg.fill("dialog[open] input[type=password]", "admin-pw-1")
    pg.keyboard.press("Enter")
    pg.wait_for_selector("text=Archive now")          # the busy state (bar + Cancel) is gone and the plain "Archive now" button is back
    assert calls["cancel"] == 1
    assert pg.locator("[role=progressbar]").count() == 0


def test_manage_archives_lists_and_deletes_a_remote_archive(opened):
    """Manage archives already lists and deletes from the real destination on the backend (tests/test_backuparchive.py); this just checks the
    moved UI still opens it, shows what is listed, and calls delete for the one picked."""
    listed = [{"name": "YadoOne Backup_2026-12-01_00-00-00-ab12.yobk", "mtime": NOW - 86400, "size": 2 * GB}]
    deleted = []

    def archive_list(route):
        route.fulfill(status=200, content_type="application/json", body=json.dumps({"archives": listed}))

    def archive_delete(route):
        import json as j
        body = j.loads(route.request.post_data)
        deleted.append(body["name"])
        route.fulfill(status=200, content_type="application/json", body=json.dumps({"ok": True}))

    pg = opened(sets(("20261216-195456-939", True)), archive=archive_status(destination="system"),
                run_routes={"/api/backuparchive/list": archive_list, "/api/backuparchive/delete": archive_delete})
    pg.wait_for_selector("text=Manage archives")
    pg.get_by_text("Manage archives", exact=True).click()
    pg.wait_for_selector("dialog[open] input[type=password]")
    pg.fill("dialog[open] input[type=password]", "admin-pw-1")
    pg.keyboard.press("Enter")
    pg.wait_for_selector("dialog[open] .libitem")                                     # scoped: the page's own backups list is also ".libitem"
    assert "YadoOne Backup_2026-12-01" in pg.locator("dialog[open] .libitem").inner_text()
    pg.get_by_text("Delete", exact=True).click()
    pg.get_by_role("button", name="Delete").last.click()                              # the confirm dialog's own Delete button
    pg.wait_for_timeout(300)
    assert deleted == ["YadoOne Backup_2026-12-01_00-00-00-ab12.yobk"]


def test_an_archive_that_fails_right_away_still_tells_you_why(opened):
    """The bug behind "Archive now appears to do nothing": the page only announced an outcome if an earlier poll had caught the job running, so a
    run that failed before the first poll (e.g. the cloud destination is not mounted) left "Last archived: never" with no hint at all. It must now
    surface the failure however fast it happens."""
    state = {"job": {"status": "idle", "error": "", "name": "", "started": 0, "finished": 0, "pct": None, "running": False}}

    def run(route):
        state["job"] = {"status": "error", "error": "Dropbox is not mounted", "name": "", "started": NOW, "finished": NOW, "pct": None, "running": False}
        route.fulfill(status=200, content_type="application/json", body=json.dumps({k: v for k, v in state["job"].items()}))

    def status(route):
        route.fulfill(status=200, content_type="application/json", body=json.dumps(archive_status(destination="system", job=state["job"])))

    pg = opened(sets(("20261216-195456-939", True)), archive=archive_status(destination="system"),
                run_routes={"/api/backuparchive/run": run, "/api/backuparchive/status": status})
    pg.wait_for_selector("text=Archive now")
    pg.get_by_text("Archive now", exact=True).click()
    pg.wait_for_selector("dialog[open] input[type=password]")
    pg.fill("dialog[open] input[type=password]", "admin-pw-1")
    pg.keyboard.press("Enter")
    pg.wait_for_function("document.querySelector('#toasts') && document.querySelector('#toasts').innerText.includes('Archiving failed')")
    assert "Dropbox is not mounted" in pg.locator("#toasts").inner_text()


def test_a_local_system_backup_can_be_deleted_from_the_card(opened):
    """The card lists local system backups; each now has a Delete button that confirms, asks for the admin password, and calls the delete endpoint."""
    deleted = {}

    def backup_delete(route):
        import json as j
        deleted.update(j.loads(route.request.post_data))
        route.fulfill(status=200, content_type="application/json", body=json.dumps({"freed": 84 * GB}))

    pg = opened(sets(("20261216-195456-939", True), ("20261210-010101-111", True)),
                run_routes={"/api/backup/delete": backup_delete})
    pg.wait_for_selector("text=Restore from a backup")
    pg.get_by_role("button", name="Delete").first.click()
    pg.wait_for_selector("dialog[open]:has-text('Delete')")                 # confirm first
    pg.get_by_role("button", name="Delete", exact=True).last.click()
    pg.wait_for_selector("dialog[open] input[type=password]")               # then the admin password
    pg.fill("dialog[open] input[type=password]", "admin-pw-1")
    pg.keyboard.press("Enter")
    pg.wait_for_function("document.querySelector('#toasts') && document.querySelector('#toasts').innerText.includes('Deleted')")
    assert deleted["name"] == "20261216-195456-939"                         # the newest one, that was clicked
