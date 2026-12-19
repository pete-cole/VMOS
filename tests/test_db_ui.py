"""The Databases page in a real browser against the real program, in the Hot Staging Zone's preview mode (so everything can be walked with made-up answers and nothing real made):
the gate, the first set-up, the wizard for a machine and for later, the settings to type on the machine, the list with Perform maintenance and the schedule, and the security card."""
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import ADM, Site                                          # noqa: E402
from test_dev_ui import browser, open_console                            # noqa: E402,F401

JS = Path(__file__).resolve().parent.parent / "vmos" / "static" / "js"


@pytest.fixture
def site(tmp_path):
    s = Site(tmp_path / "s", staging=True)
    s.start()
    yield s
    s.stop()


def until(fn, secs=25):
    end = time.time() + secs
    last = None
    while time.time() < end:
        try:
            last = fn()
            if last:
                return last
        except Exception as e:                                          # noqa: BLE001 - the page was redrawn under us: look again
            last = e
        time.sleep(0.1)
    raise AssertionError(f"waited {secs}s: {last!r}")


def approve(pg):
    """Types the admin password into the box that asks for it."""
    pg.wait_for_selector("dialog[open] input[type=password]")
    pg.fill("dialog[open] input[type=password]", ADM)
    pg.keyboard.press("Enter")
    until(lambda: pg.locator("dialog[open] input[type=password]").count() == 0)


def opened(browser, site, route="databases"):
    pg = open_console(browser, site, route=route)
    pg.wait_for_selector("input[aria-label='Admin password']")
    pg.fill("input[aria-label='Admin password']", ADM)
    pg.click("button:has-text('Open the Databases page')")
    pg.wait_for_selector(".dir-step")
    return pg


def set_up_server(pg):
    pg.wait_for_selector("button:has-text('Set up the database server')")
    pg.click("button:has-text('Set up the database server')")
    approve(pg)
    pg.wait_for_selector(".dir-job")
    until(lambda: "Your databases" in pg.inner_text(".dbp"), 40)


def test_the_scripts_are_valid_javascript(tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("no node")
    for name in ("views/databases.js", "views/machines.js", "phoneapprove.js", "main.js", "guide.js", "dom.js"):
        f = tmp_path / (name.replace("/", "_") + ".mjs")
        f.write_text((JS / name).read_text())
        r = subprocess.run([node, "--check", str(f)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr


def test_the_menu_has_a_databases_entry_and_the_page_asks_for_the_admin_password(browser, site):
    pg = open_console(browser, site, route="databases")
    pg.wait_for_selector("a[href='#/databases']")
    assert "Databases" in pg.inner_text("a[href='#/databases']")
    pg.wait_for_selector("input[aria-label='Admin password']")
    assert "Administrator only" in pg.inner_text(".dv-gate")
    pg.fill("input[aria-label='Admin password']", "wrong-password-123")
    pg.click("button:has-text('Open the Databases page')")
    pg.wait_for_selector(".err:not(:empty)")
    assert pg.locator(".dir-step").count() == 0                                                     # nothing behind the gate was shown
    assert pg.errors == []


def test_first_set_up_the_wizard_for_a_machine_then_the_list_with_maintenance(browser, site):
    pg = opened(browser, site)
    assert "Set up the database server" in pg.inner_text(".dir-step") and pg.locator(".dir-checks li").count() >= 3
    assert "Every kind of database Yado One knows" in pg.inner_text(".dbp")
    set_up_server(pg)
    # the landing page of the wizard
    assert "Set up your first database" in pg.inner_text(".dbp") and "For a machine" in pg.inner_text(".db-start >> nth=0") and "In advance" in pg.inner_text(".dir-purpose")
    pg.click(".db-start >> nth=0")
    pg.wait_for_selector(".dir-flow")
    assert [x.strip() for x in pg.locator(".dir-flow li b").all_inner_texts()] == ["Machine", "Software", "Type", "Name", "Review", "Connect"]
    assert pg.is_disabled("#db-next")
    pg.click(".dir-opt:has-text('Accounts desk')")
    pg.click("#db-next")
    pg.wait_for_selector("button:has-text('Look inside the machine')")
    pg.click("button:has-text('Something else: I will choose')")
    # the kinds of database: the ones VMOS runs are selectable, the others say why not and what to do instead
    pg.wait_for_selector(".db-engine")
    assert pg.locator("button.db-engine").count() == 3
    off = pg.inner_text(".db-engine.off >> nth=0")
    assert "You run it yourself" in off and "Why not" in off and "Instead" in off
    assert pg.is_disabled("#db-next")
    pg.click("button.db-engine:has-text('PostgreSQL')")
    pg.click("#db-next")
    pg.fill("#db-name", "Shop")
    pg.fill("#db-label", "The shop")
    pg.click("#db-next")
    pg.wait_for_selector(".dir-review")
    review = pg.inner_text(".dir-review")
    assert "PostgreSQL" in review and "shop" in review and "Accounts desk" in review
    pg.click("button:has-text('Create the database')")
    approve(pg)
    pg.wait_for_selector(".dir-done")
    body = pg.inner_text(".dbp")
    assert "“shop” is ready" in body and "Copy the password now" in body and "Accounts desk" in body
    assert "sslmode=require" in body and "psql" in body and "Download the server" in body
    pw = [ln for ln in pg.inner_text(".dir-code >> nth=0").splitlines() if ln.startswith("Password:")][0].split(": ", 1)[1]
    assert len(pw) >= 24
    pg.click("button:has-text('Done: back to the list')")
    # the list: the machine, the maintenance button, the schedule
    pg.wait_for_selector(".db-row")
    row = pg.inner_text(".db-row")
    assert "The shop" in row and "PostgreSQL" in row and "Accounts desk" in row and "Perform maintenance" in row and "Schedule it" in row and pw not in pg.inner_text(".dbp")
    pg.click(".db-row button:has-text('Perform maintenance')")
    pg.wait_for_selector("dialog[open] .db-tasks")
    assert "VACUUM" in pg.inner_text("dialog[open]") and "REINDEX" not in pg.inner_text("dialog[open]")
    pg.click("dialog[open] .dir-opt:has-text('Full')")
    assert "REINDEX" in pg.inner_text("dialog[open]") and "closed to its program" in pg.inner_text("dialog[open]")
    pg.click("dialog[open] button:has-text('Start maintenance')")
    approve(pg)
    until(lambda: "Looking after" in pg.inner_text(".dbp"))
    until(lambda: pg.locator(".db-row .chip.ok:has-text('Done')").count() == 1, 40)
    assert "Looking after" not in pg.inner_text(".dbp")
    pg.click(".db-row button:has-text('Schedule it')")
    pg.wait_for_selector("dialog[open] .db-sched")
    pg.click("dialog[open] button:has-text('Save the schedule')")
    approve(pg)
    until(lambda: "Every Sunday at 03:30" in pg.inner_text(".db-row"))
    # the security card and the server
    assert "Security and patches" in pg.inner_text(".dbp") and pg.locator("button:has-text('Apply patch')").count() == 1
    pg.click("button:has-text('Apply patch')")
    approve(pg)
    until(lambda: "only a preview" in pg.inner_text("body"))
    assert pg.errors == []


def test_a_database_can_be_made_in_advance_and_given_to_a_machine_later(browser, site):
    pg = opened(browser, site)
    set_up_server(pg)
    pg.click(".db-start >> nth=1")
    pg.wait_for_selector(".dir-flow")
    assert [x.strip() for x in pg.locator(".dir-flow li b").all_inner_texts()] == ["Type", "Name", "Review", "Keep it safe"]
    pg.select_option("#db-app", "wordpress")
    assert pg.locator("button.db-engine").count() == 2 and "cannot use it" in pg.inner_text(".db-engine:has-text('PostgreSQL')")        # WordPress: MariaDB (MySQL), and Redis for its cache
    pg.click("button.db-engine:has-text('MariaDB')")
    pg.click("#db-next")
    pg.click("#db-next")
    pg.wait_for_selector(".dir-review")
    assert "Nobody yet" in pg.inner_text(".dir-review") and "WordPress" in pg.inner_text(".dir-review")
    pg.click("button:has-text('Create the database')")
    approve(pg)
    pg.wait_for_selector(".dir-done")
    assert "Nobody can reach it yet" in pg.inner_text(".dir-done")
    pg.click("button:has-text('Done: back to the list')")
    pg.wait_for_selector(".db-row")
    assert "Waiting for a machine" in pg.inner_text(".db-row") and "Not given to a machine yet" in pg.inner_text(".db-row")
    pg.click(".db-row button:has-text('Give to a machine')")
    pg.wait_for_selector("dialog[open] select")
    pg.click("dialog[open] button:has-text('Give it')")
    approve(pg)
    pg.wait_for_selector("dialog[open] .dir-done")
    assert "Only" in pg.inner_text("dialog[open] .dir-done") and "WordPress" in pg.inner_text("dialog[open]")
    pg.click("dialog[open] button:has-text('Close')")
    until(lambda: "In use" in pg.inner_text(".db-row"))
    pg.click(".db-row button:has-text('Delete')")
    pg.fill("dialog[open] input", st_name(pg))
    pg.click("dialog[open] button:has-text('Delete it for good')")
    approve(pg)
    until(lambda: pg.locator(".db-row").count() == 0)
    assert pg.errors == []


def st_name(pg):
    return pg.inner_text(".db-row .db-title small").split("·")[1].strip()


def test_every_field_has_a_help_bubble(browser, site):
    pg = opened(browser, site)
    set_up_server(pg)
    pg.click(".db-start >> nth=1")
    pg.click("button.db-engine:has-text('Redis')")
    pg.click("#db-next")
    pg.wait_for_selector("#db-name")
    assert pg.locator(".dir-field > label .dir-tip").count() >= 2
    pg.hover(".dir-field > label .dir-tip >> nth=0")
    assert pg.is_visible(".dir-tipwrap:hover .dir-bubble")


# ---- reset to default -------------------------------------------------------------------------------------------------------------------------------------

def test_resetting_the_page_forgets_the_wizard_and_keeps_every_database(browser, site):
    pg = opened(browser, site)
    set_up_server(pg)
    d = site.core.database
    rec = d.create_db({"engine": "postgres", "name": "shop", "mode": "later"}, ADM)["db"]
    pg.reload()
    pg.wait_for_selector(".dir-step, .db-row")
    # half-finish the wizard, so there is something to forget
    pg.click(".db-start >> nth=0")
    pg.wait_for_selector(".dir-flow")
    pg.click(".dir-opt >> nth=0")
    assert pg.evaluate("sessionStorage.getItem('vmos.db.wizard')")
    # the dashboard's server card carries the button and says what it does
    pg.click(".dir-lazy:has-text('The database server') summary")
    assert "not touched" in pg.inner_text(".dir-lazy:has-text('The database server')")
    pg.click("button:has-text('Reset this page to default')")
    pg.wait_for_selector("dialog[open]")
    assert "Your databases" in pg.inner_text("dialog[open]") and "not touched" in pg.inner_text("dialog[open]")
    pg.click("dialog[open] button:has-text('Reset it')")
    approve(pg)
    until(lambda: pg.locator(".dir-flow").count() == 0)                                              # the half-finished wizard is gone
    until(lambda: pg.evaluate("sessionStorage.getItem('vmos.db.wizard')") is None)                   # what the wizard remembered is forgotten
    assert [r["name"] for r in d.records().values()] == ["shop"] and rec["id"] in d.records()        # the database is still there
    assert d.conf()["enabled"] and d.conf()["ready"]
    until(lambda: pg.locator(".db-row").count() == 1 and "shop" in pg.inner_text(".db-row"))
    assert pg.errors == []


def test_a_failed_set_up_offers_reset_to_default_instead_of_deleting_everything(browser, site):
    pg = opened(browser, site)
    failed = {"on": True}

    def fake(route):
        resp = route.fetch()
        body = resp.json()
        if failed["on"]:
            body.update({"phase": "error", "job": {"id": "j1", "kind": "create", "state": "failed", "error": "Building the database server's system failed: The build stopped (exit 1). ERROR: PostgreSQL's programs are missing from the image.",
                                                   "step": "image", "detail": "", "tail": "", "started": 1, "finished": 2,
                                                   "steps": [{"id": "net", "title": "Setting up its private network", "state": "done"}, {"id": "image", "title": "Getting the database server's system ready", "state": "failed"}]}})
        route.fulfill(response=resp, json=body)

    pg.route("**/api/db/status", fake)
    pg.reload()                                                                                      # the gate stays open for 20 minutes
    pg.wait_for_selector(".dir-status.bad")
    card = pg.inner_text(".dir-status.bad")
    assert "Something stopped the set-up" in card and "Try again" in card and "Reset to default" in card
    assert "Start over" not in card                                                                  # the button that deleted everything is gone
    assert "A database that already exists is never touched" in card
    posted = []
    pg.on("request", lambda r: posted.append(r.url) if r.method == "POST" and "/api/db/server/" in r.url else None)
    pg.click(".dir-status.bad button:has-text('Reset to default')")
    pg.wait_for_selector("dialog[open]")
    assert "half-made" in pg.inner_text("dialog[open]")
    pg.click("dialog[open] button:has-text('Reset it')")
    failed["on"] = False                                                                             # the real program answers from now on: nothing was set up
    approve(pg)
    until(lambda: pg.wait_for_timeout(50) or any(u.endswith("/api/db/server/reset") for u in posted))   # (the browser's events arrive while we call it)
    until(lambda: pg.locator(".dir-status.bad").count() == 0 and "Set up the database server" in pg.inner_text(".dir-step"))
    assert not any(u.endswith("/api/db/server/off") for u in posted)                                 # nothing was deleted
    pg.unroute("**/api/db/status")
    assert pg.errors == []
