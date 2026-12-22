"""The VM Backups & Disaster Recovery page in a real browser: turn on a destination, set up the plan, back a machine up, and restore it as a new machine.
Run against a preview-mode copy of the program (see tools/demosite.py)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import Site                                               # noqa: E402
from test_dev_ui import browser, open_console                            # noqa: E402,F401
from test_dir_people_ui import approve, until                            # noqa: E402


@pytest.fixture
def site(tmp_path):
    s = Site(tmp_path / "s", staging=True)
    s.start()
    yield s
    s.stop()


def test_opt_in_plan_backup_and_restore_on_its_own_page(browser, site):
    pg = open_console(browser, site, route="vmbackup")
    pg.wait_for_selector("h1:has-text('VM Backups & Disaster Recovery')")
    pg.wait_for_selector("text=Destinations")
    assert "No backup destination is turned on yet" in pg.inner_text("main, .main")

    # 1. turn on the server's own drive as a destination
    pg.click("label:has-text(\"This server's main drive\") input[type=checkbox]")
    approve(pg)
    until(lambda: pg.locator("label:has-text(\"This server's main drive\") input[type=checkbox]").is_checked())
    until(lambda: "No backup destination is turned on yet" not in pg.inner_text("main, .main"))

    # 2. put a machine in the plan, pick the destination, save
    pg.click("label:has-text('Accounts desk') input[type=checkbox]")
    pg.select_option("select[aria-label=Destination]", label="This server's main drive")
    pg.click("button:has-text('Save plan')")
    approve(pg)
    until(lambda: pg.locator(".card:has(b:has-text('Accounts desk'))").count() == 1)

    # 3. back it up
    card = pg.locator(".card:has(b:has-text('Accounts desk'))")
    until(lambda: "No backups yet" in card.inner_text())
    card.locator("button:has-text('Back up now')").click()
    approve(pg)
    until(lambda: "Full" in card.inner_text())

    # 4. restore it as a new machine
    card.locator("button:has-text('Restore…')").click()
    pg.wait_for_selector("dialog[open]")
    pg.select_option("dialog[open] select", label="Create a new machine")
    pg.fill("dialog[open] input[aria-label=\"New machine's name\"]", "Accounts desk (from backup)")
    pg.click("dialog[open] button:has-text('Restore')")
    approve(pg)
    until(lambda: pg.locator("dialog[open]").count() == 0)
    until(lambda: any(v["name"] == "Accounts desk (from backup)" for v in site.core.index.vms()))
    assert not pg.errors


def test_the_schedule_and_new_full_cadence_save_and_survive_a_reload(browser, site):
    pg = open_console(browser, site, route="vmbackup")
    pg.wait_for_selector("h1:has-text('VM Backups & Disaster Recovery')")
    pg.click("label:has-text(\"This server's main drive\") input[type=checkbox]")
    approve(pg)
    until(lambda: pg.locator("label:has-text(\"This server's main drive\") input[type=checkbox]").is_checked())

    pg.click("label:has-text('Accounts desk') input[type=checkbox]")
    pg.select_option("select[aria-label=Destination]", label="This server's main drive")
    pg.click("label:has-text('Back up automatically on a schedule') input[type=checkbox]")
    pg.select_option("select[aria-label='How often']", "month")
    pg.fill("input[aria-label='Day of the month']", "10")
    pg.fill("input[aria-label=Time]", "04:15")
    pg.fill("input[aria-label='Start a fresh full backup automatically after this many days']", "45")
    assert "On day 10 of every month at 04:15" in pg.inner_text("main, .main")

    pg.click("button:has-text('Save plan')")
    approve(pg)
    until(lambda: site.core.vmbk.plan_get()["schedule"]["on"] is True)
    plan = site.core.vmbk.plan_get()
    assert plan["schedule"] == {"on": True, "every": "month", "day": 10, "time": "04:15"}
    assert plan["new_full_days"] == 45

    pg.reload()
    pg.wait_for_selector("h1:has-text('VM Backups & Disaster Recovery')")
    until(lambda: pg.locator("label:has-text('Back up automatically on a schedule') input[type=checkbox]").is_checked())
    assert pg.input_value("input[aria-label='Day of the month']") == "10"
    assert pg.input_value("input[aria-label=Time]") == "04:15"
    assert pg.input_value("input[aria-label='Start a fresh full backup automatically after this many days']") == "45"
    assert not pg.errors


def test_the_storage_page_no_longer_has_a_vm_backups_tab(browser, site):
    pg = open_console(browser, site, route="storage")
    pg.wait_for_selector("h1:has-text('Storage')")
    assert pg.locator(".dir-tab:has-text('VM Backups')").count() == 0
    assert not pg.errors
