"""The Backup and Disaster Recovery page in a real browser: turn on a destination, set up the plan, back a machine up, look inside the backup and
search across backups, and restore it as a new machine. Run against a preview-mode copy of the program (see tools/demosite.py)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import ADM, Site                                          # noqa: E402
from test_dev_ui import browser, open_console                            # noqa: E402,F401
from test_dir_people_ui import approve, until                            # noqa: E402
from vmos.vmbackup import system_tz_name                                 # noqa: E402


@pytest.fixture
def site(tmp_path):
    s = Site(tmp_path / "s", staging=True)
    s.start()
    yield s
    s.stop()


def test_opt_in_plan_backup_and_restore_on_its_own_page(browser, site):
    pg = open_console(browser, site, route="vmbackup")
    pg.wait_for_selector("h1:has-text('Backup and Disaster Recovery')")
    pg.wait_for_selector("text=Destinations")
    assert "No backup destination is turned on yet" in pg.inner_text("main, .main")

    # 1. turn on the server's own drive as a destination
    pg.click("label:has-text(\"This server's main drive\") input[type=checkbox]")
    approve(pg)
    until(lambda: pg.locator("label:has-text(\"This server's main drive\") input[type=checkbox]").is_checked())
    until(lambda: "No backup destination is turned on yet" not in pg.inner_text("main, .main"))

    # 2. put a machine in the plan, pick the destination, save -- through the Backup Plans section's "Create a plan…" wizard
    assert "No backup plan yet" in pg.inner_text("main, .main")
    pg.click("button:has-text('Create a plan…')")
    pg.wait_for_selector("dialog[open]")
    pg.click("dialog[open] button:has-text('Next')")                                          # step 1: just the explanation
    pg.click("dialog[open] label:has-text('Accounts desk') input[type=checkbox]")              # step 2: machines + destination
    pg.select_option("dialog[open] select", label="This server's main drive")
    pg.click("dialog[open] button:has-text('Next')")
    pg.click("dialog[open] button:has-text('Next')")                                           # step 3: keep the defaults
    pg.click("dialog[open] button:has-text('Next')")                                           # step 4: no schedule
    pg.click("dialog[open] button:has-text('Save plan')")                                      # step 5: review
    approve(pg)
    until(lambda: pg.locator("dialog[open]").count() == 0)
    until(lambda: pg.locator(".machine-card:has(b:has-text('Accounts desk'))").count() == 1)

    # 3. back it up
    card = pg.locator(".machine-card:has(b:has-text('Accounts desk'))")
    until(lambda: "No backups yet" in card.inner_text())
    card.locator("button:has-text('Back up now')").click()
    approve(pg)
    until(lambda: "Full" in card.inner_text())

    # 4. look inside the backup (the demo machine's disk holds no real file system, so this just checks the dialog opens, says so plainly, and
    # closes cleanly -- a real file system is exercised at the service and API layers in test_vmbackupsvc.py and test_vmbackupapi.py)
    card.locator("button:has-text('File Level Restore…')").click()
    pg.wait_for_selector("dialog[open]")
    until(lambda: "Opening the backup" not in pg.inner_text("dialog[open]"))
    assert "no file system" in pg.inner_text("dialog[open]")
    pg.click("dialog[open] button:has-text('Close')")
    until(lambda: pg.locator("dialog[open]").count() == 0)

    # 5. find a file across backups
    pg.click("button:has-text('Find a file…')")
    pg.wait_for_selector("dialog[open]")
    pg.fill("dialog[open] input[type=text]", "invoice")
    pg.click("dialog[open] button:has-text('Search')")
    until(lambda: "Searching" not in pg.inner_text("dialog[open]"))
    assert "No matches" in pg.inner_text("dialog[open]")
    pg.click("dialog[open] button:has-text('Close')")
    until(lambda: pg.locator("dialog[open]").count() == 0)

    # 6. restore it as a new machine
    card.get_by_role("button", name="Restore…", exact=True).click()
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
    pg.wait_for_selector("h1:has-text('Backup and Disaster Recovery')")
    pg.click("label:has-text(\"This server's main drive\") input[type=checkbox]")
    approve(pg)
    until(lambda: pg.locator("label:has-text(\"This server's main drive\") input[type=checkbox]").is_checked())
    until(lambda: "No backup destination is turned on yet" not in pg.inner_text("main, .main"))

    # set up the plan (machine, destination, a monthly schedule, a new-full cadence) through the Backup Plans section's wizard
    pg.click("button:has-text('Create a plan…')")
    pg.wait_for_selector("dialog[open]")
    pg.click("dialog[open] button:has-text('Next')")                                           # step 1: just the explanation
    pg.click("dialog[open] label:has-text('Accounts desk') input[type=checkbox]")               # step 2: machines + destination
    pg.select_option("dialog[open] select", label="This server's main drive")
    pg.click("dialog[open] button:has-text('Next')")
    pg.fill("dialog[open] input[aria-label='Start a fresh full backup automatically after this many days']", "45")   # step 3
    pg.click("dialog[open] button:has-text('Next')")
    pg.click("dialog[open] label:has-text('Back up automatically on a schedule') input[type=checkbox]")             # step 4
    pg.select_option("dialog[open] select[aria-label='How often']", "month")
    pg.fill("dialog[open] input[aria-label='Day of the month']", "10")
    pg.fill("dialog[open] input[aria-label=Time]", "04:15")
    pg.click("dialog[open] button:has-text('Next')")
    assert "On day 10 of every month at 04:15" in pg.inner_text("dialog[open]")                 # step 5: review

    pg.click("dialog[open] button:has-text('Save plan')")
    approve(pg)
    until(lambda: pg.locator("dialog[open]").count() == 0)
    plan = site.core.vmbk.plan_get()
    assert plan["schedule"] == {"on": True, "every": "month", "day": 10, "time": "04:15", "tz": system_tz_name()}
    assert plan["new_full_days"] == 45
    until(lambda: "On day 10 of every month at 04:15" in pg.inner_text("main, .main"))

    # reload the bare page, then reopen the plan through Edit and confirm the wizard reflects exactly what was saved
    pg.reload()
    pg.wait_for_selector("h1:has-text('Backup and Disaster Recovery')")
    until(lambda: "On day 10 of every month at 04:15" in pg.inner_text("main, .main"))
    pg.click("button:has-text('Edit…')")
    pg.wait_for_selector("dialog[open]")
    pg.click("dialog[open] button:has-text('Next')")                                            # step 1: just the explanation
    pg.click("dialog[open] button:has-text('Next')")                                            # step 2: machines + destination, already filled in
    assert pg.input_value("dialog[open] input[aria-label='Start a fresh full backup automatically after this many days']") == "45"   # step 3
    pg.click("dialog[open] button:has-text('Next')")
    until(lambda: pg.locator("dialog[open] label:has-text('Back up automatically on a schedule') input[type=checkbox]").is_checked())   # step 4
    assert pg.input_value("dialog[open] input[aria-label='Day of the month']") == "10"
    assert pg.input_value("dialog[open] input[aria-label=Time]") == "04:15"
    assert pg.input_value("dialog[open] select[aria-label='Time zone']") == system_tz_name()
    pg.click("dialog[open] button:has-text('Cancel')")
    until(lambda: pg.locator("dialog[open]").count() == 0)
    assert not pg.errors


def test_the_guided_setup_wizard_walks_through_and_saves_a_plan(browser, site):
    pg = open_console(browser, site, route="vmbackup")
    pg.wait_for_selector("h1:has-text('Backup and Disaster Recovery')")
    pg.click("label:has-text(\"This server's main drive\") input[type=checkbox]")
    approve(pg)
    until(lambda: pg.locator("label:has-text(\"This server's main drive\") input[type=checkbox]").is_checked())
    until(lambda: "No backup destination is turned on yet" not in pg.inner_text("main, .main"))

    pg.click("button:has-text('Guided setup…')")
    pg.wait_for_selector("dialog[open]")
    pg.click("dialog[open] button:has-text('Next')")                                        # step 1: just the explanation

    pg.click("dialog[open] label:has-text('Accounts desk') input[type=checkbox]")            # step 2: machines + destination
    pg.select_option("dialog[open] select", label="This server's main drive")
    pg.click("dialog[open] button:has-text('Next')")

    pg.click("dialog[open] button:has-text('Next')")                                         # step 3: keep the defaults

    pg.click("dialog[open] label:has-text('Back up automatically on a schedule') input[type=checkbox]")   # step 4: a weekly schedule
    pg.select_option("dialog[open] select[aria-label='How often']", "week")
    pg.select_option("dialog[open] select[aria-label='Day of the week']", "2")
    pg.fill("dialog[open] input[aria-label=Time]", "05:00")
    pg.click("dialog[open] button:has-text('Next')")

    assert "Every Wednesday at 05:00" in pg.inner_text("dialog[open]")                        # step 5: review
    pg.click("dialog[open] button:has-text('Save plan')")
    approve(pg)
    until(lambda: pg.locator("dialog[open]").count() == 0)

    plan = site.core.vmbk.plan_get()
    assert plan["destination"] == "system" and plan["schedule"] == {"on": True, "every": "week", "day": 2, "time": "05:00", "tz": system_tz_name()}
    assert not pg.errors


def test_the_schedules_time_zone_can_be_chosen_and_survives_a_reload(browser, site):
    pg = open_console(browser, site, route="vmbackup")
    pg.wait_for_selector("h1:has-text('Backup and Disaster Recovery')")
    pg.click("label:has-text(\"This server's main drive\") input[type=checkbox]")
    approve(pg)
    until(lambda: pg.locator("label:has-text(\"This server's main drive\") input[type=checkbox]").is_checked())
    until(lambda: "No backup destination is turned on yet" not in pg.inner_text("main, .main"))

    pg.click("button:has-text('Create a plan…')")
    pg.wait_for_selector("dialog[open]")
    pg.click("dialog[open] button:has-text('Next')")                                           # step 1: just the explanation
    pg.click("dialog[open] label:has-text('Accounts desk') input[type=checkbox]")              # step 2: machines + destination
    pg.select_option("dialog[open] select", label="This server's main drive")
    pg.click("dialog[open] button:has-text('Next')")
    pg.click("dialog[open] button:has-text('Next')")                                           # step 3: keep the defaults

    pg.click("dialog[open] label:has-text('Back up automatically on a schedule') input[type=checkbox]")  # step 4
    pg.select_option("dialog[open] select[aria-label='How often']", "day")
    pg.fill("dialog[open] input[aria-label=Time]", "02:00")
    pg.select_option("dialog[open] select[aria-label='Time zone']", "Europe/Kiev")
    pg.click("dialog[open] button:has-text('Next')")
    assert "Every day at 02:00 (Europe/Kiev)" in pg.inner_text("dialog[open]")                  # step 5: review

    pg.click("dialog[open] button:has-text('Save plan')")
    approve(pg)
    until(lambda: pg.locator("dialog[open]").count() == 0)
    plan = site.core.vmbk.plan_get()
    assert plan["schedule"]["tz"] == "Europe/Kiev"
    until(lambda: "(Europe/Kiev)" in pg.inner_text("main, .main"))

    pg.reload()
    pg.wait_for_selector("h1:has-text('Backup and Disaster Recovery')")
    until(lambda: "(Europe/Kiev)" in pg.inner_text("main, .main"))
    pg.click("button:has-text('Edit…')")
    pg.wait_for_selector("dialog[open]")
    pg.click("dialog[open] button:has-text('Next')")                                           # step 1
    pg.click("dialog[open] button:has-text('Next')")                                           # step 2
    pg.click("dialog[open] button:has-text('Next')")                                           # step 3
    until(lambda: pg.locator("dialog[open] label:has-text('Back up automatically on a schedule') input[type=checkbox]").is_checked())  # step 4
    assert pg.input_value("dialog[open] select[aria-label='Time zone']") == "Europe/Kiev"
    pg.click("dialog[open] button:has-text('Cancel')")
    until(lambda: pg.locator("dialog[open]").count() == 0)
    assert not pg.errors


def test_the_guided_restore_wizard_walks_through_and_restores_as_a_new_machine(browser, site):
    vid = next(v["id"] for v in site.core.index.vms() if v["name"] == "Accounts desk")
    site.core.vmbk.set_allowed(ADM, "system", True)
    site.core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    site.core._store(vid).write(0, bytes([9]) * 4096)
    site.core.vmbk.run_now(ADM, vid)

    pg = open_console(browser, site, route="vmbackup")
    pg.wait_for_selector("h1:has-text('Backup and Disaster Recovery')")
    pg.click("button:has-text('Guided restore…')")
    pg.wait_for_selector("dialog[open]")

    pg.click("dialog[open] label:has-text('Accounts desk') input[type=radio]")                # step 1: which machine
    pg.click("dialog[open] button:has-text('Next')")

    pg.wait_for_selector("dialog[open] input[type=radio]")                                    # step 2: which backup (loaded asynchronously)
    pg.click("dialog[open] label:has-text('Full') input[type=radio]")
    pg.click("dialog[open] button:has-text('Next')")

    pg.select_option("dialog[open] select", "new")                                            # step 3: as a new machine
    pg.fill("dialog[open] input[type=text]", "Accounts desk (from the wizard)")
    pg.click("dialog[open] button:has-text('Next')")

    assert "Accounts desk (from the wizard)" in pg.inner_text("dialog[open]")                 # step 4: review + restore
    pg.click("dialog[open] button:has-text('Restore')")
    approve(pg)
    until(lambda: pg.locator("dialog[open]").count() == 0)

    until(lambda: any(v["name"] == "Accounts desk (from the wizard)" for v in site.core.index.vms()))
    new_vid = next(v["id"] for v in site.core.index.vms() if v["name"] == "Accounts desk (from the wizard)")
    assert site.core._store(new_vid).read(0, 4096) == bytes([9]) * 4096
    assert not pg.errors


def test_a_machine_dropped_from_the_plan_keeps_its_history_and_stays_restorable(browser, site):
    """The reported bug: back a machine up, then move the plan on to a different machine entirely (as switching which machines are backed up,
    or which destination is used, naturally does over time) -- the first machine's card, its "Backup History" list, and the Guided restore
    wizard must all still offer it, even though it dropped out of the plan's own "machines to back up" list."""
    v1 = next(v["id"] for v in site.core.index.vms() if v["name"] == "Accounts desk")
    v2 = next(v["id"] for v in site.core.index.vms() if v["name"] == "Design studio")
    site.core.vmbk.set_allowed(ADM, "system", True)
    site.core.vmbk.plan_set(ADM, [v1], "system", 30, "incremental")
    site.core._store(v1).write(0, bytes([7]) * 4096)
    site.core.vmbk.run_now(ADM, v1)
    site.core.vmbk.plan_set(ADM, [v2], "system", 30, "incremental")        # the plan moves on -- v1 is no longer in it at all
    assert site.core.vmbk.plan_get()["machines"] == [v2]

    pg = open_console(browser, site, route="vmbackup")
    pg.wait_for_selector("h1:has-text('Backup and Disaster Recovery')")

    card = pg.locator(".machine-card:has(b:has-text('Accounts desk'))")
    until(lambda: "Full" in card.inner_text())
    assert "Not in the current plan" in card.inner_text()
    assert card.locator("button:has-text('Back up now')").count() == 0    # it can't be backed up again until re-added to the plan

    pg.click("button:has-text('Guided restore…')")
    pg.wait_for_selector("dialog[open]")
    assert "not in the current plan" in pg.inner_text("dialog[open]")
    pg.click("dialog[open] label:has-text('Accounts desk') input[type=radio]")
    pg.click("dialog[open] button:has-text('Next')")

    pg.wait_for_selector("dialog[open] input[type=radio]")
    pg.click("dialog[open] label:has-text('Full') input[type=radio]")
    pg.click("dialog[open] button:has-text('Next')")

    pg.select_option("dialog[open] select", "new")
    pg.fill("dialog[open] input[type=text]", "Accounts desk (recovered)")
    pg.click("dialog[open] button:has-text('Next')")
    pg.click("dialog[open] button:has-text('Restore')")
    approve(pg)
    until(lambda: pg.locator("dialog[open]").count() == 0)

    until(lambda: any(v["name"] == "Accounts desk (recovered)" for v in site.core.index.vms()))
    new_vid = next(v["id"] for v in site.core.index.vms() if v["name"] == "Accounts desk (recovered)")
    assert site.core._store(new_vid).read(0, 4096) == bytes([7]) * 4096
    assert not pg.errors


def test_deleting_a_backup_through_the_page_needs_confirmation_and_removes_it_for_real(browser, site):
    """The new request: an admin-approved way to permanently delete a backup. Back a machine up twice (a full, then an incremental built on it),
    delete the incremental through the page, and check it needed both an explicit confirmation and the admin password, that only the one point
    is gone (the full it depends on is untouched), and that the files are actually gone from disk -- not just hidden from the list."""
    vid = next(v["id"] for v in site.core.index.vms() if v["name"] == "Test server")
    site.core.vmbk.set_allowed(ADM, "system", True)
    site.core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    site.core._store(vid).write(0, bytes([9]) * 4096)
    full = site.core.vmbk.run_now(ADM, vid)
    site.core._store(vid).write(4096, bytes([8]) * 4096)
    inc = site.core.vmbk.run_now(ADM, vid)
    inc_dir = site.core.vmbk._machine_root("system", vid) / inc["id"]
    assert inc_dir.exists()

    pg = open_console(browser, site, route="vmbackup")
    pg.wait_for_selector("h1:has-text('Backup and Disaster Recovery')")
    card = pg.locator(".machine-card:has(b:has-text('Test server'))")
    until(lambda: card.locator("table tr").count() == 2)

    row = card.locator("tr", has_text=inc["id"])
    row.locator("button:has-text('Delete…')").click()
    pg.wait_for_selector("dialog[open]:has-text('Delete this backup?')")
    assert "cannot be undone" in pg.inner_text("dialog[open]")
    pg.click("dialog[open] button:has-text('Cancel')")                  # backing out first changes nothing
    until(lambda: pg.locator("dialog[open]").count() == 0)
    assert card.locator("table tr").count() == 2
    assert inc_dir.exists()

    row.locator("button:has-text('Delete…')").click()
    pg.wait_for_selector("dialog[open]:has-text('Delete this backup?')")
    pg.click("dialog[open] button:has-text('Delete backup')")
    approve(pg)
    until(lambda: pg.locator("dialog[open]").count() == 0)

    until(lambda: card.locator("table tr").count() == 1)
    assert full["id"] in card.inner_text()
    assert inc["id"] not in card.inner_text()
    assert not inc_dir.exists()                                         # the real files are gone, not just dropped from the list
    assert (site.core.vmbk._machine_root("system", vid) / full["id"]).exists()   # the full it was built on is untouched
    assert not pg.errors


def test_the_storage_page_no_longer_has_a_vm_backups_tab(browser, site):
    pg = open_console(browser, site, route="storage")
    pg.wait_for_selector("h1:has-text('Storage')")
    assert pg.locator(".dir-tab:has-text('VM Backups')").count() == 0
    assert not pg.errors


def test_clean_up_stray_files_button_removes_a_backup_that_never_finished(browser, site):
    """A point folder left behind by a run that was killed outright (not raised as a Python exception this code could catch -- the server crashed
    or was restarted mid-write) has no point.json and is unrestorable, but nothing sweeps it on its own until the next real backup of that same
    machine runs. The "Clean up stray files…" button on Destinations is the immediate-relief path: confirm, give the admin password, and it is gone
    -- real files removed from the real destination, not just hidden from a list."""
    vid = next(v["id"] for v in site.core.index.vms() if v["name"] == "Accounts desk")
    site.core.vmbk.set_allowed(ADM, "system", True)
    site.core.vmbk.plan_set(ADM, [vid], "system", 30, "incremental")
    site.core.vmbk.run_now(ADM, vid)

    stray = site.core.vmbk._machine_root("system", vid) / "20260101-000000-000000_stray"
    stray.mkdir(parents=True)
    (stray / "disk0.plain").write_bytes(b"\0" * (1024 * 1024))

    pg = open_console(browser, site, route="vmbackup")
    pg.wait_for_selector("h1:has-text('Backup and Disaster Recovery')")
    pg.click("button:has-text('Clean up stray files…')")
    pg.wait_for_selector("dialog[open]:has-text('Clean up stray backup files?')")
    pg.click("dialog[open] button:has-text('Clean up')")
    approve(pg)
    until(lambda: pg.locator("dialog[open]").count() == 0)

    until(lambda: not stray.exists())                                   # the stray, unfinished point is gone
    assert len(site.core.vmbk.points(vid)) == 1                         # the one real, finished backup is untouched
    assert not pg.errors
