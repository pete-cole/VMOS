"""Users and groups on the Directory page, in a real browser: the People page is gone and its local accounts live here, domain computers are bound to machines, and a
domain user is given a computer. Run against a preview-mode copy whose directory is the made-up one."""
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import ADM, Site                                          # noqa: E402
from test_dev_ui import VOL, browser, open_console                       # noqa: E402,F401


@pytest.fixture
def site(tmp_path):
    s = Site(tmp_path / "s", staging=True)
    s.start()
    yield s
    s.stop()


def until(fn, secs=20):
    end, last = time.time() + secs, None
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
    pg.wait_for_selector("dialog[open] input[type=password]")
    pg.fill("dialog[open] input[type=password]", ADM)
    pg.keyboard.press("Enter")
    until(lambda: pg.locator("dialog[open] input[type=password]").count() == 0)


def directory_ready(site):
    site.core.directory.update_conf(enabled=True, ready=True, demo=True, domain="corp.local", netbios="CORP", host="dc1", ip="10.247.0.2", created=int(time.time()))


def tab(pg, name="Users and groups"):
    pg.get_by_role("tab", name=name).click()


def test_there_is_no_people_page_any_more_and_its_address_leads_to_users_and_groups(browser, site):
    pg = open_console(browser, site, route="home")
    pg.wait_for_selector("nav a[href='#/machines'], a[href='#/machines']")
    assert pg.locator("a[href='#/people']").count() == 0
    pg.goto(site.url + "/#/people")
    pg.wait_for_selector(".dir-tabs")
    until(lambda: pg.url.endswith("#/directory") and pg.get_by_role("tab", name="Users and groups").get_attribute("aria-selected") == "true")
    until(lambda: pg.get_by_role("heading", name="Local accounts").count() == 1)
    assert not pg.errors


def test_local_accounts_work_without_a_directory_and_say_where_domain_users_will_be(browser, site):
    pg = open_console(browser, site, route="directory")
    pg.wait_for_selector(".dir-tabs")
    tab(pg)
    pg.wait_for_selector("button:has-text('Add a local account')")
    until(lambda: "alice" in pg.inner_text("body") and "bob" in pg.inner_text("body"))                 # the two made-up local accounts
    assert "appear here once your directory is running" in pg.inner_text("body")
    assert "Where everyone signs in" in pg.inner_text("body")
    pg.click("button:has-text('Add a local account')")
    pg.wait_for_selector("dialog[open] input[aria-label='User name']")
    pg.fill("dialog[open] input[aria-label='User name']", "dave")
    pg.click("dialog[open] button:has-text('Add account')")
    approve(pg)
    pg.wait_for_selector("dialog[open]:has-text('dave is added')")
    assert "First password" in pg.inner_text("dialog[open]")
    assert not pg.errors


def test_a_machine_is_bound_to_a_joined_computer_and_a_domain_user_is_given_it(browser, site):
    directory_ready(site)
    pg = open_console(browser, site, route="directory")
    pg.wait_for_selector(".dir-tabs")
    tab(pg)
    pg.wait_for_selector("h2:has-text('Computers of the domain')")
    # nothing is a computer of the domain yet, so the give-a-computer box says how to get one
    until(lambda: "No machine is a computer of the domain yet" in pg.inner_text("body"))
    row = pg.locator("tr", has_text="Accounts desk")
    row.locator("select").select_option("ACCOUNTS-PC")
    row.get_by_role("button", name="Bind").click()
    approve(pg)
    until(lambda: "ACCOUNTS-PC" in pg.locator("tr", has_text="Accounts desk").inner_text() and pg.locator("tr", has_text="Accounts desk").get_by_role("button", name="Unbind").count() == 1)
    # now it can be given to a domain user
    until(lambda: pg.locator("select[aria-label='Domain user']").count() == 1)
    pg.locator("select[aria-label='Domain user']").select_option("alice")
    pg.get_by_role("button", name="Give computer").click()
    approve(pg)
    until(lambda: "Accounts desk" in pg.locator("tr", has_text="Alice Smith").inner_text())
    assert site.core.domacc.assigned_vm("alice") == next(v["id"] for v in site.core.index.vms() if v["name"] == "Accounts desk")
    # the same machine cannot be handed to a local account: the Machines page sends the administrator here instead
    assert pg.locator("tr", has_text="Carol White").inner_text().count("Accounts desk") == 0
    assert not pg.errors


def test_a_domain_machine_cannot_be_given_to_a_local_account_from_the_machines_page(browser, site):
    directory_ready(site)
    vm = next(v for v in site.core.index.vms() if v["name"] == "Accounts desk")
    site.core.domacc.bind(vm["id"], "ACCOUNTS-PC", ADM)
    pg = open_console(browser, site, route="machines")
    card = pg.locator(".mcard", has_text="Accounts desk")
    card.wait_for(timeout=15000)
    card.get_by_label("Machine menu").click()
    pg.get_by_role("menuitem", name="Assign to a person…").click()
    until(lambda: pg.url.endswith("#/directory"))
    assert not pg.errors


def test_directory_services_sits_where_people_was_in_the_menu(browser, site):
    pg = open_console(browser, site, route="home")
    pg.wait_for_selector("a[href='#/machines']")
    labels = list(dict.fromkeys(t.strip() for t in pg.locator("a.nav").all_inner_texts()))             # the menu may be drawn twice (side and narrow screens)
    assert labels[:5] == ["Home", "Machines", "Directory Services", "Templates", "Screen"], labels
    assert "People" not in labels and "Directory" not in labels
    pg.click("a[href='#/directory']")
    pg.wait_for_selector(".dir-head h1")
    assert pg.inner_text(".dir-head h1") == "Directory Services"
    assert not pg.errors
