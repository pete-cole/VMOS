"""Several machines at once, in a real browser: the panel on the Machines page, two awake machines side by side, the switch, and the screen chooser.
Run against a preview-mode copy of the program whose machines are pretended (see tools/demosite.py)."""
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


def shared(site):
    return [v["id"] for v in site.core.index.vms() if not site.core.accounts.keyed(v["id"]) and v["name"] != "VMOS self-test"]


def test_the_machines_page_has_a_panel_with_room_left_and_a_switch(browser, site):
    pg = open_console(browser, site, route="machines")
    pg.wait_for_selector(".cap")
    until(lambda: "Several machines at once" in pg.inner_text(".cap") and pg.locator("#cap-state").inner_text() == "On")
    until(lambda: "room for another machine" in pg.inner_text("#cap-room"))
    assert "Memory" in pg.inner_text(".cap") and "Processors" in pg.inner_text(".cap")
    assert "Several can be awake at once" in pg.inner_text(".page-head")
    assert not pg.errors


def test_two_machines_are_awake_side_by_side_each_with_its_own_buttons(browser, site):
    a, b = shared(site)[:2]
    site.core.open_vm(a)
    site.core.open_vm(b)
    pg = open_console(browser, site, route="machines")
    until(lambda: pg.locator(".mcard.lit").count() == 2)
    until(lambda: "2 awake" in pg.inner_text(".resident"))
    assert pg.locator(".mcard.lit button:has-text('Suspend')").count() == 2 and pg.locator(".mcard.lit button:has-text('Shut down')").count() == 2
    assert "Running behind" in pg.inner_text("main, .main") or pg.locator(".chip.state:has-text('Running')").count() == 2
    first = pg.locator(".mcard.lit").first
    name = first.locator("h3").inner_text()
    first.locator("button:has-text('Suspend')").click()
    until(lambda: pg.locator(".mcard.lit").count() == 1)
    assert len(site.core.running_ids()) == 1 and name not in [site.core.index.vm(v)["name"] for v in site.core.running_ids()]
    assert not pg.errors


def test_the_screen_page_lists_the_awake_machines_and_follows_the_choice(browser, site):
    a, b = shared(site)[:2]
    site.core.open_vm(a)
    site.core.open_vm(b)
    pg = open_console(browser, site, route="console")
    pg.wait_for_selector("select[aria-label='Awake machines']")
    until(lambda: pg.locator("select[aria-label='Awake machines'] option").count() == 2)
    assert pg.locator("select[aria-label='Awake machines']").input_value() == b                      # the one started last is in front
    pg.select_option("select[aria-label='Awake machines']", a)
    until(lambda: site.core.runtime.active == a and pg.locator("select[aria-label='Awake machines']").input_value() == a)
    assert set(site.core.running_ids()) == {a, b}                                                    # nothing was frozen to bring it forward


def test_the_switch_asks_for_the_admin_password_and_limits_vmos_to_one_awake_machine(browser, site):
    a, b = shared(site)[:2]
    site.core.open_vm(a)
    pg = open_console(browser, site, route="machines")
    pg.wait_for_selector(".cap button[role=switch]")
    until(lambda: pg.locator(".cap button[role=switch]").get_attribute("aria-checked") == "true")
    pg.click(".cap button[role=switch]")
    approve(pg)
    until(lambda: pg.locator("#cap-state").inner_text() == "Off")
    assert not site.core.multi_on() and "Only one is awake at a time" in pg.inner_text(".page-head")
    site.core.open_vm(b)                                                                             # one at a time again
    assert site.core.running_ids() == [b]
    pg.click(".cap button[role=switch]")
    approve(pg)
    until(lambda: pg.locator("#cap-state").inner_text() == "On")
    assert site.core.multi_on() and not pg.errors


def test_a_machine_that_does_not_fit_is_refused_in_plain_words(browser, site):
    a, b = shared(site)[:2]
    site.core.open_vm(a)
    site.core._cap_probe = {**site.core._cap_probe, "meminfo": (4 << 30, 2 << 30)}                    # a small, nearly full server
    pg = open_console(browser, site, route="machines")
    until(lambda: "not enough memory" in pg.inner_text("#cap-room"))                                 # the panel says so before anyone presses Start
    card = pg.locator(".mcard", has_text=site.core.index.vm(b)["name"])
    card.locator("button:has-text('Start'), button:has-text('Resume')").first.click()
    pg.wait_for_selector(".toast.error:has-text('not enough memory')")
    assert "Turn one of the machines that are on off" in pg.inner_text("#toasts")
    assert site.core.running_ids() == [a] and not pg.errors
