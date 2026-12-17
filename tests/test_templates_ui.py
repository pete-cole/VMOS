"""The Templates page in a real browser: copy a machine into a template, make a named machine from it, find it on the Machines page.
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


def names(site):
    return sorted(v["name"] for v in site.core.index.vms() if not site.core.is_template_copy(v["id"]) and v["name"] != "VMOS self-test")


def test_a_machine_is_copied_into_a_template_then_a_named_machine_appears_on_the_machines_page(browser, site):
    pg = open_console(browser, site, route="templates")
    pg.wait_for_selector("h1:has-text('Templates')")
    until(lambda: "No templates yet" in pg.inner_text("main, .main"))
    assert "Machines → New machine" in pg.inner_text("ol.steps") and "Assign to a person" in pg.inner_text("ol.steps")
    before = names(site)
    # 1. copy a machine into a template
    pg.click(".page-head button:has-text('Copy a machine into a template')")
    pg.wait_for_selector("dialog[open] select")
    until(lambda: pg.locator("dialog[open] select option").count() == len(before))
    pg.select_option("dialog[open] select", label=next(o for o in pg.locator("dialog[open] select option").all_inner_texts() if o.startswith("Design studio")))
    until(lambda: pg.locator("dialog[open] input[aria-label='Template name']").input_value() == "Design studio")
    pg.fill("dialog[open] input[aria-label='Template name']", "Studio base")
    pg.click("dialog[open] button:has-text('Copy into a template')")
    approve(pg)
    until(lambda: pg.locator(".card h3:has-text('Studio base')").count() == 1)
    assert "copied from Design studio" in pg.inner_text(".card:has(h3:has-text('Studio base'))")
    assert names(site) == before                                                                    # the machine is where it was, and the copy is not listed with the machines
    # 2. make a machine from the template, named as part of the process
    pg.click(".card:has(h3:has-text('Studio base')) button:has-text('Make a machine')")
    pg.wait_for_selector("dialog[open] input[aria-label='Name of the new machine']")
    pg.click("dialog[open] button:has-text('Make machine')")                                            # no name: refused before the password is even asked
    assert pg.locator("dialog[open] input[type=password]").count() == 0
    until(lambda: "Give the new machine a name" in pg.inner_text("body"))
    pg.fill("dialog[open] input[aria-label='Name of the new machine']", "Reception PC")
    pg.fill("dialog[open] input[aria-label='Memory in GB']", "1")
    pg.fill("dialog[open] input[aria-label='Processors']", "1")
    pg.click("dialog[open] button:has-text('Make machine')")
    approve(pg)
    until(lambda: pg.locator("[role=status]:has-text('Reception PC is ready'), [role=status]:has-text('machine Reception PC is ready')").count() == 1)
    assert "Reception PC" in names(site)
    vm = next(v for v in site.core.index.vms() if v["name"] == "Reception PC")
    assert vm["mem"] == 1024 and vm["cpus"] == 1
    # 3. it is on the Machines page, marked as made from the template, ready to be given to a person
    pg.click("[role=status] button:has-text('Open Machines')")
    pg.wait_for_selector(".mcard h3:has-text('Reception PC')")
    card = pg.locator(".mcard:has(h3:has-text('Reception PC'))")
    assert "Made from Studio base" in card.inner_text() and card.locator("button:has-text('Assign to a person')").count() == 1
    assert pg.locator(".mcard h3:has-text('Studio base')").count() == 0                                    # the template itself is not a machine
    assert not pg.errors


def test_a_template_can_be_removed_from_its_card_and_the_machine_made_from_it_stays(browser, site):
    site.seed_template()
    pg = open_console(browser, site, route="templates")
    card = pg.locator(".card:has(h3:has-text('Office desktop'))")
    card.wait_for()
    assert "copied from Accounts desk" in card.inner_text() and "no role yet" in card.inner_text()
    card.locator("button:has-text('Remove template')").click()
    pg.click("dialog[open] button:has-text('Remove template')")
    approve(pg)
    until(lambda: "No templates yet" in pg.inner_text("main, .main"))
    assert "Front desk PC" in names(site) and "Accounts desk" in names(site)
    assert not pg.errors
