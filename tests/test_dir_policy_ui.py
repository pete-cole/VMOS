"""The Policy tab of Directory Services in a real browser, against the real program in the Hot Staging Zone's preview mode (its directory and its three computers are made up, and
what is applied is kept by the stand-in directory): the wizard for the whole domain with the description under the drop-down, the policy for single computers with the
computer chooser (a Linux computer cannot be given a Windows-only policy, and the page says so), the custom studio with its library, the effective policy of each computer, and the
list of policies in force. What Windows and Linux computers do with the files is not tested here; tests/test_dir_policy_agent.py checks the files against Samba's own reader."""
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import ADM, Site                                          # noqa: E402
from test_dev_ui import browser, open_console                           # noqa: E402,F401

JS = Path(__file__).resolve().parent.parent / "vmos" / "static" / "js"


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


def policy_tab(browser, site, **kw):
    pg = open_console(browser, site, route="directory", **kw)
    pg.wait_for_selector(".dir-tabs")
    pg.get_by_role("tab", name="Policy").click()
    pg.wait_for_selector(".pol-hero")
    pg.wait_for_selector("#pol-domain")
    return pg


def force_names(pg):
    return [x.strip() for x in pg.locator("#pol-force .pol-pol-t b").all_inner_texts()]


def test_the_scripts_are_valid_javascript(tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("no node")
    for name in ("views/dirpolicy.js", "views/dirtemplates.js", "views/directory.js"):
        f = tmp_path / (name.replace("/", "_") + ".mjs")                 # a copy that ends in .mjs: a plain .js is read as a script, and its import lines are not checked
        f.write_text((JS / name).read_text())
        r = subprocess.run([node, "--check", str(f)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr


def test_without_a_running_directory_the_tab_points_back_to_the_set_up(browser, site):
    pg = open_console(browser, site, route="directory")
    pg.wait_for_selector(".dir-tabs")
    pg.get_by_role("tab", name="Policy").click()
    pg.wait_for_selector("text=They can be made here once your directory is running")
    assert pg.locator("#pol-domain").count() == 0
    pg.click("button:has-text('Set up the directory')")
    pg.wait_for_selector(".dir-flow")
    assert not pg.errors


def test_the_page_has_the_sections_in_the_order_asked_for(browser, site):
    directory_ready(site)
    pg = policy_tab(browser, site)
    heads = [x.strip() for x in pg.locator(".pol-sec .pol-head h2").all_inner_texts()]
    assert heads == ["Directory Services Policy", "Individual Machine Policy", "Custom policy studio", "Computers and their effective policy", "Policies in force"]
    assert "This is a preview" in pg.inner_text(".pol")
    assert pg.locator(".pol-nav .pol-pill").count() == 5
    assert not pg.errors


def test_the_domain_wizard_shows_the_description_under_the_drop_down_and_applies_the_policy(browser, site):
    directory_ready(site)
    pg = policy_tab(browser, site)
    assert pg.is_disabled("#pol-dom-next")                                                     # nothing chosen yet
    options = pg.eval_on_selector_all("#pol-dom-select option", "o => o.map(x => x.textContent)")
    assert len(options) > 15 and "Safer sign-in screen" in options and "Strong passwords and account lockout" in options
    groups = pg.eval_on_selector_all("#pol-dom-select optgroup", "g => g.map(x => x.label)")
    assert "Start here" in groups and "Linux computers" in groups
    pg.select_option("#pol-dom-select", label="Safer sign-in screen")
    pg.wait_for_selector("#pol-domain .pol-desc")
    d = pg.inner_text("#pol-domain .pol-desc")
    assert "Why it is recommended" in d and "Works on: Windows PCs and Windows servers" in d and "Cannot be applied to: Linux computers" in d and "What it changes" in d
    pg.click("#pol-domain .pol-changes summary")
    assert pg.locator("#pol-domain .pol-changes li").count() >= 3
    pg.select_option("#pol-dom-select", label="Linux: warning and welcome messages")           # a Linux-only policy says so, the other way round
    d = pg.inner_text("#pol-domain .pol-desc")
    assert "Works on: Linux computers" in d and "Cannot be applied to: Windows computers" in d
    pg.select_option("#pol-dom-select", label="Safer sign-in screen")
    pg.click("#pol-dom-next")
    # step 2: a name, the applies-to line, and the settings as cards that can be changed or taken out
    pg.wait_for_selector("#pol-dom-name")
    assert pg.input_value("#pol-dom-name") == "Safer sign-in screen"
    assert "Applies to the whole domain" in pg.inner_text("#pol-domain") and "3 computers" in pg.inner_text("#pol-domain")
    n = pg.locator("#pol-domain .pol-card").count()
    assert n >= 3
    pg.locator("#pol-domain .pol-card button[aria-label^='Remove']").first.click()
    until(lambda: pg.locator("#pol-domain .pol-card").count() == n - 1)
    pg.fill("#pol-dom-name", "")
    pg.click("#pol-dom-review")
    pg.wait_for_selector(".toast.error:has-text('name')")                                       # a policy needs a name
    pg.fill("#pol-dom-name", "Office sign-in")
    pg.click("#pol-dom-review")
    pg.wait_for_selector("#pol-domain .pol-review .dir-note.ok")
    assert "every computer of the domain (3)" in pg.inner_text("#pol-domain .pol-review")
    pg.click("#pol-apply")
    approve(pg)
    pg.wait_for_selector("#pol-domain .pol-done")
    assert "“Office sign-in” is in force for the whole domain" in pg.inner_text("#pol-domain")
    until(lambda: "Office sign-in" in force_names(pg))
    row = pg.locator("#pol-force li.pol-pol", has_text="Office sign-in")
    assert "Ready-made" in row.inner_text() and "Whole domain" in row.inner_text() and "In force" in row.inner_text()
    assert not pg.errors


def test_the_password_rules_of_the_strong_passwords_policy_can_be_changed_and_are_sent(browser, site):
    directory_ready(site)
    pg = policy_tab(browser, site)
    pg.select_option("#pol-dom-select", label="Strong passwords and account lockout")
    pg.click("#pol-dom-next")
    pg.wait_for_selector("#pol-domain .pol-account")
    box = pg.locator("#pol-domain .pol-account input[type=number]")
    assert box.first.input_value() == "14"
    box.first.fill("16")
    box.first.dispatch_event("change")
    pg.click("#pol-dom-review")
    pg.wait_for_selector("#pol-domain .pol-acct-sum")
    assert "At least 16 characters" in pg.inner_text("#pol-domain .pol-acct-sum")
    pg.click("#pol-apply")
    approve(pg)
    pg.wait_for_selector("#pol-domain .pol-done")
    assert site.core.directory.conf()["policy"]["min_len"] == 16
    assert not pg.errors


def test_a_single_computer_policy_offers_only_the_computers_it_can_go_to_and_says_why_for_the_rest(browser, site):
    directory_ready(site)
    pg = policy_tab(browser, site)
    pg.select_option("#pol-mach-select", label="Secure office PC")
    pg.wait_for_selector("#pol-machine .pol-desc")
    d = pg.inner_text("#pol-machine .pol-desc")
    assert "Works on: Windows PCs" in d and "Cannot be applied to: Windows servers and Linux computers" in d
    pg.click("#pol-machine .pol-pickbtn")
    pop = pg.locator("#pol-machine .pol-pop")
    pop.wait_for(state="visible")
    linux = pop.locator(".pol-opt", has_text="LAB-LINUX")
    assert "off" in linux.get_attribute("class") and linux.locator("input").is_disabled()
    assert "Windows-only policy — it cannot be applied to a Linux computer." in linux.inner_text()
    assert pop.locator(".pol-opt.off").count() == 1 and pop.locator(".pol-opt input:not([disabled])").count() == 2
    assert pg.is_disabled("#pol-apply") if pg.locator("#pol-apply").count() else True
    pop.locator(".pol-opt", has_text="ACCOUNTS-PC").locator("input").check()
    pg.wait_for_selector("#pol-mach-review .pol-review .dir-note.ok")
    assert "only to ACCOUNTS-PC" in pg.inner_text("#pol-mach-review")
    pg.click("#pol-apply")
    approve(pg)
    pg.wait_for_selector("#pol-machine .pol-done")
    until(lambda: "Secure office PC" in force_names(pg))
    row = pg.locator("#pol-force li.pol-pol", has_text="Secure office PC")
    assert "ACCOUNTS-PC" in row.inner_text() and "Whole domain" not in row.inner_text()
    # a Linux policy: the Windows PCs are the ones that are greyed out
    pg.click("#pol-machine .pol-done button:has-text('Make another')")
    pg.select_option("#pol-mach-select", label="Linux: login warning")
    pg.wait_for_selector("#pol-machine .pol-desc")
    assert "Works on: Linux computers" in pg.inner_text("#pol-machine .pol-desc")
    pg.click("#pol-machine .pol-pickbtn")
    pop = pg.locator("#pol-machine .pol-pop")
    pop.wait_for(state="visible")
    win = pop.locator(".pol-opt", has_text="DESIGN-PC")
    assert "Linux-only policy — it cannot be applied to a Windows computer." in win.inner_text() and win.locator("input").is_disabled()
    # a server policy: no computer of the preview is a server
    pg.select_option("#pol-mach-select", label="Hardened Windows server")
    pg.click("#pol-machine .pol-pickbtn")
    pop = pg.locator("#pol-machine .pol-pop")
    pop.wait_for(state="visible")
    assert pop.locator(".pol-opt input:not([disabled])").count() == 0 and "not PCs" in pop.inner_text() or "servers" in pop.inner_text()
    assert not pg.errors


def test_the_studio_lists_every_setting_as_a_card_that_is_tall_enough_to_read_and_scrolls(browser, site):
    directory_ready(site)
    pg = policy_tab(browser, site)
    cards = pg.locator("#pol-custom .pol-card")
    until(lambda: cards.count() >= 55)
    first = pg.locator("#pol-custom .pol-card").first.bounding_box()
    assert first["height"] > 70, first                                                        # not squeezed to a strip when the list scrolls
    box = pg.locator("#pol-custom .pol-scroll")
    assert box.evaluate("e => e.scrollHeight > e.clientHeight + 200") and box.evaluate("e => e.clientHeight <= 800")
    pg.click("#pol-custom .pol-areachip:has-text('Linux computers')")
    until(lambda: all("Linux only" in t for t in pg.locator("#pol-custom .pol-card").all_inner_texts()) and pg.locator("#pol-custom .pol-card").count() == 3)
    assert not pg.errors


def test_the_studio_builds_a_named_custom_policy_saves_it_for_later_and_applies_it_to_chosen_computers(browser, site):
    directory_ready(site)
    pg = policy_tab(browser, site)
    pg.fill("#pol-q", "usb")
    pg.wait_for_selector("#pol-custom .pol-card")
    cards = pg.locator("#pol-custom .pol-card")
    assert cards.count() >= 2 and all("usb" in t.lower() or "drive" in t.lower() or "autoplay" in t.lower() or "memory" in t.lower() for t in cards.all_inner_texts())
    pg.locator("#pol-custom .pol-card", has_text="Turn off AutoPlay").locator(".pol-seg button:has-text('On')").click()
    usb = pg.locator("#pol-custom .pol-card", has_text="USB drives and memory cards")
    usb.locator("button:has-text('Add to policy')").click()                                    # a setting with several choices is added first, then chosen
    usb.locator("select").select_option(label="Blocked completely")
    until(lambda: "2 settings" in pg.inner_text(".pol-basket-h"))
    # naming, saving for later: needs a name and a setting
    pg.fill("#pol-c-name", "")
    pg.click("#pol-save")
    pg.wait_for_selector(".toast.error:has-text('name')")
    pg.fill("#pol-c-name", "Front desk lock-down")
    pg.fill("#pol-c-desc", "For the reception PCs")
    pg.click("#pol-save")
    pg.wait_for_selector("#pol-custom .pol-lib li:has-text('Front desk lock-down')")
    assert "For the reception PCs" in pg.inner_text("#pol-custom .pol-lib")
    # chosen computers: the person-scope setting is blocked there, and a Linux computer cannot take Windows-only settings
    pg.fill("#pol-q", "")
    pg.click("#pol-c-machines")
    pg.locator("#pol-custom .pol-card", has_text="Hide Control Panel").wait_for()
    assert "cannot be limited to chosen computers" in pg.locator("#pol-custom .pol-card", has_text="Hide Control Panel").inner_text()
    pg.click("#pol-custom .pol-pickbtn")
    pop = pg.locator("#pol-custom .pol-pop")
    pop.wait_for(state="visible")
    assert "cannot be applied to a Linux computer" in pop.locator(".pol-opt", has_text="LAB-LINUX").inner_text()
    pop.locator(".pol-opt", has_text="DESIGN-PC").locator("input").check()
    pop.locator(".pol-opt", has_text="ACCOUNTS-PC").locator("input").check()
    pg.locator("#pol-custom h3:visible").first.click()                                                                  # a click anywhere else closes the list
    pg.click("#pol-c-review")
    pg.wait_for_selector("#pol-custom .pol-review .dir-note.ok")
    assert "only to ACCOUNTS-PC, DESIGN-PC" in pg.inner_text("#pol-custom .pol-review") or "only to DESIGN-PC, ACCOUNTS-PC" in pg.inner_text("#pol-custom .pol-review")
    pg.click("#pol-apply")
    approve(pg)
    pg.wait_for_selector("#pol-custom .pol-done")
    until(lambda: "Front desk lock-down" in force_names(pg))
    row = pg.locator("#pol-force li.pol-pol", has_text="Front desk lock-down")
    assert "Custom" in row.inner_text() and "ACCOUNTS-PC" in row.inner_text()
    # the saved policy comes back from the library, ready to use again
    pg.click("#pol-custom .pol-done button:has-text('Make another')")
    pg.wait_for_selector("#pol-custom .pol-lib li:has-text('Front desk lock-down')")
    pg.click("#pol-custom .pol-lib li:has-text('Front desk lock-down') button:has-text('Open')")
    until(lambda: pg.input_value("#pol-c-name") == "Front desk lock-down" and "2 settings" in pg.inner_text(".pol-basket-h"))
    assert not pg.errors


def test_a_policy_in_force_can_be_edited_in_the_studio(browser, site):
    directory_ready(site)
    pg = policy_tab(browser, site)
    pg.locator("#pol-force li.pol-pol", has_text="Design PC: no USB drives").locator("button:has-text('Edit')").click()
    until(lambda: pg.input_value("#pol-c-name") == "Design PC: no USB drives")
    assert "Editing a policy in force" in pg.inner_text("#pol-custom")
    assert pg.locator("#pol-custom .pol-basket .pol-list li").count() >= 1
    pg.fill("#pol-c-name", "Design PC: no USB, no AutoPlay")
    pg.click("#pol-c-review")
    pg.wait_for_selector("#pol-custom .pol-review .dir-note.ok")
    assert "Save changes" in pg.inner_text("#pol-custom .pol-review")
    pg.click("#pol-apply")
    approve(pg)
    pg.wait_for_selector("#pol-custom .pol-done")
    assert "was updated" in pg.inner_text("#pol-custom")
    until(lambda: "Design PC: no USB, no AutoPlay" in force_names(pg) and "Design PC: no USB drives" not in force_names(pg))
    assert not pg.errors


def test_a_computer_shows_the_policy_it_ends_up_with_and_what_cannot_be_applied(browser, site):
    directory_ready(site)
    pg = policy_tab(browser, site)
    pg.click(".pol-comp[data-name='DESIGN-PC']")
    pg.wait_for_selector("#pol-eff .pol-eff-area")
    t = pg.inner_text("#pol-eff")
    assert "What DESIGN-PC gets" in t and "Default Domain Policy" in t and "Design PC: no USB drives" in t and "Linux login warning" in t.split("Not reaching it")[-1]
    li = pg.locator("#pol-eff li", has_text="USB drives and memory cards")
    assert "Blocked completely" in li.inner_text() and "Design PC: no USB drives" in li.inner_text()
    assert "overrides" in pg.locator("#pol-eff li", has_text="Turn off AutoPlay").inner_text()           # the computer's own policy beats the domain's
    assert "Password rules of the domain" in t
    pg.click(".pol-comp[data-name='LAB-LINUX']")
    pg.wait_for_selector("#pol-eff:has-text('What LAB-LINUX gets')")
    until(lambda: "Warning shown before a Linux sign-in" in pg.inner_text("#pol-eff"))
    na = pg.locator("#pol-eff .pol-eff-area.na")
    assert "Cannot be applied to this computer" in na.inner_text()
    na.locator("summary").click() if na.get_attribute("open") is None else None
    assert "Windows-only setting: it cannot be applied to a Linux computer." in na.inner_text()
    assert "samba-gpupdate" in pg.inner_text("#pol-eff")
    assert not pg.errors


def test_policies_in_force_can_be_switched_off_on_reordered_and_deleted(browser, site):
    directory_ready(site)
    pg = policy_tab(browser, site)
    before = force_names(pg)
    assert "Default Domain Policy" in before and "Default Domain Controllers Policy" in before
    mine = [n for n in before if "Default Domain" not in n]
    assert len(mine) == 3
    row = pg.locator("#pol-force li.pol-pol", has_text="Design PC: no USB drives")
    row.locator("button:has-text('Details')").click()
    assert "USB drives and memory cards" in pg.locator("#pol-force li.pol-pol", has_text="Design PC: no USB drives").inner_text()
    row.locator("button:has-text('Switch off')").click()
    approve(pg)
    until(lambda: "Switched off" in pg.locator("#pol-force li.pol-pol", has_text="Design PC: no USB drives").inner_text())
    pg.click(".pol-comp[data-name='DESIGN-PC']")                                                 # a switched-off policy does not reach the computer
    pg.wait_for_selector("#pol-eff .pol-eff-area")
    until(lambda: "switched off" in pg.inner_text("#pol-eff").lower() and "Design PC: no USB drives (" in pg.inner_text("#pol-eff"))
    pg.locator("#pol-force li.pol-pol", has_text="Design PC: no USB drives").locator("button:has-text('Switch on')").click()
    approve(pg)
    until(lambda: "In force" in pg.locator("#pol-force li.pol-pol", has_text="Design PC: no USB drives").inner_text())
    # order: moving the last of mine up changes the list
    last = mine[-1]
    pg.locator("#pol-force li.pol-pol", has_text=last).locator(f"button[aria-label='Move {last} up']").click()
    approve(pg)
    until(lambda: [n for n in force_names(pg) if "Default Domain" not in n] != mine)
    assert [n for n in force_names(pg) if "Default Domain" not in n].index(last) == len(mine) - 2
    # built-in policies have no buttons
    assert pg.locator("#pol-force li.pol-pol", has_text="Default Domain Policy").locator("button").count() == 0
    # delete asks twice (are you sure, then the password)
    victim = "Linux login warning"
    pg.locator("#pol-force li.pol-pol", has_text=victim).locator(f"button[aria-label='Delete {victim}']").click()
    pg.wait_for_selector("dialog[open] button:has-text('Delete')")
    pg.click("dialog[open] button:has-text('Delete')")
    approve(pg)
    until(lambda: victim not in force_names(pg))
    assert not pg.errors


def test_a_policy_made_outside_yado_one_is_shown_but_cannot_be_edited(browser, site):
    directory_ready(site)
    dc = site.core.directory._pol_dc()
    dc.handle("gpo.write", {"name": "Made with the Windows tools", "link": True, "off": False, "files": {}})
    pg = policy_tab(browser, site)
    row = pg.locator("#pol-force li.pol-pol", has_text="Made with the Windows tools")
    row.wait_for()
    assert "Made outside Yado One" in row.inner_text() and row.locator("button:has-text('Edit')").count() == 0
    assert row.locator("button:has-text('Switch off')").count() == 1
    assert not pg.errors


def test_the_page_fits_a_phone_sized_screen(browser, site):
    directory_ready(site)
    pg = policy_tab(browser, site, width=390, height=800)
    pg.select_option("#pol-dom-select", label="Safer sign-in screen")
    pg.wait_for_selector("#pol-domain .pol-desc")
    pg.click("#pol-machine .pol-pickbtn") if pg.locator("#pol-machine .pol-pickbtn").count() else None
    assert pg.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 2"), "the page is wider than the screen"
    assert not pg.errors


# ---- every Windows policy, from the template files -------------------------------------------------------------------------------------------------
def import_templates(pg, tmp_path, **kw):
    from admx_fixtures import make_zip
    z = tmp_path / "PolicyDefinitions.zip"
    z.write_bytes(make_zip())
    pg.click("#pol-src-win")
    pg.click("#tpl-import")
    pg.wait_for_selector("dialog[open] #tpl-file")
    pg.set_input_files("#tpl-file", str(z))
    pg.locator("dialog[open] button:has-text('Import')").click()
    approve(pg)
    pg.wait_for_selector("#pol-tq")


def test_all_windows_policies_are_loaded_once_searched_and_set_with_their_values(browser, site, tmp_path):
    directory_ready(site)
    pg = policy_tab(browser, site)
    pg.click("#pol-src-win")
    assert "Import policy templates" in pg.inner_text("#pol-custom .pol-tpl-intro")                         # nothing to browse before the templates are loaded
    import_templates(pg, tmp_path)
    assert "7 settings loaded" in pg.inner_text("#pol-custom .pol-tpl-bar") and "7" in pg.inner_text("#pol-src-win")
    assert "Type a word" in pg.inner_text("#pol-custom .pol-tpl-results")
    # the categories of every file, and a search over titles, explanations and registry names
    pg.locator("#pol-custom .pol-tree-b", has_text="System").first.click()
    until(lambda: pg.locator("#pol-custom .pol-tpl-item").count() == 5)
    pg.fill("#pol-tq", "many kinds")
    until(lambda: pg.locator("#pol-custom .pol-tpl-item").count() == 1)
    item = pg.locator("#pol-custom .pol-tpl-item")
    item.locator(".pol-tpl-h").click()
    pg.wait_for_selector("#pol-custom .pol-tpl-panel")
    assert "Everything at once." in item.inner_text() and "Works on: At least Windows 10" in item.inner_text() and "Test applications" in item.inner_text()
    assert item.locator(".pol-tpl-els").count() == 0                                                       # not configured: no values to choose yet
    item.locator("button[data-state=enabled]").click()
    pg.wait_for_selector("#pol-custom .pol-tpl-els")
    assert pg.input_value("#pol-custom .pol-tpl-els input[type=number] >> nth=0") == "30"                  # Microsoft's own default
    num = pg.locator("#pol-custom .pol-tpl-els input[type=number]").first
    num.fill("500")
    num.dispatch_event("change")
    pg.wait_for_selector(".toast.error:has-text('from 1 to 100')")                                          # outside Microsoft's own limits: refused on the spot
    assert pg.input_value("#pol-custom .pol-tpl-els input[type=number] >> nth=0") == "30"
    num.fill("55")
    num.dispatch_event("change")
    pg.locator("#pol-custom .pol-tpl-els select").select_option(label="First")
    names = pg.locator("#pol-custom .pol-tpl-els textarea").first
    names.fill("one\ntwo")
    names.dispatch_event("change")
    until(lambda: "Many kinds of values" in pg.inner_text(".pol-basket") and "Enabled" in pg.inner_text(".pol-basket") and "1 setting" in pg.inner_text(".pol-basket-h"))
    # a person setting has its own list and cannot go to chosen computers
    pg.click("#tpl-scope-user")
    pg.fill("#pol-tq", "hide")
    until(lambda: pg.locator("#pol-custom .pol-tpl-item").count() == 1 and "Hide it for people" in pg.inner_text("#pol-custom .pol-tpl-item"))
    pg.locator("#pol-custom .pol-tpl-h").click()
    pg.locator("#pol-custom button[data-state=enabled]").click()
    until(lambda: "2 settings" in pg.inner_text(".pol-basket-h"))
    pg.click("#pol-c-machines")
    pg.wait_for_selector(".pol-basket .dir-note.warn:has-text('follow the person')")
    pg.click("#pol-c-domain")
    pg.fill("#pol-c-name", "Template policy")
    pg.click("#pol-c-review")
    pg.wait_for_selector("#pol-custom .pol-review .dir-note.ok")
    review = pg.inner_text("#pol-custom .pol-review")
    for part in ("Many kinds of values", "Number of days: 55", "Names: 2 items", "Hide it for people", "Samba's own reader"):
        assert part in review, (part, review)
    pg.click("#pol-apply")
    approve(pg)
    pg.wait_for_selector("#pol-custom .pol-done")
    until(lambda: "Template policy" in force_names(pg))
    row = pg.locator("#pol-force li.pol-pol", has_text="Template policy")
    assert "2 settings" in row.inner_text()
    row.locator("button:has-text('Details')").click()
    assert "Number of days: 55" in row.inner_text() and "Test applications" in row.inner_text()
    # a computer ends up with them, named as Microsoft names them
    pg.click(".pol-comp[data-name='DESIGN-PC']")
    pg.wait_for_selector("#pol-eff .pol-eff-area")
    eff = pg.inner_text("#pol-eff")
    assert "Many kinds of values" in eff and "Hide it for people" in eff and "Template policy" in eff
    pg.click(".pol-comp[data-name='LAB-LINUX']")
    pg.wait_for_selector("#pol-eff:has-text('What LAB-LINUX gets')")
    na = pg.locator("#pol-eff .pol-eff-area.na")
    na.wait_for()
    na.locator("summary").click() if na.get_attribute("open") is None else None
    assert "Cannot be applied to this computer" in na.inner_text() and "Many kinds of values" in na.inner_text(), pg.inner_text("#pol-eff")
    # it is edited where it was made: the values come back
    pg.locator("#pol-force li.pol-pol", has_text="Template policy").locator("button:has-text('Edit')").click()
    until(lambda: pg.input_value("#pol-c-name") == "Template policy" and "2 settings" in pg.inner_text(".pol-basket-h"))
    assert "Many kinds of values" in pg.inner_text(".pol-basket") and "Enabled" in pg.inner_text(".pol-basket")
    pg.fill("#pol-tq", "many kinds")
    pg.click("#tpl-scope-machine")
    pg.fill("#pol-tq", "many kinds")
    until(lambda: pg.locator("#pol-custom .pol-tpl-item.on").count() == 1)
    pg.locator("#pol-custom .pol-tpl-h").click()
    pg.wait_for_selector("#pol-custom .pol-tpl-els")
    assert pg.input_value("#pol-custom .pol-tpl-els input[type=number] >> nth=0") == "55" and "one\ntwo" in pg.locator("#pol-custom .pol-tpl-els textarea").first.input_value()
    assert not pg.errors


def test_the_templates_can_be_removed_and_a_bad_zip_is_explained(browser, site, tmp_path):
    directory_ready(site)
    pg = policy_tab(browser, site)
    pg.click("#pol-src-win")
    bad = tmp_path / "bad.zip"
    bad.write_bytes(b"this is not a zip")
    pg.click("#tpl-import")
    pg.wait_for_selector("dialog[open] #tpl-file")
    pg.locator("dialog[open] button:has-text('Import')").click()
    pg.wait_for_selector(".toast.error:has-text('Choose the zip')")
    pg.set_input_files("#tpl-file", str(bad))
    pg.locator("dialog[open] button:has-text('Import')").click()
    approve(pg)
    pg.wait_for_selector(".toast.error:has-text('not a zip file')")
    assert "Import policy templates" in pg.inner_text("#pol-custom .pol-tpl-intro")
    import_templates(pg, tmp_path)
    pg.click("#tpl-forget")
    pg.locator("dialog[open] button:has-text('Remove')").click()
    approve(pg)
    pg.wait_for_selector("#pol-custom .pol-tpl-intro")
    assert not pg.errors
