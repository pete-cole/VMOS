"""The Directory page in a real browser against the real program, in the Hot Staging Zone's preview mode (so the whole flow can be walked with nothing real being made): the seven
steps, the help bubbles, the checks as you type (including .local), the password step, the ready screen with the join steps for Windows and Linux, and the dashboard."""
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import ADM, Site                                          # noqa: E402
from test_dev_ui import VOL, browser, open_console                       # noqa: E402,F401

JS = Path(__file__).resolve().parent.parent / "vmos" / "static" / "js"


@pytest.fixture
def site(tmp_path):
    s = Site(tmp_path / "s", staging=True)
    s.start()
    yield s
    s.stop()


def nxt(pg):
    pg.wait_for_selector("#dir-next:not([disabled])")
    pg.click("#dir-next")


def until(fn, secs=20):
    """Waits for something on the page (the page's content security policy does not allow wait_for_function, which evaluates text)."""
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


def at_step(pg, n):
    until(lambda: pg.locator(".dir-flow li.now .no").first.inner_text() == str(n))


def test_the_scripts_are_valid_javascript(tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("no node")
    for name in ("views/directory.js", "dirtour.js", "main.js", "guide.js"):
        f = tmp_path / (name.replace("/", "_") + ".mjs")
        f.write_text((JS / name).read_text())
        r = subprocess.run([node, "--check", str(f)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr


def test_the_menu_has_a_directory_entry(browser, site):
    pg = open_console(browser, site, route="home")
    pg.wait_for_selector("nav a[href='#/directory'], a[href='#/directory']")
    assert "Directory" in pg.inner_text("a[href='#/directory']")


def test_the_whole_flow_from_the_first_check_to_the_ready_screen(browser, site):
    pg = open_console(browser, site, route="directory")
    pg.wait_for_selector(".dir-flow")
    assert [x.strip() for x in pg.locator(".dir-flow li b").all_inner_texts()] == ["Check", "Name", "Network", "Security", "Password", "Create", "Join computers"]
    assert "Preview: nothing here is real" in pg.inner_text(".dir-head")
    at_step(pg, 1)
    assert "Is this server ready?" in pg.inner_text(".dir-step") and pg.locator(".dir-checks li").count() >= 4
    nxt(pg)
    # 2. name: checked as you type, .local is welcome and explained
    at_step(pg, 2)
    assert pg.is_disabled("#dir-next")
    pg.fill("#dir-domain", "corp")
    pg.wait_for_selector("#dir-names .dir-note.bad")
    assert "at least two parts" in pg.inner_text("#dir-names") and pg.is_disabled("#dir-next")
    pg.fill("#dir-domain", "lab.local")
    pg.wait_for_selector("#dir-names .dir-derived")
    txt = pg.inner_text("#dir-names")
    assert "lab.local" in txt and "LAB" in txt and "dc1.lab.local" in txt and "mDNS" in txt
    assert pg.locator("#dir-names .dir-note.warn").count() == 0 and pg.locator("#dir-names .dir-note.bad").count() == 0
    nxt(pg)
    # 3. network
    at_step(pg, 3)
    assert "own protected zone" in pg.inner_text(".dir-step") and pg.locator(".dir-checks2 input[type=checkbox]").count() >= 1 and pg.is_visible("#dir-diagram")
    nxt(pg)
    # 4. security: everything is already on, advanced is folded away
    at_step(pg, 4)
    assert pg.locator(".dir-safe li").count() >= 5 and pg.locator(".dir-adv").get_attribute("open") is None
    nxt(pg)
    # 5. password: a strong one is made, and the next step waits for "I have saved it"
    at_step(pg, 5)
    pw = until(lambda: len(pg.inner_text("#dir-genpw").strip()) >= 20 and pg.inner_text("#dir-genpw").strip())
    assert len(pw) >= 20 and pg.is_disabled("#dir-next")
    pg.check("#dir-saved")
    nxt(pg)
    # 6. review: nothing happens until the button is pressed
    at_step(pg, 6)
    review = pg.inner_text(".dir-review")
    assert "lab.local" in review and "dc1.lab.local" in review and "protected zone" in review and pw not in pg.inner_text(".dir-step")
    pg.click("#dir-create")
    pg.wait_for_selector("input[type=password]")
    pg.fill("input[type=password]", ADM)
    pg.keyboard.press("Enter")
    pg.wait_for_selector(".dir-job")
    assert "Creating your Active Directory" in pg.inner_text(".dir")
    # the working screen, then the ready screen with the steps to take on the computers
    until(lambda: "Your Active Directory service is ready" in pg.inner_text("body"), 30)
    body = pg.inner_text(".dir")
    assert "Take these steps on each computer" in body and "Windows PC or Server" in body and "Add-Computer" in body and "LAB\\Administrator" in body
    assert "SuffixSearchList" in body                                                                # a .local domain: the extra Windows step is there
    pg.click(".dir-tab:has-text('Linux')")
    assert "realm join" in pg.inner_text(".dir-code") and "MulticastDNS=no" in pg.inner_text(".dir-code")
    pg.click(".dir-tab:has-text('Mac')")
    mac = pg.inner_text(".dir-join")
    assert "dsconfigad -add lab.local" in mac and "/etc/resolver/lab.local" in mac and "Not yet tried on a real Mac" in mac       # a .local domain: the extra Mac step is there
    pg.click(".dir-tab:has-text('Other')")
    assert "ldaps://dc1.lab.local:636" in pg.inner_text(".dir-join")
    assert "Computers that have joined" in pg.inner_text(".dir")
    # the dashboard
    pg.click("text=Go to the dashboard")
    pg.wait_for_selector(".dir-status")
    dash = pg.inner_text(".dir")
    for want in ("Pause access", "Security alerts", "Self-test", "Updates", "Users and groups", "Restore points", "Switch off or remove"):
        assert want in dash
    assert pg.errors == []


def test_every_field_has_a_help_bubble_that_opens_by_hover_focus_and_tap_and_closes_with_escape(browser, site):
    pg = open_console(browser, site, route="directory")
    pg.wait_for_selector(".dir-flow")
    nxt(pg)
    pg.wait_for_selector("#dir-domain")
    tips = pg.locator(".dir-field > label .dir-tip")
    assert tips.count() == 3                                                                          # domain, short name, server name
    b = pg.locator(".dir-bubble").first
    assert not b.is_visible()
    tips.first.hover()
    assert b.is_visible() and "two or more parts" in b.inner_text()
    pg.mouse.move(5, 5)
    assert not b.is_visible()
    tips.nth(1).focus()                                                                               # keyboard users get it too
    assert pg.locator(".dir-bubble").nth(1).is_visible()
    pg.keyboard.press("Escape")
    tips.first.click()                                                                                # and a tap keeps it open
    pg.mouse.move(5, 5)
    assert b.is_visible() and tips.first.get_attribute("aria-expanded") == "true"
    pg.keyboard.press("Escape")
    assert not b.is_visible()
    assert tips.first.get_attribute("aria-describedby") == b.get_attribute("id") and b.get_attribute("role") == "tooltip"


def test_a_name_the_person_typed_survives_going_back_and_forward(browser, site):
    pg = open_console(browser, site, route="directory")
    pg.wait_for_selector(".dir-flow")
    nxt(pg)
    pg.fill("#dir-domain", "ad.example.com")
    pg.wait_for_selector("#dir-names .dir-derived")
    nxt(pg)
    at_step(pg, 3)
    pg.click(".dir-nav >> text=Back")
    at_step(pg, 2)
    assert pg.input_value("#dir-domain") == "ad.example.com"
    pg.wait_for_selector("#dir-names .dir-derived")
    assert "AD" in pg.inner_text("#dir-names")


def test_the_page_polling_does_not_wipe_what_is_being_typed(browser, site):
    pg = open_console(browser, site, route="directory")
    pg.wait_for_selector(".dir-flow")
    nxt(pg)
    pg.fill("#dir-domain", "keep.me.local")
    time.sleep(7.5)                                                                                    # longer than the page's own refresh
    assert pg.input_value("#dir-domain") == "keep.me.local"
    pg.wait_for_selector("#dir-names .dir-derived")


def test_the_page_works_on_a_phone_sized_screen(browser, site):
    pg = open_console(browser, site, width=390, height=800, route="directory")
    pg.wait_for_selector(".dir-flow")
    assert pg.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
    nxt(pg)
    pg.fill("#dir-domain", "lab.local")
    pg.wait_for_selector("#dir-names .dir-derived")
    assert pg.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
    assert pg.errors == []


def test_the_animated_tour_is_at_the_top_plays_and_can_be_stepped_and_hidden(browser, site):
    pg = open_console(browser, site, route="directory")
    pg.wait_for_selector(".dir-flow")
    pg.wait_for_selector(".dir-tour .vt")
    assert pg.locator(".dir-tour").bounding_box()["y"] < pg.locator(".dir-flowcard").bounding_box()["y"]          # above the steps: it is the first thing on the page
    assert "Take the tour" in pg.inner_text(".dir-tour")
    assert [b.strip()[2:].strip() for b in pg.locator(".vt-parts button").all_inner_texts()] == ["Set it up", "Connect computers", "Run it"]
    assert "Scene 1 of 16" in pg.inner_text(".vt-count") and "Check" in pg.inner_text(".vt-cap h3")
    assert pg.locator(".vt-stage .vt-in").count() >= 3 and pg.get_attribute(".vt-stage", "aria-hidden") == "true"      # pictures are hidden from screen readers: the caption says the same in words
    # the page refreshes itself every few seconds: the tour must not be rebuilt under the person
    pg.click(".vt-nav button:has-text('Next')")
    assert "Scene 2 of 16" in pg.inner_text(".vt-count")
    time.sleep(7.5)
    assert "Scene 2 of 16" in pg.inner_text(".vt-count") and pg.locator(".vt").count() == 1
    # jump to each part, and walk to the Mac scene
    pg.click(".vt-parts button:has-text('Connect computers')")
    assert "Windows" in pg.inner_text(".vt-cap h3")
    pg.click(".vt-nav button:has-text('Next')")
    pg.click(".vt-nav button:has-text('Next')")
    assert "Mac" in pg.inner_text(".vt-cap h3") and "dsconfigad" in pg.inner_text(".vt-stage")
    pg.click(".vt-parts button:has-text('Run it')")
    assert pg.locator(".vt-nav button:has-text('Back')").is_enabled()
    for _ in range(20):
        if pg.locator(".vt-nav button:has-text('Next')").is_disabled():
            break
        pg.click(".vt-nav button:has-text('Next')")
    assert "Scene 16 of 16" in pg.inner_text(".vt-count") and "locks, restarts" in pg.inner_text(".vt-cap h3").lower()
    assert "starts by itself" in pg.inner_text(".vt-stage") and "admin password" in pg.inner_text(".vt-stage")
    # hide it and bring it back
    pg.click(".dir-tour >> text=Hide the tour")
    assert pg.locator(".dir-tour .vt").count() == 0
    pg.click(".dir-tour >> text=Watch the tour")
    pg.wait_for_selector(".dir-tour .vt")
    assert pg.errors == []


def test_the_tour_stands_still_when_the_computer_asks_for_less_motion(browser, site):
    ctx = browser.new_context(viewport={"width": 1200, "height": 1000}, ignore_https_errors=True, reduced_motion="reduce")
    ctx.add_init_script("try { localStorage.setItem('vmos.tour', 'done'); } catch (e) {}")
    r = ctx.request.post(site.url + "/api/unlock", data=json.dumps({"volume_password": VOL}), headers={"X-VMOS": "1", "Content-Type": "application/json"})
    assert r.status == 200, r.text()
    pg = ctx.new_page()
    pg.goto(f"{site.url}/#/directory")
    pg.wait_for_selector(".dir-tour .vt")
    assert pg.locator(".vt.still").count() == 1 and pg.locator(".vt-top >> text=Pause").count() == 0 and pg.locator(".vt-top >> text=Play").is_hidden()
    time.sleep(3)
    assert "Scene 1 of 16" in pg.inner_text(".vt-count")                                                  # nothing moves on by itself
    assert pg.evaluate("[...document.querySelectorAll('.vt-stage .vt-in')].every(e => getComputedStyle(e).opacity === '1')")
