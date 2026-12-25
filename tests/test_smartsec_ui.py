"""SmartSecurity in a real browser, in the Hot Staging Zone's preview mode (example alerts): the page, the cut-off machine's reasons and actions, the guard switches, and the pop-up."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import ADM, Site                                          # noqa: E402
from test_dev_ui import browser, open_console                            # noqa: E402,F401


@pytest.fixture
def site(tmp_path):
    s = Site(tmp_path / "s", staging=True)
    s.start()
    yield s
    s.stop()


def test_the_page_shows_the_cut_off_machine_why_what_to_do_and_every_guard(browser, site):
    pg = open_console(browser, site, route="smartsec")
    pg.wait_for_selector(".ss-flag", timeout=20000)
    assert "cut off" in pg.locator(".ss-banner h2").inner_text().lower()
    flag = pg.locator(".ss-flag").first
    assert "explorer.exe" in flag.inner_text() and "Why it was flagged" in flag.inner_text() and "What to do" in flag.inner_text()
    assert flag.get_by_role("button", name="Quiet Swap").count() == 1 and flag.get_by_role("button", name="This is normal for us").count() == 1
    assert pg.locator(".ss-g").count() == 15
    assert pg.locator(".ss-g [role=switch]").count() == 14 and pg.locator(".ss-g .seg").count() == 1        # Quiet Swap is a three-way choice
    assert "Calculator" in flag.inner_text() and pg.locator(".ss-g b:text-is('Behaviour Engine')").count() == 1 and pg.locator(".ss-g b:text-is('Business Continuity Brake')").count() == 1
    pg.locator(".ss-m").first.get_by_role("button", name="What is normal here").click()                     # the engine's picture of a machine
    pg.wait_for_selector("dialog[open] .ss-pic")
    pic = pg.locator("dialog[open]").inner_text()
    assert "Calculator (calc.exe)" in pic and "microsoft.com" in pic and "The whole machine" in pic and "a small Windows tool" in pic
    pg.locator("dialog[open]").get_by_role("button", name="Close").last.click()
    assert pg.locator(".ss-th").count() >= 1 and pg.locator("li:has-text('CISA Known Exploited')").count() >= 1
    flag.get_by_role("button", name="Show the pop-up").click()
    assert "Possible infection" in pg.locator("dialog[open].valert").inner_text()
    assert not pg.errors


def test_the_popup_warns_on_any_screen_and_later_is_remembered(browser, site):
    site.core.smart.overview()
    assert site.core.smart.alert()["total"] == 0                                  # the example alerts do not pop up by themselves (they would be in the way of trying other pages)
    site.core.smart._upd_flag("demo0001", ack=0)                                  # ...a real, unseen one does
    pg = open_console(browser, site, route="machines")
    pg.wait_for_selector("dialog[open].valert", timeout=25000)
    t = pg.locator("dialog[open]").inner_text()
    assert "Possible infection" in t and "Why" in t and "What to do" in t
    pg.get_by_role("button", name="Later").click()
    pg.wait_for_selector("dialog[open]", state="detached")
    pg.wait_for_timeout(500)
    assert site.core.smart.alert()["total"] == 0
    assert not pg.errors


def test_a_switch_asks_for_the_admin_password_and_is_saved(browser, site):
    pg = open_console(browser, site, route="smartsec")
    pg.wait_for_selector(".ss-g [role=switch]", timeout=20000)
    pg.locator(".ss-g [role=switch]").nth(1).click()
    pg.wait_for_selector("dialog[open] input[type=password]")
    pg.fill("dialog[open] input[type=password]", ADM)
    pg.keyboard.press("Enter")
    pg.wait_for_selector(".ss-g [role=switch][aria-checked=false]", timeout=15000)
    assert [f for f in site.core.smart.features() if not f["on"]]


def test_the_page_says_when_a_quarantine_is_not_in_force_and_what_the_brake_is_holding(browser, site):
    sm = site.core.smart
    sm.overview()
    sm.enforced, sm.enforce_error = False, "The address service refused its settings"       # the firewall did not apply the quarantine
    sm.names_ok, sm.trust_names, sm.resolve = False, False, (lambda n: None)                  # and the server's own name look-ups do not work
    sm._brake = lambda: "2 machines are cut off and waiting for your decision, so this one waits for it too (Business Continuity Brake)"
    pg = open_console(browser, site, route="smartsec")
    pg.wait_for_selector(".ss-banner .note.bad", timeout=20000)
    t = pg.locator(".ss-banner").inner_text()
    assert "NOT in force" in t and "refused its settings" in t and "still on the network" in t
    assert "Names cannot be checked" in t and "Business Continuity Brake" in t and "waiting for your decision" in t
    assert not pg.errors


def test_this_is_normal_for_us_says_exactly_what_it_teaches_and_it_can_be_taken_back(browser, site):
    sm = site.core.smart
    sm.overview()
    f = sm._flag_by("demo0001")
    f["reasons"].append({"text": "The decoy file “Passwords - backup.txt” was changed. Nothing legitimate ever touches it.", "level": "critical", "guard": "honeytokens", "evidence": "x", "tech": "T1083", "rule": "decoy", "sig": "demo-decoy", "fatal": True})
    sm._upd_flag("demo0001", reasons=f["reasons"], n=9)                                        # a sign only an attack makes among the reasons, and more signs than are shown
    pg = open_console(browser, site, route="smartsec")
    pg.wait_for_selector(".ss-flag", timeout=20000)
    flag = pg.locator(".ss-flag").first
    assert "more signs of the same kinds, not shown" in flag.inner_text()
    flag.get_by_role("button", name="This is normal for us").click()
    pg.wait_for_selector("dialog[open]")
    t = pg.locator("dialog[open]").inner_text()
    assert "What Yado One will no longer flag" in t and "Calculator (calc.exe) sent 4.2 MB" in t
    assert "What it will go on flagging, whatever you choose here" in t and t.index("go on flagging") < t.index("decoy file") and "never switched off" in t
    pg.locator("dialog[open]").get_by_role("button", name="Cancel").click()
    pg.wait_for_selector("dialog[open]", state="detached")
    third = pg.locator(".ss-m").nth(2)                                                         # the machine where something was taught by hand
    third.get_by_role("button", name="What is normal here").click()
    pg.wait_for_selector("dialog[open] h4:has-text('What you said is normal')")
    assert "hidden, encoded command" in pg.locator("dialog[open]").inner_text()
    vid = sm.machines()[2]["vid"]
    assert sm._m(vid)["base"]["taught"]
    pg.locator("dialog[open]").get_by_role("button", name="Flag it again").click()
    pg.wait_for_selector("dialog[open] input[type=password]")
    pg.fill("dialog[open] input[type=password]", ADM)
    pg.keyboard.press("Enter")
    pg.wait_for_function("() => !document.body.innerText.includes('hidden, encoded command so that nobody')", timeout=15000)
    assert sm._m(vid)["base"]["taught"] == [] and "de3000000001" not in sm._m(vid)["base"]["approved"]
    assert not pg.errors
