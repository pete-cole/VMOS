"""Share & network, Start here, in a real browser against the real program: the landing page asks what you are trying to do, a scenario is walked step by step (with help bubbles), the
review says in words what will happen and checks it, the real change needs the admin password, and the result, My set-ups and Outside computers show it."""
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
from vmos import dirmodel as D                                          # noqa: E402

JS = Path(__file__).resolve().parent.parent / "vmos" / "static" / "js"


@pytest.fixture
def site(tmp_path):
    s = Site(tmp_path / "s", staging=True)
    s.start()
    yield s
    s.stop()


def until(fn, secs=20):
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


def admin(pg, pw=ADM):
    pg.wait_for_selector("input[aria-label='Admin password']")
    pg.fill("input[aria-label='Admin password']", pw)
    pg.click("button:has-text('Approve')")


def card(pg, text):
    pg.locator(".nw-card", has_text=text).first.click()


def nxt(pg, label="Next"):
    b = pg.locator(".nw-step .dir-nav button.primary")
    assert label in b.inner_text()
    b.click()


def with_directory(site):
    """The preview site has no directory server: make the settings of one (as the preview mode does), so that its scenario can be walked."""
    fw = site.core.fw
    fw.save_zone({"id": "directory", "name": "Directory", "subnet": "10.90.0.0/28", "host": {"dhcp": True, "dns": False, "ping": True}}, ADM, True, internet=False)
    c = site.core.directory.conf()
    site.core.directory.save({**c, "enabled": True, "ready": True, "demo": True, "domain": "lab.local", "netbios": "LAB", "host": "dc1", "zone": "directory", "zone_new": False, "ip": "10.90.0.2"})


def test_the_scripts_are_valid_javascript(tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("no node")
    for name in ("views/netwiz.js", "views/netsetups.js", "views/netoutside.js", "views/netseclusion.js", "views/network.js", "guide.js"):
        f = tmp_path / (name.replace("/", "_") + ".mjs")
        f.write_text((JS / name).read_text())
        r = subprocess.run([node, "--check", str(f)], capture_output=True, text=True)
        assert r.returncode == 0, (name, r.stderr)


def test_the_landing_page_asks_what_you_are_trying_to_do_and_finds_things(browser, site):
    pg = open_console(browser, site, route="share")
    pg.wait_for_selector(".nw-hero")
    assert "What are you trying to do?" in pg.inner_text(".nw-hero")
    assert pg.locator("#ntab-start").get_attribute("aria-selected") == "true" and pg.locator("#ntab-overview").get_attribute("aria-selected") == "false"
    heads = pg.locator(".nw-gh").all_inner_texts()
    for want in ("Give a machine or app access", "Let people or other computers in", "Keep things safe", "Active Directory", "Something else", "Change something that already exists"):
        assert any(want in x for x in heads), (want, heads)
    text = pg.inner_text(".nw")
    for want in ("An app or machine needs the web", "An app needs a database", "A machine may talk to one other host only", "A machine must not use the Internet",
                 "Computers outside Yado One need to reach Active Directory", "Something else: build my own", "Let people connect from outside (VPN)"):
        assert want in text, want
    assert pg.locator(".nw-card").count() >= 20
    pg.fill(".nw-find input", "database")
    until(lambda: pg.locator(".nw-card").count() < 5)
    assert "An app needs a database" in pg.inner_text(".nw")
    pg.fill(".nw-find input", "zzzz nothing")
    until(lambda: "Nothing matches" in pg.inner_text(".nw"))
    assert pg.errors == []


def test_a_scenario_is_walked_step_by_step_reviewed_checked_and_made(browser, site):
    pg = open_console(browser, site, route="share")
    pg.wait_for_selector(".nw-card")
    card(pg, "An app or machine needs the web")
    pg.wait_for_selector(".nw-flow")
    assert "Start here: give it a name" in pg.inner_text(".nw-step")                                 # step 1 is the name
    assert [t.strip() for t in pg.locator(".nw-flow li b").all_inner_texts()][-2:] == ["Review", "Done"]
    assert pg.locator(".nw-flow li.now .no").inner_text() == "1"
    assert pg.locator(".nw-step .dir-tip").count() >= 1                                              # the help bubble beside the field
    pg.fill(".nw-step input", "Accounts web")
    nxt(pg)
    until(lambda: "Which machine is it for?" in pg.inner_text(".nw-step"))
    assert pg.locator(".nw-flow li.now .no").inner_text() == "2" and pg.locator(".nw-flow li.done").count() == 1
    nxt(pg)                                                                                          # nothing chosen: told, not moved on
    until(lambda: "Please answer" in pg.inner_text(".nw-step"))
    pg.select_option(".nw-step select", index=1)
    nxt(pg)
    until(lambda: "What may it reach?" in pg.inner_text(".nw-step"))
    pg.click(".nw-choice:has-text('Web pages and web services only')")
    nxt(pg)
    until(lambda: "Where should it live?" in pg.inner_text(".nw-step"))
    pg.click(".nw-choice:has-text('zone of its own')")
    nxt(pg, "Review what will happen")
    pg.wait_for_selector(".nw-will")
    review = pg.inner_text(".nw-step")
    assert "Nothing has been changed yet" in review and "Make a new zone called" in review and "web pages and web services" in review and "What Yado One will check afterwards" in review
    assert pg.locator(".nw-checks li.ok").count() >= 2 and pg.locator(".nw-checks li.bad").count() == 0
    assert site.core.fw.policy()["setups"] == []                                                     # the review changed nothing
    pg.click("button:has-text('Make it happen')")
    admin(pg, "wrong-password-here")                                                                 # a wrong password changes nothing
    until(lambda: site.core.fw.policy()["setups"] == [] and pg.locator(".toast, .nw-done").count() >= 0)
    assert site.core.fw.policy()["setups"] == []
    if pg.locator(".nw-done").count() == 0:
        pg.click("button:has-text('Make it happen')")
        admin(pg)
    pg.wait_for_selector(".nw-done")
    assert "It is done" in pg.inner_text(".nw-step") and "Yado One checked it" in pg.inner_text(".nw-step") and pg.locator(".nw-checks li.bad").count() == 0
    s = site.core.fw.policy()["setups"]
    assert len(s) == 1 and s[0]["name"] == "Accounts web" and s[0]["scenario"] == "web"
    assert pg.locator(".nw-flow li.now b").inner_text() == "Done"
    assert pg.errors == []


def test_my_setups_lists_changes_tests_switches_off_and_removes(browser, site):
    pg = open_console(browser, site, route="share")
    pg.wait_for_selector(".nw-card")
    card(pg, "Cut a machine off right now")                                                          # a short one
    pg.fill(".nw-step input", "Cut off the test server")
    nxt(pg)
    until(lambda: "Which machines?" in pg.inner_text(".nw-step"))
    pg.click(".nw-choice >> nth=0")
    nxt(pg, "Review what will happen")
    pg.wait_for_selector(".nw-will")
    pg.click("button:has-text('Make it happen')")
    admin(pg)
    pg.wait_for_selector(".nw-done")
    pg.click("button:has-text('See My set-ups')")
    pg.wait_for_selector(".nw-set")
    assert "Cut off the test server" in pg.inner_text(".nw-set") and "In force" in pg.inner_text(".nw-set")
    assert "Change my firewall or VPN" in pg.inner_text(".nw")
    pg.click(".nw-set button:has-text('Test it again')")
    until(lambda: pg.locator(".nw-set .nw-checks-l li.ok").count() >= 1)
    pg.click(".nw-set button:has-text('Switch off')")
    admin(pg)
    until(lambda: "Switched off" in pg.inner_text(".nw-set"))
    assert not any(r["enabled"] for r in site.core.fw.policy()["rules"] if r["id"].startswith("wz"))
    pg.click(".nw-set button:has-text('Change')")                                                    # the wizard opens with the old answers
    pg.wait_for_selector(".nw-flow")
    assert "Changing" in pg.inner_text(".nw-head") and pg.input_value(".nw-step input") == "Cut off the test server"
    pg.click(".nw-head button")
    pg.wait_for_selector(".nw-set")
    pg.click(".nw-set button:has-text('Remove')")
    pg.click("dialog[open] button:has-text('Remove')")
    admin(pg)
    until(lambda: site.core.fw.policy()["setups"] == [])
    until(lambda: "Nothing yet" in pg.inner_text(".nw"))
    assert pg.errors == []


def test_the_vpn_set_up_shows_the_qr_code_once(browser, site):
    pg = open_console(browser, site, route="share")
    pg.wait_for_selector(".nw-card")
    card(pg, "Let people connect from outside (VPN)")
    pg.fill(".nw-step input", "Remote access")
    nxt(pg)
    until(lambda: "Where do people connect?" in pg.inner_text(".nw-step"))
    pg.fill(".nw-step input >> nth=0", "vpn.example.com")
    nxt(pg)
    until(lambda: "What may they reach?" in pg.inner_text(".nw-step"))
    nxt(pg)
    until(lambda: "Add the first device" in pg.inner_text(".nw-step"))
    nxt(pg, "Review what will happen")
    pg.wait_for_selector(".nw-will")
    assert "Turn on remote access" in pg.inner_text(".nw-will")
    pg.click("button:has-text('Make it happen')")
    admin(pg)
    pg.wait_for_selector(".nw-device img")
    assert "shown once" in pg.inner_text(".nw-device") and pg.get_attribute(".nw-device img", "src").startswith("data:image")
    assert "private key" not in json.dumps(site.core.fw.policy()["setups"])
    assert pg.errors == []


def test_active_directory_for_outside_computers_from_the_wizard_to_what_to_type(browser, site):
    with_directory(site)
    pg = open_console(browser, site, route="share")
    pg.wait_for_selector(".nw-card")
    card(pg, "Computers outside Yado One need to reach Active Directory")
    pg.fill(".nw-step input", "Office computers")
    nxt(pg)
    until(lambda: "Who needs to reach it?" in pg.inner_text(".nw-step"))
    nxt(pg)
    until(lambda: "List the computers" in pg.inner_text(".nw-step"))
    pg.fill(".nw-comp input >> nth=0", "Front desk")
    pg.fill(".nw-comp input >> nth=1", "192.168.1.50")
    nxt(pg)
    until(lambda: "Keep out computers that are not healthy?" in pg.inner_text(".nw-step"))                 # on by default: only enrolled, healthy computers
    nxt(pg, "Review what will happen")
    pg.wait_for_selector(".nw-will")
    assert "Active Directory lives in the zone" in pg.inner_text(".nw-will") and pg.locator(".nw-checks li.bad").count() == 0
    assert "Only computers enrolled in the health check" in pg.inner_text(".nw-will") and "Enrol each one before it joins the domain" in pg.inner_text(".nw-step")
    pg.click("button:has-text('Make it happen')")
    admin(pg)
    pg.wait_for_selector(".nw-done")
    assert "what to type on each computer" in pg.inner_text(".nw-step").lower()
    pg.click("button:has-text('Show me what to type on each computer')")
    pg.wait_for_selector(".dir-steps")
    txt = pg.inner_text(".nw")
    assert "Front desk" in txt and "192.168.1.50" in txt and "route -p add 10.90.0.0 mask 255.255.255.240" in txt and "Add-DnsClientNrptRule" in txt
    pg.click(".seg button:has-text('Linux')")
    until(lambda: "ip route add 10.90.0.0/28 via" in pg.inner_text(".nw"))
    pg.click(".seg button:has-text('Mac')")
    until(lambda: "networksetup -setadditionalroutes" in pg.inner_text(".nw"))
    pg.click(".seg button:has-text('On my router')")
    until(lambda: "Add a static route" in pg.inner_text(".nw"))
    pg.fill(".nw-addcomp input >> nth=0", "Laptop")
    pg.fill(".nw-addcomp input >> nth=1", "192.168.1.77")
    pg.click(".nw-addcomp button:has-text('Add')")
    admin(pg)
    until(lambda: "Laptop" in pg.inner_text(".nw"))
    assert [c.split("|")[1] for c in site.core.fw.policy()["setups"][0]["answers"]["computers"]] == ["192.168.1.50", "192.168.1.77"]
    assert site.core.fw.policy()["setups"][0]["answers"]["health"] is True
    assert pg.locator("button:has-text('Enrol…')").count() == 2                                                  # each listed computer says it is not enrolled yet, with the way to do it
    pg.locator("button:has-text('Enrol…')").first.click()
    pg.wait_for_selector("#ntab-seclusion[aria-selected=true]")
    assert pg.errors == []


def test_without_a_directory_the_outside_tab_says_so_and_the_card_says_what_comes_first(browser, site):
    pg = open_console(browser, site, route="share")
    pg.wait_for_selector(".nw-card")
    assert "Set up the Directory first" in pg.locator(".nw-card", has_text="Computers outside Yado One").first.inner_text()
    pg.click("#ntab-outside")
    pg.wait_for_selector("a:has-text('Open Directory Services')")
    assert "not set up yet" in pg.inner_text(".nw")


def test_the_old_tabs_are_all_still_there(browser, site):
    pg = open_console(browser, site, route="share")
    pg.wait_for_selector("#ntab-start")
    ids = [b.get_attribute("id") for b in pg.locator(".ntabs button").all()]
    for want in ("start", "setups", "outside", "seclusion", "overview", "zones", "rules", "publish", "objects", "names", "limits", "filter", "threat", "vpn", "test", "connections", "history", "files"):
        assert f"ntab-{want}" in ids, want
    pg.click("#ntab-overview")
    pg.wait_for_selector(".outers")
    pg.click("#ntab-zones")
    pg.wait_for_selector(".tbl")
    assert pg.errors == []
