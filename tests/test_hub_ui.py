"""The Cloud hub card on the Firewall page (VPN tab), in a real browser against the real program: the three steps of setting a hub up (the install command, finding the hub, comparing its
fingerprint), the test, switching it off and on, making a new key, and removing it. Behind the card is a real relay and a real control command on this computer's loopback; the only pretend
parts are ssh-keyscan and the SSH hop (see test_hub.py). NOT exercised: a real cloud machine."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import ADM, VOL, Site                                   # noqa: E402
from test_hub import Local, Scan, host_key, keygen_fpr               # noqa: E402
from test_hub_relay import Rig                                        # noqa: E402


@pytest.fixture
def world(tmp_path):
    rig = Rig(tmp_path / "rig")
    rig.start_auto()
    run_dir = tmp_path / "rigrun"
    run_dir.mkdir()
    rig.mod.STATS_FILE = str(run_dir / "stats.json")
    local = Local(rig.dir, rig.state, run_dir, rig.mod.CONF_FILE)
    site = Site(tmp_path / "site", seed=False)
    site.start()
    w = type("W", (), {})()
    w.site, w.rig, w.local, w.run_dir = site, rig, local, run_dir
    w.key = host_key()
    w.fpr = keygen_fpr(w.key, tmp_path)
    yield w
    site.stop()
    rig.close()


@pytest.fixture
def browser():
    pw = pytest.importorskip("playwright.sync_api")
    p = pw.sync_playwright().start()
    try:
        b = p.chromium.launch()
    except Exception as e:                                                   # pragma: no cover
        p.stop()
        pytest.skip(f"no browser: {e}")
    yield b
    b.close()
    p.stop()


def open_vpn_tab(browser, w, width=1200, height=1100):
    site = w.site
    ctx = browser.new_context(viewport={"width": width, "height": height}, ignore_https_errors=True)
    ctx.add_init_script("try { localStorage.setItem('vmos.tour', 'done'); } catch (e) {}")
    r = ctx.request.post(site.url + "/api/unlock", data=json.dumps({"volume_password": VOL}), headers={"X-VMOS": "1", "Content-Type": "application/json"})
    assert r.status == 200, r.text()
    hub = site.core.hub
    hub.run, hub.transport, hub.udp_wait = Scan(f"127.0.0.1 {w.key}\n"), w.local, 0.3                     # (after the unlock: that is when the hub object is made)
    pg = ctx.new_page()
    pg.errors = []
    pg.on("pageerror", lambda e: pg.errors.append(str(e)))
    pg.goto(site.url + "/#/share")
    pg.wait_for_selector("#ntab-vpn")
    pg.click("#ntab-vpn")
    pg.wait_for_selector("[data-hub]")
    return pg


def approve(pg, pw=ADM):
    pg.wait_for_selector("input[aria-label='Admin password']")
    pg.fill("input[aria-label='Admin password']", pw)
    pg.click("dialog button:has-text('Approve')")


def test_setting_up_the_hub_from_start_to_finish(browser, world):
    w = world
    pg = open_vpn_tab(browser, w)
    card = pg.locator("[data-hub]")
    # nothing is shown that cannot be acted on: step 1 offers the command, step 2 waits for it
    card.locator("[data-hub-prepare]").wait_for()
    assert card.locator("[data-hub-host]").count() == 0
    card.locator("[data-hub-prepare]").click()
    approve(pg)
    pg.wait_for_selector("[data-hub-install]")
    cmd = card.locator("[data-hub-install]").inner_text()
    assert cmd.startswith("git clone https://github.com/") and "sudo ./hub/install.sh --vmos-key \"ssh-ed25519 " in cmd and "PRIVATE" not in cmd
    assert w.site.core.hub.conf()["ssh_public"] in cmd
    # step 2 and 3: find it, then compare
    card.locator("[data-hub-host]").fill("127.0.0.1")
    card.locator("[data-hub-find]").click()
    approve(pg)
    pg.wait_for_selector("[data-hub-pending]")
    assert card.locator("[data-hub-fpr]").inner_text() == w.fpr
    card.locator("[data-hub-trust]").click()                                                                  # without ticking the box: nothing happens
    pg.wait_for_selector(".toast.error")
    assert "Compare the fingerprints" in pg.locator(".toast.error").first.inner_text()
    assert w.site.core.hub.conf().get("trusted") is None
    card.locator("[data-hub-pending] input[type=checkbox]").check()
    card.locator("[data-hub-trust]").click()
    approve(pg)
    pg.wait_for_selector("[data-hub-test]", timeout=20000)
    t = card.inner_text()
    assert "Connected" in t and "Relay running" in t and "The last test passed" in t and "127.0.0.1" in t and w.fpr in t
    assert card.locator("[data-hub-test] .row").count() == 4
    assert "Phones paired through the hub: 0" in t
    # test again (the page's own button; the quiet gap between two presses is made zero here)
    w.site.core.hub.last_check = 0
    card.locator("[data-hub-check]").click()
    pg.wait_for_function("() => document.querySelector('[data-hub-check]') && !document.querySelector('[data-hub-check]').disabled && /just now|min ago/.test(document.querySelector('[data-hub-test]').innerText)", timeout=20000)
    assert "The last test passed" in card.inner_text()
    # switch off and on
    sw = card.locator("button[role=switch]")
    assert sw.get_attribute("aria-checked") == "true"
    sw.click()
    approve(pg)
    pg.wait_for_selector("text=The hub is switched off")
    assert "Switched off" in card.inner_text() and w.site.core.hub.conf()["enabled"] is False
    card.locator("button[role=switch]").click()
    approve(pg)
    pg.wait_for_function("() => !document.body.innerText.includes('The hub is switched off')")
    # a new key: confirm, then the password has to be typed even if a window were open; the command to run again is shown
    old = w.site.core.hub.conf()["ssh_public"]
    card.locator("button:has-text('Make a new key for the hub')").click()
    pg.click("dialog button:has-text('Make a new key')")
    approve(pg)
    pg.wait_for_selector("dialog [data-hub-install]")
    assert w.site.core.hub.conf()["ssh_public"] != old and w.site.core.hub.conf()["ssh_public"] in pg.locator("dialog [data-hub-install]").inner_text()
    pg.click("dialog button:has-text('Done')")
    # remove it: back to step 1
    card.locator("button:has-text('Remove the hub')").click()
    pg.click("dialog button:has-text('Remove')")
    approve(pg)
    card.locator("[data-hub-prepare]").wait_for()
    assert w.site.core.hub.conf().get("trusted") is None and w.site.core.hub.conf().get("host") is None
    assert pg.errors == []


def test_a_wrong_admin_password_changes_nothing(browser, world):
    pg = open_vpn_tab(browser, world)
    pg.locator("[data-hub] [data-hub-prepare]").click()
    approve(pg, "not the password")
    pg.wait_for_selector(".toast.error")
    assert world.site.core.hub.conf() == {} and pg.locator("[data-hub] [data-hub-install]").count() == 0
    assert pg.errors == []


def test_a_hub_with_a_closed_cloud_rule_says_so_on_the_card(browser, world, tmp_path):
    w = world
    other = __import__("hubkit").free_even_block(10)
    (tmp_path / "ctl.conf").write_text(f"PORT_MIN={other}\nPORT_MAX={other + 9}\n")
    w.local.env["VMOS_HUB_CONF"] = str(tmp_path / "ctl.conf")                         # the relay is somewhere else than the hub tells VMOS: packets reach nothing
    pg = open_vpn_tab(browser, w)
    card = pg.locator("[data-hub]")
    card.locator("[data-hub-prepare]").click()
    approve(pg)
    pg.wait_for_selector("[data-hub-host]")
    card.locator("[data-hub-host]").fill("127.0.0.1")
    card.locator("[data-hub-find]").click()
    approve(pg)
    pg.wait_for_selector("[data-hub-pending]")
    card.locator("[data-hub-pending] input[type=checkbox]").check()
    card.locator("[data-hub-trust]").click()
    approve(pg)
    pg.wait_for_selector("[data-hub-test]", timeout=30000)
    t = card.inner_text()
    assert "The last test found a problem" in t and "Security List" in t and f"{other}-{other + 9}" in t
    assert pg.errors == []


def test_the_card_fits_a_phone_screen(browser, world):
    pg = open_vpn_tab(browser, world, width=390, height=900)
    pg.locator("[data-hub] [data-hub-prepare]").click()
    approve(pg)
    pg.wait_for_selector("[data-hub-install]")
    assert pg.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
    assert pg.errors == []


def test_the_preview_shows_the_card_but_no_buttons(browser, tmp_path):
    site = Site(tmp_path / "stg", staging=True, seed=False)
    site.start()
    try:
        ctx = browser.new_context(viewport={"width": 1200, "height": 900}, ignore_https_errors=True)
        ctx.add_init_script("try { localStorage.setItem('vmos.tour', 'done'); } catch (e) {}")
        assert ctx.request.post(site.url + "/api/unlock", data=json.dumps({"volume_password": VOL}), headers={"X-VMOS": "1", "Content-Type": "application/json"}).status == 200
        pg = ctx.new_page()
        pg.goto(site.url + "/#/share")
        pg.wait_for_selector("#ntab-vpn")
        pg.click("#ntab-vpn")
        pg.wait_for_selector("[data-hub]")
        pg.wait_for_function("() => document.querySelector('[data-hub]').innerText.includes('Hot Staging Zone')")
        assert pg.locator("[data-hub] button").count() == 0
    finally:
        site.stop()
