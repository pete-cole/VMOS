"""The new-machine question "Does this machine need internet access?", and the machine settings that go with Windows: the network, the display and the Windows drivers disc.
Walks the real screens in a real browser on the demo site (nothing starts a machine), and checks what the page would send."""
import json
import sys
from pathlib import Path

import pytest
from playwright.sync_api import expect

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import VOL, Site                                               # noqa: E402
from test_dev_ui import browser                                              # noqa: E402,F401


@pytest.fixture
def site(tmp_path):
    s = Site(tmp_path / "s", staging=True)
    s.start()
    yield s
    s.stop()


def open_machines(browser, site):
    ctx = browser.new_context(viewport={"width": 1280, "height": 1000}, ignore_https_errors=True)
    ctx.add_init_script("try { localStorage.setItem('vmos.tour', 'done'); } catch (e) {}")
    r = ctx.request.post(site.url + "/api/unlock", data=json.dumps({"volume_password": VOL}), headers={"X-VMOS": "1", "Content-Type": "application/json"})
    assert r.status == 200, r.text()
    pg = ctx.new_page()
    pg.errors = []
    pg.on("pageerror", lambda e: pg.errors.append(str(e)))
    pg.goto(site.url + "/#/machines")
    pg.wait_for_selector("#new-machine-btn")
    return pg


def test_the_new_machine_dialog_asks_about_internet_access_and_sends_the_answer(browser, site):
    pg = open_machines(browser, site)
    sent = []

    def catch(route):
        sent.append(route.request.post_data_json)
        route.fulfill(status=200, content_type="application/json", body=json.dumps({"id": "x1", "name": "Lab", "cpus": 2, "mem": 2048, "profile": "virtio"}))
    pg.route("**/api/vms", lambda r: catch(r) if r.request.method == "POST" else r.continue_())
    pg.click("#new-machine-btn")
    pg.click("text=Start empty")
    pg.click("button:has-text('Continue')")
    pg.click("button:has-text('Continue')")
    q = pg.locator("[aria-label='Does this machine need internet access?']")
    q.wait_for()
    yes, no = q.locator("button", has_text="Yes, let it use the internet"), q.locator("button", has_text="No, keep it offline")
    assert yes.get_attribute("aria-pressed") == "true" and no.get_attribute("aria-pressed") == "false"          # the usual answer is already chosen
    assert "Machines zone" in q.inner_text()
    no.click()
    expect(q.locator("button", has_text="No, keep it offline")).to_have_attribute("aria-pressed", "true")           # the dialog draws itself again after the click
    expect(q).to_contain_text("no network at all")
    pg.fill("#mname", "Lab")
    pg.click("button:has-text('Create machine')")
    pg.wait_for_timeout(500)
    assert sent and sent[0]["internet"] is False and sent[0]["name"] == "Lab"
    assert not pg.errors


def test_an_imported_disk_is_not_asked_about_the_internet(browser, site):
    pg = open_machines(browser, site)
    pg.route("**/api/images**", lambda r: r.fulfill(status=200, content_type="application/json", body=json.dumps({"images": [{"name": "disk.qcow2", "size": 1, "mtime": 1, "kind": "disk"}], "folder": "/x", "max_gb": 5, "kiosk": {}})))
    pg.click("#new-machine-btn")
    pg.click("text=Bring an existing machine")
    pg.click("button:has-text('disk.qcow2')")
    pg.click("button:has-text('Continue')")
    pg.click("button:has-text('Continue')")
    pg.wait_for_selector("#mname")
    assert pg.locator("[aria-label='Does this machine need internet access?']").count() == 0


def test_machine_settings_show_the_network_the_display_and_the_drivers_disc(browser, site):
    pg = open_machines(browser, site)
    pg.route("**/api/drivers", lambda r: r.fulfill(status=200, content_type="application/json", body=json.dumps({"state": "idle", "got": 0, "total": 0, "error": "", "source": "https://x"})))
    card = pg.locator(".mcard").filter(has=pg.locator("button:has-text('Start')")).first
    card.wait_for()
    card.locator("button[aria-label='Machine menu']").click()
    pg.locator("[role=menuitem]:has-text('Settings'):visible").first.click()
    dlg = pg.locator("dialog[aria-label='Machine settings']")
    dlg.wait_for()
    for label in ("Network", "Display", "Drivers Disk"):
        assert dlg.locator(f"label:has-text('{label}')").count() >= 1, label
    assert "Not on this server yet" in dlg.inner_text() and dlg.locator("button:has-text('Download now')").is_visible()
    sent = []
    pg.route("**/api/vms/*", lambda r: (sent.append(r.request.post_data_json), r.fulfill(status=200, content_type="application/json", body="{}")) if r.request.method == "PATCH" else r.continue_())
    dlg.locator("button:has-text('No network at all')").click()
    dlg.locator("button:has-text('Improved')").click()
    dlg.locator("#sdrv").check()
    dlg.locator("button:has-text('Save')").click()
    pg.wait_for_timeout(500)
    assert sent and sent[0]["internet"] is False and sent[0]["display"] == "virtio" and sent[0]["drivers"] is True
    assert not pg.errors


def test_a_windows_machine_card_offers_the_improved_display_once_installed(browser, site):
    pg = open_machines(browser, site)
    vms = pg.evaluate("fetch('/api/vms').then(r => r.json())")["vms"]
    win = {**vms[0], "id": "w1", "name": "Windows11", "profile": "compat", "drivers": True, "display": "std", "has_cdrom": 0, "offline": True, "state": "dormant"}
    pg.route("**/api/vms", lambda r: r.fulfill(status=200, content_type="application/json", body=json.dumps({"vms": [win], "active": None, "last": None})))
    pg.reload()
    pg.wait_for_selector(".mcard")
    card = pg.locator(".mcard").first
    assert "Drivers Disk attached" in card.inner_text() and "No network" in card.inner_text()
    card.locator("button:has-text('Improved display')").click()
    assert pg.locator("dialog:has-text('Use the improved display?')").is_visible()
    assert not pg.errors


def test_a_compat_machine_with_no_drivers_disc_offers_to_add_one_but_only_while_off(browser, site):
    pg = open_machines(browser, site)
    vms = pg.evaluate("fetch('/api/vms').then(r => r.json())")["vms"]
    win = {**vms[0], "id": "w1", "name": "Windows11", "profile": "compat", "drivers": False, "display": "std", "has_cdrom": 0, "offline": False}
    state = {"awake": True}                                                       # start awake: the button must be there but disabled
    pg.route("**/api/vms", lambda r: r.fulfill(status=200, content_type="application/json", body=json.dumps(
        {"vms": [{**win, "state": "running" if state["awake"] else "dormant"}], "active": "w1" if state["awake"] else None, "awake": ["w1"] if state["awake"] else [], "last": None})) if r.request.method == "GET" else r.continue_())
    pg.reload()
    pg.wait_for_selector(".mcard")
    card = pg.locator(".mcard").first
    assert "No Drivers Disk attached" in card.inner_text()
    card.locator("button:has-text('Add Drivers Disk')").click()
    dlg = pg.locator("dialog[aria-label='Add Drivers Disk']")
    dlg.wait_for()
    assert "First:" in dlg.inner_text() and "Shut Windows11 down" in dlg.inner_text()
    assert dlg.locator("button:has-text('Add Drivers Disk')").is_disabled()
    dlg.locator("button:has-text('Close')").click()
    state["awake"] = False
    pg.reload()
    pg.wait_for_selector(".mcard")
    sent = []
    pg.route("**/api/vms/*", lambda r: (sent.append(r.request.post_data_json), r.fulfill(status=200, content_type="application/json", body="{}"))[1] if r.request.method == "PATCH" else r.continue_())
    pg.locator(".mcard").first.locator("button:has-text('Add Drivers Disk')").click()
    dlg = pg.locator("dialog[aria-label='Add Drivers Disk']")
    dlg.wait_for()
    assert "First:" not in dlg.inner_text()
    dlg.locator("button:has-text('Add Drivers Disk')").click()
    expect(dlg).to_contain_text("Run INSTALL.BAT")
    assert sent == [{"drivers": True}] and "ejects the disc and restarts Windows" in dlg.inner_text()
    assert not pg.errors
