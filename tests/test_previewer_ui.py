"""The Public Preview in a real browser, against the real program: the card on the Developers page (make the Preview account, turn it off and on, set it back, read and delete the visitors'
notes), the Home page's welcome line and its in-page comments window, and the Preview person's own view of the portal. The hypervisor is the pretend one of the demo site."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import ADM, MEMBER_EMAIL, MEMBER_PW, Site                  # noqa: E402
from test_dev_ui import browser, enter, open_console                     # noqa: E402,F401,F811
from test_dir_people_ui import until                                     # noqa: E402
from vmos.signup import member_name


def shot(pg, name):
    """A picture, only when one is asked for (VMOS_SHOTS=folder)."""
    import os
    if os.environ.get("VMOS_SHOTS"):
        pg.screenshot(path=f"{os.environ['VMOS_SHOTS']}/{name}.png")


@pytest.fixture
def site(tmp_path):
    s = Site(tmp_path / "s", previewer=True)
    s.start()
    yield s
    s.stop()


@pytest.fixture
def bare(tmp_path):
    s = Site(tmp_path / "b")
    s.start()
    yield s
    s.stop()


def dev_page(browser, site):
    pg = open_console(browser, site)
    enter(pg)
    pg.wait_for_selector("#pv-card")
    return pg


def portal_as_preview(browser, site, name=MEMBER_EMAIL, pw=MEMBER_PW):
    ctx = browser.new_context(viewport={"width": 1200, "height": 900}, ignore_https_errors=True)
    pg = ctx.new_page()
    pg.errors = []
    pg.on("pageerror", lambda e: pg.errors.append(str(e)))
    pg.goto(site.url + "/portal")
    pg.wait_for_selector("input[aria-label='User name']")
    pg.fill("input[aria-label='User name']", name)
    pg.fill("input[aria-label='Password']", pw)
    pg.click("button:has-text('Sign in')")
    return pg


def test_the_card_is_on_the_developers_page_and_shows_the_visitors_notes(browser, site):
    pg = dev_page(browser, site)
    card = pg.inner_text("#pv-card")
    assert "Public Preview" in card and "On" in card
    assert "Revert all Previewer changes" in card and "Turn off" in card
    assert "The portal was quick to open" in card and "Could the machine list show" in card and "Sam" in card
    assert pg.errors == []


def test_the_card_lists_who_signed_in_with_the_time_the_address_and_the_place_and_counts_the_different_ones(browser, site):
    pg = dev_page(browser, site)
    assert pg.inner_text("#pv-unique") == "4"                                                      # five sign-ins from four different addresses
    rows = pg.locator("#pv-card .pv-visits tbody tr")
    assert rows.count() == 5
    top = rows.first.inner_text()
    assert "198.51.100.90" in top and "Germany" in top                                              # newest first
    table = pg.inner_text("#pv-card .pv-visits")
    assert "192.0.2.88" in table and "Kyiv, Kyiv City, Ukraine" in table and "Lisbon, Portugal" in table
    assert any(ch.isdigit() for ch in top.split("\t")[0]) and ":" in top.split("\t")[0]            # a date and a time with seconds
    note = pg.locator("#pv-card .pv-note", has_text="The portal was quick").inner_text()
    assert "203.0.113.24" in note and "Lisbon, Portugal" in note                                      # a comment shows when, from where
    assert pg.errors == []


def test_the_log_and_the_comments_download_as_files_and_the_log_can_be_deleted(browser, site):
    pg = dev_page(browser, site)
    with pg.expect_download() as d:
        pg.click("#pv-visits-dl")
    name = d.value.suggested_filename
    assert name.startswith("Yado-One-Preview-visitors-") and name.endswith(".csv")
    body = Path(d.value.path()).read_bytes().decode("utf-8-sig")
    assert body.splitlines()[0] == "Date and time (UTC),IP address,Location,Signed in as" and "192.0.2.88" in body and len(body.splitlines()) == 6
    with pg.expect_download() as d:
        pg.click("#pv-comments-dl")
    assert d.value.suggested_filename.startswith("Yado-One-Preview-comments-")
    assert "The portal was quick to open" in Path(d.value.path()).read_bytes().decode("utf-8-sig")
    pg.locator("#pv-card .pv-visits tbody tr", has_text="192.0.2.88").locator("button[aria-label='Delete this line']").click()          # one line
    until(lambda: site.core.previewer.visit_summary()["signins"] == 4)
    until(lambda: "192.0.2.88" not in pg.inner_text("#pv-card .pv-visits"))
    pg.click("#pv-visits-del")                                                                                                           # all of it, after the tick
    assert pg.locator("dialog button:has-text('Delete the log')").is_disabled()
    pg.check("dialog input[type=checkbox]")
    pg.click("dialog button:has-text('Delete the log')")
    until(lambda: site.core.previewer.visit_summary()["signins"] == 0)
    until(lambda: "Nobody has signed in as Preview yet" in pg.inner_text("#pv-card"))
    assert pg.inner_text("#pv-unique") == "0" and pg.errors == []


def test_deleting_one_note_and_then_all_of_them(browser, site):
    pg = dev_page(browser, site)
    pg.locator("#pv-card .pv-note", has_text="The portal was quick").locator("button:has-text('Delete')").click()
    until(lambda: len(site.core.previewer.notes()) == 1)
    until(lambda: "The portal was quick" not in pg.inner_text("#pv-card"))
    pg.click("#pv-card button:has-text('Delete all')")
    pg.check("dialog input[type=checkbox]")
    pg.click("dialog button:has-text('Delete them all')")
    until(lambda: site.core.previewer.count() == 0)
    until(lambda: "No comments yet" in pg.inner_text("#pv-card"))
    assert pg.errors == []


def test_turning_it_off_signs_the_person_out_and_on_lets_it_in_again(browser, site):
    pg = dev_page(browser, site)
    pg.click("#pv-card button:has-text('Turn off')")
    until(lambda: not site.core.previewer.enabled())
    until(lambda: "Off" in pg.inner_text("#pv-card .dv-head"))
    assert site.core.previewer.uid() and site.core.previewer.status()["exists"]                  # kept, only switched off
    pg.click("#pv-card button:has-text('Turn on')")
    until(lambda: site.core.previewer.enabled())
    assert pg.errors == []


def test_reverting_asks_for_a_tick_and_sets_everything_the_person_did_back(browser, site):
    pg = dev_page(browser, site)
    pg.click("#pv-card button:has-text('Revert all Previewer changes')")
    pg.wait_for_selector("dialog")
    assert pg.locator("dialog button:has-text('Revert everything')").is_disabled()                # not until the box is ticked
    pg.check("dialog input[type=checkbox]")
    pg.click("dialog button:has-text('Revert everything')")
    until(lambda: site.core.previewer.status()["reverted"] > 0)
    until(lambda: "Never" not in pg.inner_text("#pv-card .dv-facts"))
    assert site.core.previewer.count() == 2                                                       # the visitors' notes are kept
    assert pg.errors == []


def test_turning_it_on_from_the_page_needs_no_password_and_the_shared_account_still_cannot_sign_in(browser, bare):
    pg = dev_page(browser, bare)
    assert "Not set up" in pg.inner_text("#pv-card .dv-head")
    assert pg.locator("#pv-card input[type=password]").count() == 0                                  # no password is ever asked for
    pg.click("#pv-card button:has-text('Turn the Public Preview on')")
    until(lambda: bare.core.previewer.enabled())
    until(lambda: "Turn off" in pg.inner_text("#pv-card"))
    r = pg.context.request.post(bare.url + "/api/portal/login", data='{"name":"Preview","password":"whatever-it-might-be"}', headers={"X-VMOS": "1", "Content-Type": "application/json"})
    assert r.status == 401                                                                           # the shared account itself still has no way in
    assert pg.errors == []


def test_nothing_on_the_directory_services_page_shows_the_person(browser, site):
    pg = open_console(browser, site, route="directory")
    pg.wait_for_timeout(1500)
    assert "Preview" not in pg.inner_text("main").replace("Public Preview", "")
    r = pg.context.request.get(site.url + "/api/users")
    assert "Preview" not in r.text()


def test_the_home_page_welcomes_visitors_in_the_logo_lettering_and_the_comments_open_in_the_page(browser, site):
    pg = open_console(browser, site, route="home")
    pg.wait_for_selector(".pv-welcome")
    assert pg.inner_text(".pv-welcome").replace("\n", " ").strip() == "Welcome to Yado One Public Preview"
    assert pg.inner_text(".pv-welcome .yw") == "Yado One"
    assert pg.evaluate("getComputedStyle(document.querySelector('.pv-welcome .yw')).fontWeight") == "650"       # the logo's own lettering
    heading_y = pg.evaluate("document.querySelector('.pv-head h1').getBoundingClientRect().top")
    under_y = pg.evaluate("document.querySelector('.pv-under button').getBoundingClientRect().top")
    assert under_y > heading_y                                                                   # the button is beneath the heading line
    pg.click(".pv-under button")
    pg.wait_for_selector("dialog[open]")
    assert len(pg.context.pages) == 1                                                            # a window in the page, not a new browser window
    assert pg.locator("dialog button:has-text('Send')").is_disabled()                            # nothing to send yet
    pg.fill("dialog textarea", "The Home page is a good start.")
    pg.click("dialog label:has-text('An improvement')")
    pg.fill("dialog input[aria-label*='Your name']", "Pat")
    pg.click("dialog button:has-text('Send')")
    until(lambda: any(n["body"] == "The Home page is a good start." for n in site.core.previewer.notes()))
    n = next(n for n in site.core.previewer.notes() if n["body"] == "The Home page is a good start.")
    assert n["kind"] == "idea" and n["name"] == "Pat"
    until(lambda: pg.locator("dialog[open]").count() == 0)
    assert pg.errors == []


def test_the_home_page_has_none_of_it_when_the_preview_is_off(browser, bare):
    pg = open_console(browser, bare, route="home")
    pg.wait_for_selector("h1")
    pg.wait_for_timeout(600)
    assert pg.locator(".pv-welcome").count() == 0 and pg.locator(".pv-under").count() == 0


def test_the_preview_person_sees_the_welcome_and_can_send_a_comment_but_has_no_console(browser, site):
    pg = portal_as_preview(browser, site)
    pg.wait_for_selector(".pv-welcome")
    assert pg.inner_text(".pv-welcome").replace("\n", " ").strip() == "Welcome to Yado One Public Preview"
    assert pg.locator("text=Open the admin console").count() == 0 and pg.locator("text=Developers").count() == 0
    assert not pg.locator(".ptop button:has-text('Password')").is_visible()                          # a Public Preview sign-in: its password is never changed from here
    pg.click("button:has-text('Leave Comments')")
    pg.wait_for_selector("dialog[open]")
    pg.fill("dialog textarea", "From the portal.")
    pg.click("dialog button:has-text('Send')")
    until(lambda: any(n["body"] == "From the portal." and n["who"] == member_name(MEMBER_EMAIL) for n in site.core.previewer.notes()))
    assert pg.context.request.get(site.url + "/api/dev/preview").status in (401, 403)             # the Developers page is closed to it
    assert pg.errors == []


def test_the_preview_landing_has_its_machine_and_a_way_to_the_limited_admin_page(browser, site):
    core = site.core
    core.create_vm("Somebody else's", 0.02, 512, 1)
    pg = portal_as_preview(browser, site)
    pg.wait_for_selector(".pv-welcome")
    body = pg.inner_text("body")
    assert "The admin page, with some parts locked" in body and "Somebody else's" not in body
    pg.click("a:has-text('Open the admin page')")
    pg.wait_for_url("**/admin")
    pg.wait_for_selector(".pv-topchip")
    assert "Public Preview" in pg.inner_text(".pv-topchip")
    for gone in ("#dev-btn", "#lock-btn", "#app-btn"):
        assert pg.locator(gone).count() == 0                                                 # no Developers button, no lock for everyone, no phone app
    assert pg.locator("#nav-databases").count() == 0                                         # a page that asks for the admin password is not in its menu
    pg.goto(site.url + "/admin#/developers")
    pg.wait_for_selector("text=Welcome to")                                                  # the Developers page sends it back Home
    pg.goto(site.url + "/admin#/app")
    pg.wait_for_url("**/admin#/home")                                                        # and so does the Phone app page
    pg.goto(site.url + "/admin#/machines")
    pg.wait_for_selector("h1:has-text('Machines')")
    pg.wait_for_timeout(500)
    assert "Somebody else's" not in pg.inner_text("#page")                                   # only its own machines are listed
    assert pg.errors == []


def test_a_comment_written_on_the_previews_own_admin_page_is_kept_with_the_time_and_where_it_came_from(browser, site):
    pg = portal_as_preview(browser, site)
    pg.wait_for_selector(".pv-welcome")
    pg.goto(site.url + "/admin#/home")
    pg.click("button:has-text('Leave Comments / Recommend Improvements')")
    pg.wait_for_selector("dialog textarea")
    assert "your IP address" in pg.inner_text("dialog")                                      # visitors are told what is saved with a comment
    pg.fill("dialog textarea", "Written in the limited admin page")
    pg.click("dialog button:has-text('Send')")
    until(lambda: any(n["body"] == "Written in the limited admin page" for n in site.core.previewer.notes()))
    n = next(n for n in site.core.previewer.notes() if n["body"] == "Written in the limited admin page")
    assert n["who"] == "Preview" and n["ip"] and n["place"] and n["created"] > 0                # not the administrator's name: it is a visitor
    assert pg.errors == []


def test_a_visitor_makes_a_machine_is_told_it_lasts_twenty_minutes_and_sees_it_go(browser, site):
    core = site.core
    pg = portal_as_preview(browser, site)
    pg.wait_for_selector(".pv-welcome")
    assert "Test server" in pg.inner_text("body")                                                   # the machine the site fixture already gave to Preview
    pg.evaluate("localStorage.setItem('vmos.tour', 'done')")                                        # (the first-visit tour would open over the window)
    pg.goto(site.url + "/admin#/machines")
    pg.wait_for_selector("h1:has-text('Machines')")
    said = "switched off and deleted 30 minutes after it is ready"
    assert said in pg.inner_text("#page") and "Only you can see and use it" in pg.inner_text("#page")
    assert pg.locator("button:has-text('Image library')").count() == 0
    pg.click("#new-machine-btn")
    pg.wait_for_selector("dialog .pv-made")
    t = pg.inner_text("dialog")
    assert said in t and "Download an operating system" in t and "Bring an existing machine" not in t
    pg.wait_for_timeout(400)
    shot(pg, "new1")
    pg.click("dialog button:has-text('Start empty')")
    pg.click("dialog button:has-text('Continue')")
    pg.wait_for_selector("text=What kind of system will it run?")
    assert said in pg.inner_text("dialog")
    pg.click("dialog button:has-text('Continue')")
    pg.wait_for_selector("dialog #mname")
    t = pg.inner_text("dialog")
    assert said in t and "internet access" not in t and "Who is it for" not in t
    pg.fill("dialog #mname", "Visitor machine")
    shot(pg, "new2")
    pg.click("dialog button:has-text('Create machine')")
    pg.wait_for_selector("text=Your machine is ready")
    pg.wait_for_selector("dialog:has-text('Your machine is ready') >> text=Switched off and deleted in")
    pg.click("dialog button:has-text('Later')")
    pg.wait_for_selector(".mcard:has-text('Visitor machine') .pv-left")
    left = pg.inner_text("#pv-left")
    assert "Machine deleted in 19:" in left or "20:00" in left
    for w in (1200, 390):
        pg.set_viewport_size({"width": w, "height": 900})
        pg.wait_for_timeout(200)
        b = pg.locator("#signout-btn").bounding_box()
        assert b and b["x"] >= 0 and b["x"] + b["width"] <= w, (w, b)                                 # the time left never pushes Sign out off the edge
        shot(pg, f"bar{w}")
    pg.set_viewport_size({"width": 1200, "height": 900})
    pg.wait_for_timeout(500)
    shot(pg, "machines")
    vid = core.previewer.made()[0]
    pg.goto(site.url + "/portal")
    pg.wait_for_selector("text=only you can see it")
    assert "shared by every visitor" in pg.inner_text("body") and pg.locator(".ptop .pv-left").count() == 1
    shot(pg, "portal")
    pg.goto(site.url + "/admin#/home")
    pg.wait_for_selector("#pv-left .pv-left")                                                       # the time left is on every page
    core.previewer.mark_made(vid, core.previewer._made()[vid]["by"])
    real = core.previewer.now
    core.previewer.now = lambda: real() + 1201
    pg.wait_for_selector("text=is over, so it was switched off and deleted", timeout=15000)
    until(lambda: not core.previewer.made())
    assert pg.locator("#pv-left .pv-left").count() == 0
    assert pg.errors == []


def test_a_visitor_sees_only_the_settings_it_may_change_and_a_working_performance_page(browser, site):
    core = site.core
    vid = core.previewer.given()[0]
    pg = portal_as_preview(browser, site)
    pg.wait_for_selector(".pv-welcome")
    pg.goto(site.url + "/admin#/machines")
    pg.wait_for_selector("h1:has-text('Machines')")
    pg.evaluate("""async (id) => { const s = await import('/static/js/store.js'); const a = await import('/static/js/actions.js'); await s.refreshCore(); a.machineSettingsDialog(s.S.vms.find((v) => v.id === id)); }""", vid)
    pg.wait_for_selector("dialog #sn")
    t = pg.inner_text("dialog")
    assert "Memory" in t and "CPUs" in t and "Hardware type" not in t and "Network" not in t and "Drivers Disk" not in t
    pg.fill("dialog #sn", "Renamed by a visitor")
    pg.click("dialog button:has-text('Save')")
    until(lambda: core.index.vm(vid)["name"] == "Renamed by a visitor")
    pg.goto(site.url + "/admin#/performance")
    pg.wait_for_selector("text=Nothing is waiting to be cleared")
    assert pg.errors == []


def test_a_visitor_downloads_a_system_from_the_list_and_gets_a_machine(browser, site, monkeypatch):
    import http.server
    import threading
    import vmos.catalog as C
    from test_catalog import ISO, Handler
    core = site.core
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    monkeypatch.setattr(C, "check_url", lambda u: None)
    monkeypatch.setattr(core.catalog, "scan", lambda force=False: False)
    core.catalog.entries["debian"] = [C.entry("debian", "13", "Live desktop (GNOME)", base + "/slow.iso", mem_mb=4096, cpus=2, size_gb=40), C.entry("debian", "13", "Small installer (netinst)", base + "/debian-netinst.iso"),
                                      C.entry("debian", "13", "Everything DVD", base + "/dvd.iso", size=12 << 30)]
    core.catalog.status["debian"] = {"status": "ok", "count": 3, "error": "", "at": 1}
    try:
        pg = portal_as_preview(browser, site)
        pg.wait_for_selector(".pv-welcome")
        pg.evaluate("localStorage.setItem('vmos.tour', 'done')")
        pg.goto(site.url + "/admin#/machines")
        pg.click("#new-machine-btn")
        pg.click("dialog button:has-text('Download an operating system')")
        pg.wait_for_selector(".osfam:has-text('Debian')")
        t = pg.inner_text("dialog")
        win = pg.locator(".osfam:has(b:text-is('Windows'))")
        assert "Something else" not in t and "not in the Public Preview" not in win.inner_text() and not win.is_disabled()   # Windows is shown and selectable so visitors see Yado One is not Linux-only
        win.click()                                                                                                        # go through the Windows flow: version -> edition -> a warning that it cannot run in the Preview
        pg.locator(".vchip").first.click()
        pg.wait_for_selector("button.opt")
        pg.locator("button.opt").first.click()
        assert "due to server resource constraints" in pg.inner_text(".oswarn")
        pg.wait_for_timeout(300)
        shot(pg, "pick1")
        pg.click(".osfam:has-text('Debian')")
        pg.click(".vchip:has-text('13')")
        pg.wait_for_selector("text=Live desktop (GNOME)")
        assert pg.locator("button.opt:has-text('Everything DVD')").is_disabled() and "Larger than" in pg.inner_text("dialog")
        assert "needs a network" in pg.inner_text("button.opt:has-text('netinst')")
        pg.locator("button.opt:has-text('netinst')").scroll_into_view_if_needed()
        shot(pg, "pick2")
        pg.click("button.opt:has-text('Live desktop')")
        pg.click("dialog button:has-text('Continue')")
        pg.wait_for_selector("text=What kind of system will it run?")
        pg.click("dialog button:has-text('Continue')")
        pg.wait_for_selector("dialog #mname")
        t = pg.inner_text("dialog")
        assert "Keep a copy" not in t and "4.0 GB" in t and "deleted 30 minutes after it is ready" in t
        pg.click("dialog button:has-text('Download and install')")
        pg.wait_for_selector(".dl:has-text('Downloading')")
        shot(pg, "downloading")
        pg.wait_for_selector(".dl:has-text('The downloaded installer file has been deleted')", timeout=20000)
        pg.wait_for_selector("#pv-left .pv-left")
        vid = core.previewer.made()[0]
        assert core.index.vm(vid)["has_cdrom"] and core.index.vm(vid)["mem"] == 4096 and not [p for p in core.cfg.images_dir.iterdir() if ".dl-" in p.name]
        assert pg.errors == []
    finally:
        srv.shutdown()


def test_with_no_shared_machine_the_pages_do_not_promise_one(browser, site):
    core = site.core
    for vid in core.previewer.given():
        core.delete_vm(vid, ADM)
    pg = portal_as_preview(browser, site)
    pg.wait_for_selector(".pv-welcome")
    body = pg.inner_text("body")
    assert "You have no machine yet" in body and "Ask the person" not in body
    other = browser.new_context(ignore_https_errors=True).new_page()
    other.goto(site.url + "/preview")
    other.wait_for_selector("text=You can make a machine of your own")
    t = other.inner_text("body")
    assert "shares one demo machine" not in t and "deleted 30 minutes after it is ready" in t
    assert pg.errors == []


def test_an_administrator_who_signs_in_at_the_portal_is_taken_to_the_admin_page(browser, site):
    site.core.create_user("pete", "Pete-Admin-Pass-2026!x", "admin", ADM)
    ctx = browser.new_context(viewport={"width": 1200, "height": 900}, ignore_https_errors=True)
    ctx.add_init_script("try { localStorage.setItem('vmos.tour', 'done'); } catch (e) {}")
    pg = ctx.new_page()
    pg.goto(site.url + "/portal")
    pg.wait_for_selector("input[aria-label='User name']")
    pg.fill("input[aria-label='User name']", "pete")
    pg.fill("input[aria-label='Password']", "Pete-Admin-Pass-2026!x")
    pg.click("button:has-text('Sign in')")
    pg.wait_for_url("**/admin")
    pg.wait_for_selector("#dev-btn")                                                          # and it is the full console: the Developers button is there
    pg.goto(site.url + "/portal")                                                             # the portal itself is still there when asked for
    pg.wait_for_selector("text=Open the admin console")


def test_the_top_bar_fits_a_1200_pixel_window_so_sign_out_is_not_pushed_off_the_edge(browser, site):
    pg = open_console(browser, site, width=1200, route="home")
    pg.wait_for_selector("button.signout, .signout")
    pg.wait_for_timeout(400)
    assert pg.evaluate("document.documentElement.scrollWidth") <= 1200
    assert pg.evaluate("document.querySelector('.signout').getBoundingClientRect().right") <= 1200


def test_a_machine_is_assigned_to_preview_from_the_machines_page_and_taken_back(browser, site):
    core = site.core
    vid = core.create_vm("Demo box", 0.02, 512, 1)["id"]
    pg = open_console(browser, site, route="machines")
    pg.wait_for_selector(".mcard:has-text('Demo box')")
    menu = pg.locator(".mcard:has-text('Demo box') button[aria-haspopup]").first
    menu.click()
    items = pg.eval_on_selector_all("body > [role=menu] [role=menuitem]", "es => es.filter(e => e.offsetParent !== null).map(e => e.textContent.trim())")
    assert "Assign to Preview…" in items and "Take back from Preview" not in items
    pg.click("body > [role=menu] [role=menuitem]:has-text('Assign to Preview')")
    pg.wait_for_selector("dialog[open]")
    t = pg.inner_text("dialog[open]")
    assert "It is still yours" in t and "cannot delete it" in t and "Revert all Previewer changes leaves it alone" in t
    pg.click("dialog[open] button:has-text('Assign to Preview')")
    pg.wait_for_selector("dialog[open] input[type=password]")
    pg.fill("dialog[open] input[type=password]", ADM)
    pg.click("dialog[open] button:has-text('Approve')")
    pg.wait_for_selector(".mcard:has-text('Demo box') .chip:has-text('Given to Preview')")
    assert core.previewer.is_given(vid) and not core.accounts.keyed(vid)
    pg.locator(".mcard:has-text('Demo box') button[aria-haspopup]").first.click()
    items = pg.eval_on_selector_all("body > [role=menu] [role=menuitem]", "es => es.filter(e => e.offsetParent !== null).map(e => e.textContent.trim())")
    assert "Take back from Preview" in items and "Assign to Preview…" not in items
    pg.keyboard.press("Escape")
    pg.mouse.click(5, 5)
    pg.goto(site.url + "/#/developers")                                                       # the Preview card lists it
    enter(pg)
    pg.wait_for_selector("#pv-machines")
    assert "Demo box" in pg.inner_text("#pv-machines") and "yours, given to it" in pg.inner_text("#pv-machines")
    pg.goto(site.url + "/#/machines")
    pg.wait_for_selector(".mcard:has-text('Demo box')")
    pg.locator(".mcard:has-text('Demo box') button[aria-haspopup]").first.click()
    pg.click("body > [role=menu] [role=menuitem]:has-text('Take back from Preview')")
    pg.wait_for_selector("dialog[open]")
    pg.click("dialog[open] button:has-text('Take it back')")
    pg.wait_for_selector("dialog[open] input[type=password]")
    pg.fill("dialog[open] input[type=password]", ADM)
    pg.click("dialog[open] button:has-text('Approve')")
    pg.wait_for_selector(".mcard:has-text('Demo box') .chip:has-text('Given to Preview')", state="detached")
    assert not core.previewer.is_given(vid)
    assert pg.errors == []


def test_a_given_machine_says_it_resets_every_24_hours(browser, site):
    core = site.core
    vid = core.create_vm("Demo box", 0.02, 512, 1)["id"]
    core.give_to_preview(vid, ADM)
    pg = dev_page(browser, site)
    pg.wait_for_selector("#pv-machines")
    until(lambda: "every 24 hours" in pg.inner_text("#pv-card"))
    assert pg.locator("#pv-card input[type=password]").count() == 0                                  # no password field anywhere on this card


def test_with_no_preview_person_the_machine_menu_does_not_offer_it(browser, bare):
    bare.core.create_vm("Demo box", 0.02, 512, 1)
    pg = open_console(browser, bare, route="machines")
    pg.wait_for_selector(".mcard:has-text('Demo box')")
    pg.locator(".mcard:has-text('Demo box') button[aria-haspopup]").first.click()
    items = pg.eval_on_selector_all("body > [role=menu] [role=menuitem]", "es => es.filter(e => e.offsetParent !== null).map(e => e.textContent.trim())")
    assert "Assign to a person…" in items and "Assign to Preview…" not in items and "Take back from Preview" not in items
