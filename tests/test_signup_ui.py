"""Joining the Public Preview by e-mail in a real browser: ask for a link on /preview, open the link, choose a password, land signed in; and the new cards on the Developers page. The mail
transport is pretend; the program and the browser are real."""
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import Site                                               # noqa: E402
from test_dev_ui import browser, enter, open_console                     # noqa: E402,F401,F811
from test_dir_people_ui import until                                     # noqa: E402

MINE = "Visitor-Own-2026!xy"


@pytest.fixture
def site(tmp_path):
    s = Site(tmp_path / "s", previewer=True)
    su = s.core.signup if hasattr(s.core, "signup") else None
    assert su is not None
    su.sent = []
    su.mail.transport = lambda cfg, pw, msg: su.sent.append(msg)
    su.background = lambda fn: fn()
    su.mail.save("smtp.example.net", 587, "starttls", "yado@yado.one", "x-secret", "yado@yado.one", "Yado One")
    su.set_settings(True, "https://yado.test")
    s.start()
    yield s
    s.stop()


def page(browser, site, path="/preview"):
    ctx = browser.new_context(viewport={"width": 1000, "height": 900}, ignore_https_errors=True)
    pg = ctx.new_page()
    pg.errors = []
    pg.on("pageerror", lambda e: pg.errors.append(str(e)))
    pg.goto(site.url + path)
    return pg


def test_ask_for_a_link_open_it_choose_a_password_and_land_signed_in(browser, site):
    pg = page(browser, site)
    pg.wait_for_selector("input[aria-label='E-mail address']")
    pg.click("text=Create a Public Preview Account")
    pg.fill("input[aria-label='E-mail address']", "Sam@Example.com")
    pg.click("button:has-text('E-mail me a link')")
    pg.wait_for_selector("text=Check your e-mail")
    su = site.core.signup
    assert len(su.sent) == 1 and su.sent[0]["To"] == "sam@example.com"
    token = re.search(r"#t=([A-Za-z0-9_-]+)", su.sent[0].get_content()).group(1)
    pg.goto(site.url + "/preview#t=" + token)
    pg.wait_for_selector("input[aria-label='Choose your password']")
    assert "#t=" not in pg.url                                                  # the secret leaves the address bar at once
    pg.fill("input[aria-label='Your e-mail address']", "sam@example.com")
    pg.fill("input[aria-label='Choose your password']", "short")
    pg.fill("input[aria-label='Type it again']", "short")
    pg.click("button:has-text('Set my password and sign in')")
    pg.wait_for_selector("text=at least 12 characters")
    pg.fill("input[aria-label='Choose your password']", MINE)
    pg.fill("input[aria-label='Type it again']", MINE)
    pg.click("button:has-text('Set my password and sign in')")
    pg.wait_for_url("**/portal")
    pg.wait_for_selector("text=Locks after")
    assert pg.errors == []
    pg.context.clear_cookies()
    pg.goto(site.url + "/preview")                                              # and the new password signs in from the front door
    pg.fill("input[aria-label='E-mail address']", "sam@example.com")
    pg.fill("input[aria-label='Password']", MINE)
    pg.click("button:has-text('Sign in')")
    pg.wait_for_url("**/portal")


def test_a_wrong_password_on_the_front_door_is_a_plain_message(browser, site):
    pg = page(browser, site)
    pg.fill("input[aria-label='E-mail address']", "nobody@example.com")
    pg.fill("input[aria-label='Password']", "Whatever-2026!xyz")
    pg.click("button:has-text('Sign in')")
    pg.wait_for_selector("text=Wrong user name or password")


def test_the_preview_page_offers_a_way_to_join_the_public_preview(browser, site):
    pg = page(browser, site)                                                                # the /preview front door, not the portal
    pg.wait_for_selector("input[aria-label='E-mail address']")
    pg.wait_for_selector("a:has-text('Create a Public Preview Account')")                   # the orange call-to-action (the portal no longer carries it)
    pg.click("a:has-text('Create a Public Preview Account')")
    pg.wait_for_selector("h1:has-text('Join the Public Preview')")                          # straight to the e-mail form
    assert pg.locator("input[aria-label='E-mail address']").count() == 1
    assert pg.errors == []


def test_the_portal_sign_in_page_has_no_preview_join_button(browser, site):
    pg = page(browser, site, "/portal")
    pg.wait_for_selector("h1:has-text('Sign in')")
    pg.wait_for_timeout(500)
    assert pg.locator("a:has-text('Create a Public Preview Account')").count() == 0         # creating a preview account lives on /preview now, not on the portal
    assert pg.errors == []


def test_the_sign_in_page_has_no_preview_button_once_sign_up_is_off(browser, site):
    site.core.signup.set_settings(False, None)
    pg = page(browser, site, "/portal")
    pg.wait_for_selector("h1:has-text('Sign in')")
    pg.wait_for_timeout(500)                                                     # the button only appears after an async check -- give it a moment to not appear
    assert pg.locator("a:has-text('Create a Public Preview Account')").count() == 0
    assert pg.errors == []


def test_the_developers_page_has_the_portal_switch_and_the_sign_up_settings(browser, site):
    pg = open_console(browser, site)
    enter(pg)
    pg.wait_for_selector("#su-card")
    card = pg.inner_text("#su-card")
    assert "Portal sign-in page" in card and "Join the Public Preview by e-mail" in card and "smtp.example.net" in pg.input_value("input[aria-label='Mail server']")
    assert "x-secret" not in pg.content()                                       # the mail password is never in the page
    assert pg.inner_text("#su-chip") == "Working"
    pg.click("#su-portal-btn")                                                  # open now: turning it off asks first
    pg.click("button:has-text('Turn it off')")
    until(lambda: pg.inner_text("#su-portal-chip") == "Off")
    assert site.core.signup.portal_open() is False
    assert pg.errors == []


def test_the_access_window_can_be_changed_from_the_developers_page(browser, site):
    pg = open_console(browser, site)
    enter(pg)
    pg.wait_for_selector("#su-card")
    assert pg.input_value("input[aria-label='Access lasts']") == "24"
    assert "24 hours" in pg.inner_text("#su-card")
    pg.fill("input[aria-label='Access lasts']", "48")
    pg.click("#su-ttl-save")
    until(lambda: "48 hours" in pg.inner_text("#su-card"))
    assert site.core.signup.ttl_hours() == 48
    assert pg.errors == []


def test_the_front_door_says_the_machine_is_shared_and_resets_and_says_nothing_untrue_about_privacy(browser, site):
    pg = page(browser, site)
    body = pg.inner_text("body")
    assert "shares one demo machine" in body and "set back to a clean copy" in body and "24 hours" in body
    assert "do not see" not in body and "do not see others" not in body           # never claims an isolation the shared machine does not have
    pg.click("text=Create a Public Preview Account")
    body = pg.inner_text("body")
    assert "shares one demo machine" in body and "24 hours" in body


def test_the_portal_shows_a_countdown_and_hides_sign_in_while_the_public_preview_is_off(browser, site):
    """Before the Public Preview opens, the portal front door is a friendly 'opens January 5th' countdown
    with no sign-in box; once the Preview is turned on, the sign-in returns."""
    site.core.previewer.disable()
    pg = page(browser, site, "/portal")
    pg.wait_for_selector("h1:has-text('Public Preview Opens')")
    body = pg.inner_text("body")
    assert "January 5th" in body
    assert pg.locator("button:has-text('Sign in')").count() == 0                 # the Login option is removed while the Preview is off
    assert pg.locator("input[aria-label='Password']").count() == 0
    assert pg.errors == []
    site.core.previewer.enable()                                                 # turned back on: the sign-in returns
    pg.goto(site.url + "/portal")
    pg.wait_for_selector("h1:has-text('Sign in')")
    assert pg.errors == []
