"""The sign-in page's "Yado One for your computer" card, in a real browser: installing the page as an app, nothing at all without a certificate, and nothing inside the app itself.
The downloadable Windows and Ubuntu (Electron) apps were retired to save space, so the card now offers only the browser's own "install as an app"; vmos/desktop.py is kept for a future web app.
(The /desktop/info endpoint is still served; here the Hot Staging Zone's pretend answer stands in, which has the same shape.)"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import Site                                                # noqa: E402
from test_dev_ui import browser                                          # noqa: E402,F401


@pytest.fixture
def staged(tmp_path):
    s = Site(tmp_path / "s", staging=True)
    s.start()
    yield s
    s.stop()


@pytest.fixture
def plain(tmp_path):
    s = Site(tmp_path / "p")
    s.start()
    yield s
    s.stop()


def page(browser, site, ua=None, init=None):
    ctx = browser.new_context(viewport={"width": 1100, "height": 1000}, ignore_https_errors=True, **({"user_agent": ua} if ua else {}))
    if init:
        ctx.add_init_script(init)
    pg = ctx.new_page()
    pg.errors = []
    pg.on("pageerror", lambda e: pg.errors.append(str(e)))
    pg.goto(site.url + "/portal")
    pg.wait_for_selector("input[aria-label='User name']", timeout=15000)
    return pg


def test_the_card_offers_installing_as_an_app_with_a_short_explanation(browser, staged):
    pg = page(browser, staged)
    pg.wait_for_selector(".getapp", timeout=10000)
    text = pg.inner_text(".getapp")
    assert "Yado One for your computer" in text and "phone approval" in text
    assert pg.locator(".getapp a[href='/desktop/download/win']").count() == 0                 # the downloadable Windows/Ubuntu apps were retired
    assert pg.locator(".getapp a[href='/desktop/download/deb']").count() == 0
    assert "Download for Windows" not in text and "Install on Ubuntu" not in text
    btn = pg.locator("#getapp-pwa")
    assert btn.count() == 1 and "Install as an app" in btn.inner_text()
    assert pg.locator(".getapp-steps").is_hidden()
    pg.click("#getapp-pwa")                                                                   # the steps for installing it as an app in Edge or Chrome
    steps = pg.inner_text(".getapp-steps")
    assert "Microsoft Edge" in steps and "Install this site as an app" in steps and "Google Chrome" in steps and "Install page as app" in steps
    assert pg.errors == []


def test_the_card_sits_below_the_sign_in_form_and_does_not_move_it(browser, staged):
    pg = page(browser, staged)
    pg.wait_for_selector(".getapp", timeout=10000)
    f, c = pg.locator("form").bounding_box(), pg.locator(".getapp").bounding_box()
    assert c["y"] > f["y"] + f["height"] and pg.locator("input[aria-label='User name']").is_visible()


def test_nothing_is_shown_when_the_server_has_no_apps_or_inside_the_app_itself(browser, plain, staged):
    pg = page(browser, plain)
    pg.wait_for_timeout(1500)
    assert pg.locator(".getapp").count() == 0 and pg.errors == []                              # no certificate, no apps, no card
    pg2 = page(browser, staged, ua="Mozilla/5.0 Chrome/150 YadoDesktop/1.0.0")
    pg2.wait_for_timeout(1500)
    assert pg2.locator(".getapp").count() == 0


def test_install_as_an_app_is_the_only_option_and_needs_no_download(browser, staged):
    """The downloadable apps were retired. The browser's own install has no installer, so Windows' Smart App Control has nothing to block and there is no warning note to show."""
    pg = page(browser, staged)
    pg.wait_for_selector(".getapp", timeout=10000)
    rows = pg.locator(".getapp-btn").all_inner_texts()
    assert len(rows) == 1 and rows[0].startswith("Install as an app (Edge or Chrome)") and "nothing to download" in rows[0] and "Smart App Control" in rows[0]
    assert pg.locator(".getapp-sac").count() == 0                                             # no installer, so no Smart App Control warning note
    assert pg.errors == []


def test_chromium_agrees_the_sign_in_page_can_be_installed_as_an_app(browser, staged):
    pg = page(browser, staged)
    cdp = pg.context.new_cdp_session(pg)
    assert cdp.send("Page.getInstallabilityErrors")["installabilityErrors"] == []              # a real browser's own check of the manifest, its icons and its start page
    m = cdp.send("Page.getAppManifest")
    assert m["errors"] == [] and m["url"].endswith("/manifest.webmanifest")


def test_inside_an_installed_app_the_card_is_not_offered_again(browser, staged):
    standalone = """const mm = window.matchMedia.bind(window);
    window.matchMedia = (q) => /display-mode: standalone/.test(q) ? { matches: true, media: q, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {} } : mm(q);"""
    pg = page(browser, staged, init=standalone)
    pg.wait_for_timeout(1500)
    assert pg.locator(".getapp").count() == 0 and pg.errors == []
