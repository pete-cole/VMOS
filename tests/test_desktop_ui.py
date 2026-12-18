"""The sign-in page's "Yado for your computer" card, in a real browser: the Windows download, the Ubuntu command, nothing at all when the server has no apps, and nothing inside the app itself.
(What the server really makes and gives out is in test_desktop.py; here the Hot Staging Zone's pretend answer stands in, which has the same shape.)"""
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


def page(browser, site, ua=None):
    ctx = browser.new_context(viewport={"width": 1100, "height": 1000}, ignore_https_errors=True, **({"user_agent": ua} if ua else {}))
    pg = ctx.new_page()
    pg.errors = []
    pg.on("pageerror", lambda e: pg.errors.append(str(e)))
    pg.goto(site.url + "/portal")
    pg.wait_for_selector("input[aria-label='User name']", timeout=15000)
    return pg


def test_the_card_offers_windows_and_ubuntu_with_a_short_explanation(browser, staged):
    pg = page(browser, staged)
    pg.wait_for_selector(".getapp", timeout=10000)
    text = pg.inner_text(".getapp")
    assert "Yado for your computer" in text and "this server's certificate" in text and "phone approval" in text
    win = pg.locator(".getapp a:has-text('Download for Windows')")
    assert win.get_attribute("href") == "/desktop/download/win" and win.get_attribute("download") == "Yado-Setup.exe"
    assert "no administrator" in pg.inner_text(".getapp")
    assert pg.locator(".getapp-panel").is_hidden()
    pg.click(".getapp button:has-text('Install on Ubuntu')")                                  # one command, with a way to copy it and the package itself as a second way
    assert pg.locator(".getapp-panel").is_visible()
    cmd = pg.inner_text(".getapp-cmd")
    assert cmd.startswith("curl -fsSk --pinnedpubkey 'sha256//") and cmd.rstrip().endswith("| sudo sh")
    assert pg.locator(".getapp-panel a[href='/desktop/download/deb']").count() == 1 and "sudo apt remove yado" in pg.inner_text(".getapp-panel")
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
