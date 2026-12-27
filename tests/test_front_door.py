"""The main address is for people: it goes straight to the sign-in page. It keeps the console's own screens only where they are needed (first set-up, a sealed Yado One that has to be unlocked, an administrator who is
already signed in), and /admin always opens them. First on the server's own answers, then in a real browser."""
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from conftest import VOL, ADM
from vmos.api import create_app
from vmos.core import VMOS

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import Site                                               # noqa: E402
from test_dev_ui import VOL as SITE_VOL, browser                         # noqa: E402,F401

H = {"X-VMOS": "1"}
CONSOLE = "/static/js/main.js"                                           # only the console's own page loads this


def is_console(r):
    return r.status_code == 200 and CONSOLE in r.text


def front(cl, path="/", **kw):
    return cl.get(path, follow_redirects=False, **kw)


@pytest.fixture
def app(cfg):
    return TestClient(create_app(cfg, VMOS(cfg)))


def test_before_set_up_the_main_address_shows_the_console_to_set_up(app):
    assert is_console(front(app)) and is_console(front(app, "/admin"))


def test_unlocked_with_no_sign_in_the_main_address_goes_to_the_sign_in_page(app):
    assert app.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H).status_code == 200
    assert is_console(front(app))                                                    # the administrator who just signed in keeps the console
    app.cookies.clear()                                                              # anyone else
    r = front(app)
    assert r.status_code == 302 and r.headers["location"] == "/portal" and r.headers["cache-control"] == "no-store"
    assert is_console(front(app, "/admin"))                                          # the door for the administrator
    assert app.get("/portal").status_code == 200                                     # and the sign-in page itself is untouched
    r = front(app, "/", cookies={"vmos_dev": "p" * 43})                              # a paired phone's app opens the console here with its own pass: the phone gate does not allow /portal
    assert is_console(r)


def test_a_sealed_yado_keeps_the_unlock_screen_on_the_main_address(app):
    app.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H)
    assert app.post("/api/lock", json={}, headers=H).status_code == 200
    app.cookies.clear()
    assert is_console(front(app)) and is_console(front(app, "/admin"))                # nothing to sign in to until it is unlocked: unlocking is what the visitor is here for


def test_scrum_board_is_for_the_signed_in_administrator_only(app):
    app.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H)
    r = front(app, "/scrum")                                                         # the administrator who just signed in gets the board
    assert r.status_code == 200 and "SCRUM" in r.text
    assert "script-src 'self' 'unsafe-inline'" in r.headers["content-security-policy"]  # the board is one self-contained inline page: its own script must be allowed to run, scoped to /scrum
    app.cookies.clear()                                                              # anyone else: no board, sent to the admin door, and nothing of the internal page leaks
    r = front(app, "/scrum")
    assert r.status_code == 302 and r.headers["location"] == "/admin" and "SCRUM" not in r.text


@pytest.fixture
def site(tmp_path):
    s = Site(tmp_path / "s", staging=True)
    s.start()
    yield s
    s.stop()


def test_in_a_browser_the_main_address_lands_on_the_sign_in_page_and_admin_opens_the_unlock_screen(browser, site):
    ctx = browser.new_context(viewport={"width": 1100, "height": 900}, ignore_https_errors=True)
    pg = ctx.new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.goto(site.url + "/")
    pg.wait_for_selector("input[aria-label='User name']", timeout=15000)
    assert pg.url.rstrip("/").endswith("/portal")
    pg.goto(site.url + "/admin")
    pg.wait_for_selector("input[aria-label='Volume password']", timeout=15000)
    pg.fill("input[aria-label='Volume password']", SITE_VOL)
    pg.click("button:has-text('Unlock')")
    pg.wait_for_selector(".rail .nav", timeout=15000)                                 # the whole console runs from /admin
    assert pg.url.split("#")[0].rstrip("/").endswith("/admin")
    assert not errors


def test_the_sign_in_page_can_be_installed_as_an_app_without_signing_in(app):
    """Edge and Chrome install a page as an app from its manifest. That app is the browser, so Windows' Smart App Control, which blocks programs no company has signed, has nothing to block."""
    assert app.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H).status_code == 200
    app.cookies.clear()                                                                  # nobody is signed in
    r = app.get("/manifest.webmanifest")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/manifest+json")
    m = r.json()
    assert m["name"] == "Yado One" and m["start_url"] == "/portal" and m["scope"] == "/" and m["display"] == "standalone" and m["id"] == "/portal"
    from PIL import Image
    import io
    sizes = set()
    for ic in m["icons"]:
        got = app.get(ic["src"])
        assert got.status_code == 200 and got.headers["content-type"] == "image/png"
        assert "%dx%d" % Image.open(io.BytesIO(got.content)).size == ic["sizes"]            # what the manifest says is what the file is
        sizes.add(ic["sizes"])
    assert {"192x192", "512x512"} <= sizes                                                # the two sizes a browser asks for
    for page in ("/portal", "/admin"):
        assert 'rel="manifest" href="/manifest.webmanifest"' in app.get(page).text
