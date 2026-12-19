"""Sign out, the button at the top right of the console: this browser's console sign-in ends, Yado One stays unlocked, and the browser is sent to the sign-in page. An administrator who came in
through the portal is signed out of the portal too."""
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from vmos.api import create_app
from vmos.core import VMOS

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import Site                                               # noqa: E402
from test_dev_ui import browser, open_console                            # noqa: E402,F401

H = {"X-VMOS": "1"}
PW = "Erin-Pass-2026!xyz"


@pytest.fixture
def web(cfg):
    core = VMOS(cfg)
    c = TestClient(create_app(cfg, core))
    assert c.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H).status_code == 200
    yield c, core
    core.lock()


def test_sign_out_ends_this_console_and_leaves_yado_unlocked(web):
    c, core = web
    assert c.get("/api/window").status_code == 200
    r = c.post("/api/logout", json={}, headers=H)
    assert r.status_code == 200 and r.json() == {"ok": True}
    assert c.get("/api/window").status_code == 401                     # no longer signed in
    assert core.vault.unlocked                                              # but Yado One is not locked, and nothing was frozen
    r = c.get("/", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == "/portal"      # the main address now leads to the sign-in page
    assert c.post("/api/unlock", json={"volume_password": VOL}, headers=H).status_code == 200   # and the administrator can come back in
    assert c.get("/api/window").status_code == 200


def test_sign_out_needs_the_x_header_and_works_when_already_signed_out(web):
    c, core = web
    assert c.post("/api/logout", json={}).status_code == 403                 # not from another site's form
    c.post("/api/logout", json={}, headers=H)
    assert c.post("/api/logout", json={}, headers=H).status_code == 200      # twice is fine


def test_another_browsers_console_is_not_signed_out(web, cfg):
    c, core = web
    other = TestClient(c.app)
    assert other.post("/api/unlock", json={"volume_password": VOL}, headers=H).status_code == 200
    c.post("/api/logout", json={}, headers=H)
    assert c.get("/api/window").status_code == 401
    assert other.get("/api/window").status_code == 200


def test_an_administrator_who_came_in_through_the_portal_is_signed_out_of_both(web):
    c, core = web
    core.create_user("erin", PW, "admin", ADM)
    c.post("/api/logout", json={}, headers=H)
    assert c.post("/api/portal/login", json={"name": "erin", "password": PW}, headers=H).status_code == 200
    assert c.get("/api/window").status_code == 200                      # one sign-in opened the console too
    assert c.get("/api/portal/me").status_code == 200
    assert c.post("/api/logout", json={}, headers=H).status_code == 200
    assert c.get("/api/window").status_code == 401
    assert c.get("/api/portal/me").status_code in (401, 403)                  # the portal sign-in ended with it


@pytest.fixture
def site(tmp_path):
    s = Site(tmp_path / "s", staging=True)
    s.start()
    yield s
    s.stop()


@pytest.mark.parametrize("width", [1366, 390])
def test_the_button_is_at_the_top_right_and_leads_to_the_sign_in_page(browser, site, width):
    pg = open_console(browser, site, width=width, height=800, route="home")
    pg.wait_for_selector("#signout-btn")
    b = pg.evaluate("""() => { const r = document.querySelector('#signout-btn').getBoundingClientRect(), t = document.querySelector('.top').getBoundingClientRect(), all = [...document.querySelectorAll('.top .btn, .top .icon-btn')].filter(e => e.offsetParent).map(e => e.getBoundingClientRect().right);
      return {right: r.right, top: r.top, topRight: t.right, win: innerWidth, farthest: Math.max(...all), shown: r.width > 0} }""")
    assert b["shown"] and b["right"] <= b["win"] and b["farthest"] == b["right"], b       # in view, and the last one along the top bar
    assert b["top"] < 70
    assert pg.get_attribute("#signout-btn", "aria-label") == "Sign out"
    with pg.expect_navigation(url="**/portal"):
        pg.click("#signout-btn")
    assert pg.url.endswith("/portal")
    pg.goto(site.url + "/admin")
    pg.wait_for_selector("input[type=password]")                              # signed out: the console asks for the password again instead of opening
    assert not pg.errors
