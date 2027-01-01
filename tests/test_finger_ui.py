"""The phone app's sign-in page in a real browser at phone size: the fingerprint the app was opened with, or the authenticator code."""
import secrets
import time

from test_dev_ui import browser, open_console, turn_on_two_factor, world                              # noqa: F401  (fixtures)
from vmos.phoneapp.service import _h

BTN = "button:has-text('Sign in with fingerprint')"


def app_pass(site, auth=True, age=0):
    """What the phone app holds after it was opened: a pass of a paired phone (made here directly; the real way, with its signature, is in test_phoneapp.py)."""
    ph, tok, did = site.core.phone, secrets.token_urlsafe(16), "p_" + secrets.token_hex(4)
    ph.st["enabled"] = True
    ph.st["devices"][did] = {"id": did, "name": "Phone", "label": "", "pub": "", "install": "", "created": 0, "last_seen": 0, "claimed": [], "ip": "", "node": "", "account": "", "note": "",
                             "revoked": False, "auth": auth, "hw": True, "owner": ""}
    ph.sessions[_h(tok)] = {"device": did, "ip": "127.0.0.1", "exp": time.time() + 3600, "at": time.time() - age}
    return tok


def open_app(browser, site, tok):                                                                      # noqa: F811
    ctx = browser.new_context(viewport={"width": 412, "height": 900}, ignore_https_errors=True)
    ctx.add_init_script("try { localStorage.setItem('vmos.tour', 'done'); } catch (e) {}")
    ctx.add_cookies([{"name": "vmos_dev", "value": tok, "url": site.url}])
    pg = ctx.new_page()
    pg.goto(site.url + "/")
    pg.wait_for_selector("input[aria-label='Authenticator code']")
    return pg


def test_one_tap_signs_in_and_an_old_fingerprint_is_explained(browser, world):                         # noqa: F811
    code = turn_on_two_factor(open_console(browser, world, route="home"), world)
    pg = open_app(browser, world, app_pass(world))
    pg.click(BTN)
    pg.wait_for_selector("#dev-btn", state="attached")
    pg = open_app(browser, world, app_pass(world, age=600))                                             # the app has been lying open: say so, and the code still works
    pg.click(BTN)
    pg.wait_for_selector("text=Your fingerprint check has run out")
    pg.fill("input[aria-label='Authenticator code']", code())
    pg.click("button:has-text('Sign in with code')")
    pg.wait_for_selector("#dev-btn", state="attached")
    assert not open_app(browser, world, app_pass(world, auth=False)).query_selector(BTN)                # paired without the fingerprint lock: only the code
