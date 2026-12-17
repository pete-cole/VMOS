"""The portal in a real browser, for a domain person: the domain is VMOS.local, the user is Pete (made in Users and groups), the machine Win11-Pete is bound to the domain and
given to Pete. Pete types his plain name and domain password at /portal and is shown his computer, which starts, ready for him to sign in to the domain on its screen.
The directory is a stand-in (there is no real directory server here); everything else is the real program: its portal, its web API and its page."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import ADM, Site                                          # noqa: E402
from test_dev_ui import browser, open_console                            # noqa: E402,F401
from test_dir_people_ui import until                                     # noqa: E402

PETE_PW = "Pete-Domain-Pass-2026!x"


class Dir:
    """The parts of the directory that the domain code asks: its two names, the joined computers, its users and the sign-in check."""
    def __init__(self):
        self.guest = {"computers": [{"name": "DC1", "controller": True}, {"name": "WIN11-PETE", "controller": False}]}
        self.people = {"pete": PETE_PW}

    def conf(self): return {"netbios": "VMOS", "domain": "VMOS.local"}
    def joined(self): return [c for c in self.guest["computers"] if not c.get("controller")]
    def users(self): return [{"name": "Pete", "disabled": False}, {"name": "Administrator", "disabled": False}]

    def verify_user(self, name, password):
        if self.people.get(name.lower()) == password:
            return {"ok": True, "name": "Pete", "display": "Pete Cole"}
        return {"ok": False, "reason": "wrong"}


@pytest.fixture
def site(tmp_path):
    s = Site(tmp_path / "s")
    real, s.core.directory = s.core.directory, Dir()
    vid = s.core.create_vm("Win11-Pete", 0.01, 2048, 2)["id"]
    s.core.domacc.sync(s.core.directory.guest["computers"])                   # the machine is named like the computer that joined: it is bound by itself
    s.core.domacc.assign("Pete", vid, ADM)
    s.vid = vid
    s.start()
    yield s
    s.stop()
    s.core.directory = real


def portal_page(browser, site):
    ctx = browser.new_context(viewport={"width": 1200, "height": 900}, ignore_https_errors=True)
    pg = ctx.new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.goto(site.url + "/portal")
    pg.errors = errors
    return pg


def test_pete_signs_in_at_the_portal_with_his_plain_name_and_is_shown_his_computer(browser, site):
    assert site.core.domacc.bound(site.vid)["computer"] == "WIN11-PETE"              # bound to the domain, by name
    pg = portal_page(browser, site)
    pg.wait_for_selector("input[aria-label='User name']")
    pg.fill("input[aria-label='User name']", "Pete")
    pg.fill("input[aria-label='Password']", PETE_PW)
    pg.click("button:has-text('Sign in')")
    body = until(lambda: "Win11-Pete" in pg.inner_text("body") and pg.inner_text("body"))
    assert "VMOS\\Pete" in body                                                     # told how to sign in to the domain on the computer's own screen
    until(lambda: site.core.is_running(site.vid), 30)                              # their computer is the one they are shown: it starts by itself
    assert site.core.vmkeys == {}                                                   # a domain computer has no person's key
    assert pg.errors == []


def test_the_domain_spellings_work_too_and_a_wrong_password_is_refused(browser, site):
    for who in ("VMOS\\Pete", "Pete@VMOS.local", "pete"):
        pg = portal_page(browser, site)
        pg.wait_for_selector("input[aria-label='User name']")
        pg.fill("input[aria-label='User name']", who)
        pg.fill("input[aria-label='Password']", "not-the-password-1")
        pg.click("button:has-text('Sign in')")
        until(lambda: "Wrong user name or password" in pg.inner_text(".err"))
        pg.fill("input[aria-label='Password']", PETE_PW)
        pg.click("button:has-text('Sign in')")
        until(lambda: "Win11-Pete" in pg.inner_text("body"))
        pg.context.close()
