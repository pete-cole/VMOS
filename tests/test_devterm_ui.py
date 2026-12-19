"""The Update button and the terminal on the Developers page, in a real browser against the real program (a real vault and server on a local port, a real SSH server standing in for
Ubuntu's, and the root helper played by the test). What is promised: the terminal is a black box with light-blue text inside the page (no new window or tab); it only appears after the key
is made, added to the login, checked and switched on with the admin password; typing reaches the shell and its answer shows; closing it says so; the Update button asks for a tick, asks the
helper for the update and follows its progress; and both fit a phone."""
import json
import re
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import ADM, Site                                                   # noqa: E402
from test_dev_ui import browser, enter, open_console, play_helper, request_file  # noqa: E402,F401
from test_devterm import Sshd                                                    # noqa: E402
from vmos import devterm as dt                                                   # noqa: E402


@pytest.fixture
def world(tmp_path, monkeypatch):
    (tmp_path / "ssh").mkdir()
    sshd = Sshd(tmp_path / "ssh").start()
    monkeypatch.setenv("VMOS_SSH_HOSTKEY_DIR", str(sshd.hostdir))
    site = Site(tmp_path / "site", seed=True)
    ops = Path(site.cfg.devops_dir)
    (ops / "request").mkdir(parents=True)
    (ops / "conf.json").write_text(json.dumps({"checkout": str(tmp_path / "co"), "owner": "pete"}))
    site.ops, site.sshd = ops, sshd
    site.start()
    yield site
    site.stop()
    sshd.stop()


def card(pg, title):
    return pg.locator(".card", has=pg.locator(f"h3:text-is('{title}')"))


def open_page(browser, site, width=1200, height=1100):
    pg = open_console(browser, site, width=width, height=height)
    enter(pg)
    pg.wait_for_selector("h3:text-is('Terminal on this server')")
    return pg


def use_port(pg, c, site):
    """Tell the page which port this server's SSH is on (the test server's), and save it."""
    c.get_by_label("SSH port").fill(str(site.sshd.port))
    c.get_by_role("button", name="Save").click()
    pg.wait_for_function("() => { const b = [...document.querySelectorAll('.card button')].find((x) => x.textContent.trim() === 'Save'); return !!b && b.disabled; }")


def set_up_terminal(pg, site):
    c = card(pg, "Terminal on this server")
    c.get_by_role("button", name="Make the terminal key").click()
    pg.wait_for_selector(".card:has(h3:text-is('Terminal on this server')) .codebox")
    command = c.locator(".codebox").inner_text()
    pub = re.search(r"ssh-ed25519 [A-Za-z0-9+/=]+ vmos-terminal", command).group(0)
    site.sshd.authorize(dt.DevTerm.authorize_line(pub))                          # what the administrator does on the server with the command shown
    use_port(pg, c, site)
    c.get_by_role("button", name="Check the connection").click()
    pg.wait_for_selector("text=/Connected as pete on [a-z-]+\\./")
    c.get_by_role("button", name="Switch the terminal on").click()
    pg.fill(".modal input[type=password], dialog input[type=password]", ADM)
    pg.get_by_role("button", name="Switch it on").click()
    pg.wait_for_selector("button:has-text('Open the terminal')")


def test_the_terminal_is_off_until_the_key_is_made_checked_and_switched_on_with_the_password(browser, world):
    pg = open_page(browser, world)
    c = card(pg, "Terminal on this server")
    assert "Off" in c.inner_text() and c.get_by_role("button", name="Make the terminal key").is_visible()
    assert not pg.query_selector("button:has-text('Open the terminal')") and not pg.query_selector("text=Switch the terminal on")
    c.get_by_role("button", name="Make the terminal key").click()
    pg.wait_for_selector("text=Add the key to your Ubuntu login")
    assert 'restrict,pty,from="127.0.0.1,::1"' in c.inner_text() and "authorized_keys" in c.inner_text() and "PRIVATE" not in pg.content()
    assert c.get_by_role("button", name="Switch the terminal on").is_disabled()                     # not before a check has worked
    use_port(pg, c, world)
    c.get_by_role("button", name="Check the connection").click()                                      # the key was never added to the server
    pg.wait_for_selector("text=did not accept the terminal key")
    assert c.get_by_role("button", name="Switch the terminal on").is_disabled()
    assert pg.errors == []


def test_a_terminal_opens_inside_the_page_in_black_with_light_blue_text_and_works(browser, world):
    pg = open_page(browser, world)
    set_up_terminal(pg, world)
    ctx = pg.context
    pg.get_by_role("button", name="Open the terminal").click()
    pg.wait_for_selector("text=Connected as pete")
    pg.wait_for_function("() => document.querySelector('.dv-term .xterm-rows')?.innerText.includes('READY')")
    assert len(ctx.pages) == 1                                                                        # not a new window or tab
    inside = pg.evaluate("""() => { const c = document.querySelector('.card:has(h3)'); const t = document.querySelector('.dv-term'); const cards = [...document.querySelectorAll('.card')];
        const host = cards.find((x) => x.contains(t)); const a = host.getBoundingClientRect(), b = t.getBoundingClientRect();
        return { in_card: !!host && b.left >= a.left && b.right <= a.right && b.top >= a.top && b.bottom <= a.bottom, w: b.width, h: b.height,
                 bg: getComputedStyle(t).backgroundColor, fg: getComputedStyle(document.querySelector('.dv-term .xterm-rows')).color }; }""")
    assert inside["in_card"] and inside["bg"] == "rgb(0, 0, 0)" and inside["fg"] == "rgb(143, 211, 255)" and inside["w"] > 400 and inside["h"] > 300, inside
    pg.keyboard.type("hello there")
    pg.keyboard.press("Enter")
    pg.wait_for_function("() => { const s = document.querySelector('.dv-term .xterm-rows')?.innerText || ''; return s.includes('echo:h') && s.includes('echo:r') && s.includes('echo:e'); }")     # each key reaches the shell as it is pressed
    assert world.sshd.sizes and world.sshd.sizes[-1][0] > 20 and world.sshd.types[-1] == "xterm-256color"
    c = card(pg, "Terminal on this server")
    c.get_by_role("button", name="Close the terminal").click()
    pg.wait_for_function("() => !document.querySelector('.dv-term .xterm-rows')")
    pg.wait_for_selector("button:has-text('Open the terminal')")
    log = json.dumps(world.sshd.logins)
    assert "pete" in log
    assert pg.errors == []


def test_the_shell_ending_says_so_and_a_new_terminal_can_be_opened(browser, world):
    pg = open_page(browser, world)
    set_up_terminal(pg, world)
    pg.get_by_role("button", name="Open the terminal").click()
    pg.wait_for_function("() => document.querySelector('.dv-term .xterm-rows')?.innerText.includes('READY')")
    pg.keyboard.type("exit")
    pg.keyboard.press("Enter")
    pg.wait_for_function("() => document.querySelector('.dv-term .xterm-rows')?.innerText.includes('The shell ended.')")
    assert "Closed" in card(pg, "Terminal on this server").inner_text()
    pg.get_by_role("button", name="Open a new terminal").click()
    pg.wait_for_function("() => (document.querySelector('.dv-term .xterm-rows')?.innerText.match(/READY/g) || []).length === 1 && !document.querySelector('.dv-term .xterm-rows')?.innerText.includes('shell ended')")
    assert pg.errors == []


def test_locking_the_page_closes_the_terminal_and_nothing_is_left_on_screen(browser, world):
    pg = open_page(browser, world)
    set_up_terminal(pg, world)
    pg.get_by_role("button", name="Open the terminal").click()
    pg.wait_for_function("() => document.querySelector('.dv-term .xterm-rows')?.innerText.includes('READY')")
    pg.get_by_role("button", name="Lock this page").click()
    pg.wait_for_selector("input[aria-label='Admin password']")
    assert not pg.query_selector(".dv-term")
    deadline = time.time() + 6
    while time.time() < deadline and world.app.state.devterm.sess:
        time.sleep(0.2)
    assert world.app.state.devterm.sess is None


def test_the_update_button_needs_a_tick_asks_the_helper_and_follows_its_progress(browser, world):
    pg = open_page(browser, world)
    c = card(pg, "Update Yado One on this server")
    assert "cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan" in c.inner_text()
    c.get_by_role("button", name="Update Yado One now").click()
    pg.wait_for_selector("text=Update Yado One on this server now?")
    go = pg.get_by_role("button", name="Update now")
    assert go.is_disabled()
    pg.check("#dv-upd")
    assert not go.is_disabled()
    play_helper(world, steps_seconds=1.0)
    go.click()
    pg.wait_for_selector("text=Updating the live site")
    q = None
    for _ in range(40):
        if request_file(world).exists():
            q = json.loads(request_file(world).read_text())
            break
        time.sleep(0.05)
    pg.wait_for_selector(".dv-progress.done, .dv-progress:has-text('Done')", timeout=15000)
    assert pg.errors == []
    assert q is None or (q["action"] == "deploy" and q["kind"] == "pull")


def test_both_fit_a_phone(browser, world):
    pg = open_page(browser, world, width=390, height=900)
    set_up_terminal(pg, world)
    pg.get_by_role("button", name="Open the terminal").click()
    pg.wait_for_function("() => document.querySelector('.dv-term .xterm-rows')?.innerText.includes('READY')")
    over = pg.evaluate("() => ({ sw: document.documentElement.scrollWidth, iw: innerWidth, t: document.querySelector('.dv-term').getBoundingClientRect().right })")
    assert over["sw"] <= over["iw"] and over["t"] <= over["iw"], over
    assert pg.get_by_role("button", name="Update Yado One now").is_visible()
