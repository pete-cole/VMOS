"""The cursor stays in the field the person is typing in. A page that refreshes itself used to take its content out of the document and put it back (or build it again), which dropped the
cursor in the middle of a word (the "Add a user" field on the Directory page was the one noticed). Walks the pages that have fields on them in a real browser, lets the page's own refresh
run while a field is being typed in, and checks that the cursor is still there and the typing carried on."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import ADM, VOL, Site                                          # noqa: E402
from test_dev_ui import browser                                              # noqa: E402,F401

JS = Path(__file__).resolve().parent.parent / "vmos" / "static" / "js"


@pytest.fixture
def site(tmp_path):
    s = Site(tmp_path / "s", staging=True)
    s.start()
    yield s
    s.stop()


def open_page(browser, site, route, clock=True):
    ctx = browser.new_context(viewport={"width": 1280, "height": 1000}, ignore_https_errors=True)
    ctx.add_init_script("try { localStorage.setItem('vmos.tour', 'done'); } catch (e) {}")
    r = ctx.request.post(site.url + "/api/unlock", data=json.dumps({"volume_password": VOL}), headers={"X-VMOS": "1", "Content-Type": "application/json"})
    assert r.status == 200, r.text()
    pg = ctx.new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    if clock:
        pg.clock.install()                                                    # the page's own timers can be run on at will: no waiting for a refresh
    pg.goto(f"{site.url}/#/{route}")
    pg.errors = errors
    return pg


def refresh_runs(pg, seconds=30):
    for _ in range(seconds // 3):
        pg.clock.run_for(3000)
        pg.wait_for_timeout(250)


def type_through_a_refresh(pg, sel, first, rest, select_all=False):
    """Cursor into the field, type, let the page refresh itself, type again: the field must hold everything, and still have the cursor."""
    pg.click(sel)
    if select_all:
        pg.keyboard.press("Control+A")
    pg.keyboard.type(first, delay=15)
    refresh_runs(pg)
    assert pg.evaluate("(s) => document.activeElement === document.querySelector(s)", sel), "the cursor was taken out of the field"
    pg.keyboard.type(rest, delay=15)
    return pg.input_value(sel)


def test_the_scripts_are_valid_javascript(tmp_path):
    import shutil
    import subprocess
    node = shutil.which("node")
    if not node:
        pytest.skip("no node")
    for name in ("dom.js", "views/directory.js", "views/network.js", "views/netseclusion.js", "views/app.js", "views/developers.js"):
        f = tmp_path / (name.replace("/", "_") + ".mjs")
        f.write_text((JS / name).read_text())
        r = subprocess.run([node, "--check", str(f)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr


def test_the_add_a_user_field_on_the_directory_page_keeps_the_cursor(browser, site):
    pg = open_page(browser, site, "directory")
    pg.wait_for_selector(".dir-flow")
    nxt = lambda: (pg.wait_for_selector("#dir-next:not([disabled])"), pg.click("#dir-next"))          # noqa: E731
    nxt()
    pg.fill("#dir-domain", "lab.local")
    pg.wait_for_selector("#dir-names .dir-derived")
    for _ in range(3):
        nxt()
    for _ in range(80):
        if len(pg.inner_text("#dir-genpw").strip()) >= 20:
            break
        pg.wait_for_timeout(100)
    pg.check("#dir-saved")
    nxt()
    pg.click("#dir-create")
    pg.wait_for_selector("input[type=password]")
    pg.fill("input[type=password]", ADM)
    pg.keyboard.press("Enter")
    for _ in range(300):
        if "Your Active Directory service is ready" in pg.inner_text("body"):
            break
        pg.wait_for_timeout(100)
    pg.click("text=Go to the dashboard")
    pg.wait_for_selector(".dir-status")
    # the preview refuses to list real people (there are none), so the lists are given to the page here: the form under them is the real one
    pg.route("**/api/directory/users", lambda r: r.fulfill(json={"users": [{"name": "Administrator", "disabled": False, "locked": False, "display": ""}, {"name": "Guest", "disabled": True, "locked": False, "display": ""}]}))
    pg.route("**/api/directory/groups", lambda r: r.fulfill(json={"groups": [{"name": "Domain Admins", "builtin": True, "members": 1}]}))
    pg.route("**/api/directory/groups/*/members", lambda r: r.fulfill(json={"members": ["Administrator"]}))
    pg.click("summary:has-text('Users and groups')")
    name = "input[aria-label=\"New user's sign-in name\"]"
    pw = "input[aria-label=\"New user's password\"]"
    pg.wait_for_selector(name)
    assert type_through_a_refresh(pg, name, "al", "ice") == "alice"
    assert type_through_a_refresh(pg, pw, "pa", "ss") == "pass"                                       # the next field too, and the name is still there
    assert pg.input_value(name) == "alice"
    assert pg.errors == []


def test_the_dns_servers_field_on_share_and_network_is_not_rebuilt_while_it_is_being_typed_in(browser, site):
    pg = open_page(browser, site, "share")
    pg.click("#ntab-overview")
    sel = "input[aria-label=\"DNS servers\"]"
    pg.wait_for_selector(sel)
    typed = type_through_a_refresh(pg, sel, "1.1", ".1.1", select_all=True)
    assert typed == "1.1.1.1"
    assert pg.errors == []


def test_the_days_fields_on_the_seclusion_tab_are_not_rebuilt_while_they_are_typed_in(browser, site):
    pg = open_page(browser, site, "share")
    pg.click("#ntab-seclusion")
    pg.click("summary:has-text('Rules for cutting off')")
    sel = "input[aria-label=\"Days to fix a lesser problem\"]"
    pg.wait_for_selector(sel)
    assert type_through_a_refresh(pg, sel, "1", "4", select_all=True) == "14"
    assert pg.errors == []


def test_a_field_that_a_page_takes_out_and_puts_back_gets_its_cursor_back_but_a_person_who_clicks_away_is_left_alone(browser, site):
    pg = open_page(browser, site, "system", clock=False)
    pg.wait_for_selector("#page h1")
    pg.evaluate("""() => { const f = document.createElement('input'); f.id = 'probe'; f.value = 'hello world'; document.querySelector('#page').append(f); }""")
    pg.click("#probe")
    pg.evaluate("() => document.getElementById('probe').setSelectionRange(2, 5)")
    pg.keyboard.press("Shift+ArrowRight")                                                           # a real key press, so the selection is the person's own: 2 to 6
    # the page takes it out of the document and puts the very same field back (what a self-refreshing page does)
    pg.evaluate("() => setTimeout(() => { const f = document.getElementById('probe'), p = f.parentNode; p.replaceChildren(); p.append(f); }, 0)")
    pg.wait_for_timeout(300)
    assert pg.evaluate("() => document.activeElement && document.activeElement.id") == "probe"
    assert pg.evaluate("() => [document.getElementById('probe').selectionStart, document.getElementById('probe').selectionEnd]") == [2, 6]
    # a person who clicks somewhere else is not pulled back, even when the page changes straight afterwards
    pg.mouse.click(5, 500)
    pg.evaluate("() => setTimeout(() => { const f = document.getElementById('probe'), p = f.parentNode; p.replaceChildren(); p.append(f); }, 50)")
    pg.wait_for_timeout(300)
    assert pg.evaluate("() => document.activeElement === document.body")
    # a page that lets go of a field on purpose is not argued with
    pg.click("#probe")
    pg.evaluate("() => setTimeout(() => { const f = document.getElementById('probe'), p = f.parentNode; f.blur(); p.replaceChildren(); p.append(f); }, 0)")
    pg.wait_for_timeout(300)
    assert pg.evaluate("() => document.activeElement === document.body")
    assert pg.errors == []
