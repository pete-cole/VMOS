"""The three-dots menu on a machine card, in a real browser: it must sit on top of everything (not be cut off by the card), stay inside the window,
open upwards when there is no room below, and close the way a menu should."""
import functools
import http.server
import json
import re
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "vmos" / "static"
JS = Path(__file__).parent / "js"
BTN = "button[aria-label='Machine menu']"
OPEN_MENU = "body > [role=menu]"


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.split("?")[0] == "/test/menu.html":
            body = (JS / "menu_page.html").read_bytes()
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            return
        if self.path.startswith("/static/"):
            self.path = self.path[7:]
        super().do_GET()


@pytest.fixture(scope="module")
def site():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(STATIC)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def answer(route):
    path = re.sub(r"^https?://[^/]+", "", route.request.url).split("?")[0]
    body = {"/api/users": {"users": [{"id": "u1", "name": "alice", "display": "Alice Adams", "disabled": 0}], "sessions": []}, "/api/vms": {"vms": [], "active": None, "last": None}, "/api/downloads": {"jobs": []}}.get(path, {})
    route.fulfill(status=200, content_type="application/json", body=json.dumps(body))


@pytest.fixture()
def browser():
    pw = pytest.importorskip("playwright.sync_api")
    p = pw.sync_playwright().start()
    try:
        b = p.chromium.launch()
    except Exception as e:                                  # pragma: no cover
        p.stop()
        pytest.skip(f"no browser: {e}")
    yield b
    b.close(); p.stop()


def open_page(browser, site, width=1100, height=900):
    pg = browser.new_page(viewport={"width": width, "height": height})
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.route(re.compile(r".*/api/.*"), answer)
    pg.goto(site + "/test/menu.html")
    pg.wait_for_function("() => window.ready === true")
    return pg, errors


def card(pg, name):
    return pg.locator(".mcard", has=pg.locator(f"h3:text-is('{name}')"))


def rect(pg, selector):
    return pg.evaluate("(s) => { const r = document.querySelector(s).getBoundingClientRect(); return { left: r.left, top: r.top, right: r.right, bottom: r.bottom }; }", selector)


FIND = "[...document.querySelectorAll('[role=menu]')].find(m => m.style.display === 'flex')"           # the open menu, wherever it sits in the page


def open_rect(pg):
    return pg.evaluate("() => { const r = " + FIND + ".getBoundingClientRect(); return { left: r.left, top: r.top, right: r.right, bottom: r.bottom }; }")


def every_item_is_reachable(pg):
    """The centre of every visible item is on screen and the item itself (not a card behind it) is what is there."""
    return pg.evaluate("""() => [...(""" + FIND + """).querySelectorAll('[role=menuitem]')].filter(b => b.style.display !== 'none').map(b => {
        const r = b.getBoundingClientRect(), x = r.left + r.width / 2, y = r.top + r.height / 2;
        const on = x >= 0 && y >= 0 && x <= innerWidth && y <= innerHeight && b.contains(document.elementFromPoint(x, y));
        return [b.textContent.trim(), on]; })""")


def test_the_menu_is_not_cut_off_by_the_card_it_belongs_to(browser, site):
    pg, errors = open_page(browser, site)
    card(pg, "First machine").locator(BTN).click()
    menu, box = open_rect(pg), pg.evaluate("() => { const r = document.querySelector('.mcard').getBoundingClientRect(); return { bottom: r.bottom, right: r.right }; }")
    assert menu["bottom"] > box["bottom"], "the menu is taller than the room left inside the card, which is what used to cut it off"
    items = every_item_is_reachable(pg)
    assert len(items) >= 4 and all(on for _, on in items), items            # even the last one, Delete…, can be pressed
    assert items[-1][0] == "Delete…"
    assert errors == []


def test_the_open_menu_sits_on_the_page_and_goes_back_to_its_card_when_closed(browser, site):
    pg, _ = open_page(browser, site)
    c = card(pg, "Second machine")
    assert pg.locator(OPEN_MENU).count() == 0
    c.locator(BTN).click()
    assert pg.locator(OPEN_MENU).count() == 1 and c.locator(BTN).get_attribute("aria-expanded") == "true"
    pg.keyboard.press("Escape")
    assert pg.locator(OPEN_MENU).count() == 0 and c.locator("[role=menu]").count() == 1 and c.locator(BTN).get_attribute("aria-expanded") == "false"
    assert not c.locator("[role=menu]").is_visible()


def test_the_menu_opens_upwards_when_there_is_no_room_below_and_stays_in_the_window(browser, site):
    pg, _ = open_page(browser, site, height=420)
    pg.evaluate("() => window.scrollTo(0, 0)")
    card(pg, "First machine").locator(BTN).scroll_into_view_if_needed()
    card(pg, "First machine").locator(BTN).click()
    menu, btn = open_rect(pg), pg.evaluate("() => { const r = document.querySelector(\"button[aria-label='Machine menu']\").getBoundingClientRect(); return { top: r.top, bottom: r.bottom }; }")
    h = pg.evaluate("() => innerHeight")
    assert menu["top"] >= 0 and menu["bottom"] <= h, (menu, h)
    assert menu["bottom"] <= btn["top"] or menu["top"] >= btn["bottom"], "the menu must not sit on top of its own button"
    assert all(on for _, on in every_item_is_reachable(pg))


def test_the_menu_stays_inside_a_phone_sized_window(browser, site):
    pg, _ = open_page(browser, site, width=360, height=700)
    card(pg, "Third machine").locator(BTN).click()
    menu = open_rect(pg)
    assert menu["left"] >= 0 and menu["right"] <= 360, menu
    assert all(on for _, on in every_item_is_reachable(pg))


def test_a_click_elsewhere_closes_it_and_only_one_menu_is_open_at_a_time(browser, site):
    pg, _ = open_page(browser, site)
    card(pg, "First machine").locator(BTN).click()
    card(pg, "Second machine").locator(BTN).click()
    assert pg.locator(OPEN_MENU).count() == 1                              # opening the second closed the first
    assert card(pg, "First machine").locator("[role=menu]").count() == 1 and card(pg, "First machine").locator(BTN).get_attribute("aria-expanded") == "false"
    pg.mouse.click(5, 5)
    assert pg.locator(OPEN_MENU).count() == 0
    card(pg, "Second machine").locator(BTN).click()
    card(pg, "Second machine").locator(BTN).click()                        # the button again closes it
    assert pg.locator(OPEN_MENU).count() == 0


def test_the_menu_follows_its_button_when_the_page_scrolls_and_closes_when_the_button_is_out_of_sight(browser, site):
    pg, _ = open_page(browser, site, height=500)
    pg.evaluate("() => { document.body.style.paddingBottom = '3000px'; }")                 # a page that can scroll a long way
    card(pg, "First machine").locator(BTN).click()
    gap = lambda: pg.evaluate("""() => { const b = document.querySelector("button[aria-label='Machine menu']").getBoundingClientRect(), m = document.querySelector('body > [role=menu]').getBoundingClientRect();
        return [Math.round(m.top - b.bottom), Math.round(b.top)]; }""")            # noqa: E731
    before = gap()
    pg.mouse.move(600, 300); pg.mouse.wheel(0, 60)
    pg.wait_for_function("() => window.scrollY > 0")
    assert pg.locator(OPEN_MENU).count() == 1                              # still open, and still right under its own button
    after = gap()
    assert after[1] < before[1] and abs(after[0] - before[0]) <= 1, (before, after)
    pg.mouse.wheel(0, 2000)
    pg.wait_for_function("() => document.querySelectorAll('body > [role=menu]').length === 0")


def test_the_menu_is_one_narrow_column_of_items(browser, site):
    pg, _ = open_page(browser, site)
    card(pg, "First machine").locator(BTN).click()
    menu = open_rect(pg)
    tops = pg.evaluate("() => [...(" + FIND + ").querySelectorAll('[role=menuitem]')].filter(b => b.style.display !== 'none').map(b => Math.round(b.getBoundingClientRect().top))")
    assert tops == sorted(set(tops)) and len(tops) >= 4, tops             # one under the other, never side by side
    assert 180 <= menu["right"] - menu["left"] <= 260, menu
    assert abs(menu["right"] - pg.evaluate("() => document.querySelector(\"button[aria-label='Machine menu']\").getBoundingClientRect().right")) <= 1   # its right edge under the button's


def test_choosing_an_item_closes_the_menu_and_runs_its_action(browser, site):
    pg, _ = open_page(browser, site)
    card(pg, "First machine").locator(BTN).click()
    pg.locator(OPEN_MENU + " [role=menuitem]:has-text('Assign to a person')").click()
    assert pg.locator(OPEN_MENU).count() == 0
    pg.wait_for_selector("dialog[open]")                                   # the item's own action ran
