"""Typing into a machine from a phone. A phone's keyboard only opens for a text box, so the screen gets a hidden one plus a strip of keys (Esc, Tab, Ctrl, the arrows...).
What the phone's keyboard types into the box has to come out as the right key presses for the machine, in a real browser with the screen replaced by a stand-in that records them."""
import functools
import http.server
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "vmos" / "static"
JS = Path(__file__).parent / "js"
SHIFT, CTRL, ALT, WIN = 0xFFE1, 0xFFE3, 0xFFE9, 0xFFEB


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def translate_path(self, path):
        return super().translate_path(path[len("/static"):] if path.startswith("/static/") else path)

    def do_GET(self):
        if self.path.split("?")[0] == "/test/softkeys.html":
            body = (JS / "softkeys_page.html").read_bytes()
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            return
        super().do_GET()


@pytest.fixture(scope="module")
def site():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(STATIC)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture(scope="module")
def browser():
    pw = pytest.importorskip("playwright.sync_api")
    with pw.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as e:                              # pragma: no cover
            pytest.skip(f"no browser: {e}")
        yield b
        b.close()


def phone(browser, site, touch=True):
    pg = browser.new_context(has_touch=touch, viewport={"width": 420, "height": 700}).new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.goto(site + "/test/softkeys.html")
    pg.wait_for_function("window.ready === true")
    return pg, errors


@pytest.fixture()
def pg(browser, site):
    page, errors = phone(browser, site)
    page.click("button:has-text('Keyboard')")
    page.wait_for_selector(".softkeys")
    yield page
    assert errors == []


def taps(page):
    """The keys sent so far as text: key-down events of everything that is not a modifier, with the modifiers held at that moment written in front."""
    held, out = set(), []
    for sym, code, down in page.evaluate("window.sent"):
        if sym in (SHIFT, CTRL, ALT, WIN):
            held.add(sym) if down else held.discard(sym)
        elif down:
            tag = ("C" if CTRL in held else "") + ("A" if ALT in held else "") + ("W" if WIN in held else "") + ("S" if SHIFT in held else "")
            name = {0xFF08: "<BS>", 0xFF0D: "<Enter>", 0xFF09: "<Tab>", 0xFF1B: "<Esc>", 0xFF51: "<Left>", 0xFF52: "<Up>", 0xFF53: "<Right>", 0xFF54: "<Down>", 0xFFFF: "<Del>"}.get(sym, chr(sym) if sym < 0x1000000 else f"<U+{sym - 0x1000000:X}>")
            out.append((f"[{tag}]" if tag else "") + name)
    return "".join(out)


def test_the_keyboard_button_opens_the_strip_and_the_phones_keyboard(pg):
    assert pg.evaluate("document.activeElement.className") == "softbox"       # focus in a text box is what makes a phone show its keyboard
    assert pg.evaluate("document.getElementById('box').classList.contains('kbd')")
    assert pg.evaluate("window.rfb.focusOnClick") is False                    # tapping the picture must not hand the focus back to it
    keys = pg.locator(".softkeys button").all_inner_texts()
    for k in ("Paste", "Esc", "Tab", "Ctrl", "Alt", "Win", "Shift", "←", "↑", "↓", "→", "Home", "End", "PgUp", "PgDn", "Enter", "F1", "F12"):
        assert k in keys, k


def test_letters_capitals_and_symbols(pg):
    pg.keyboard.type("Ab 1!")
    assert taps(pg) == "[S]Ab 1[S]!"


def test_backspace_and_enter_are_sent_once_each_not_twice(pg):
    pg.keyboard.type("ab")
    pg.keyboard.press("Backspace")
    pg.keyboard.press("Enter")
    assert taps(pg) == "ab<BS><Enter>"


def test_holding_backspace_past_the_text_that_was_typed_keeps_deleting(pg):
    for _ in range(60):                                                  # more than the box holds
        pg.keyboard.press("Backspace")
    assert taps(pg) == "<BS>" * 60


def test_an_autocorrect_that_rewrites_the_end_of_a_word_is_sent_as_backspaces_and_the_new_letters(pg):
    pg.keyboard.type("teh")
    pg.evaluate("(() => { const t = document.querySelector('.softbox'); t.value = t.value.slice(0, -2) + 'he'; t.dispatchEvent(new Event('input', { bubbles: true })); })()")
    assert taps(pg) == "teh<BS><BS>he"


def test_a_long_text_goes_through_and_the_box_does_not_grow_without_end(pg):
    text = "abcdefghij" * 30
    pg.keyboard.type(text)
    assert taps(pg) == text
    assert pg.evaluate("document.querySelector('.softbox').value.length") <= 130


def test_the_keys_in_the_strip_do_not_take_the_phones_keyboard_away(pg):
    pg.click(".softkeys button:has-text('Esc')")
    pg.click(".softkeys button:has-text('Tab')")
    assert taps(pg) == "<Esc><Tab>"
    assert pg.evaluate("document.activeElement.className") == "softbox"


def test_ctrl_applies_to_the_next_key_only_and_twice_holds_it(pg):
    pg.click(".softkeys button:has-text('Ctrl')")
    assert pg.evaluate("document.querySelector('.softkeys button.on').textContent") == "Ctrl"
    pg.keyboard.type("cd")
    assert taps(pg) == "[C]cd"                                           # held for the c, let go before the d
    assert pg.locator(".softkeys button.on").count() == 0
    pg.evaluate("window.sent.length = 0")
    pg.click(".softkeys button:has-text('Ctrl')"); pg.click(".softkeys button:has-text('Ctrl')")
    pg.keyboard.type("ab")
    assert taps(pg) == "[C]a[C]b"
    pg.click(".softkeys button:has-text('Ctrl')")                        # third tap: off again
    pg.evaluate("window.sent.length = 0")
    pg.keyboard.type("x")
    assert taps(pg) == "x"
    ups = [e for e in pg.evaluate("window.sent") if e[0] == CTRL]
    assert ups == []


def test_modifiers_are_let_go_after_the_key_in_the_right_order(pg):
    pg.click(".softkeys button:has-text('Ctrl')"); pg.click(".softkeys button:has-text('Alt')")
    pg.click(".softkeys button:has-text('Tab')")
    sent = [(s, d) for s, c, d in pg.evaluate("window.sent")]
    assert sent == [(CTRL, True), (ALT, True), (0xFF09, True), (0xFF09, False), (ALT, False), (CTRL, False)]


def test_win_then_a_key_is_win_plus_that_key_and_win_twice_is_the_windows_key_alone(pg):
    pg.click(".softkeys button:has-text('Win')")
    pg.keyboard.type("r")
    assert taps(pg) == "[W]r"
    pg.evaluate("window.sent.length = 0")
    pg.click(".softkeys button:has-text('Win')"); pg.click(".softkeys button:has-text('Win')")
    assert [(s, d) for s, c, d in pg.evaluate("window.sent")] == [(WIN, True), (WIN, False)]
    assert pg.locator(".softkeys button.on").count() == 0


def test_an_arrow_key_repeats_while_it_is_held(pg):
    btn = pg.locator(".softkeys button:has-text('←')")
    btn.scroll_into_view_if_needed()                                     # the strip scrolls sideways on a phone
    box = btn.bounding_box()
    pg.mouse.move(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
    pg.mouse.down()
    pg.wait_for_timeout(900)
    pg.mouse.up()
    n = taps(pg).count("<Left>")
    assert 4 <= n <= 14, n
    pg.wait_for_timeout(300)
    assert taps(pg).count("<Left>") == n                                 # and stops when let go


def test_a_keyboard_attached_to_the_phone_still_works_arrows_and_ctrl_combinations(pg):
    pg.keyboard.press("ArrowLeft")
    pg.keyboard.press("Control+c")
    assert taps(pg) == "<Left>[C]c"


def test_tapping_the_machines_picture_keeps_the_phones_keyboard_open(pg):
    pg.evaluate("document.getElementById('cv').focus()")                 # what a tap on the picture does
    pg.wait_for_function("document.activeElement.className === 'softbox'")


def test_hiding_the_keys_puts_everything_back(pg):
    pg.keyboard.type("a")
    pg.click(".softkeys button[title='Hide the keyboard keys']")
    assert pg.locator(".softkeys").is_hidden()
    assert not pg.evaluate("document.getElementById('box').classList.contains('kbd')")
    assert pg.evaluate("window.rfb.focusOnClick") is True
    assert pg.evaluate("document.activeElement.id") == "cv"             # the picture has the focus again, for a keyboard that is attached
    pg.evaluate("window.sent.length = 0")
    pg.keyboard.type("z")
    assert taps(pg) == ""                                                # nothing is typed through the box any more (the stand-in picture ignores keys)


def test_nothing_is_sent_while_the_screen_is_not_connected(pg):
    pg.evaluate("window.up(false)")
    pg.keyboard.type("abc")
    pg.click(".softkeys button:has-text('Esc')")
    assert pg.evaluate("window.sent") == []


def test_characters_that_are_not_on_a_us_keyboard_are_sent_as_they_are(pg):
    pg.evaluate("(() => { const t = document.querySelector('.softbox'); t.value += '\\u00e9'; t.dispatchEvent(new Event('input', { bubbles: true })); })()")
    assert pg.evaluate("window.sent[0][0]") == 0xE9


def test_the_keyboard_button_is_not_shown_on_a_computer_without_a_touch_screen(browser, site):
    page, errors = phone(browser, site, touch=False)
    assert page.locator("button:has-text('Keyboard')").is_hidden()
    assert errors == []


def test_the_paste_key_types_the_phones_clipboard_and_ctrl_then_v_does_the_same(browser, site):
    page, errors = phone(browser, site)
    page.evaluate("""() => { window.typed = []; window.copied = false;
      window.softPaste = { fromClipboard: (ask) => { window.typed.push(ask); }, openBox: () => { window.typed.push('box'); }, guestFirst: () => window.copied, noteGuestCopy: () => { window.copied = true; } }; }""")
    page.evaluate("""async () => { const m = await import('/js/softkeys.js'); window.s2 = m.attachSoftKeys({ host: document.getElementById('box'), getRfb: () => window.rfb, paste: window.softPaste }); document.getElementById('bar').append(window.s2.el); }""")
    page.locator("button:has-text('Keyboard')").nth(1).click()
    page.wait_for_selector(".softkeys:visible")
    keys = page.locator(".softkeys:visible")
    keys.locator("button:has-text('Paste')").click()
    assert page.evaluate("window.typed") == [True]
    keys.locator("button:has-text('Paste')").dispatch_event("contextmenu")          # a long press
    assert page.evaluate("window.typed") == [True, "box"]
    page.evaluate("window.typed.length = 0; window.sent.length = 0")
    keys.locator("button:has-text('Ctrl')").click()
    page.keyboard.type("v")
    assert page.evaluate("window.typed") == [True] and page.evaluate("window.sent") == []        # asked for the clipboard, did not send a Ctrl+V
    page.keyboard.type("c")
    keys.locator("button:has-text('Ctrl')").click()
    page.keyboard.type("c")                                                                       # Ctrl+C inside the machine ...
    assert page.evaluate("window.copied") is True
    page.evaluate("window.typed.length = 0; window.sent.length = 0")
    keys.locator("button:has-text('Ctrl')").click()
    page.keyboard.type("v")
    assert page.evaluate("window.typed") == []                                                    # ... so the next Ctrl+V goes to the machine
    assert [(s, d) for s, c, d in page.evaluate("window.sent")] == [(CTRL, True), (ord("v"), True), (ord("v"), False), (CTRL, False)]
    assert errors == []
