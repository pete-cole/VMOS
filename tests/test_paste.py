"""Pasting from your own clipboard into a machine's screen: the text is typed into the machine as key presses, so nothing has to be installed in it.

Two layers: the key planning and pacing (run under Node, no browser) and the real thing in a browser (Chromium through Playwright, with a stand-in for
the screen that swallows keys the way noVNC's does)."""
import functools
import http.server
import json
import shutil
import subprocess
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "vmos" / "static"
JS = Path(__file__).parent / "js"


# ---- planning and pacing, under Node --------------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def unit():
    if not shutil.which("node"):
        pytest.skip("needs node")
    r = subprocess.run(["node", str(JS / "paste_unit.mjs")], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def test_letters_digits_and_symbols_are_planned_with_shift_where_a_us_keyboard_needs_it(unit):
    assert unit["plain"] == ["l", "s", " ", "-", "l", "a", "Enter"]
    assert unit["shift"] == ["^A", "b", "^!", "^_", "^~"]
    assert unit["tab"] == ["a", "Tab", "b"]


def test_line_endings_of_every_kind_become_one_enter_each(unit):
    assert unit["crlf"] == 5                               # a, Enter, b, Enter, c


def test_curly_quotes_dashes_and_odd_spaces_are_straightened_so_pasted_commands_still_work(unit):
    assert "".join(x.replace("^", "") for x in unit["quotes"]) == "\"smart\" 'x' - - ... end"


def test_invisible_marks_and_control_characters_are_never_typed(unit):
    assert unit["invisible"] == ["a", "b", "c"]
    assert unit["controls"] == 2                           # only the a and the b


def test_characters_not_on_a_us_keyboard_are_sent_and_counted(unit):
    assert unit["accent"]["odd"] == 1 and unit["accent"]["steps"][-1] == {"sym": 0xE9}
    assert unit["emoji"] == [{"sym": 0x1000000 + 0x1F600}]
    assert unit["empty"] == 0 and unit["nothing"] == 0


def test_every_modifier_is_let_go_before_the_first_letter_so_ctrl_v_does_not_become_ctrl_plus_every_letter(unit):
    assert [e[0] for e in unit["firstEvents"]] == [0xFFE3, 0xFFE4, 0xFFE9, 0xFFEA, 0xFFE1, 0xFFE2, 0xFFE7, 0xFFE8, 0xFFEB, 0xFFEC]
    assert all(e[1] is False for e in unit["firstEvents"])


def test_a_capital_is_typed_with_shift_held_only_around_it(unit):
    assert unit["events"] == [[97, None, True], [97, None, False], [0xFFE1, "ShiftLeft", True], [66, None, True], [66, None, False], [0xFFE1, "ShiftLeft", False]]


def test_caps_lock_that_is_on_in_the_machine_is_turned_off_for_the_paste_and_back_on_after(unit):
    assert unit["caps"] == 4                               # two taps, each a press and a release


def test_stopping_ends_the_typing_at_once_and_a_slow_machine_gets_a_pause_between_letters(unit):
    assert unit["stopAt"] == 4
    assert unit["slowMs"] >= 80                            # three letters, 45 ms apart


# ---- the real thing in a browser ------------------------------------------------------------------------------------------------
class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.split("?")[0] == "/test/paste.html":
            body = (JS / "paste_page.html").read_bytes()
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            return
        super().do_GET()


@pytest.fixture(scope="module")
def site():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(STATIC)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture()
def page(site):
    pw = pytest.importorskip("playwright.sync_api")
    with pw.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as e:                              # pragma: no cover
            pytest.skip(f"no browser: {e}")
        ctx = b.new_context(permissions=["clipboard-read", "clipboard-write"])
        pg = ctx.new_page()
        errors = []
        pg.on("pageerror", lambda e: errors.append(str(e)))
        pg.goto(site + "/test/paste.html")
        pg.wait_for_function("window.ready === true")
        yield pg
        assert errors == []
        b.close()


def chars(pg):
    """What was typed, as text: the key-down events that are not modifiers."""
    out = []
    for sym, code, down in pg.evaluate("window.sent"):
        if down and not (0xFFE1 <= sym <= 0xFFEC):
            out.append("\n" if code == "Enter" else "\t" if code == "Tab" else chr(sym))
    return "".join(out)


def put_on_clipboard(pg, text):
    pg.evaluate("t => navigator.clipboard.writeText(t)", text)


def wait_idle(pg):
    pg.wait_for_function("document.querySelector('.typing').hidden === true", timeout=20000)


def test_ctrl_v_types_the_clipboard_and_the_screen_never_sees_the_v(page):
    put_on_clipboard(page, "echo Hello, World!\n")
    page.focus("#cv")
    page.keyboard.press("Control+V")
    page.wait_for_function("window.sent.length > 12")
    wait_idle(page)
    assert chars(page) == "echo Hello, World!\n"
    assert not [k for k in page.evaluate("window.seen") if k.endswith(":v") or k.endswith(":V")]      # the v went to the paste, not on to the machine


def test_ctrl_v_with_a_modifier_still_held_does_not_turn_the_text_into_shortcuts(page):
    put_on_clipboard(page, "abc")
    page.focus("#cv")
    page.keyboard.down("Control")
    page.keyboard.press("v")
    wait_idle(page)
    sent = page.evaluate("window.sent")
    first_letter = next(i for i, e in enumerate(sent) if e[0] == ord("a"))
    released = {e[0] for e in sent[:first_letter] if e[2] is False}
    assert 0xFFE3 in released and 0xFFE4 in released          # both Ctrl keys were let go before the first letter
    page.keyboard.up("Control")


def test_the_phones_paste_key_types_the_clipboard(page):
    put_on_clipboard(page, "from the key")
    page.evaluate("window.paste.fromClipboard(true)")                  # what the Paste key in the phone's strip does
    page.wait_for_function("window.sent.length > 5")
    wait_idle(page)
    assert chars(page) == "from the key"


def test_the_phone_app_hands_over_the_phones_clipboard_itself(page):
    page.evaluate("window.VMOSPhone = { clipboard: () => 'from the phone' }")
    page.evaluate("window.paste.fromClipboard(true)")
    page.wait_for_function("window.sent.length > 5")
    wait_idle(page)
    assert chars(page) == "from the phone"


def test_there_are_no_paste_buttons_in_the_page(page):
    assert page.locator("button:visible").count() == 0


def test_after_copying_inside_the_machine_ctrl_v_goes_to_the_machine_so_pasting_inside_it_works(page):
    put_on_clipboard(page, "from my computer")
    page.focus("#cv")
    page.keyboard.press("Control+C")                                    # copied inside the machine
    page.keyboard.press("Control+V")
    page.wait_for_timeout(500)
    assert page.evaluate("window.sent") == [] and "keydown:V" in page.evaluate("window.seen")       # the key reached the machine, nothing was typed


def test_ctrl_shift_v_always_pastes_from_your_computer_and_then_ctrl_v_does_too(page):
    put_on_clipboard(page, "mine")
    page.focus("#cv")
    page.keyboard.press("Control+C")
    page.keyboard.press("Control+Shift+V")
    page.wait_for_function("window.sent.length > 3")
    wait_idle(page)
    assert chars(page) == "mine"
    page.evaluate("window.sent.length = 0")
    page.keyboard.press("Control+V")                                    # the flag was cleared by choosing your computer's clipboard
    page.wait_for_function("window.sent.length > 3")
    wait_idle(page)
    assert chars(page) == "mine"


def test_coming_back_to_the_page_makes_ctrl_v_use_your_computer_again(page):
    put_on_clipboard(page, "copied elsewhere")
    page.focus("#cv")
    page.keyboard.press("Control+C")
    page.evaluate("dispatchEvent(new Event('focus'))")                  # you went to another window, copied something and came back
    page.keyboard.press("Control+V")
    page.wait_for_function("window.sent.length > 5")
    wait_idle(page)
    assert chars(page) == "copied elsewhere"


def test_ctrl_alt_v_always_sends_a_real_ctrl_v_to_the_machine(page):
    put_on_clipboard(page, "should not be typed")
    page.focus("#cv")
    page.keyboard.press("Control+Alt+V")
    page.wait_for_timeout(400)
    sent = [(s, d) for s, c, d in page.evaluate("window.sent")]
    assert sent[-4:] == [(0xFFE3, True), (ord("v"), True), (ord("v"), False), (0xFFE3, False)]
    assert "should not be typed" not in chars(page)


def test_when_there_is_no_text_on_your_computer_ctrl_v_goes_to_the_machine(page):
    put_on_clipboard(page, "")
    page.focus("#cv")
    page.keyboard.press("Control+V")
    page.wait_for_timeout(500)
    sent = [(s, d) for s, c, d in page.evaluate("window.sent")]
    assert (ord("v"), True) in sent and (ord("v"), False) in sent


def test_escape_stops_a_paste_and_keys_pressed_meanwhile_do_not_get_mixed_in(page):
    put_on_clipboard(page, "x" * 1500)
    page.focus("#cv")
    page.keyboard.press("Control+V")
    page.wait_for_function("window.sent.length > 40")
    page.keyboard.press("q")                                            # typed on top of the paste: swallowed
    page.keyboard.press("Escape")
    wait_idle(page)
    typed = chars(page)
    assert 0 < len(typed) < 1500 and set(typed) == {"x"}
    assert "keydown:q" not in page.evaluate("window.seen")


def test_text_pasted_into_some_other_box_on_the_page_is_left_alone(page):
    put_on_clipboard(page, "private note")
    page.focus("#other")
    page.keyboard.press("Control+V")
    page.wait_for_timeout(500)
    assert page.evaluate("window.sent") == [] and page.input_value("#other") == "private note"


def test_a_very_long_paste_asks_first_and_does_nothing_when_you_say_no(page):
    put_on_clipboard(page, "y" * 4000)
    page.focus("#cv")
    page.keyboard.press("Control+V")
    page.wait_for_selector("dialog.modal")
    assert "4,000 characters" in page.inner_text("dialog.modal")
    page.click("dialog.modal button:has-text('Cancel')")
    page.wait_for_timeout(300)
    assert page.evaluate("window.sent") == []


def test_pasting_before_the_screen_is_connected_says_so_and_types_nothing(page):
    page.evaluate("window.up(false)")
    put_on_clipboard(page, "too early")
    page.focus("#cv")
    page.keyboard.press("Control+V")
    page.wait_for_timeout(500)
    assert page.evaluate("window.sent") == []


def test_ctrl_alt_shift_v_opens_a_box_to_type_or_paste_into_and_send(page):
    page.focus("#cv")
    page.keyboard.press("Control+Alt+Shift+V")
    page.wait_for_selector("dialog.modal")
    page.fill("dialog.modal textarea", "typed from the box")
    page.click("dialog.modal button:has-text('Type it in')")
    page.wait_for_function("window.sent.length > 10")
    wait_idle(page)
    assert chars(page) == "typed from the box"

