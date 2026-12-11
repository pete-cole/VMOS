"""The screen viewer must never be left on "Connecting to the screen…" for ever.

On some phone browsers the video decoder that noVNC asks at start-up (can you decode H.264?) never answers. noVNC waits for that answer before it finishes loading, so the whole
viewer never loaded and nothing was shown. These tests make the decoder never answer, in a real browser, and check the viewer still loads, and that a stall now explains itself."""
import functools
import http.server
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "vmos" / "static"
JS = Path(__file__).parent / "js"

HANGING_DECODER = """
window.VideoDecoder = class { static isConfigSupported() { return Promise.resolve({ supported: true }); } constructor() {} configure() {} decode() {} flush() { return new Promise(() => {}); } close() {} };
window.EncodedVideoChunk = class { constructor() {} };
"""


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def translate_path(self, path):
        return super().translate_path(path[len("/static"):] if path.startswith("/static/") else path)      # the real server serves this folder under /static

    def do_GET(self):
        if self.path.split("?")[0] == "/test/viewer.html":
            body = (JS / "viewer_page.html").read_bytes()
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
def browser():
    pw = pytest.importorskip("playwright.sync_api")
    with pw.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as e:                              # pragma: no cover
            pytest.skip(f"no browser: {e}")
        yield b
        b.close()


def open_page(browser, site, init=""):
    pg = browser.new_context().new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    if init:
        pg.add_init_script(init)
    pg.goto(site + "/test/viewer.html")
    pg.wait_for_function("window.ready === true")
    return pg, errors


def test_the_viewer_loads_even_when_the_phone_never_answers_the_video_decoder_question(browser, site):
    pg, errors = open_page(browser, site, HANGING_DECODER)
    r = pg.evaluate("""async () => { const t = Date.now(); const m = await window.api.loadViewer(8000); return { ok: typeof m.default === "function", ms: Date.now() - t }; }""")
    assert r["ok"] is True
    assert r["ms"] < 6000                                   # the check gives up after 1.5 seconds; it is not the 8 second limit that let it through
    assert errors == []


def test_the_viewer_loads_normally_when_there_is_no_video_decoder_at_all(browser, site):
    pg, errors = open_page(browser, site, "delete window.VideoDecoder;")
    assert pg.evaluate("""async () => typeof (await window.api.loadViewer(8000)).default""") == "function"
    assert errors == []


def test_a_viewer_that_cannot_load_is_reported_after_the_time_limit_instead_of_never(browser, site):
    pg, _ = open_page(browser, site)
    pg.route("**/novnc/core/rfb.js", lambda route: None)         # the request is never answered
    msg = pg.evaluate("""async () => { try { await window.api.loadViewer(700); return "loaded"; } catch (e) { return e.message; } }""")
    assert msg == "The screen viewer did not finish loading on this device (waited 1 seconds)."


def test_the_line_under_the_spinner_says_how_far_it_got_and_stops_once_an_error_is_shown(browser, site):
    pg, _ = open_page(browser, site)
    r = pg.evaluate("""() => {
      const cover = document.getElementById("cover"); const say = window.api.stageWriter(cover);
      say("Loading the screen viewer…"); const a = cover.querySelector("p").textContent;
      const h = document.createElement("h3"); h.textContent = "Can't show the screen"; cover.firstChild.prepend(h);
      say("Opening the link…"); const b = cover.querySelector("p").textContent;
      return [a, b];
    }""")
    assert r == ["Loading the screen viewer…", "Loading the screen viewer…"]


def test_a_connection_that_never_answers_is_noticed_and_one_that_did_is_left_alone(browser, site):
    pg, _ = open_page(browser, site)
    r = pg.evaluate("""async () => {
      const hit = [];
      window.api.watchStall(60, () => false, () => hit.push("never answered"));
      window.api.watchStall(60, () => false, () => hit.push("cancelled"))();
      window.api.watchStall(60, () => true, () => hit.push("was up"));
      await new Promise((r) => setTimeout(r, 250));
      return hit;
    }""")
    assert r == ["never answered"]                          # the one that was cancelled and the one that was already up did not complain


def test_an_error_carries_facts_about_the_browser_so_it_can_be_reported(browser, site):
    pg, _ = open_page(browser, site)
    f = pg.evaluate("window.api.facts()")
    assert f.startswith("http, secure context") or f.startswith("http, not a secure context")
    assert f.endswith("WebCodecs present") or f.endswith("no WebCodecs")


def test_both_screens_use_the_checked_loader_and_the_vendored_change_is_in_place():
    for name in ("views/console.js", "portal.js"):
        src = (STATIC / "js" / name).read_text()
        assert 'import("/static/vendor/novnc/core/rfb.js")' not in src, name
        assert "loadViewer()" in src and "watchStall(" in src and "stageWriter(" in src, name
        td = next(l for l in src.splitlines() if "function teardown" in l or "const teardown" in l)
        assert "if (rfb)" in td and "rfb && up" not in td, name              # a connection that is still starting is closed too when you leave
    vend = (STATIC / "vendor" / "novnc" / "core" / "util" / "browser.js").read_text()
    assert "Promise.race" in vend and "await _checkWebCodecsH264DecodeSupport();" not in vend


# ---- the real console view -------------------------------------------------------------------------------------------------------
class ConsoleSite(Quiet):
    def do_GET(self):
        if self.path.split("?")[0] == "/test/console.html":
            body = (JS / "console_page.html").read_bytes()
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            return
        super().do_GET()


@pytest.fixture(scope="module")
def csite():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(ConsoleSite, directory=str(STATIC)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def open_console(browser, csite, mode, init="", viewport=None):
    pg = browser.new_context(viewport=viewport).new_page() if viewport else browser.new_context().new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    if init:
        pg.add_init_script(init)
    pg.goto(csite + "/test/console.html")
    pg.wait_for_function("window.ready === true")
    pg.evaluate(f"window.mode = {mode!r}")
    return pg, errors


def test_the_console_reaches_the_connection_step_even_when_the_decoder_never_answers_and_says_so(browser, csite):
    pg, errors = open_console(browser, csite, "silent", HANGING_DECODER)
    pg.evaluate("window.mountConsole()")
    pg.wait_for_function("window.sockets.length === 1", timeout=15000)       # the viewer loaded and the link to the display was started
    assert pg.evaluate("window.sockets[0].url").endswith("/api/console/ws")
    assert pg.inner_text(".cover p") == "Opening the link to the machine's display…"
    assert errors == []


def test_a_screen_link_that_never_answers_ends_in_a_message_that_says_where_it_stopped(browser, csite):
    pg, errors = open_console(browser, csite, "silent")
    pg.clock.install()
    pg.evaluate("window.mountConsole()")
    pg.wait_for_function("window.sockets.length === 1", timeout=15000)
    pg.clock.run_for(26000)
    assert pg.inner_text(".cover h3") == "The screen is not answering"
    text = pg.inner_text(".cover p")
    assert "It stopped while opening the link to the machine's display." in text and "secure context" in text
    assert pg.locator(".cover button:has-text('Try again')").count() == 1
    assert errors == []


def test_a_screen_link_that_drops_says_where_it_stopped_too(browser, csite):
    pg, errors = open_console(browser, csite, "drop")
    pg.evaluate("window.mountConsole()")
    pg.wait_for_selector(".cover h3", timeout=15000)
    assert "screen" in pg.inner_text(".cover h3").lower()
    assert "opening the link to the machine's display" in pg.inner_text(".cover p")
    assert errors == []


def test_leaving_the_screen_while_it_is_still_connecting_closes_the_link(browser, csite):
    pg, errors = open_console(browser, csite, "silent")
    pg.evaluate("window.mountConsole()")
    pg.wait_for_function("window.sockets.length === 1", timeout=15000)
    pg.evaluate("window.view.destroy()")
    pg.wait_for_function("window.sockets[0].readyState === 3", timeout=5000)
    assert errors == []


# ---- the portal's screen (each person's own machine) ----------------------------------------------------------------------------
class PortalSite(Quiet):
    def do_GET(self):
        if self.path.split("?")[0] == "/portal":
            self.path = "/portal.html"
        super().do_GET()


@pytest.fixture(scope="module")
def psite():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(PortalSite, directory=str(STATIC)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


SILENT_SOCKET = """
window.sockets = [];
window.WebSocket = class { static CONNECTING = 0; static OPEN = 1; static CLOSING = 2; static CLOSED = 3;
  constructor(url, protocols) { this.url = url; this.readyState = 0; this.binaryType = "blob"; this.protocol = ""; this.onopen = this.onmessage = this.onerror = this.onclose = null; window.sockets.push(this); }
  send() {} close() { this.readyState = 3; } };
"""


def portal_page(browser, psite, init, fake_clock=False):
    import json as _json
    pg = browser.new_context().new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.add_init_script(init)
    if fake_clock:
        pg.clock.install()
    me = {"user": {"name": "Pete", "kind": "user"}, "idle_left": 600, "idle_s": 600, "awake": "m1", "machines": [{"id": "m1", "name": "Server 2025"}], "waiting": None, "note": "", "pool": None, "provision": None, "locked": False}
    answers = {"/api/portal/info": {"open": True, "secure": True}, "/api/portal/me": me, "/api/portal/console": {"vm": "m1", "password": "secret"}}

    def reply(route):
        path = route.request.url.split(psite)[1].split("?")[0]
        route.fulfill(status=200 if path in answers else 404, content_type="application/json", body=_json.dumps(answers.get(path, {"error": "no"})))

    pg.route("**/api/portal/**", reply)
    pg.goto(psite + "/portal")
    return pg, errors


def test_the_portal_screen_loads_past_a_decoder_that_never_answers_and_starts_the_link(browser, psite):
    pg, errors = portal_page(browser, psite, HANGING_DECODER + SILENT_SOCKET)
    pg.wait_for_function("window.sockets.length === 1", timeout=15000)
    assert pg.evaluate("window.sockets[0].url").endswith("/api/portal/console/ws")
    assert pg.inner_text(".cover p") == "Opening the link to your machine's display…"
    assert errors == []


def test_the_portal_screen_that_never_answers_says_where_it_stopped(browser, psite):
    pg, errors = portal_page(browser, psite, SILENT_SOCKET, fake_clock=True)
    for _ in range(40):                                     # the page's own clock stands still until it is moved on
        pg.clock.run_for(500)
        if pg.evaluate("window.sockets.length") == 1:
            break
        pg.wait_for_timeout(250)
    assert pg.evaluate("window.sockets.length") == 1
    pg.clock.run_for(26000)
    assert pg.inner_text(".cover h3") == "The screen is not answering"
    assert "It stopped while opening the link to your machine's display." in pg.inner_text(".cover p")
    assert errors == []


# ---- full screen ---------------------------------------------------------------------------------------------------------------
NO_FULLSCREEN = "Object.defineProperty(document, 'fullscreenEnabled', { get: () => false }); Object.defineProperty(document, 'webkitFullscreenEnabled', { get: () => false });"
PHONE = {"width": 390, "height": 740}


def full_console(browser, csite, init=""):
    pg, errors = open_console(browser, csite, "silent", init, viewport=PHONE)
    pg.evaluate("window.mountConsole()")
    pg.wait_for_selector("button:has-text('Full screen')")
    return pg, errors


def box_is_the_whole_window(pg):
    r = pg.evaluate("(() => { const b = document.querySelector('.screenbox').getBoundingClientRect(); return [b.x, b.y, b.width, b.height, innerWidth, innerHeight]; })()")
    return r[0] == 0 and r[1] == 0 and abs(r[2] - r[4]) < 1 and abs(r[3] - r[5]) < 1


def test_where_the_browser_has_no_full_screen_the_screen_fills_the_window_instead_with_a_way_out(browser, csite):
    pg, errors = full_console(browser, csite, NO_FULLSCREEN)
    assert not box_is_the_whole_window(pg)                               # in the page, with the toolbar above it
    pg.click("button:has-text('Full screen')")
    pg.wait_for_selector(".screenbox.pagefull")
    assert box_is_the_whole_window(pg)
    assert pg.evaluate("document.documentElement.classList.contains('hasfull')")
    pg.click(".exitfull")
    pg.wait_for_function("!document.querySelector('.screenbox').classList.contains('pagefull')")
    assert not pg.evaluate("document.documentElement.classList.contains('hasfull')")
    assert pg.locator(".exitfull").count() == 0
    assert pg.evaluate("history.state") is None                         # the history entry that was added for the back button is gone again
    assert errors == []


def test_the_phones_back_button_leaves_full_screen_and_stays_on_the_same_page(browser, csite):
    pg, errors = full_console(browser, csite, NO_FULLSCREEN)
    url = pg.url
    pg.click("button:has-text('Full screen')")
    pg.wait_for_selector(".screenbox.pagefull")
    pg.evaluate("history.back()")                                       # what the phone's back button does inside the web view
    pg.wait_for_function("!document.querySelector('.screenbox').classList.contains('pagefull')")
    assert pg.url == url and pg.locator("button:has-text('Full screen')").count() == 1
    assert errors == []


def test_a_web_view_that_refuses_or_says_nothing_still_gets_full_screen(browser, csite):
    refuses = "Object.defineProperty(document, 'fullscreenEnabled', { get: () => true }); Element.prototype.requestFullscreen = () => Promise.reject(new TypeError('Fullscreen is not enabled'));"
    silent = "Object.defineProperty(document, 'fullscreenEnabled', { get: () => true }); Element.prototype.requestFullscreen = function () {};"
    for init in (refuses, silent):
        pg, errors = full_console(browser, csite, init)
        pg.click("button:has-text('Full screen')")
        pg.wait_for_selector(".screenbox.pagefull", timeout=5000)
        assert box_is_the_whole_window(pg)
        assert errors == []


def test_a_browser_with_real_full_screen_uses_it_and_does_not_add_the_fallback(browser, csite):
    pg, errors = full_console(browser, csite)
    pg.click("button:has-text('Full screen')")
    pg.wait_for_function("document.fullscreenElement && document.fullscreenElement.classList.contains('screenbox')", timeout=5000)
    pg.wait_for_timeout(900)                                            # past the moment the fallback would have been added
    assert pg.locator(".screenbox.pagefull").count() == 0
    pg.evaluate("document.exitFullscreen()")                            # the toolbar is behind the full-screen screen now; the real browser leaves it with Escape or its own gesture
    pg.wait_for_function("!document.fullscreenElement", timeout=5000)
    assert errors == []


def test_leaving_the_machine_while_in_full_screen_puts_the_page_back(browser, csite):
    pg, errors = full_console(browser, csite, NO_FULLSCREEN)
    pg.click("button:has-text('Full screen')")
    pg.wait_for_selector(".screenbox.pagefull")
    pg.evaluate("window.view.destroy()")
    assert not pg.evaluate("document.documentElement.classList.contains('hasfull')")
    assert errors == []


def test_both_screens_use_the_full_screen_helper_not_the_bare_browser_call():
    for name in ("views/console.js", "portal.js"):
        src = (STATIC / "js" / name).read_text()
        assert "box.requestFullscreen" not in src, name
        assert "fullScreen(box" in src and "full.toggle()" in src and "full.destroy()" in src, name


# ---- the keyboard button on the real screens ------------------------------------------------------------------------------------
def touch_console(browser, csite, init=""):
    pg = browser.new_context(has_touch=True, viewport=PHONE).new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    if init:
        pg.add_init_script(init)
    pg.goto(csite + "/test/console.html")
    pg.wait_for_function("window.ready === true")
    pg.evaluate("window.mountConsole()")
    pg.wait_for_selector("button:has-text('Full screen')")
    return pg, errors


def test_on_a_phone_the_console_has_a_keyboard_button_that_opens_the_phones_own_keyboard(browser, csite):
    pg, errors = touch_console(browser, csite)
    assert pg.locator(".ctool button:has-text('Keyboard')").is_visible()
    pg.click(".ctool button:has-text('Keyboard')")
    pg.wait_for_selector(".softkeys")
    assert pg.evaluate("document.activeElement.className") == "softbox"
    pg.click(".softkeys button[title='Hide the keyboard keys']")
    assert pg.locator(".softkeys").is_hidden()
    assert errors == []


def test_on_a_computer_there_is_no_keyboard_button_and_no_paste_buttons(browser, csite):
    pg, errors = open_console(browser, csite, "silent")
    pg.evaluate("window.mountConsole()")
    pg.wait_for_selector("button:has-text('Full screen')")
    assert pg.locator(".ctool button:has-text('Keyboard')").is_hidden()
    for name in ("Paste", "Paste from a box", "Ctrl+V"):
        assert pg.locator(f".ctool button:has-text('{name}')").count() == 0, name
    assert errors == []


def test_the_keyboard_can_be_opened_from_inside_full_screen_too(browser, csite):
    pg, errors = touch_console(browser, csite, NO_FULLSCREEN)
    pg.click("button:has-text('Full screen')")
    pg.wait_for_selector(".screenbox.pagefull .fullbar")
    pg.click(".fullbar button:has-text('Keyboard')")
    pg.wait_for_selector(".screenbox.pagefull .softkeys")
    assert pg.evaluate("document.activeElement.className") == "softbox"
    assert box_is_the_whole_window(pg)
    pg.click(".fullbar .exitfull")
    pg.wait_for_function("!document.querySelector('.screenbox').classList.contains('pagefull')")
    assert errors == []


def test_leaving_the_machine_puts_the_keys_away(browser, csite):
    pg, errors = touch_console(browser, csite)
    pg.click(".ctool button:has-text('Keyboard')")
    pg.wait_for_selector(".softkeys")
    pg.evaluate("window.view.destroy()")
    assert pg.locator(".softkeys").count() == 0
    assert errors == []


def test_the_portal_screen_has_the_keyboard_button_on_a_phone(browser, psite):
    pg = browser.new_context(has_touch=True, viewport=PHONE).new_page()
    import json as _json
    me = {"user": {"name": "Pete", "kind": "user"}, "idle_left": 600, "idle_s": 600, "awake": "m1", "machines": [{"id": "m1", "name": "Server 2025"}], "waiting": None, "note": "", "pool": None, "provision": None, "locked": False}
    answers = {"/api/portal/info": {"open": True, "secure": True}, "/api/portal/me": me, "/api/portal/console": {"vm": "m1", "password": "secret"}}
    pg.route("**/api/portal/**", lambda route: route.fulfill(status=200, content_type="application/json", body=_json.dumps(answers.get(route.request.url.split(psite)[1].split("?")[0], {}))))
    pg.add_init_script(SILENT_SOCKET)
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.goto(psite + "/portal")
    pg.wait_for_selector(".ctool button:has-text('Keyboard')")
    pg.click(".ctool button:has-text('Keyboard')")
    pg.wait_for_selector(".softkeys")
    assert pg.evaluate("document.activeElement.className") == "softbox"
    assert errors == []
