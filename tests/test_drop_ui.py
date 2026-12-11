"""Sending files into a machine from the browser: drop them on the screen, or copy files and press Ctrl+V.

A stand-in for the screen (as in the paste tests) and the server's answers are faked in the browser, so this checks what the page does: what it asks for, in
what order, what it shows, and that a failure leaves nothing behind."""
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


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.split("?")[0] == "/test/drop.html":
            body = (JS / "drop_page.html").read_bytes()
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            return
        super().do_GET()


@pytest.fixture(scope="module")
def site():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(STATIC)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


class Server:
    """The server's side, faked: records every request and answers like VMOS does."""
    def __init__(self):
        self.calls = []
        self.fail_put_on = None        # name of a file whose upload is refused
        self.fail_finish = None
        self.answer = {}               # what the server says about where the files went, over the usual "on a CD drive" answer

    def handle(self, route):
        r = route.request
        path = re.sub(r"^https?://[^/]+", "", r.url)
        self.calls.append({"method": r.method, "path": path, "csrf": r.headers.get("x-vmos"), "size": len(r.post_data_buffer or b"") if r.method == "PUT" else None,
                           "body": (json.loads(r.post_data) if r.method == "POST" and r.post_data else None)})
        if r.method == "PUT":
            name = re.search(r"name=([^&]*)", path).group(1)
            if self.fail_put_on and self.fail_put_on in name:
                return route.fulfill(status=413, content_type="application/json", body=json.dumps({"error": "That is more than this machine can take at once."}))
            return route.fulfill(status=200, content_type="application/json", body="{}")
        if r.method == "POST":
            if self.fail_finish:
                return route.fulfill(status=500, content_type="application/json", body=json.dumps({"error": self.fail_finish}))
            names = json.loads(r.post_data)["names"]
            body = {"vm": "v1", "via": "drive", "where": "", "drive": "VMOS_DROP", "helper": "none", "note": "", "files": [{"name": n, "size": 1} for n in names]}
            body.update(self.answer)
            return route.fulfill(status=200, content_type="application/json", body=json.dumps(body))
        return route.fulfill(status=200, content_type="application/json", body="{}")


def open_page(site, query=""):
    pw = pytest.importorskip("playwright.sync_api")
    p = pw.sync_playwright().start()
    try:
        b = p.chromium.launch()
    except Exception as e:                                  # pragma: no cover
        p.stop()
        pytest.skip(f"no browser: {e}")
    pg = b.new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    srv = Server()
    pg.route(re.compile(r".*/(api/)(portal/)?drop/.*"), srv.handle)
    pg.goto(site + "/test/drop.html" + query)
    pg.wait_for_function("window.ready === true")
    return p, b, pg, srv, errors


@pytest.fixture()
def page(site):
    p, b, pg, srv, errors = open_page(site)
    yield pg, srv
    assert errors == []
    b.close(); p.stop()


def drop(pg, files, event="drop"):
    pg.evaluate("""([files, event]) => {
      const dt = new DataTransfer();
      for (const [n, size] of files) dt.items.add(new File([new Uint8Array(size)], n));
      document.getElementById('box').dispatchEvent(new DragEvent(event, { dataTransfer: dt, bubbles: true, cancelable: true }));
    }""", [files, event])


def paste_files(pg, files, text=""):
    pg.evaluate("""([files, text]) => {
      const dt = new DataTransfer();
      for (const [n, size] of files) dt.items.add(new File([new Uint8Array(size)], n));
      if (text) dt.setData('text/plain', text);
      const ev = new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true });
      document.getElementById('cv').focus();                 // a paste goes to the screen only while the screen has the focus
      document.getElementById('cv').dispatchEvent(ev);
    }""", [files, text])


def toasts(pg):
    return pg.evaluate("[...document.querySelectorAll('.toast')].map(t => t.textContent)")


def wait_done(pg):
    pg.wait_for_function("document.querySelector('.typing').hidden === true && document.querySelectorAll('.toast').length > 0", timeout=10000)


def test_dropping_a_file_sends_it_and_then_finishes_the_batch(page):
    pg, srv = page
    drop(pg, [("notes.txt", 1500)])
    wait_done(pg)
    put, post = srv.calls
    assert put["method"] == "PUT" and put["path"].startswith("/api/drop/") and put["path"].endswith("?name=notes.txt") and put["size"] == 1500
    assert re.fullmatch(r"/api/drop/[0-9a-f]{24}\?name=notes\.txt", put["path"])        # a batch id the server accepts (8 to 32 hex characters)
    assert put["csrf"] == "1"
    assert post["method"] == "POST" and post["path"] == put["path"].split("?")[0] + "/finish" and post["body"] == {"names": ["notes.txt"]}
    assert post["csrf"] == "1"
    t = " ".join(toasts(pg))
    assert "notes.txt" in t and "VMOS_DROP" in t


def test_files_the_helper_saved_are_reported_with_their_folder_and_no_talk_of_a_cd_drive(page):
    pg, srv = page
    srv.answer = {"via": "helper", "where": "C:\\Users\\pete\\Desktop", "drive": None, "helper": "ok"}
    drop(pg, [("notes.txt", 100)])
    wait_done(pg)
    t = " ".join(toasts(pg))
    assert "notes.txt" in t and "C:\\Users\\pete\\Desktop" in t and "CD drive" not in t and "VMOS_DROP" not in t


def test_a_cd_drive_answer_says_how_to_get_files_to_land_on_the_desktop_instead(page):
    pg, srv = page
    for helper, text in (("none", "With VMOS's helper installed"), ("old", "Update VMOS's helper"), ("failed", "could not save")):
        srv.answer = {"helper": helper, "note": "no room"}
        drop(pg, [("a.txt", 1)])
        pg.wait_for_function("document.querySelector('.typing').hidden === true")
        pg.wait_for_function("t => [...document.querySelectorAll('.toast')].some(x => x.textContent.includes(t))", arg=text)
        assert any("CD drive called VMOS_DROP" in x for x in toasts(pg))


def test_several_files_go_one_after_another_in_one_batch_and_names_with_odd_characters_are_encoded(page):
    pg, srv = page
    drop(pg, [("a b&c.txt", 10), ("résumé #1.pdf", 20), ("c.bin", 30)])
    wait_done(pg)
    puts = [c for c in srv.calls if c["method"] == "PUT"]
    assert [c["size"] for c in puts] == [10, 20, 30]
    assert len({c["path"].split("?")[0] for c in puts}) == 1
    assert puts[0]["path"].endswith("?name=a%20b%26c.txt") and puts[1]["path"].endswith("?name=r%C3%A9sum%C3%A9%20%231.pdf")
    assert srv.calls[-1]["body"] == {"names": ["a b&c.txt", "résumé #1.pdf", "c.bin"]}
    assert "3 files" in " ".join(toasts(pg))


def test_a_drag_over_the_screen_shows_the_drop_message_and_leaving_or_dropping_hides_it(page):
    pg, _ = page
    shown = lambda: pg.evaluate("!document.querySelector('.dropzone').hidden")  # noqa: E731
    assert not shown()
    drop(pg, [("x.txt", 1)], event="dragenter")
    assert shown() and "Drop files" in pg.inner_text(".dropzone")
    drop(pg, [("x.txt", 1)], event="dragleave")
    assert not shown()
    drop(pg, [("x.txt", 1)], event="dragenter")
    assert shown()
    drop(pg, [("x.txt", 1)])
    assert not shown()


def test_dragging_text_or_a_link_is_left_alone(page):
    pg, srv = page
    r = pg.evaluate("""() => {
      const dt = new DataTransfer(); dt.setData('text/plain', 'hello');
      const ev = new DragEvent('dragenter', { dataTransfer: dt, bubbles: true, cancelable: true });
      document.getElementById('box').dispatchEvent(ev);
      const d = new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true });
      document.getElementById('box').dispatchEvent(d);
      return [ev.defaultPrevented, d.defaultPrevented, !document.querySelector('.dropzone').hidden];
    }""")
    assert r == [False, False, False]
    assert srv.calls == []


def test_a_drop_is_never_left_to_the_browser_which_would_open_the_file_in_the_page(page):
    pg, srv = page
    r = pg.evaluate("""() => {
      const dt = new DataTransfer(); dt.items.add(new File([new Uint8Array(3)], 'x.txt'));
      const d = new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true });
      document.getElementById('box').dispatchEvent(d);
      return d.defaultPrevented;
    }""")
    assert r is True


def test_pasting_copied_files_sends_them_and_types_nothing(page):
    pg, srv = page
    paste_files(pg, [("photo.png", 400), ("list.csv", 50)])
    wait_done(pg)
    assert [c["method"] for c in srv.calls] == ["PUT", "PUT", "POST"]
    assert pg.evaluate("window.sent") == []


def test_a_paste_of_files_that_also_carries_their_names_as_text_still_sends_the_files(page):
    pg, srv = page
    paste_files(pg, [("photo.png", 400)], text="photo.png")
    wait_done(pg)
    assert [c["method"] for c in srv.calls] == ["PUT", "POST"]
    assert pg.evaluate("window.sent") == []


def test_a_paste_with_real_text_and_a_picture_still_types_the_text(page):
    pg, srv = page
    paste_files(pg, [("image.png", 400)], text="total 42")
    pg.wait_for_function("window.sent.length > 0", timeout=10000)
    assert srv.calls == []


def test_a_failed_upload_is_reported_and_the_batch_is_cleaned_up_without_finishing(page):
    pg, srv = page
    srv.fail_put_on = "big"
    drop(pg, [("ok.txt", 10), ("big.iso", 20), ("never.txt", 5)])
    wait_done(pg)
    assert [c["method"] for c in srv.calls] == ["PUT", "PUT", "DELETE"]          # the third file is not sent and the half-sent batch is thrown away
    assert any("more than this machine can take" in t for t in toasts(pg))
    assert not any("VMOS_DROP" in t for t in toasts(pg))


def test_a_refusal_when_plugging_in_is_reported_and_cleaned_up(page):
    pg, srv = page
    srv.fail_finish = "The files could not be plugged into the machine: busy"
    drop(pg, [("ok.txt", 10)])
    wait_done(pg)
    assert [c["method"] for c in srv.calls] == ["PUT", "POST", "DELETE"]
    assert any("plugged into the machine" in t for t in toasts(pg))


def test_nothing_is_sent_when_the_screen_is_not_connected(page):
    pg, srv = page
    pg.evaluate("window.up(false)")
    drop(pg, [("x.txt", 1)])
    pg.wait_for_function("document.querySelectorAll('.toast').length > 0")
    assert srv.calls == [] and any("not connected" in t for t in toasts(pg))


def test_a_folder_is_left_out_with_a_hint_to_zip_it(page):
    pg, srv = page
    pg.evaluate("""() => {
      const dt = new DataTransfer(); dt.items.add(new File([new Uint8Array(3)], 'x.txt'));
      // a stand-in for what a browser reports for a dragged folder
      const real = [...dt.items];
      const fake = { items: [{ kind: 'file', webkitGetAsEntry: () => ({ isDirectory: true }), getAsFile: () => null }], types: ['Files'], files: [], dropEffect: 'none' };
      const d = new DragEvent('drop', { bubbles: true, cancelable: true });
      Object.defineProperty(d, 'dataTransfer', { value: fake });
      document.getElementById('box').dispatchEvent(d);
    }""")
    pg.wait_for_function("document.querySelectorAll('.toast').length > 0")
    assert srv.calls == [] and any("zip" in t for t in toasts(pg))


def test_a_second_drop_while_one_is_still_going_is_refused_not_mixed_in(page):
    pg, srv = page
    held = []
    pg.unroute(re.compile(r".*/(api/)(portal/)?drop/.*"))
    pg.route(re.compile(r".*/(api/)(portal/)?drop/.*"), lambda route: held.append(route))      # the first upload stays open
    drop(pg, [("one.txt", 5)])
    pg.wait_for_function("!document.querySelector('.typing').hidden")
    drop(pg, [("two.txt", 5)])
    pg.wait_for_function("[...document.querySelectorAll('.toast')].some(t => /Still sending/.test(t.textContent))")
    assert len(held) == 1 and "name=one.txt" in held[0].request.url
    held[0].fulfill(status=200, content_type="application/json", body="{}")
    for _ in range(50):                                     # then the plug-in step of the first batch
        if len(held) == 2:
            break
        pg.wait_for_timeout(100)
    assert len(held) == 2 and held[1].request.method == "POST"
    held[1].fulfill(status=200, content_type="application/json", body=json.dumps({"vm": "v", "drive": "VMOS_DROP", "files": [{"name": "one.txt", "size": 5}]}))
    wait_done(pg)


def test_the_portal_page_uses_the_portal_paths(site):
    p, b, pg, srv, errors = open_page(site, "?base=/api/portal")
    try:
        drop(pg, [("x.txt", 4)])
        wait_done(pg)
        assert [c["path"].split("?")[0].rsplit("/", 1)[0] for c in srv.calls if c["method"] == "PUT"] == ["/api/portal/drop"]
        assert srv.calls[-1]["path"].endswith("/finish") and srv.calls[-1]["path"].startswith("/api/portal/drop/")
        assert errors == []
    finally:
        b.close(); p.stop()


def test_taking_the_drop_away_stops_it_listening(page):
    pg, srv = page
    pg.evaluate("window.drop.destroy()")
    assert pg.evaluate("document.querySelector('.dropzone')") is None
    pg.evaluate("""() => { const dt = new DataTransfer(); dt.items.add(new File([new Uint8Array(3)], 'x.txt'));
      document.getElementById('box').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true })); }""")
    pg.wait_for_timeout(200)
    assert srv.calls == []


def test_the_screen_pages_wire_the_drop_in_and_take_it_down_again():
    for f in ("views/console.js", "portal.js"):
        s = (STATIC / "js" / f).read_text()
        assert "attachDrop" in s and "drop.destroy()" in s and "onFiles" in s, f
    assert 'base: "/api/portal"' in (STATIC / "js" / "portal.js").read_text()
    assert 'base: "/api"' in (STATIC / "js" / "views" / "console.js").read_text()
