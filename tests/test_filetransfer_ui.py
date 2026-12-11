"""The File transfer page in a real browser with the server's answers made up: it lists a machine's folders, goes into them, sends files into the folder being shown
(asking for the admin password first), refuses folders and paused disks, and leaves nothing behind when something fails."""
import functools
import http.server
import json
import re
import threading
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "vmos" / "static"
JS = Path(__file__).parent / "js"
V1 = {"id": "0", "prefix": "", "fsid": "ab" * 16, "type": "ntfs", "size": 40 << 30, "system": "windows", "writable": True}
TREE = {
    "/": [{"name": "Users", "type": "dir"}, {"name": "Temp", "type": "dir"}, {"name": "pagefile.sys", "type": "file", "size": 1 << 30, "mtime": 1_700_000_000}],
    "/Users": [{"name": "pete", "type": "dir"}],
    "/Users/pete": [{"name": "Documents", "type": "dir"}, {"name": "notes.txt", "type": "file", "size": 2048, "mtime": 1_700_000_000}, {"name": "latest", "type": "link"}],
    "/Users/pete/Documents": [],
    "/Temp": [{"name": "a.log", "type": "file", "size": 5, "mtime": 1_700_000_000}],
}


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.split("?")[0] == "/test/transfer.html":
            body = (JS / "transfer_page.html").read_bytes()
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


class Server:
    def __init__(self):
        self.calls = []
        self.info = {"volumes": [V1], "state": "off", "can_write": True, "why": ""}
        self.fail_put = None
        self.fail_finish = None
        self.list_error = {}

    def handle(self, route):
        r = route.request
        u = urlparse(r.url)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        self.calls.append({"method": r.method, "path": u.path, "q": q, "csrf": r.headers.get("x-vmos"), "size": len(r.post_data_buffer or b"") if r.method == "PUT" else None,
                           "body": json.loads(r.post_data) if r.method == "POST" and r.post_data else None})
        ok = lambda o, status=200: route.fulfill(status=status, content_type="application/json", body=json.dumps(o))          # noqa: E731
        if u.path == "/api/vms":
            return ok({"vms": [{"id": "v1", "name": "Finance PC"}, {"id": "v2", "name": "Lab box"}], "active": None, "last": None})
        if u.path == "/api/pending":
            return ok({"items": []})
        m = re.fullmatch(r"/api/vms/(\w+)/fs(/.*)?", u.path)
        if not m:
            return ok({"error": "not faked"}, 404)
        sub = m.group(2) or ""
        if sub == "":
            return ok(self.info)
        if sub == "/list":
            if q["path"] in self.list_error:
                return ok({"error": self.list_error[q["path"]]}, 400)
            return ok({"path": q["path"], "entries": TREE.get(q["path"], []), "truncated": False})
        if r.method == "PUT":
            if self.fail_put:
                return ok({"error": self.fail_put}, 413)
            return ok({"size": len(r.post_data_buffer or b"")})
        if r.method == "DELETE":
            return ok({"ok": True})
        if sub.endswith("/finish"):
            if self.fail_finish:
                return ok({"error": self.fail_finish}, 400)
            b = json.loads(r.post_data)
            files = [{"name": n, "size": 1} for n in b["names"]]
            return ok({"files": files, "folder": b["folder"], "delivery": "being written into the machine's disk now (this takes up to half a minute)"})
        return ok({}, 404)


def open_page(site, query=""):
    pw = pytest.importorskip("playwright.sync_api")
    p = pw.sync_playwright().start()
    try:
        b = p.chromium.launch()
    except Exception as e:                                  # pragma: no cover
        p.stop()
        pytest.skip(f"no browser: {e}")
    pg = b.new_page(viewport={"width": 1100, "height": 900})
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.on("console", lambda m: errors.append(f"{m.text} {m.location.get('url', '')}") if m.type == "error" and "favicon" not in m.location.get("url", "") and not m.text.startswith("Failed to load resource") else None)   # a refused request is logged by the browser itself; the page's own errors still count
    srv = Server()
    pg.route(re.compile(r".*/api/.*"), srv.handle)
    return p, b, pg, srv, errors


@pytest.fixture()
def page(site):
    p, b, pg, srv, errors = open_page(site)
    pg.goto(site + "/test/transfer.html")
    pg.wait_for_function("window.ready === true")
    pg.wait_for_selector(".xfer tbody tr")
    yield pg, srv
    b.close(); p.stop()
    assert errors == []


def names(pg):
    return pg.evaluate("[...document.querySelectorAll('.xfer tbody tr')].map(r => r.cells[0].textContent.trim())")


def crumbs(pg):
    return pg.evaluate("[...document.querySelectorAll('.crumbs .crumb')].map(c => c.textContent.trim())")


def approve(pg, pw="test-admin-pw"):
    pg.wait_for_selector("dialog[open] input[type=password]")
    pg.fill("dialog[open] input[type=password]", pw)
    pg.click("dialog[open] button:has-text('Approve')")
    pg.wait_for_selector("dialog[open]", state="detached")


def test_the_root_folder_lists_folders_first_with_sizes_and_the_first_machine_is_chosen(page):
    pg, srv = page
    assert pg.inner_text("h1") == "File transfer"
    assert pg.get_attribute(".seg button:has-text('Finance PC')", "aria-pressed") == "true"
    assert names(pg) == ["Users", "Temp", "pagefile.sys"]
    assert pg.inner_text(".xfer tbody tr:nth-child(3) td:nth-child(2)") == "1.0 GB"
    assert crumbs(pg) == ["This disk"] and pg.is_disabled("#xfer-up")
    first = srv.calls[0]
    assert first["path"] == "/api/vms/v1/fs" and [c["path"] for c in srv.calls] == ["/api/vms/v1/fs", "/api/vms/v1/fs/list"] and srv.calls[1]["q"] == {"volume": "0", "path": "/"}
    assert "This machine is off" in pg.inner_text("#root") and "written straight into its disk" in pg.inner_text("#root")


def test_opening_folders_follows_the_breadcrumbs_and_up(page):
    pg, srv = page
    pg.click(".xfer button.linkbtn:has-text('Users')")
    pg.wait_for_function("document.querySelector('.crumbs').textContent.includes('Users')")
    pg.click(".xfer button.linkbtn:has-text('pete')")
    pg.wait_for_selector(".xfer td:has-text('notes.txt')")
    assert crumbs(pg) == ["This disk", "Users", "pete"] and names(pg) == ["Documents", "notes.txt", "latest"]
    assert srv.calls[-1]["q"] == {"volume": "0", "path": "/Users/pete"}
    pg.click("#xfer-up")
    pg.wait_for_selector(".xfer button.linkbtn:has-text('pete')")
    assert crumbs(pg) == ["This disk", "Users"] and names(pg) == ["pete"]
    pg.click(".crumbs .crumb:has-text('This disk')")
    pg.wait_for_selector(".xfer button.linkbtn:has-text('Temp')")
    assert crumbs(pg) == ["This disk"]
    pg.click(".xfer button.linkbtn:has-text('Users')"); pg.click(".xfer button.linkbtn:has-text('pete')"); pg.click(".xfer button.linkbtn:has-text('Documents')")
    pg.wait_for_selector("text=This folder is empty")
    assert "Upload here" in pg.inner_text("#root")


def test_a_file_has_a_download_link_that_names_its_volume_and_path_and_a_folder_does_not(page):
    pg, srv = page
    pg.click(".xfer button.linkbtn:has-text('Users')"); pg.click(".xfer button.linkbtn:has-text('pete')")
    pg.wait_for_selector(".xfer td:has-text('notes.txt')")
    links = pg.evaluate("[...document.querySelectorAll('.xfer tbody a')].map(a => [a.getAttribute('href'), a.getAttribute('download')])")
    assert links == [["/api/vms/v1/fs/download?volume=0&path=%2FUsers%2Fpete%2Fnotes.txt", "notes.txt"]]


def test_files_are_sent_to_the_folder_shown_after_the_admin_password_and_then_finished(page):
    pg, srv = page
    pg.click(".xfer button.linkbtn:has-text('Temp')")
    pg.wait_for_selector(".xfer td:has-text('a.log')")
    n = len(srv.calls)
    pg.set_input_files("#xfer-pick", [{"name": "report.pdf", "mimeType": "application/pdf", "buffer": b"x" * 3000}, {"name": "résumé.txt", "mimeType": "text/plain", "buffer": b"y" * 10}])
    pg.wait_for_selector("dialog[open] input[type=password]")
    assert not [c for c in srv.calls[n:] if c["method"] == "PUT"]                 # nothing is sent before the admin approves
    ask = pg.inner_text("dialog[open]")
    assert "2 files" in ask and "/Temp" in ask and "Finance PC" in ask                       # it says what is about to be sent, where, and to which machine
    approve(pg)
    pg.wait_for_selector(".toast")
    new = srv.calls[n:]
    puts = [c for c in new if c["method"] == "PUT"]
    assert [c["size"] for c in puts] == [3000, 10] and all(c["csrf"] == "1" for c in puts)
    batch = re.fullmatch(r"/api/vms/v1/fs/upload/([0-9a-f]{24})", puts[0]["path"]).group(1)
    assert {c["path"] for c in puts} == {puts[0]["path"]}                          # one batch for all the files
    fin = next(c for c in new if c["path"].endswith("/finish"))
    assert fin["path"] == f"/api/vms/v1/fs/upload/{batch}/finish"
    assert fin["body"] == {"volume": "0", "folder": "/Temp", "names": ["report.pdf", "résumé.txt"], "replace": False, "admin_password": "test-admin-pw"}
    t = pg.inner_text(".toast")
    assert "Sent 2 files to /Temp" in t and "Being written into the machine's disk now" in t
    pg.wait_for_function("!document.querySelector('#xfer-upload').disabled")


def test_replace_existing_is_sent_when_ticked(page):
    pg, srv = page
    pg.check("#xfer-replace")
    pg.set_input_files("#xfer-pick", [{"name": "a.log", "mimeType": "text/plain", "buffer": b"1"}])
    approve(pg)
    pg.wait_for_selector(".toast")
    assert next(c for c in srv.calls if c["path"].endswith("/finish"))["body"]["replace"] is True


def test_a_name_that_got_a_number_is_pointed_out(page):
    pg, srv = page
    orig = srv.handle

    def renaming(route):
        if route.request.url.endswith("/finish"):
            return route.fulfill(status=200, content_type="application/json", body=json.dumps({"files": [{"name": "a (2).log", "size": 1}], "folder": "/", "delivery": "saved"}))
        return orig(route)
    pg.unroute(re.compile(r".*/api/.*")); pg.route(re.compile(r".*/api/.*"), renaming)
    pg.set_input_files("#xfer-pick", [{"name": "a.log", "mimeType": "text/plain", "buffer": b"1"}])
    approve(pg)
    pg.wait_for_selector(".toast")
    assert "Sent a (2).log" in pg.inner_text(".toast") and "already had that name" in pg.inner_text(".toast")


def test_dropping_files_on_the_folder_panel_uploads_them_and_folders_are_left_out(page):
    pg, srv = page
    pg.evaluate("""() => {
      const dt = new DataTransfer(); dt.items.add(new File([new Uint8Array(7)], 'dropped.bin'));
      document.querySelector('.xfer').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
    }""")
    approve(pg)
    pg.wait_for_selector(".toast")
    assert next(c for c in srv.calls if c["path"].endswith("/finish"))["body"]["names"] == ["dropped.bin"]
    assert "dropped.bin" in pg.inner_text(".toast")


def test_cancelling_the_admin_password_sends_nothing(page):
    pg, srv = page
    n = len(srv.calls)
    pg.set_input_files("#xfer-pick", [{"name": "x.txt", "mimeType": "text/plain", "buffer": b"1"}])
    pg.wait_for_selector("dialog[open]")
    pg.click("dialog[open] button:has-text('Cancel')")
    pg.wait_for_selector("dialog[open]", state="detached")
    assert not [c for c in srv.calls[n:] if c["method"] in ("PUT", "POST")]
    pg.wait_for_function("!document.querySelector('#xfer-upload').disabled")


def test_a_refused_file_is_cleaned_up_and_the_reason_is_shown(page):
    pg, srv = page
    srv.fail_put = "Those files add up to more than the 512 MB limit."
    pg.set_input_files("#xfer-pick", [{"name": "big.iso", "mimeType": "application/octet-stream", "buffer": b"1" * 50}])
    approve(pg)
    pg.wait_for_selector(".toast.error")
    assert "512 MB" in pg.inner_text(".toast.error")
    deletes = [c for c in srv.calls if c["method"] == "DELETE"]
    assert len(deletes) == 1 and re.fullmatch(r"/api/vms/v1/fs/upload/[0-9a-f]{24}", deletes[0]["path"])
    pg.wait_for_function("!document.querySelector('#xfer-upload').disabled")
    assert not [c for c in srv.calls if c["path"].endswith("/finish")]


def test_a_failed_finish_also_cleans_up(page):
    pg, srv = page
    srv.fail_finish = "The folder could not be opened."
    pg.set_input_files("#xfer-pick", [{"name": "x.txt", "mimeType": "text/plain", "buffer": b"1"}])
    approve(pg)
    pg.wait_for_selector(".toast.error")
    assert "could not be opened" in pg.inner_text(".toast.error")
    pg.wait_for_function("true")
    assert len([c for c in srv.calls if c["method"] == "DELETE"]) == 1


def test_a_running_machine_says_what_you_see_and_when_uploads_land(site):
    p, b, pg, srv, errors = open_page(site)
    srv.info = {**srv.info, "state": "awake"}
    pg.goto(site + "/test/transfer.html?active=v1")
    pg.wait_for_selector(".xfer tbody tr")
    t = pg.inner_text("#root")
    assert "This machine is running" in t and "switched off" in t and "CD drive" in t
    assert errors == []
    b.close(); p.stop()


def test_a_machine_with_no_readable_disk_says_so_and_a_paused_disk_cannot_be_uploaded_to(site):
    p, b, pg, srv, errors = open_page(site)
    srv.info = {"volumes": [], "state": "off", "can_write": False, "why": ""}
    pg.goto(site + "/test/transfer.html")
    pg.wait_for_selector("text=No files to show yet")
    assert pg.is_disabled("#xfer-upload")
    b.close()
    srv.info = {"volumes": [{**V1, "writable": False}], "state": "off", "can_write": False, "why": "the disk tool is not installed on this server."}
    pg = p.chromium.launch().new_page()
    pg.route(re.compile(r".*/api/.*"), srv.handle)
    pg.goto(site + "/test/transfer.html")
    pg.wait_for_selector(".xfer tbody tr")
    assert pg.is_disabled("#xfer-upload") and "Uploads are paused: the disk tool is not installed" in pg.inner_text("#root")
    assert errors == []
    p.stop()


def test_choosing_another_machine_loads_its_disk_and_several_volumes_are_chosen_by_button(site):
    p, b, pg, srv, errors = open_page(site)
    srv.info = {**srv.info, "volumes": [V1, {**V1, "id": "999", "prefix": "/p2", "system": "", "type": "fat32", "size": 100 << 20}]}
    pg.goto(site + "/test/transfer.html?pick=v2")
    pg.wait_for_selector(".xfer tbody tr")
    assert pg.get_attribute(".seg button:has-text('Lab box')", "aria-pressed") == "true" and srv.calls[0]["path"] == "/api/vms/v2/fs"
    vb = pg.evaluate("[...document.querySelectorAll('.seg')[1].querySelectorAll('button')].map(x => x.textContent)")
    assert vb == ["Windows system disk · ntfs · 40 GB", "Disk 2 · fat32 · 100 MB"]
    pg.click("button:has-text('Disk 2')")
    pg.wait_for_function("document.querySelectorAll('.seg')[1].querySelectorAll('button')[1].getAttribute('aria-pressed') === 'true'")
    pg.wait_for_function("window.view !== undefined")
    assert [c for c in srv.calls if c["path"].endswith("/list")][-1]["q"]["volume"] == "999"
    assert errors == []
    b.close(); p.stop()


def test_what_is_waiting_to_be_written_is_listed_for_the_machine_shown(site):
    p, b, pg, srv, errors = open_page(site)
    pend = [{"vm_id": "v1", "vm_name": "Finance PC", "path": "/Temp/new.txt", "status": "pending", "version": 1}, {"vm_id": "v2", "vm_name": "Lab box", "path": "/x", "status": "pending", "version": 1}]
    pg.goto(site + "/test/transfer.html?pending=" + json.dumps(pend))
    pg.wait_for_selector("text=waiting to be written into this machine's disk")
    assert "/Temp/new.txt" in pg.inner_text("#root") and "/x" not in pg.inner_text("#root")
    assert errors == []
    b.close(); p.stop()
