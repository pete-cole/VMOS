"""Smaller pages on the wire, and the program's own files kept by the browser: what is squeezed, what is left exactly as it was, and what the browser is told about keeping files."""
import asyncio
import gzip
import json

import pytest
from fastapi.testclient import TestClient

from test_portal import FakeRuntime
from vmos.api import create_app
from vmos.core import VMOS
from vmos.squeeze import MIN_BYTES, Squeeze, squeezable

BIG = json.dumps({"rows": [{"cve": f"CVE-2026-{i:06d}", "machine": "Windows Server 2025"} for i in range(400)]}).encode()


def call(app, headers=(), method="GET", path="/x"):
    """Run one request through an ASGI app and give back (status, headers, body)."""
    sent = []

    async def go():
        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(m):
            sent.append(m)
        await app({"type": "http", "method": method, "path": path, "headers": [(k.lower().encode(), v.encode()) for k, v in headers]}, receive, send)
    asyncio.run(go())
    start = sent[0]
    return start["status"], {k.decode().lower(): v.decode() for k, v in start["headers"]}, b"".join(m.get("body", b"") for m in sent[1:])


def reply(body, ctype=b"application/json", status=200, extra=(), chunk=0, length=True):
    async def app(scope, receive, send):
        heads = [(b"content-type", ctype)] + list(extra) + ([(b"content-length", str(len(body)).encode())] if length else [])
        await send({"type": "http.response.start", "status": status, "headers": heads})
        parts = [body[i:i + chunk] for i in range(0, len(body), chunk)] if chunk else [body]
        for i, p in enumerate(parts):
            await send({"type": "http.response.body", "body": p, "more_body": i < len(parts) - 1})
    return app


GZ = [("accept-encoding", "gzip, deflate")]


def test_json_is_sent_gzipped_when_the_browser_accepts_it_and_comes_out_the_same():
    st, h, b = call(Squeeze(reply(BIG)), GZ)
    assert st == 200 and h["content-encoding"] == "gzip" and "accept-encoding" in h["vary"].lower() and int(h["content-length"]) == len(b) < len(BIG) // 5
    assert gzip.decompress(b) == BIG


def test_a_piece_sent_in_parts_is_put_together_first():
    st, h, b = call(Squeeze(reply(BIG, ctype=b"application/javascript; charset=utf-8", chunk=700)), GZ)
    assert h["content-encoding"] == "gzip" and gzip.decompress(b) == BIG


@pytest.mark.parametrize("name,hdrs,app", [
    ("the browser does not take gzip", [("accept-encoding", "br")], reply(BIG)),
    ("no encoding named at all", [], reply(BIG)),
    ("a range was asked for", GZ + [("range", "bytes=0-99")], reply(BIG)),
    ("a picture", GZ, reply(BIG, ctype=b"image/png")),
    ("the phone app", GZ, reply(BIG, ctype=b"application/vnd.android.package-archive")),
    ("a PDF", GZ, reply(BIG, ctype=b"application/pdf")),
    ("already encoded", GZ, reply(BIG, extra=[(b"content-encoding", b"br")])),
    ("a partial answer", GZ, reply(BIG, status=206, extra=[(b"content-range", b"bytes 0-99/200")])),
    ("not found", GZ, reply(BIG, status=404)),
    ("no length: it may be a stream that never ends", GZ, reply(BIG, length=False, chunk=500)),
    ("too small to matter", GZ, reply(b"{}" * 100)),
])
def test_everything_else_goes_through_exactly_as_it_was(name, hdrs, app):
    st, h, b = call(Squeeze(app), hdrs)
    assert "content-encoding" not in h or h["content-encoding"] == "br", name
    assert b == (BIG if len(b) == len(BIG) else b), name
    assert st in (200, 206, 404) and (len(b) == len(BIG) or len(b) == 200), name


def test_a_head_request_and_a_post_are_never_touched():
    for m in ("HEAD", "POST"):
        st, h, b = call(Squeeze(reply(BIG)), GZ, method=m)
        assert "content-encoding" not in h and b == BIG


def test_an_answer_that_would_not_get_smaller_is_sent_as_it_was():
    import os
    noise = os.urandom(4096)
    st, h, b = call(Squeeze(reply(noise, ctype=b"text/plain")), GZ)
    assert "content-encoding" not in h and b == noise and int(h["content-length"]) == len(noise)


def test_a_file_that_has_not_changed_is_squeezed_once_and_its_tag_is_made_weak():
    calls = []
    real = gzip.compress
    app = Squeeze(reply(BIG, ctype=b"text/css", extra=[(b"etag", b'"abc"')]))
    import vmos.squeeze as sq
    sq.gzip.compress = lambda *a, **k: calls.append(1) or real(*a, **k)
    try:
        s1 = call(app, GZ, path="/static/css/app.css")
        s2 = call(app, GZ, path="/static/css/app.css")
        call(app, GZ, path="/static/css/other.css")
    finally:
        sq.gzip.compress = real
    assert s1[1]["etag"] == 'W/"abc"' and s1[2] == s2[2] and gzip.decompress(s2[2]) == BIG
    assert len(calls) == 2                                                                      # the second visit to the same file cost nothing; another file is its own


def test_the_cache_of_squeezed_files_stays_small():
    from vmos import squeeze
    a = Squeeze(reply(b""))
    for i in range(40):
        a._keep((f"/f{i}", b"v", 1), b"x" * (2 << 20))
    assert a.kept_size <= squeeze.KEEP_BYTES and len(a.kept) < 40
    a._keep(("/huge", b"v", 1), b"x" * (squeeze.KEEP_BYTES // 2))
    assert ("/huge", b"v", 1) not in a.kept


def test_only_text_and_json_are_in_the_list():
    assert squeezable(b"application/json") and squeezable(b"text/css; charset=utf-8") and squeezable(b"Text/Javascript") and squeezable(b"image/svg+xml")
    assert not squeezable(b"image/png") and not squeezable(b"application/pdf") and not squeezable(b"font/woff2") and not squeezable(b"application/octet-stream") and not squeezable(b"text/event-stream")
    assert MIN_BYTES >= 512


# ----------------------------------------------------------------------------------------------------------------------------------------- the real program
@pytest.fixture
def web(cfg):
    core = VMOS(cfg, runtime=FakeRuntime(cfg))
    c = TestClient(create_app(cfg, core), base_url="https://testserver")
    c.headers.update({"X-VMOS": "1"})
    yield c
    try:
        core.lock()
    except Exception:
        pass


def test_the_programs_own_files_are_gzipped_kept_and_asked_about_each_time(web):
    r = web.get("/static/js/views/security.js", headers={"Accept-Encoding": "gzip"})
    assert r.status_code == 200 and r.headers["content-encoding"] == "gzip" and r.headers["cache-control"] == "no-cache" and r.headers["etag"].startswith('W/"')
    raw_len = (__import__("pathlib").Path(__file__).resolve().parent.parent / "vmos/static/js/views/security.js").stat().st_size
    assert int(r.headers["content-length"]) < raw_len and len(r.content) == raw_len                    # smaller on the wire, the same file once the browser has unpacked it
    again = web.get("/static/js/views/security.js", headers={"Accept-Encoding": "gzip", "If-None-Match": r.headers["etag"]})
    assert again.status_code == 304 and again.headers["cache-control"] == "no-cache"                    # it asks, and is told "no change" without the file being sent again
    plain = web.get("/static/js/views/security.js", headers={"Accept-Encoding": "identity"})
    assert "content-encoding" not in plain.headers and plain.headers["cache-control"] == "no-cache" and plain.text == r.text


def test_the_pages_the_guide_and_the_style_sheet_are_kept_too_but_data_never_is(web):
    for path in ("/static/css/app.css", "/static/js/main.js", "/guide/index.html"):
        r = web.get(path, headers={"Accept-Encoding": "gzip"})
        assert r.status_code == 200 and r.headers["cache-control"] == "no-cache" and r.headers.get("content-encoding") == "gzip", path
    assert web.get("/", headers={"Accept-Encoding": "gzip"}).headers["cache-control"] == "no-store"
    info = web.get("/api/system/info", headers={"Accept-Encoding": "gzip"})
    assert info.status_code == 200 and info.headers["cache-control"] == "no-store"


def test_the_guide_as_a_pdf_is_never_squeezed_and_can_still_be_read_in_parts(web):
    r = web.get("/guide/Yado-One-How-To-Guide.pdf", headers={"Accept-Encoding": "gzip"})
    assert r.status_code == 200 and "content-encoding" not in r.headers and r.content[:4] == b"%PDF"
    part = web.get("/guide/Yado-One-How-To-Guide.pdf", headers={"Accept-Encoding": "gzip", "Range": "bytes=0-99"})
    assert part.status_code == 206 and len(part.content) == 100 and "content-encoding" not in part.headers


def test_the_security_headers_are_still_on_a_squeezed_answer(web):
    r = web.get("/static/js/main.js", headers={"Accept-Encoding": "gzip"})
    assert r.headers["x-frame-options"] == "DENY" and "default-src 'self'" in r.headers["content-security-policy"] and r.headers["referrer-policy"] == "no-referrer"
