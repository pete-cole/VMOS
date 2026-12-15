"""The advisory sources are asked hundreds of questions in a row. Each used to open a new secure connection; now every thread keeps one open to each host and reuses it."""
import concurrent.futures as cf
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vmos.vuln.net import FeedError, Http


class Keep:
    """A web server that keeps connections open (HTTP/1.1). drop_after: it hangs up silently after that many answers on one connection, as a real server does when a connection has been quiet."""
    def __init__(self, drop_after=0):
        self.connections, self.requests, self.mu = 0, [], threading.Lock()
        site = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self):
                super().setup()
                with site.mu:
                    site.connections += 1
                self.n = 0

            def _go(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                with site.mu:
                    site.requests.append((self.command, self.path, body))
                data = b'{"ok":true,"path":"%s"}' % self.path.encode()
                if self.path == "/redirect":
                    self.send_response(302); self.send_header("Location", "/there"); self.send_header("Content-Length", "0"); self.end_headers()
                    return
                if self.path == "/cut":
                    self.send_response(200); self.send_header("Content-Length", "100"); self.end_headers(); self.wfile.write(b"short")
                    self.close_connection = True
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                self.n += 1
                if drop_after and self.n >= drop_after:
                    self.close_connection = True                              # no "Connection: close": the client only finds out when it next tries

            do_GET = do_POST = _go

            def log_message(self, *a):
                pass

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def url(self, path="/"):
        return f"http://127.0.0.1:{self.port}{path}"

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture
def keep():
    s = Keep()
    yield s
    s.close()


def client():
    return Http(allowed={"127.0.0.1"}, timeout=5, sleep=lambda s: None)


def test_many_questions_use_one_connection(keep):
    http = client()
    for i in range(25):
        assert http.get_json(keep.url(f"/v/{i}")) == {"ok": True, "path": f"/v/{i}"}
    assert keep.connections == 1 and len(keep.requests) == 25


def test_a_post_and_a_redirect_work_over_the_kept_connection(keep):
    http = client()
    assert http.post_json(keep.url("/q"), {"a": 1})["path"] == "/q"
    assert http.get_json(keep.url("/redirect"))["path"] == "/there"
    assert keep.requests[0] == ("POST", "/q", b'{"a":1}') and keep.requests[-1][:2] == ("GET", "/there")
    assert keep.connections == 1


def test_each_thread_has_its_own_connection_and_they_do_not_get_mixed_up(keep):
    http = client()
    with cf.ThreadPoolExecutor(4) as pool:
        got = list(pool.map(lambda i: http.get_json(keep.url(f"/n/{i}"))["path"], range(40)))
    assert got == [f"/n/{i}" for i in range(40)]                                   # every answer went to the one who asked
    assert 1 <= keep.connections <= 4 and len(keep.requests) == 40


def test_a_connection_the_server_has_hung_up_on_is_replaced_without_asking_twice():
    s = Keep(drop_after=2)
    try:
        http = client()
        for i in range(9):
            assert http.get_json(s.url(f"/d/{i}"))["path"] == f"/d/{i}"
        assert len(s.requests) == 9 and len({p for _, p, _ in s.requests}) == 9        # nothing was asked twice
        assert s.connections >= 5
    finally:
        s.close()


def test_an_answer_cut_short_is_a_failure_and_the_next_question_still_works(keep):
    http = client()
    with pytest.raises(FeedError, match="Could not reach"):
        http.get(keep.url("/cut"))
    assert http.get_json(keep.url("/after"))["path"] == "/after"


def test_a_proxy_on_this_computer_means_the_standard_library_does_the_asking(monkeypatch, keep):
    http = client()
    assert http._pooled("127.0.0.1") is True
    monkeypatch.setattr(urllib.request, "getproxies", lambda: {"https": "http://proxy.example:3128"})
    monkeypatch.setattr(urllib.request, "proxy_bypass", lambda host: False)
    assert http._pooled("api.osv.dev") is False
    monkeypatch.setattr(urllib.request, "proxy_bypass", lambda host: True)
    assert http._pooled("api.osv.dev") is True
    assert Http(allowed={"x"}, opener=object())._pooled("api.osv.dev") is False       # a test's own way of asking is never replaced


def test_an_idle_connection_is_not_trusted_any_more(keep):
    t = [0.0]
    http = Http(allowed={"127.0.0.1"}, timeout=5, sleep=lambda s: None, clock=lambda: t[0])
    http.get(keep.url("/a"))
    t[0] = 5
    http.get(keep.url("/b"))
    assert keep.connections == 1
    t[0] = 60
    http.get(keep.url("/c"))
    assert keep.connections == 2
