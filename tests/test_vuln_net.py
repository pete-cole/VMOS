"""The one door to the Internet for the vulnerability check: https only, fixed hosts, size limits, polite retries. Checked against a real local web server."""
import gzip
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vmos.vuln.net import ALLOWED_HOSTS, FeedError, Http, USER_AGENT


class Site:
    """A tiny web server whose answers are scripted: script[path] is a list of (status, headers, body) used in order (the last one repeats)."""
    def __init__(self):
        self.script, self.seen = {}, []
        site = self

        class H(BaseHTTPRequestHandler):
            def _go(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                site.seen.append({"path": self.path, "method": self.command, "headers": dict(self.headers), "body": body})
                steps = site.script.get(self.path.split("?")[0]) or [(404, {}, b"")]
                k = sum(1 for s in site.seen if s["path"] == self.path) - 1
                status, headers, data = steps[min(k, len(steps) - 1)]
                self.send_response(status)
                for a, b in headers.items():
                    self.send_header(a, b)
                if "Content-Length" not in headers and not headers.get("Transfer-Encoding"):
                    self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                try:
                    self.wfile.write(data)
                except OSError:
                    pass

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
def site():
    s = Site()
    yield s
    s.close()


class Nap:
    """Stands in for time.sleep so a retry costs no time and can be counted."""
    def __init__(self):
        self.naps = []

    def __call__(self, s):
        self.naps.append(round(s, 3))


def client(**kw):
    nap = Nap()
    return Http(allowed={"127.0.0.1"}, timeout=5, sleep=nap, **kw), nap


# ----------------------------------------------------------------------------------------------------- where it may go
def test_only_https_to_the_listed_hosts_is_allowed(site):
    http = Http()                                                              # the real list
    for bad in ("http://api.osv.dev/v1/vulns/x", "https://not-on-the-list.invalid/x", "ftp://api.osv.dev/x", "file:///etc/passwd", "https://api.osv.dev.not-on-the-list.invalid/x",
                "https://user@not-on-the-list.invalid/", "//api.osv.dev/x", "api.osv.dev/x", site.url("/x")):
        with pytest.raises(FeedError, match="not one the vulnerability check is allowed"):
            http.get(bad)
    assert site.seen == []                                                     # nothing was even sent
    assert "not-on-the-list.invalid" not in ALLOWED_HOSTS and all(not h.startswith("http") for h in ALLOWED_HOSTS)


def test_plain_http_is_only_ever_for_this_computer(site):
    site.script["/ok"] = [(200, {}, b"hello")]
    http, _ = client()
    assert http.get(site.url("/ok")) == b"hello"
    h2 = Http(allowed={"api.osv.dev"})
    with pytest.raises(FeedError):
        h2.get("http://api.osv.dev/x")                                         # even a listed host never gets plain http
    with pytest.raises(FeedError):
        Http(allowed={"192.168.1.5"}).get("http://192.168.1.5/x")


def test_every_request_says_who_it_is_and_posts_json(site):
    site.script["/q"] = [(200, {}, b'{"a":1}')]
    http, _ = client()
    assert http.post_json(site.url("/q"), {"queries": [{"package": {"name": "openssl"}}]}) == {"a": 1}
    r = site.seen[-1]
    assert r["method"] == "POST" and json.loads(r["body"]) == {"queries": [{"package": {"name": "openssl"}}]}
    assert r["headers"]["User-Agent"] == USER_AGENT and r["headers"]["Content-Type"] == "application/json" and "gzip" in r["headers"]["Accept-Encoding"]
    assert b"\n" not in r["body"] and b": " not in r["body"]                    # compact


# ------------------------------------------------------------------------------------------------------------ redirects
def test_a_redirect_to_an_unlisted_site_is_refused_and_never_followed(site):
    # "Unlisted" is another name for this same computer, so even a broken guard could only ever reach the test server and never anything outside.
    site.script["/go"] = [(302, {"Location": f"http://localhost:{site.port}/secret"}, b"")]
    site.script["/go2"] = [(302, {"Location": f"http://127.0.0.2:{site.port}/secret"}, b"")]
    site.script["/secret"] = [(200, {}, b"internal")]
    http, _ = client()                                                                       # only 127.0.0.1 is on this client's list
    for p in ("/go", "/go2"):
        with pytest.raises(FeedError, match="not on the list"):
            http.get(site.url(p))
    assert [s["path"] for s in site.seen] == ["/go", "/go2"]                                 # /secret was never asked for


def test_a_redirect_within_the_list_is_followed(site):
    site.script["/old"] = [(301, {"Location": site.url("/new")}, b"")]
    site.script["/new"] = [(200, {}, b"moved here")]
    http, _ = client()
    assert http.get(site.url("/old")) == b"moved here"


# ----------------------------------------------------------------------------------------------------------------- size
def test_an_answer_bigger_than_the_limit_is_refused_by_its_declared_size(site):
    site.script["/big"] = [(200, {}, b"x" * 5000)]
    http, _ = client()
    with pytest.raises(FeedError, match="bigger than VMOS is willing to read"):
        http.get(site.url("/big"), max_bytes=1000)
    assert http.get(site.url("/big"), max_bytes=5000) == b"x" * 5000


def test_an_answer_that_lies_about_its_size_is_cut_off(site):
    chunks = b"".join(b"%x\r\n%s\r\n" % (1000, b"y" * 1000) for _ in range(8)) + b"0\r\n\r\n"
    site.script["/chunked"] = [(200, {"Transfer-Encoding": "chunked"}, chunks)]            # no Content-Length at all
    http, _ = client()
    with pytest.raises(FeedError, match="bigger than VMOS is willing to read"):
        http.get(site.url("/chunked"), max_bytes=3000)
    assert len(http.get(site.url("/chunked"), max_bytes=20000)) == 8000


def test_compressed_answers_are_unpacked_and_a_zip_bomb_is_not(site):
    body = json.dumps({"vulnerabilities": list(range(50))}).encode()
    site.script["/gz"] = [(200, {"Content-Encoding": "gzip"}, gzip.compress(body))]
    http, _ = client()
    assert http.get_json(site.url("/gz")) == {"vulnerabilities": list(range(50))}
    bomb = gzip.compress(b"0" * (5 << 20))                                                   # a few KB on the wire, 5 MB when unpacked
    assert len(bomb) < 10_000
    site.script["/bomb"] = [(200, {"Content-Encoding": "gzip"}, bomb)]
    with pytest.raises(FeedError, match="bigger than VMOS is willing to read"):
        http.get(site.url("/bomb"), max_bytes=1 << 20)
    site.script["/trunc"] = [(200, {"Content-Encoding": "gzip"}, gzip.compress(body)[:-12])]
    with pytest.raises(Exception):
        http.get(site.url("/trunc"))                                                         # a cut-off file is an error, never half a list


def test_something_that_is_not_json_is_named(site):
    site.script["/html"] = [(200, {}, b"<html>Please sign in</html>")]
    http, _ = client()
    with pytest.raises(FeedError, match="not JSON"):
        http.get_json(site.url("/html"))
    with pytest.raises(FeedError, match="not JSON"):
        http.post_json(site.url("/html"), {})


# ---------------------------------------------------------------------------------------------------------------- retries
def test_a_busy_server_is_retried_after_waiting_and_then_succeeds(site):
    site.script["/busy"] = [(503, {}, b""), (502, {}, b""), (200, {}, b"finally")]
    http, nap = client()
    assert http.get(site.url("/busy")) == b"finally"
    assert len(site.seen) == 3 and nap.naps == [2.0, 4.0]


def test_retry_after_is_obeyed_but_capped(site):
    site.script["/slow"] = [(429, {"Retry-After": "7"}, b""), (200, {}, b"ok")]
    site.script["/forever"] = [(429, {"Retry-After": "86400"}, b""), (200, {}, b"ok")]
    site.script["/junk"] = [(429, {"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"}, b""), (200, {}, b"ok")]
    http, nap = client()
    assert http.get(site.url("/slow")) == b"ok" and nap.naps == [7.0]
    nap.naps.clear()
    assert http.get(site.url("/forever")) == b"ok" and nap.naps == [60.0]                    # a day is not waited out
    nap.naps.clear()
    assert http.get(site.url("/junk")) == b"ok" and nap.naps == [2.0]                        # a date instead of seconds: the normal back-off


def test_it_gives_up_after_three_tries_and_says_why(site):
    site.script["/down"] = [(500, {}, b"")]
    http, nap = client()
    with pytest.raises(FeedError, match="The server answered 500"):
        http.get(site.url("/down"))
    assert len(site.seen) == 3 and len(nap.naps) == 2


@pytest.mark.parametrize("code", [400, 401, 403, 404, 410])
def test_a_definite_no_is_not_retried(site, code):
    site.script["/no"] = [(code, {}, b"")]
    http, nap = client()
    with pytest.raises(FeedError, match=f"The server answered {code}"):
        http.get(site.url("/no"))
    assert len(site.seen) == 1 and nap.naps == []


def test_a_server_that_is_not_there_is_reported_plainly():
    http, nap = client()
    with pytest.raises(FeedError, match=r"Could not reach the source \("):
        http.get("http://127.0.0.1:1/x")                                                     # nothing listens on port 1
    assert nap.naps == [1.5, 3.0]


# ------------------------------------------------------------------------------------------------------------------ pace
def test_requests_to_one_host_are_spaced_out(site):
    site.script["/p"] = [(200, {}, b"1")]
    now = [100.0]
    http, nap = client(pace={"127.0.0.1": 6.0}, clock=lambda: now[0])
    http.get(site.url("/p"))
    assert nap.naps == []                                                                    # the first one goes straight away
    now[0] += 2.0
    http.get(site.url("/p"))
    assert nap.naps == [4.0]                                                                 # 2 s have passed of the 6 s gap
    now[0] += 60.0
    http.get(site.url("/p"))
    assert nap.naps == [4.0]                                                                 # long enough ago: no wait
