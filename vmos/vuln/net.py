"""The one place the vulnerability check talks to the Internet.

https only (plain http only to this computer, for tests), a fixed list of hosts, a size limit on every answer, a time limit on every request, a polite pace
per host, and redirects only to hosts on the list. What is sent is a public question ("what is known about openssl 3.0.2?") and never anything about
the machines beyond package names and versions.
"""
from __future__ import annotations

import gzip
import http.client
import io
import json
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ALLOWED_HOSTS = {"services.nvd.nist.gov", "www.cisa.gov", "raw.githubusercontent.com", "api.osv.dev", "api.msrc.microsoft.com", "api.first.org", "learn.microsoft.com", "www.askwoody.com", "askwoody.com"}
USER_AGENT = "VMOS-vulnerability-check/1.0 (+https://github.com/pete-cole/VMOS)"
IDLE_S = 20.0                       # a kept connection that has not been used for this long is not trusted any more


class FeedError(Exception):
    """A source could not be read. The message is written for the administrator."""


class _SameList(urllib.request.HTTPRedirectHandler):
    def __init__(self, allowed):
        self.allowed = allowed

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _url_ok(newurl, self.allowed):
            raise FeedError("A source tried to send us to a website that is not on the list of allowed ones.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _url_ok(url, allowed) -> bool:
    u = urllib.parse.urlparse(url)
    if u.scheme == "https" and u.hostname in allowed:
        return True
    return u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost") and u.hostname in allowed


class Http:
    def __init__(self, allowed=None, timeout=30, pace=None, sleep=time.sleep, clock=time.monotonic, opener=None):
        self.allowed = set(allowed or ALLOWED_HOSTS)
        self.timeout, self.sleep, self.clock = timeout, sleep, clock
        self.pace = dict(pace or {})                                   # host -> seconds between two requests
        self._last: dict[str, float] = {}
        self.mu = threading.Lock()
        self.custom = opener is not None                              # a test's own way of asking: the pooled connections below are not used then
        self.opener = opener or urllib.request.build_opener(_SameList(self.allowed))
        self._tl = threading.local()                                  # each thread keeps its own open connection to each host: a new secure connection per request costs more than the request
        self._ctx = None

    def _wait(self, host):
        gap = self.pace.get(host, 0)
        if not gap:
            return
        with self.mu:
            due = self._last.get(host, 0) + gap
            now = self.clock()
            self._last[host] = max(now, due)
        if due > now:
            self.sleep(due - now)

    def request(self, url, data=None, headers=None, max_bytes=32 << 20, tries=3) -> bytes:
        if not _url_ok(url, self.allowed):
            raise FeedError("That address is not one the vulnerability check is allowed to use.")
        host = urllib.parse.urlparse(url).hostname
        hdr = {"User-Agent": USER_AGENT, "Accept-Encoding": "gzip", "Accept": "application/json"}
        hdr.update(headers or {})
        if data is not None:
            hdr["Content-Type"] = "application/json"
        last = "no answer"
        for attempt in range(tries):
            self._wait(host)
            try:
                return self._once(url, data, hdr, max_bytes, host)
            except urllib.error.HTTPError as e:
                last = f"the server answered {e.code}"
                if e.code in (429, 500, 502, 503, 504) and attempt + 1 < tries:
                    try:
                        wait = min(60.0, float(e.headers.get("Retry-After") or 0))
                    except ValueError:
                        wait = 0.0
                    self.sleep(max(wait, 2.0 * (attempt + 1)))
                    continue
                raise FeedError(last.capitalize() + ".") from None
            except FeedError:
                raise
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                last = str(getattr(e, "reason", e))[:120] or "no answer"
                if attempt + 1 < tries:
                    self.sleep(1.5 * (attempt + 1))
                    continue
        raise FeedError(f"Could not reach the source ({last}).")

    def _pooled(self, host) -> bool:
        """The kept connections are used unless a test supplied its own way of asking, or this computer goes through a proxy (the standard library knows how; this code does not)."""
        if self.custom:
            return False
        proxies = urllib.request.getproxies()
        return not ((proxies.get("https") or proxies.get("http")) and not urllib.request.proxy_bypass(host))

    def _once(self, url, data, hdr, max_bytes, host) -> bytes:
        if not self._pooled(host):
            req = urllib.request.Request(url, data=data, headers=hdr)
            with self.opener.open(req, timeout=self.timeout) as r:
                if int(r.headers.get("Content-Length") or 0) > max_bytes:
                    raise FeedError("The answer is bigger than VMOS is willing to read.")
                raw = _read(r, max_bytes)
                if r.headers.get("Content-Encoding") == "gzip":
                    raw = _gunzip(raw, max_bytes)
                return raw
        for _ in range(6):
            try:
                status, headers, raw = self._exchange(url, data, hdr, max_bytes)
            except http.client.HTTPException as e:                        # an answer cut short, or not an answer at all: the same as not being able to reach the source
                raise urllib.error.URLError(e.__class__.__name__) from None
            if status in (301, 302, 303, 307, 308) and headers.get("Location"):
                url = urllib.parse.urljoin(url, headers["Location"])
                if not _url_ok(url, self.allowed):
                    raise FeedError("A source tried to send us to a website that is not on the list of allowed ones.")
                if status in (301, 302, 303):
                    data = None                                            # as the standard library does: the question is asked again as a plain GET
                    hdr = {k: v for k, v in hdr.items() if k.lower() not in ("content-type", "content-length")}
                continue
            if status >= 300:
                raise urllib.error.HTTPError(url, status, "", headers, None)
            if headers.get("Content-Encoding") == "gzip":
                raw = _gunzip(raw, max_bytes)
            return raw
        raise FeedError("The source sent us round in circles.")

    def _conn(self, u):
        conns = getattr(self._tl, "conns", None)
        if conns is None:
            conns = self._tl.conns = {}
        key = (u.scheme, u.hostname, u.port)
        c = conns.get(key)
        if c is not None and self.clock() - c.used_at > IDLE_S:           # servers hang up on a connection that has been quiet for a while: start a new one before they do
            c.close()
            c = None
        if c is None:
            if u.scheme == "https":
                self._ctx = self._ctx or ssl.create_default_context()
                c = http.client.HTTPSConnection(u.hostname, u.port, timeout=self.timeout, context=self._ctx)
            else:
                c = http.client.HTTPConnection(u.hostname, u.port, timeout=self.timeout)
            c.reused = False
            conns[key] = c
        c.used_at = self.clock()
        return c

    def _exchange(self, url, data, hdr, max_bytes):
        """One request and its whole answer, over this thread's kept connection to the host. Returns (status, headers, body)."""
        u = urllib.parse.urlparse(url)
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        method = "POST" if data is not None else "GET"
        for again in (True, False):
            c = self._conn(u)
            was_kept = c.reused
            try:
                c.request(method, path, body=data, headers=dict(hdr, **({"Content-Length": str(len(data))} if data is not None else {})))
                r = c.getresponse()
                break
            except (http.client.RemoteDisconnected, http.client.CannotSendRequest, http.client.ResponseNotReady, ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
                c.close()
                if not (was_kept and again):
                    raise                                                  # a connection that had only just been made failed: that is a real failure, not a stale one
            except BaseException:
                c.close()
                raise
        try:
            if int(r.headers.get("Content-Length") or 0) > max_bytes:
                raise FeedError("The answer is bigger than VMOS is willing to read.")
            raw = _read(r, max_bytes)
            cl = r.headers.get("Content-Length") or ""
            if cl.isdigit() and len(raw) < int(cl):
                raise http.client.IncompleteRead(raw, int(cl) - len(raw))      # the standard library hands back what arrived without saying it is not all of it
        except BaseException:
            c.close()                                                      # not read to the end: this connection cannot be used again
            raise
        c.reused = True
        if r.will_close:
            c.close()
        return r.status, r.headers, raw

    def get(self, url, headers=None, max_bytes=32 << 20) -> bytes:
        return self.request(url, None, headers, max_bytes)

    def get_json(self, url, headers=None, max_bytes=32 << 20):
        raw = self.get(url, headers, max_bytes)
        try:
            return json.loads(raw)
        except ValueError:
            raise FeedError("The source answered with something that is not JSON.") from None

    def post_json(self, url, body, headers=None, max_bytes=32 << 20):
        raw = self.request(url, json.dumps(body, separators=(",", ":")).encode(), headers, max_bytes)
        try:
            return json.loads(raw)
        except ValueError:
            raise FeedError("The source answered with something that is not JSON.") from None


def _read(r, cap) -> bytes:
    buf, n = io.BytesIO(), 0
    while True:
        chunk = r.read(1 << 20)
        if not chunk:
            return buf.getvalue()
        n += len(chunk)
        if n > cap:
            raise FeedError("The answer is bigger than VMOS is willing to read.")
        buf.write(chunk)


def _gunzip(raw, cap) -> bytes:
    out, n = io.BytesIO(), 0
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as g:
        while True:
            chunk = g.read(1 << 20)
            if not chunk:
                break
            n += len(chunk)
            if n > cap:
                raise FeedError("The answer is bigger than VMOS is willing to read.")
            out.write(chunk)
    return out.getvalue()
