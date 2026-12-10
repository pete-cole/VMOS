"""The one place the vulnerability check talks to the Internet.

https only (plain http only to this computer, for tests), a fixed list of hosts, a size limit on every answer, a time limit on every request, a polite pace
per host, and redirects only to hosts on the list. What is sent is a public question ("what is known about openssl 3.0.2?") and never anything about
the machines beyond package names and versions.
"""
from __future__ import annotations

import gzip
import io
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ALLOWED_HOSTS = {"services.nvd.nist.gov", "www.cisa.gov", "raw.githubusercontent.com", "api.osv.dev", "api.msrc.microsoft.com", "api.first.org"}
USER_AGENT = "VMOS-vulnerability-check/1.0 (+https://github.com/pete-cole/VMOS)"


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
        self.opener = opener or urllib.request.build_opener(_SameList(self.allowed))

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
            req = urllib.request.Request(url, data=data, headers=hdr)
            try:
                with self.opener.open(req, timeout=self.timeout) as r:
                    if int(r.headers.get("Content-Length") or 0) > max_bytes:
                        raise FeedError("The answer is bigger than VMOS is willing to read.")
                    raw = _read(r, max_bytes)
                    if r.headers.get("Content-Encoding") == "gzip":
                        raw = _gunzip(raw, max_bytes)
                    return raw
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
