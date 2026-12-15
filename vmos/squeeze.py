"""Smaller pages on the wire: gzip for text that is sent as one piece (the program's own JavaScript and style sheets, the pages, and the JSON the screens ask for).

Nothing else is touched. Files that are already compressed (pictures, fonts, the phone app, the guide's PDF), anything sent in parts or by range, anything that streams, and anything that
already says how it is encoded go through exactly as they were. The answer for a file that does not change (a script, a style sheet) is kept for the next visitor, so it is squeezed once.
"""
from __future__ import annotations

import gzip
from collections import OrderedDict

MIN_BYTES = 1024                                                     # smaller than this is not worth the trouble
MAX_BYTES = 16 << 20                                                 # nor is anything bigger than this held in memory at once
KEEP_BYTES = 12 << 20                                                # what the cache of squeezed files may hold in all
LEVEL = 5
KINDS = (b"application/json", b"application/javascript", b"text/javascript", b"text/css", b"text/html", b"text/plain", b"image/svg+xml", b"application/xml", b"text/xml", b"application/manifest+json")


def squeezable(content_type: bytes) -> bool:
    ct = (content_type or b"").split(b";", 1)[0].strip().lower()
    return ct in KINDS


class Squeeze:
    """ASGI middleware. Put it outermost, so it sees what the browser would have received."""

    def __init__(self, app, level: int = LEVEL):
        self.app, self.level = app, level
        self.kept: OrderedDict = OrderedDict()                       # (path, validator) -> gzip bytes, for files that carry one
        self.kept_size = 0

    def _keep(self, key, data: bytes):
        if len(data) > KEEP_BYTES // 4:
            return
        old = self.kept.pop(key, None)
        if old is not None:
            self.kept_size -= len(old)
        self.kept[key] = data
        self.kept_size += len(data)
        while self.kept_size > KEEP_BYTES and self.kept:
            _, gone = self.kept.popitem(last=False)
            self.kept_size -= len(gone)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("method") != "GET":
            return await self.app(scope, receive, send)
        req = {k.lower(): v for k, v in scope.get("headers", [])}
        if b"gzip" not in req.get(b"accept-encoding", b"").lower() or b"range" in req:
            return await self.app(scope, receive, send)
        held, chunks, state = [None], [], {"through": False}
        path = scope.get("path", "")

        async def out(msg):
            if state["through"]:
                return await send(msg)
            if msg["type"] == "http.response.start":
                h = {k.lower(): v for k, v in msg.get("headers", [])}
                try:
                    size = int(h.get(b"content-length", b"-1"))
                except ValueError:
                    size = -1
                if (msg.get("status") == 200 and squeezable(h.get(b"content-type", b"")) and MIN_BYTES <= size <= MAX_BYTES
                        and b"content-encoding" not in h and b"content-range" not in h):
                    held[0] = msg
                    return
                state["through"] = True
                return await send(msg)
            if held[0] is None:
                return await send(msg)
            if msg["type"] != "http.response.body":                  # something unusual (a file handed to the server to send): let it go as it is
                start, held[0] = held[0], None
                state["through"] = True
                await send(start)
                return await send(msg)
            chunks.append(msg.get("body", b""))
            if msg.get("more_body"):
                return
            body, start, held[0] = b"".join(chunks), held[0], None
            hdr = {k.lower(): v for k, v in start.get("headers", [])}
            validator = hdr.get(b"etag") or hdr.get(b"last-modified")
            key = (path, validator, len(body)) if validator else None
            data = self.kept.get(key) if key else None
            if data is None:
                data = gzip.compress(body, self.level, mtime=0)
                if key:
                    self._keep(key, data)
            state["through"] = True
            if len(data) >= len(body):                                # it did not get smaller: send it as it was
                start["headers"] = [(k, v) for k, v in start["headers"] if k.lower() != b"content-length"] + [(b"content-length", str(len(body)).encode())]
                await send(start)
                return await send({"type": "http.response.body", "body": body})
            heads = []
            for k, v in start["headers"]:
                lk = k.lower()
                if lk == b"content-length":
                    continue
                if lk == b"etag" and not v.startswith(b"W/"):
                    v = b"W/" + v                                       # the compressed bytes are not the file's bytes
                if lk == b"vary":
                    v = v if b"accept-encoding" in v.lower() else v + b", Accept-Encoding"
                heads.append((k, v))
            if not any(k.lower() == b"vary" for k, _ in heads):
                heads.append((b"vary", b"Accept-Encoding"))
            heads += [(b"content-encoding", b"gzip"), (b"content-length", str(len(data)).encode())]
            start["headers"] = heads
            await send(start)
            await send({"type": "http.response.body", "body": data})

        await self.app(scope, receive, out)
