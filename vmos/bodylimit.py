"""How much a request may send before it is answered.

Without this, whatever a request sent was read into memory whole before the program looked at it at all: the pages' doors take what they are sent as one piece, and that piece is read
before the sign-in is checked. Anybody who could reach a door (the sign-in pages are open to the public address) could make the server hold as much as they cared to send, and a server
short of memory loses the machines that are running on it.

Now one place counts what is read, for every door, and stops at a limit:

  * anybody (nobody signed in, a person at the portal, a visitor of the Public Preview, a phone): SMALL. Everything such a request has any reason to send is far smaller.
  * a signed-in administrator's console: ADMIN, and more for the few doors that take a whole file as one piece (BIG: the saved set-up to restore, the zip of Windows policy templates),
    each as much as that door's own limit allows.
  * the doors that count for themselves (the check-in programs and the watchers, SELF: a key that is looked at before anything is read, or a first message of at most 4 KB) and the
    uploads, which check the sign-in first and write what arrives away piece by piece (STREAMED: a disc into the image library on a drive; files on their way into a machine into the
    memory-backed staging folder), are left exactly as they were. They have limits of their own (64 GB a disc, 512 MB an upload or a drop), and that much is what they are for.

Screens (WebSockets) and plain page requests (GET) never pass through the counting at all.

A request that says how long it is and is too long is answered at once: the program reads nothing of it. One that does not say is read up to the limit and no further. The answer is
413 with a line in plain words, whatever the layers inside make of the interruption (some turn it into "there was an error parsing the body").

What this does not do. It is no defence against thousands of connections at once, each within its limit: that is a different kind of attack, and the layer in front (Cloudflare) is the
place for it. And it does not bound the uploads: somebody who is signed in and may send files into a machine (a person at the portal, a Public Preview visitor with a machine it was
given) can start one upload after another, each within its 512 MB, and they are held in memory until they are written or the machine stops.
"""
from __future__ import annotations

import re

from starlette.exceptions import HTTPException

SMALL = 1 << 20                       # anybody: a megabyte. The largest thing a person at the portal sends is a list of up to 200 file names
ADMIN = 16 << 20                      # an administrator's console: forms and policies are a few hundred kilobytes at the very most
SLACK = 64 << 10                      # what a door's own limit for one field is given on top, for the rest of what is sent with it
STREAMED = re.compile(r"^/api/(?:images/[^/]+|vms/[^/]+/fs/upload/[^/]+|drop/[^/]+|portal/drop/[^/]+)\Z")          # PUT: an upload. Sign-in checked first, written away as it arrives, own limit
SELF = frozenset(("/agent/enrol", "/agent/domain", "/agent/checkin", "/smart/enrol", "/smart/enrol/auto", "/smart/report"))         # POST: counts for itself (a key looked at first and its own limit, or 4 KB for the first message)
QUIET = ("GET", "HEAD", "OPTIONS")    # nothing is read of these

TOO_MUCH = "That is more than Yado One takes in at once here."
SIGNED_OUT = TOO_MUCH + " If you were signed out meanwhile, sign in again and try once more."


class TooMuch(HTTPException):
    """Raised into whoever is reading the request when the limit is passed."""

    def __init__(self, text: str = TOO_MUCH):
        super().__init__(413, text)


def limit_for(method: str, path: str, admin: bool, big: dict | None = None) -> int | None:
    """The most a request may send here, or None for a door that is left to its own limit. big: {path: limit} for the doors that take a whole file as one piece (administrators only)."""
    if method in QUIET:
        return None
    if method == "PUT" and STREAMED.match(path):
        return None
    if method == "POST" and path in SELF:
        return None
    if not admin:
        return SMALL
    return max(ADMIN, (big or {}).get(path, 0))


class BodyLimit:
    """ASGI middleware. admin(scope) says whether the request comes from a signed-in administrator's console; big is {path: limit}. Put it inside the layer that screens requests, so that
    its answers get that layer's headers and what that layer turns away is never counted at all."""

    def __init__(self, app, admin=None, big: dict | None = None):
        self.app, self.admin, self.big = app, admin or (lambda scope: False), big if big is not None else {}

    @staticmethod
    async def _refuse(send, text: str):
        import json
        body = json.dumps({"error": text, "code": "too-much"}).encode()
        await send({"type": "http.response.start", "status": 413,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()), (b"cache-control", b"no-store"), (b"x-content-type-options", b"nosniff")]})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("method") in QUIET:
            return await self.app(scope, receive, send)
        method, path = scope.get("method", ""), scope.get("path", "")
        if limit_for(method, path, True, self.big) is None:                  # (asked first without looking at who it is: most requests that send anything much are these)
            return await self.app(scope, receive, send)
        try:
            who = bool(self.admin(scope))
        except Exception:  # noqa: BLE001 (not knowing who it is means: anybody)
            who = False
        most = limit_for(method, path, who, self.big)
        text = TOO_MUCH if who else SIGNED_OUT
        stated = None
        for k, v in scope.get("headers", []):
            if k.lower() == b"content-length":
                try:
                    stated = int(v)
                except ValueError:
                    stated = None
        if stated is not None and stated > most:
            return await self._refuse(send, text)                             # it says itself that it is too much: not a byte of it is read
        st = {"got": 0, "over": False, "started": False, "answered": False}

        async def recv():
            if st["over"]:
                raise TooMuch(text)
            m = await receive()
            if m.get("type") == "http.request":
                st["got"] += len(m.get("body") or b"")
                if st["got"] > most:
                    st["over"] = True
                    raise TooMuch(text)
            return m

        async def out(m):
            if st["over"] and not st["started"]:
                if not st["answered"]:                                        # whatever the layers inside make of the interruption, this is what is sent
                    st["answered"] = True
                    await self._refuse(send, text)
                return
            if m.get("type") == "http.response.start":
                st["started"] = True
            await send(m)

        try:
            await self.app(scope, recv, out)
        except Exception:
            if not st["over"] or st["started"]:
                raise
        if st["over"] and not st["started"] and not st["answered"]:
            st["answered"] = True
            await self._refuse(send, text)
