"""Keeps QEMU's screen server busy so the picture does not wait for the viewer's round trip.

QEMU's VNC server answers one request with one update, then waits for the next request.
A viewer asks for the next picture only after it has received and drawn the last one, so
every picture costs a full round trip of the link. Over a tunnel (about 90 ms) that is
roughly seven pictures a second, however fast Windows draws; moving a window looks
laggy while the mouse, which the browser draws itself, stays smooth.

This object sits beside the screen relay and only *adds* requests. Every byte still goes
both ways exactly as it was. It follows the conversation just closely enough to know
(a) when a whole picture has gone past on its way to the viewer and (b) when the viewer
is between two of its own messages. At that moment, if the viewer has fewer than
`AHEAD` unanswered pictures on the way, it writes one more "send me what changed"
request to QEMU. QEMU is next to us, so the next picture is ready after its own
refresh tick instead of after the round trip. The viewer's own requests still arrive and
still count: they are how we know it has drawn a picture, which keeps the pictures on
the way to a few and lets QEMU merge changes when a viewer cannot keep up.

If the conversation ever looks different from what we understand (an unknown message,
a different protocol version, a bug), `on` turns off for that connection and the relay
carries on as a plain pass-through. Nothing here can change what the viewer receives.
"""
import os
import struct
import time
from collections import deque

AHEAD = max(2, int(os.environ.get("VMOS_RFB_AHEAD", "3")))      # pictures allowed on the way before the viewer has answered one
MOST = 8                                                         # however slow the link is, never more than this many
TICK = 0.033                                                     # QEMU makes a new picture at most this often
ENABLED = os.environ.get("VMOS_RFB_PUMP", "1") != "0"


class _Stop(Exception):
    """Something we do not understand: stop following this connection."""


class _Feed:
    """Feeds chunks of bytes to a generator that asks for `n` bytes, to `("skip", n)` bytes, or to `("wait", fn)`."""

    def __init__(self, gen):
        self.gen = gen
        self.dead = False
        self.buf = bytearray()
        self.left = 0
        self.skipping = False
        self.wait = None
        self._ask(next(gen))
        self._advance()

    def _ask(self, req):
        self.wait = None
        if isinstance(req, tuple):
            if req[0] == "wait":
                self.wait = req[1]
                return
            self.skipping, self.left = True, req[1]
        else:
            self.skipping, self.left = False, req
            self.buf = bytearray()

    def _advance(self):
        """Run the generator on while what it asked for is already in hand."""
        while True:
            if self.wait is not None:
                if not self.wait():
                    return
                self._ask(self.gen.send(None))
            elif self.left == 0:
                self._ask(self.gen.send(None if self.skipping else bytes(self.buf)))
            else:
                return

    def feed(self, data):
        if self.dead:
            return
        try:
            self._advance()
            i, n = 0, len(data)
            while i < n:
                if self.wait is not None:
                    raise _Stop("bytes arrived out of turn")
                take = min(self.left, n - i)
                if not self.skipping and take:
                    self.buf += data[i:i + take]
                self.left -= take
                i += take
                if self.left == 0:
                    self._advance()
        except Exception:                    # _Stop, StopIteration, a struct error: whatever it is, stop following
            self.dead = True


def _compact():
    b = (yield 1)[0]
    n = b & 0x7F
    if b & 0x80:
        b = (yield 1)[0]
        n |= (b & 0x7F) << 7
        if b & 0x80:
            b = (yield 1)[0]
            n |= b << 14
    return n


class RfbPump:
    def __init__(self, ahead=AHEAD, enabled=ENABLED):
        self.ahead = ahead
        self.on = enabled
        self.client_ver = None
        self.sectype = None
        self.established = False
        self.boundary = False               # the viewer is between two messages
        self.template = None                # the viewer's last "send me the changes" request
        self.pending = deque()              # when each picture went by that the viewer has not yet asked past
        self.delays = deque(maxlen=24)      # how long recent pictures took to be answered: the link plus drawing
        self.updates = 0                    # pictures seen in all
        self.sent = 0                       # requests we added
        self.bpp = 4
        self.tpix = 3
        self._done = 0
        self._srv = _Feed(self._server())
        self._cli = _Feed(self._client())

    # ---- what the relay calls
    def client_data(self, data):
        """Call with the bytes the viewer sent, before they are written to QEMU."""
        if not self.on:
            return
        self._cli.feed(data)
        if self._cli.dead:
            self.on = False

    def server_data(self, data):
        """Call with the bytes QEMU sent. Returns bytes to write to QEMU as well (usually empty)."""
        if not self.on:
            return b""
        self._done = 0
        self._srv.feed(data)
        if self._srv.dead:
            self.on = False
            return b""
        if not self._done:
            return b""
        self.updates += self._done
        now = time.monotonic()
        for _ in range(self._done):
            self.pending.append(now)
        while len(self.pending) > 2 * MOST:
            self.pending.popleft()
        if (self.established and self.boundary and self.template is not None
                and len(self.pending) < self.ahead):
            self.sent += 1
            return self.template
        return b""

    # ---- bookkeeping
    def _pixel_format(self, pf):
        bits, depth, true = pf[0], pf[1], pf[3]
        rmax, gmax, bmax = struct.unpack(">HHH", pf[4:10])
        self.bpp = max(1, bits // 8)
        self.tpix = 3 if (bits == 32 and depth == 24 and true and rmax == gmax == bmax == 255) else self.bpp

    def _request(self, d):
        # d: incremental flag, x, y, w, h (9 bytes) of one of the viewer's own requests; it asks for the
        # next picture only once it has drawn the last, so it tells us a picture has arrived
        self.template = b"\x03\x01" + d[1:9]
        if self.pending:
            self.delays.append(time.monotonic() - self.pending.popleft())
            # enough pictures on the way to cover a slow-but-not-worst-case answer lately, and one more.
            # A link with real variation (a tunnel whose round trip moves around rather than sitting still)
            # answers quickly most of the time and slowly sometimes; sizing this off the quickest answer
            # alone keeps the pipe too shallow for the slow moments, so pictures arrive in a late burst
            # instead of steadily (seen as a stale cursor still on screen when the new one is drawn, or a
            # drag that only catches a fragment of the motion). The third-quickest-of-four, instead of the
            # quickest, covers that without ballooning on one freak outlier.
            d_sorted = sorted(self.delays)
            typical_slow = d_sorted[(3 * (len(d_sorted) - 1)) // 4]
            self.ahead = max(AHEAD, min(MOST, int(typical_slow / TICK) + 2))

    # ---- the viewer's side of the conversation
    def _client(self):
        v = yield 12
        if v not in (b"RFB 003.008\n", b"RFB 003.007\n"):
            raise _Stop("version")
        self.client_ver = v
        self.sectype = (yield 1)[0]
        if self.sectype == 2:
            yield 16
        elif self.sectype != 1:
            raise _Stop("security")
        yield 1                              # ClientInit
        while True:
            self.boundary = self.established
            t = (yield 1)[0]
            self.boundary = False
            if t == 3:
                self._request((yield 9))
            elif t == 5:
                yield ("skip", 5)
            elif t == 4:
                yield ("skip", 7)
            elif t == 0:
                d = yield 19
                self._pixel_format(d[3:19])
            elif t == 2:
                d = yield 3
                yield ("skip", 4 * struct.unpack(">H", d[1:3])[0])
            elif t == 6:
                d = yield 7
                yield ("skip", abs(struct.unpack(">i", d[3:7])[0]))
            elif t == 150:
                yield ("skip", 9)
            elif t == 248:
                d = yield 8
                yield ("skip", d[7])
            elif t == 251:
                d = yield 7
                yield ("skip", 16 * d[5])
            elif t == 255:
                s = (yield 1)[0]
                if s == 0:
                    yield ("skip", 10)
                elif s == 1:
                    d = yield 2
                    if struct.unpack(">H", d)[0] == 2:
                        yield ("skip", 6)
                else:
                    raise _Stop("qemu message")
            else:
                raise _Stop("client message %d" % t)

    # ---- QEMU's side of the conversation
    def _server(self):
        v = yield 12
        if v[:4] != b"RFB ":
            raise _Stop("not RFB")
        yield ("wait", lambda: self.client_ver is not None)
        n = (yield 1)[0]
        if n == 0:
            raise _Stop("refused")
        yield n
        yield ("wait", lambda: self.sectype is not None)
        if self.sectype == 2:
            yield 16
        if self.sectype == 2 or self.client_ver == b"RFB 003.008\n":
            if (yield 4) != b"\0\0\0\0":
                raise _Stop("security failed")
        d = yield 24
        self._pixel_format(d[4:20])
        yield ("skip", struct.unpack(">I", d[20:24])[0])
        self.established = True
        while True:
            t = (yield 1)[0]
            if t == 0:
                d = yield 3
                count = struct.unpack(">H", d[1:3])[0]
                if count == 0xFFFF:
                    raise _Stop("last-rect updates")
                for _ in range(count):
                    yield from self._rect()
                self._done += 1
            elif t == 1:
                d = yield 5
                yield ("skip", 6 * struct.unpack(">H", d[3:5])[0])
            elif t == 2:
                pass
            elif t == 3:
                d = yield 7
                yield ("skip", abs(struct.unpack(">i", d[3:7])[0]))
            elif t == 255:
                s = (yield 1)[0]
                if s != 1:
                    raise _Stop("qemu message")
                op = struct.unpack(">H", (yield 2))[0]
                if op == 2:
                    yield ("skip", struct.unpack(">I", (yield 4))[0])
            else:
                raise _Stop("server message %d" % t)

    def _rect(self):
        r = yield 12
        _x, _y, w, h, e = struct.unpack(">HHHHi", r)
        bpp = self.bpp
        if e == 0:
            yield ("skip", w * h * bpp)
        elif e == 1:
            yield ("skip", 4)
        elif e == 2:
            d = yield 4
            yield ("skip", bpp + struct.unpack(">I", d)[0] * (bpp + 8))
        elif e == 5:
            yield from self._hextile(w, h)
        elif e in (6, 16):
            yield ("skip", struct.unpack(">I", (yield 4))[0])
        elif e in (7, -260):
            yield from self._tight(w, h, e == -260)
        elif e in (-223, -258, -259, -257, -224):
            pass
        elif e == -261:
            yield ("skip", 1)
        elif e == -239:
            yield ("skip", w * h * bpp + ((w + 7) // 8) * h)
        elif e == -314:
            if struct.unpack(">i", (yield 4))[0] != 0:
                raise _Stop("compressed alpha cursor")
            yield ("skip", w * h * 4)
        elif e == -308:
            d = yield 4
            yield ("skip", 16 * d[0])
        else:
            raise _Stop("encoding %d" % e)

    def _tight(self, w, h, png):
        c = (yield 1)[0]
        kind = c >> 4
        if kind == 8:
            yield ("skip", self.tpix)
        elif kind == 9 or (kind == 10 and png):
            yield ("skip", (yield from _compact()))
        elif kind <= 7:
            filt = (yield 1)[0] if kind & 4 else 0
            if filt == 1:
                colours = (yield 1)[0] + 1
                yield ("skip", colours * self.tpix)
                size = ((w + 7) // 8) * h if colours == 2 else w * h
            elif filt in (0, 2):
                size = w * h * self.tpix
            else:
                raise _Stop("tight filter")
            if size < 12:
                yield ("skip", size)
            else:
                yield ("skip", (yield from _compact()))
        else:
            raise _Stop("tight type")

    def _hextile(self, w, h):
        bpp = self.bpp
        for ty in range(0, h, 16):
            th = min(16, h - ty)
            for tx in range(0, w, 16):
                tw = min(16, w - tx)
                s = (yield 1)[0]
                if s & 1:
                    yield ("skip", tw * th * bpp)
                    continue
                lead = (bpp if s & 2 else 0) + (bpp if s & 4 else 0)
                if s & 8:
                    if lead:
                        yield ("skip", lead)
                    count = (yield 1)[0]
                    yield ("skip", count * (2 + (bpp if s & 16 else 0)))
                elif lead:
                    yield ("skip", lead)
