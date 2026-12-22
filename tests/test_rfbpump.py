"""The screen relay asks QEMU for the next picture itself (vmos/rfbpump.py), so a picture does not wait for the viewer's round trip.
It may only ever add requests: these tests feed it whole conversations in awkward chunk sizes and check that it follows them, adds a request only at a safe moment,
and switches itself off (leaving the relay a plain pass-through) when anything looks unfamiliar."""
import random
import struct

import pytest

from vmos import rfbpump
from vmos.rfbpump import RfbPump

W, H = 64, 48
PF = struct.pack(">BBBBHHHBBB3x", 32, 24, 0, 1, 255, 255, 255, 16, 8, 0)


# ---- the two sides of a conversation, as bytes
def hello_server(version=b"RFB 003.008\n"):
    return version


def hello_server_after_version(auth=2):
    return bytes([1, auth])


def server_init():
    name = b"QEMU (test)"
    return struct.pack(">HH", W, H) + PF + struct.pack(">I", len(name)) + name


def request(incremental=1, w=W, h=H):
    return struct.pack(">BBHHHH", 3, incremental, 0, 0, w, h)


def set_pixel_format():
    return b"\x00\x00\x00\x00" + PF


def set_encodings(*encs):
    return struct.pack(">BxH", 2, len(encs)) + b"".join(struct.pack(">i", e) for e in encs)


def rect(enc, w, h, payload=b"", x=0, y=0):
    return struct.pack(">HHHHi", x, y, w, h, enc) + payload


def update(*rects):
    return struct.pack(">BxH", 0, len(rects)) + b"".join(rects)


def compact(n):
    out = [n & 0x7F]
    n >>= 7
    if n:
        out[0] |= 0x80
        out.append(n & 0x7F)
        n >>= 7
        if n:
            out[1] |= 0x80
            out.append(n)
    return bytes(out)


def raw_rect(w=4, h=3):
    return rect(0, w, h, bytes(w * h * 4))


def tight_fill():
    return rect(7, 16, 16, b"\x80" + b"\x10\x20\x30")


def tight_jpeg(n=300):
    return rect(7, 32, 32, b"\x90" + compact(n) + bytes(n))


def tight_png(n=70000):
    return rect(-260, 32, 32, b"\xa0" + compact(n) + bytes(n))


def tight_copy_small():                      # 1x2 pixels: 6 bytes of data, under 12, so no length and no compression
    return rect(7, 1, 2, b"\x00" + bytes(6))


def tight_copy_big(n=1000):
    return rect(7, 20, 20, b"\x00" + compact(n) + bytes(n))


def tight_palette(colours=2):
    w, h = 16, 16
    size = ((w + 7) // 8) * h if colours == 2 else w * h
    body = b"\x41" + b"\x01" + bytes([colours - 1]) + bytes(3 * colours)
    return rect(7, w, h, body + (bytes(size) if size < 12 else compact(40) + bytes(40)))


def tight_gradient():
    return rect(7, 20, 20, b"\x40\x02" + compact(90) + bytes(90))


def zrle(n=500):
    return rect(16, 64, 64, struct.pack(">I", n) + bytes(n))


def hextile(w=40, h=20):
    tiles = b""
    for ty in range(0, h, 16):
        th = min(16, h - ty)
        for tx in range(0, w, 16):
            tw = min(16, w - tx)
            n = ((tx // 16) + (ty // 16)) % 4
            if n == 0:                       # raw tile
                tiles += b"\x01" + bytes(tw * th * 4)
            elif n == 1:                     # background only
                tiles += b"\x02" + bytes(4)
            elif n == 2:                     # background, foreground, 3 plain subrects
                tiles += b"\x0e" + bytes(4) + bytes(4) + b"\x03" + bytes(6)
            else:                            # coloured subrects
                tiles += b"\x1a" + bytes(4) + b"\x02" + bytes(2 * 6)
    return rect(5, w, h, tiles)


def rre():
    return rect(2, 30, 30, struct.pack(">I", 2) + bytes(4) + bytes(2 * 12))


def cursor(w=8, h=8):
    return rect(-239, w, h, bytes(w * h * 4) + bytes(((w + 7) // 8) * h), x=2, y=3)


def led():
    return rect(-261, 0, 0, b"\x02")


def ext_size():
    return rect(-308, W, H, struct.pack(">B3x", 1) + struct.pack(">IHHHHI", 0, 0, 0, W, H, 0))


def copyrect():
    return rect(1, 10, 10, struct.pack(">HH", 3, 4))


ALL_RECTS = [raw_rect, tight_fill, tight_jpeg, tight_png, tight_copy_small, tight_copy_big, tight_palette,
             lambda: tight_palette(5), tight_gradient, zrle, hextile, rre, cursor, led, ext_size, copyrect]


class Talk:
    """Plays a conversation into a pump the way the relay does, in the chunk sizes it is told."""

    def __init__(self, chunks=None, version=b"RFB 003.008\n", auth=2, **kw):
        self.p = RfbPump(**kw)
        self.rng = random.Random(7)
        self.chunks = chunks
        self.injected = []
        self.s(hello_server(version))
        self.c(version)
        self.s(hello_server_after_version(auth))
        self.c(bytes([auth]))
        if auth == 2:
            self.s(bytes(range(16)))
            self.c(bytes(16))
        if auth == 2 or version == b"RFB 003.008\n":
            self.s(b"\0\0\0\0")
        self.c(b"\x01")
        self.s(server_init())
        self.c(set_pixel_format() + set_encodings(1, 7, -260, 16, 0, -239, -223))
        self.c(request(0))

    def pieces(self, data):
        if not self.chunks:
            return [data]
        out, i = [], 0
        while i < len(data):
            n = self.rng.randint(1, self.chunks)
            out.append(data[i:i + n])
            i += n
        return out

    def c(self, data):
        for piece in self.pieces(data):
            self.p.client_data(piece)

    def s(self, data):
        out = b""
        for piece in self.pieces(data):
            out += self.p.server_data(piece)
        if out:
            self.injected.append(out)
        return out


@pytest.mark.parametrize("chunks", [None, 1, 7, 500])
def test_it_follows_every_kind_of_picture_whatever_the_chunk_size(chunks):
    t = Talk(chunks)
    for make in ALL_RECTS:
        before = t.p.updates
        t.s(update(make()))
        assert t.p.on, make
        assert t.p.updates == before + 1, make
        t.c(request())
    t.s(update(*[make() for make in ALL_RECTS]))
    assert t.p.on and t.p.updates == len(ALL_RECTS) + 1


def test_a_picture_that_is_cut_in_two_only_counts_when_it_is_whole():
    t = Talk()
    data = update(tight_jpeg(900), raw_rect())
    t.s(data[:-5])
    assert t.p.updates == 0
    t.s(data[-5:])
    assert t.p.updates == 1


def test_it_asks_for_the_next_picture_as_soon_as_one_has_gone_by():
    t = Talk()
    t.c(request())                                       # the viewer's own request, between two of its messages
    more = t.s(update(raw_rect()))
    assert more == b"\x03\x01" + struct.pack(">HHHH", 0, 0, W, H)


def test_the_request_it_adds_is_always_the_incremental_kind_whatever_the_viewer_last_sent():
    t = Talk()
    t.c(request(incremental=0, w=10, h=10))
    assert t.s(update(raw_rect()))[:2] == b"\x03\x01"


def test_it_never_cuts_into_a_message_the_viewer_is_in_the_middle_of_sending():
    t = Talk()
    t.c(request())
    key = struct.pack(">BBxxI", 4, 1, 0x61)
    t.p.client_data(key[:3])                             # half a key press has gone to QEMU
    assert t.s(update(raw_rect())) == b""
    t.p.client_data(key[3:])
    assert t.s(update(raw_rect())) != b""


def test_it_keeps_only_a_few_pictures_on_the_way_and_gets_going_again_when_the_viewer_answers():
    t = Talk(ahead=3)
    t.c(request())
    got = [bool(t.s(update(raw_rect()))) for _ in range(5)]
    assert got == [True, True, False, False, False]      # three or more unanswered: wait for the viewer
    t.c(request())
    assert t.s(update(raw_rect())) == b""                # one answered, one more arrived: still too many on the way
    for _ in range(4):
        t.c(request())                                   # the viewer catches up
    assert t.s(update(raw_rect())) != b""


def test_a_slower_link_lets_more_pictures_be_on_the_way(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(rfbpump.time, "monotonic", lambda: now[0])
    t = Talk(ahead=3)
    t.c(request())
    for _ in range(30):
        t.s(update(raw_rect()))
        now[0] += 0.150                                  # the viewer answers a picture 150 ms after it went by
        t.c(request())
    assert 5 <= t.p.ahead <= rfbpump.MOST
    for _ in range(30):                                  # on a quick link it comes back down
        t.s(update(raw_rect()))
        now[0] += 0.004
        t.c(request())
    assert t.p.ahead == 3


def test_a_jittery_link_still_gets_enough_pictures_on_the_way(monkeypatch):
    # A tunnel whose round trip moves around (here: 86, 86, 88, 114, 160 ms, repeating - the shape measured
    # on a real connection) rather than sitting at one steady number. Sizing the pipe off the quickest answer
    # alone would keep it pinned near the 86 ms end and starve on every slow tick; it should instead settle
    # on something nearer the slow end so the slow ticks do not stall.
    now = [100.0]
    monkeypatch.setattr(rfbpump.time, "monotonic", lambda: now[0])
    jitter_ms = [86, 86, 88, 114, 160]
    t = Talk(ahead=3)
    t.c(request())
    for i in range(30):
        t.s(update(raw_rect()))
        now[0] += jitter_ms[i % len(jitter_ms)] / 1000
        t.c(request())
    assert t.p.ahead >= 5                                 # not pinned near the 86 ms samples alone
    assert t.p.ahead <= rfbpump.MOST


def test_nothing_is_added_while_the_two_are_still_shaking_hands():
    p = RfbPump()
    assert p.server_data(b"RFB 003.008\n") == b""
    p.client_data(b"RFB 003.008\n")
    assert p.server_data(bytes([1, 2])) == b""
    assert p.on


@pytest.mark.parametrize("bad", [
    rect(1234, 4, 4),                                    # an encoding we do not know
    b"\x07",                                             # a message type we do not know
])
def test_anything_unfamiliar_turns_it_off_and_it_stays_off(bad):
    t = Talk()
    t.c(request())
    assert t.s(update(rect(0, 1, 1, bytes(4)))) != b""
    t.s(bad if bad[:1] == b"\x07" else update(bad))
    assert not t.p.on
    t.c(request())
    assert t.s(update(raw_rect())) == b""
    assert not t.p.on


def test_a_viewer_message_it_does_not_know_turns_it_off():
    t = Talk()
    t.p.client_data(b"\x63\x00\x00\x00")
    assert not t.p.on


def test_other_protocol_versions_are_left_alone():
    t = Talk(version=b"RFB 003.003\n", auth=1)
    assert not t.p.on
    assert t.s(update(raw_rect())) == b""


def test_a_refused_login_turns_it_off():
    p = RfbPump()
    p.server_data(b"RFB 003.008\n")
    p.client_data(b"RFB 003.008\n")
    p.server_data(bytes([1, 2]))
    p.client_data(b"\x02")
    p.server_data(bytes(16))
    p.client_data(bytes(16))
    p.server_data(b"\0\0\0\1")
    assert not p.on


def test_when_the_picture_changes_size_and_format_it_keeps_following():
    t = Talk()
    t.c(request())
    t.s(update(ext_size()))
    t.c(struct.pack(">BxHHBxIHHHHI", 251, 640, 480, 1, 0, 0, 0, 640, 480, 0))      # SetDesktopSize, one screen (stand-in fields)
    pf16 = struct.pack(">BBBBHHHBBB3x", 16, 16, 0, 1, 31, 63, 31, 11, 5, 0)
    t.c(b"\x00\x00\x00\x00" + pf16)
    t.s(update(rect(0, 2, 2, bytes(2 * 2 * 2)), rect(7, 4, 4, b"\x80" + bytes(2))))   # now 2 bytes a pixel, tight pixels 2 bytes too
    assert t.p.on


def test_tight_pixels_are_three_bytes_in_the_usual_format_and_the_full_size_otherwise():
    t = Talk()
    assert t.p.tpix == 3 and t.p.bpp == 4
    pf16 = struct.pack(">BBBBHHHBBB3x", 16, 16, 0, 1, 31, 63, 31, 11, 5, 0)
    t.c(b"\x00\x00\x00\x00" + pf16)
    assert t.p.tpix == 2 and t.p.bpp == 2


def test_clipboard_and_other_viewer_messages_are_stepped_over():
    t = Talk(chunks=3)
    t.c(struct.pack(">B3xI", 6, 11) + b"hello world")
    t.c(struct.pack(">B3xi", 6, -20) + bytes(20))        # extended clipboard
    t.c(struct.pack(">BBHII", 255, 0, 1, 0x61, 30))      # QEMU extended key event
    t.c(struct.pack(">BBxxI", 4, 1, 0x61))
    t.c(struct.pack(">BBHHH", 5, 1, 10, 20, 0)[:6])
    t.c(request())
    assert t.p.on
    assert t.s(update(raw_rect())) != b""


def test_it_can_be_switched_off(monkeypatch):
    t = Talk(enabled=False)
    t.c(request())
    assert t.s(update(raw_rect())) == b""
    assert t.p.updates == 0


def test_a_burst_of_updates_in_one_chunk_is_counted_and_answered_once():
    t = Talk(ahead=8)
    t.c(request())
    more = t.s(update(raw_rect()) + update(raw_rect()) + update(raw_rect()))
    assert t.p.updates == 3
    assert more.count(b"\x03\x01") == 1
