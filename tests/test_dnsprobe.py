"""Asking a name server one real question before a Windows patch (vmos/vuln/dnsprobe.py), against a small real UDP name server on this computer, and the plain words for Windows Update errors."""
import socket
import struct
import threading

import pytest

from vmos import winjob
from vmos.vuln import dnsprobe


class NameServer(threading.Thread):
    """Answers every question the way `mode` says: 'ok' (one address), 'nxdomain', 'refused', 'empty' (no records), 'wrong' (a reply to another question), 'silent'."""
    def __init__(self, mode):
        super().__init__(daemon=True)
        self.mode, self.sock, self.asked = mode, socket.socket(socket.AF_INET, socket.SOCK_DGRAM), []
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port, self.stop = self.sock.getsockname()[1], False

    def run(self):
        while not self.stop:
            try:
                data, src = self.sock.recvfrom(512)
            except OSError:
                continue
            self.asked.append(data)
            if self.mode == "silent":
                continue
            ident = struct.unpack(">H", data[:2])[0]
            q = data[12:]
            if self.mode == "wrong":
                ident ^= 0x5555
            rcode = {"nxdomain": 3, "refused": 5}.get(self.mode, 0)
            an = 1 if self.mode in ("ok", "wrong") else 0
            head = struct.pack(">HHHHHH", ident, 0x8180 | rcode, 1, an, 0, 0)
            ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([13, 107, 4, 50]) if an else b""
            self.sock.sendto(head + q + ans, src)


@pytest.fixture
def ns(monkeypatch):
    made = []

    def make(mode):
        s = NameServer(mode)
        s.start()
        made.append(s)
        real = socket.socket.sendto
        monkeypatch.setattr(socket.socket, "sendto", lambda self, data, addr: real(self, data, ("127.0.0.1", s.port)) if addr[1] == 53 else real(self, data, addr))
        return s
    yield make
    for s in made:
        s.stop = True


def test_a_name_server_that_answers_with_an_address_is_ok_and_was_asked_for_the_windows_update_name(ns):
    s = ns("ok")
    ok, why = dnsprobe.ask("127.0.0.1", timeout=1)
    assert ok and why == "answered"
    q = s.asked[0]
    assert b"\x08download\x0dwindowsupdate\x03com\x00" in q and q[2:4] == b"\x01\x00"                  # asks for the name, and asks the server to look it up (recursion desired)


@pytest.mark.parametrize("mode,words", [("nxdomain", "no such name"), ("refused", "refused"), ("empty", "no address"), ("wrong", "not for this question"), ("silent", "no answer")])
def test_every_way_a_name_server_can_fail_is_told_apart_in_plain_words(ns, mode, words):
    ns(mode)
    ok, why = dnsprobe.ask("127.0.0.1", timeout=0.6)
    assert not ok and words in why, why


def test_probe_stops_at_the_first_server_that_answers_and_reports_the_ones_that_did_not():
    seen = []

    def asker(server, name, timeout):
        seen.append(server)
        return (server == "8.8.8.8", "answered" if server == "8.8.8.8" else "no answer")
    got = dnsprobe.probe(["9.9.9.9", "8.8.8.8", "1.1.1.1"], asker=asker)
    assert [r["server"] for r in got] == ["9.9.9.9", "8.8.8.8"] and [r["ok"] for r in got] == [False, True] and seen == ["9.9.9.9", "8.8.8.8"]


def test_a_bad_address_never_raises():
    assert dnsprobe.ask("not-an-address") == (False, "not an address")


@pytest.mark.parametrize("code", ["0x8024402C", "0x8024402c", "0x80072EE7"])
def test_the_lookup_error_is_explained_with_what_to_check_and_keeps_what_windows_said(code):
    out = winjob.explain_error(f"Windows Update could not be asked for updates: Exception from HRESULT: {code}")
    assert out.startswith("Windows could not look up the names of the update servers") and "nothing was installed" in out
    assert "nslookup download.windowsupdate.com 9.9.9.9" in out and "netsh winhttp reset proxy" in out and code in out


def test_other_known_codes_have_their_own_words_and_unknown_text_is_left_alone():
    assert "did not answer in time" in winjob.explain_error("x 0x80072EE2")
    assert "could not connect" in winjob.explain_error("x 0x80072EFD")
    assert "switched off inside the machine" in winjob.explain_error("Exception from HRESULT: 0x80070422")
    assert "wrong clock" in winjob.explain_error("0x80072F8F")
    assert winjob.explain_error("1 update(s) did not install.") == "1 update(s) did not install."
    assert winjob.explain_error("Exception from HRESULT: 0x80071234") == "Exception from HRESULT: 0x80071234"
    assert winjob.explain_error("") == "" and winjob.explain_error(None) == ""
