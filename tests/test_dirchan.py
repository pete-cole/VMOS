"""The conversation with the directory server's agent. The guest is untrusted: only well-formed answers to questions VMOS asked are accepted."""
import json
import os
import socket
import tempfile
import threading
import time

import pytest

from vmos.dirchan import MAX_LINE, ChanError, Channel


class FakeAgent:
    """A unix-socket server that plays the guest agent; `script(req, send)` decides what to say."""

    def __init__(self, script):
        self.dir = tempfile.mkdtemp(prefix="dc-")
        self.path = os.path.join(self.dir, "ctl")
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(self.path)
        self.srv.listen(1)
        self.script, self.conn, self.seen = script, None, []
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        try:
            self.conn, _ = self.srv.accept()
        except OSError:
            return
        buf = b""
        while True:
            try:
                d = self.conn.recv(65536)
            except OSError:
                return
            if not d:
                return
            buf += d
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                req = json.loads(line)
                self.seen.append(req)
                self.script(req, self.send)

    def send(self, obj=None, raw=None):
        self.conn.sendall(raw if raw is not None else (json.dumps(obj) + "\n").encode())

    def close(self):
        for s in (self.conn, self.srv):
            try:
                s and s.close()
            except OSError:
                pass


@pytest.fixture
def pair():
    made = []

    def make(script):
        a = FakeAgent(script)
        c = Channel(a.path)
        assert c.connect(3)
        made.append((a, c))
        return a, c
    yield make
    for a, c in made:
        c.close()
        a.close()


def echo(req, send):
    send({"id": req["id"], "ok": True, "result": {"cmd": req["cmd"], "args": req["args"]}})


def test_a_request_gets_its_own_answer(pair):
    a, c = pair(echo)
    assert c.request("hello", {"x": 1}) == {"cmd": "hello", "args": {"x": 1}}
    assert [r["id"] for r in a.seen] == [1] and a.seen[0]["cmd"] == "hello"


def test_not_connected_is_down_not_a_crash():
    c = Channel("/nonexistent/socket")
    assert c.connect(0.3) is False
    with pytest.raises(ChanError) as e:
        c.request("hello")
    assert e.value.code == "down"


def test_the_guests_errors_come_back_in_words_with_a_known_code(pair):
    def script(req, send):
        code = {"a": "bad", "b": "busy", "c": "weird"}.get(req["cmd"], "failed")
        send({"id": req["id"], "ok": False, "error": "x" * 900 if req["cmd"] == "long" else "That did not work.", "code": code})
    _, c = pair(script)
    for cmd, want in (("a", "bad"), ("b", "busy"), ("c", "failed")):
        with pytest.raises(ChanError) as e:
            c.request(cmd)
        assert e.value.code == want and str(e.value) == "That did not work."                    # an invented code is treated as a plain failure
    with pytest.raises(ChanError) as e:
        c.request("long")
    assert len(str(e.value)) == 400


def test_junk_and_unasked_answers_are_ignored(pair):
    def script(req, send):
        send(raw=b"not json at all\n")
        send(raw=b"[1,2,3]\n")
        send({"id": True, "ok": True, "result": {"evil": 1}})                      # a boolean is not an id
        send({"id": req["id"] + 100, "ok": True, "result": {"evil": 2}})          # an answer to nothing VMOS asked
        send({"id": req["id"], "ok": "yes", "result": {"evil": 3}})               # ok must be a real boolean
        send({"id": req["id"], "ok": True, "result": {"good": 1}})
    _, c = pair(script)
    assert c.request("hello") == {"good": 1}


def test_a_result_that_is_not_an_object_is_an_empty_one(pair):
    def script(req, send):
        send({"id": req["id"], "ok": True, "result": ["a", "list"]})
    _, c = pair(script)
    assert c.request("hello") == {}


def test_progress_events_reach_the_caller_trimmed_and_checked(pair):
    def script(req, send):
        send({"id": req["id"], "event": "progress", "step": "s" * 100, "msg": "m" * 500})
        send({"id": req["id"], "event": "progress", "step": 5, "msg": "ignored: step is not text"})
        send({"id": req["id"], "ok": True, "result": {}})
    _, c = pair(script)
    got = []
    c.request("provision", on_event=lambda s, m: got.append((s, m)))
    assert got == [("s" * 40, "m" * 200)]


def test_a_callback_that_raises_does_not_break_the_reply(pair):
    def script(req, send):
        send({"id": req["id"], "event": "progress", "step": "a", "msg": "b"})
        send({"id": req["id"], "ok": True, "result": {"done": True}})
    _, c = pair(script)

    def boom(s, m):
        raise RuntimeError("nope")
    assert c.request("x", on_event=boom) == {"done": True}


def test_no_answer_is_a_timeout(pair):
    _, c = pair(lambda req, send: None)
    t = time.monotonic()
    with pytest.raises(ChanError) as e:
        c.request("slow", timeout=0.6)
    assert e.value.code == "timeout" and time.monotonic() - t < 3


def test_the_guest_hanging_up_ends_waiting_requests_at_once(pair):
    a, c = pair(lambda req, send: a.conn.close())
    t = time.monotonic()
    with pytest.raises(ChanError) as e:
        c.request("x", timeout=20)
    assert e.value.code == "down" and time.monotonic() - t < 5
    with pytest.raises(ChanError):
        c.request("y")


def test_an_oversized_request_is_refused_before_it_is_sent(pair):
    a, c = pair(echo)
    with pytest.raises(ChanError) as e:
        c.request("big", {"blob": "x" * (MAX_LINE + 10)})
    assert e.value.code == "bad" and a.seen == []


def test_an_endless_line_from_the_guest_drops_the_connection(pair):
    def script(req, send):
        for _ in range(40):
            try:
                send(raw=b"x" * 65536)
            except OSError:
                return
    _, c = pair(script)
    with pytest.raises(ChanError) as e:
        c.request("flood", timeout=10)
    assert e.value.code == "down"


def test_several_requests_at_once_each_get_their_own_answer(pair):
    def script(req, send):
        time.sleep(0.05 * (5 - req["args"]["n"]))                                   # answers come back in the opposite order
        send({"id": req["id"], "ok": True, "result": {"n": req["args"]["n"]}})
    _, c = pair(lambda req, send: threading.Thread(target=script, args=(req, send), daemon=True).start())
    out = {}
    ts = [threading.Thread(target=lambda n=n: out.__setitem__(n, c.request("x", {"n": n})["n"])) for n in range(1, 5)]
    [t.start() for t in ts]
    [t.join(10) for t in ts]
    assert out == {1: 1, 2: 2, 3: 3, 4: 4}
