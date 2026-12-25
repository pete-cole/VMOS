"""The doors the computers outside Yado One use (/agent/script, /agent/enrol, /agent/checkin), tried the way requests really arrive.

They are open to whoever can reach the server, its public address included, so these tests look at three things. How a request reached the server: straight from the computer, through the
public address, or handed on by some other program (the web server then has the address from a header), and what its address is taken for in each case. Whose key it is, before anything that
was sent is read. And how much is read. The first part runs the program's own doors with made-up addresses; the second starts the real web server (uvicorn, with its own handling of forwarded
addresses, as `vmos serve` starts it) and talks to it over real connections; the last runs the real Linux check-in program against it over its pinned connection, with nothing replaced.

Not tried here: Cloudflare itself ("as Cloudflare hands it on" below is what its documentation says it sends, the visitor's real address last in X-Forwarded-For and its own marks, put on a
request by hand); Windows PowerShell 5.1 and the Mac (the way Windows sends a report, waiting for the go-ahead, is played by hand over a plain connection)."""
import datetime as dt
import http.client
import ipaddress
import json
import os
import select
import socket
import threading
import time

import pytest
from fastapi.testclient import TestClient

from conftest import ADM
from test_console_api import site            # noqa: F401,F811  (fixture)
from test_health import INTERNET, IP, KEV, URL, enrol, hl_ok, lab, upd, win_report            # noqa: F401,F811  (lab is a fixture)
from test_portal_api import post
from vmos import agent as AG, health as HE, healthapi as HA, visitor as VI
from vmos.fw import seclude as SC

BODY = {"agent": {"v": 1, "host": "lap"}, "health": hl_ok(), "report": win_report()}
CF = {"X-Forwarded-For": INTERNET, "CF-Connecting-IP": INTERNET, "CF-Ray": "8f1c2d3e4f5a6b7c-LHR"}          # what Cloudflare puts on a request it hands on


def door(app, frm="192.168.1.60", here="192.168.1.10"):
    """The doors as a computer at `frm` finds them when it connects straight to this server's address `here`."""
    return TestClient(app, base_url=f"https://{here}:8443", client=(frm, 50123))


def tunnel(app, shown=INTERNET):
    """The doors as a request finds them that comes in through the public address: handed over on the server's own loopback address, with the address the web server took from the header."""
    return TestClient(app, base_url="https://127.0.0.1:8443", client=(shown, 0))


def key(token):
    return {"X-VMOS": "1", "Authorization": "Bearer " + token, "Content-Type": "application/json"}


def events(core, name):
    return [e for e in core.audit.read(5000) if e["event"] == name]


# ---- the doors, with made-up addresses ---------------------------------------------------------------------------------------------------
def test_a_computer_enrols_and_checks_in_and_is_followed_only_by_its_own_connection(lab):
    op, core, h = lab
    code = h.enrol(ADM, "Laptop", "192.168.1.60", "linux", URL)["code"]
    assert post(door(op.app, frm="192.168.1.61"), "/agent/enrol", code=code, host="lap").status_code == 403           # another computer that got hold of the code
    assert door(op.app).get(f"/agent/script/linux/{code}").status_code == 200
    r = post(door(op.app), "/agent/enrol", code=code, host="lap", v=1)
    assert r.status_code == 200, r.text
    cid, tok = r.json()["id"], key(f"{r.json()['id']}.{r.json()['secret']}")
    assert door(op.app).post("/agent/checkin", json=BODY, headers=tok).json()["status"] == "healthy"
    # the network gives it another address: its own connection shows it, and the record follows, as it always did
    assert door(op.app, frm="192.168.1.77").post("/agent/checkin", json=BODY, headers=tok).status_code == 200 and h.computer(cid)["ip"] == "192.168.1.77"
    # through the public address: answered as any check-in is, and the record stays where it was
    r = tunnel(op.app).post("/agent/checkin", json=BODY, headers={**tok, **CF})
    assert r.status_code == 200 and r.json()["status"] == "healthy" and h.computer(cid)["ip"] == "192.168.1.77"
    # ...whatever address it shows. (Cloudflare's own marks are enough: this does not lean on which address the web server makes of the header)
    assert tunnel(op.app, "192.168.1.99").post("/agent/checkin", json=BODY, headers={**tok, **CF}).status_code == 200 and h.computer(cid)["ip"] == "192.168.1.77"
    assert len(events(core, "health.odd_address")) == 1                               # said once, in the log the administrator reads
    # a mark of having been handed on, on a request from an address on the Internet: hearsay too
    r = door(op.app, frm=INTERNET).post("/agent/checkin", json=BODY, headers={**tok, "X-Forwarded-For": "192.168.1.5"})
    assert r.status_code == 200 and h.computer(cid)["ip"] == "192.168.1.77"
    # and a request that names no address at all (the test client's own "testclient")
    assert op.post("/agent/checkin", json=BODY, headers=tok).status_code == 200 and h.computer(cid)["ip"] == "192.168.1.77"
    assert h.firewall_plan() == {"secluded": [], "enrolled": ["192.168.1.77"]}
    # handed on by some other program, with a local address: a forwarder that stands in front of Yado One and reports the computers behind it. Followed, as before
    front = TestClient(op.app, base_url="https://127.0.0.1:8443", client=("192.168.1.88", 0))
    assert front.post("/agent/checkin", json=BODY, headers={**tok, "X-Forwarded-For": "192.168.1.88"}).status_code == 200 and h.computer(cid)["ip"] == "192.168.1.88"


def test_nobody_enrols_or_fetches_the_program_through_the_public_address_and_trying_costs_the_server_nothing(lab):
    op, core, h = lab
    code = h.enrol(ADM, "Other", "192.168.1.99", "linux", URL)["code"]
    trick = tunnel(op.app, "192.168.1.99")                                            # the right code, and what looks like the right address
    r = trick.post("/agent/enrol", json={"code": code, "host": "x"}, headers={"X-VMOS": "1", **CF})
    assert r.status_code == 403 and "public address" in r.json()["error"]
    assert trick.get(f"/agent/script/linux/{code}", headers=CF).status_code == 403
    assert h.code_info(code, "linux")["url"] == URL                                   # the code was not used up
    keys, lines = len(h.hits), len(core.audit.read(5000))
    for n in range(40):                                                                # a crowd of addresses, each with a wrong code and far too much to say
        far = tunnel(op.app, f"8.8.{n}.9")
        assert far.post("/agent/enrol", content=b"x" * 100000, headers={"X-VMOS": "1", **CF}).status_code == 403
        assert far.get("/agent/script/linux/AAAA-BBBB-CCCC-DDDD", headers=CF).status_code == 403
    assert len(h.hits) == keys and len(core.audit.read(5000)) == lines                # no line kept for any of them, in the limiter or in the log
    assert post(door(op.app, frm="192.168.1.99"), "/agent/enrol", code=code, host="x").status_code == 200           # and the computer itself still enrols, from the network


@pytest.mark.parametrize("here,frm,headers,how", [
    ("192.168.1.10", "192.168.1.60", {}, "direct"),
    ("10.90.0.1", "10.90.0.7", {"User-Agent": "x", "Accept": "*/*", "X-VMOS": "1"}, "direct"),
    ("127.0.0.1", "127.0.0.1", {}, "passed"),                                        # a program on the server itself
    ("127.0.0.1", "192.168.1.60", {"X-Forwarded-For": "192.168.1.60"}, "passed"),    # a forwarder in front of Yado One
    ("::1", "192.168.1.60", {"X-Forwarded-For": "192.168.1.60"}, "passed"),
    ("192.168.1.10", "192.168.1.60", {"X-Forwarded-For": "192.168.1.60"}, "passed"), # any mark of having been handed on
    ("192.168.1.10", "192.168.1.60", {"Forwarded": "for=192.168.1.60"}, "passed"),
    ("192.168.1.10", "192.168.1.60", {"Via": "1.1 proxy"}, "passed"),
    ("testserver", "192.168.1.60", {}, "passed"),                                    # where it arrived cannot be told: not taken as direct
    ("127.0.0.1", INTERNET, CF, "public"),                                           # the tunnel
    ("127.0.0.1", INTERNET, {"X-Forwarded-For": INTERNET, "CF-Ray": "8f1c-LHR"}, "public"),                 # (with Cloudflare set to keep the visitor's address to itself)
    ("127.0.0.1", "192.168.1.60", {"X-Forwarded-For": "192.168.1.60", "CF-Ray": "8f1c-LHR"}, "public"),     # whatever address it shows
    ("192.168.1.10", "192.168.1.60", {"CF-Connecting-IP": INTERNET}, "public"),      # (the tunnel's program could also run on another computer of the network)
])
def test_how_a_request_arrived_is_told_from_the_address_it_arrived_on_and_the_marks_it_carries(here, frm, headers, how):
    from starlette.requests import Request
    scope = {"type": "http", "method": "POST", "path": "/agent/checkin", "client": (frm, 5), "server": (here, 8443), "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()]}
    assert VI.arrival(Request(scope)) == how
    for broken in (None, (), ("",), [None, 1]):                                      # a Unix socket has no address: everything is handed on then
        assert VI.arrival(Request({**scope, "server": broken})) == ("public" if how == "public" else "passed")


def test_the_key_is_looked_at_before_anything_that_was_sent_and_nothing_is_read_past_the_limit(lab):
    op, core, h = lab
    cid, token = enrol(h)
    pc, good, bad = door(op.app, frm=IP), key(token), key("a.b")
    poured = []

    def pieces(n):                                                                    # no length stated, a megabyte at a time
        for _ in range(n):
            poured.append(1)
            yield b" " * (1 << 20)
    assert pc.post("/agent/checkin", content=pieces(8), headers=bad).status_code == 401 and not poured          # nobody's key: not one byte was asked for
    assert pc.post("/agent/checkin", content=pieces(8), headers=key(cid + ".")).status_code == 401 and not poured
    assert pc.post("/agent/checkin", content=b"x" * (HE.MAX_BODY + 10), headers=good).status_code == 413          # a real key and too much
    assert pc.post("/agent/checkin", content=pieces(8), headers=good).status_code == 413 and poured               # ...also when no length was stated
    for junk in (b"[1, 2]", b"{nope", b"\xff\xfe", b"[" * 200000, b"7"):
        assert pc.post("/agent/checkin", content=junk, headers=good).status_code == 400, junk[:10]
    assert pc.post("/agent/checkin", content=b"", headers=good).status_code == 200                                # (an empty check-in is one: it says the computer is there)
    assert pc.post("/agent/checkin", json=BODY, headers=good).json()["status"] == "healthy"
    assert pc.post("/agent/checkin", json=BODY, headers={"X-VMOS": "1"}).status_code == 401
    # the first message of a computer is a code and its name: nothing longer is read
    assert post(pc, "/agent/enrol", code="x" * 5000, host="y").status_code == 413
    assert pc.post("/agent/enrol", content=pieces(8), headers={"X-VMOS": "1", "Content-Type": "application/json"}).status_code == 413
    assert post(pc, "/agent/enrol", code="nope", host="h" * 300).status_code == 403                               # (the longest name a computer can have still fits)


def test_the_health_check_being_shut_answers_the_same_way_whatever_is_sent(lab):
    op, core, h = lab
    cid, token = enrol(h)
    core.health = None                                                                # the vault is locked
    a = door(op.app, frm=IP).post("/agent/checkin", json=BODY, headers=key(token))
    b = door(op.app, frm=IP).post("/agent/checkin", content=b"x" * (HE.MAX_BODY + 10), headers=key(token))
    assert a.status_code == b.status_code and 400 <= a.status_code < 500 and "not available" in a.text


def test_a_check_in_still_on_its_way_while_the_vault_is_locked_and_opened_again_is_taken_by_the_health_check_of_now(lab):
    """What a computer sends can take as long as its sender likes. The door looks at the key first, so it has met the health check before the report is in: it must not keep hold of that one."""
    op, core, h = lab
    cid, token = enrol(h)

    def slow():
        core.health = HE.Health(core)                                                 # locked and opened again meanwhile: a new health check, made from what was saved
        core.health.seclude(ADM, cid, "Cut off after the vault was opened again")     # ...and the administrator decided something with it
        yield json.dumps(BODY).encode()
    r = door(op.app, frm=IP).post("/agent/checkin", content=slow(), headers=key(token))
    assert r.status_code == 200 and r.json()["status"] == "secluded" and core.health is not h
    assert core.health.firewall_plan()["secluded"] == [IP] and not h.st["computers"][cid]["seen"]                # the one from before was not asked: it would have saved "not cut off" over the decision
    assert json.loads(core.index.kv_get(HE.KV))["computers"][cid]["secluded"]["manual"]

    def shut():
        core.health = None                                                            # locked while the report was on its way, and not opened again
        yield json.dumps(BODY).encode()
    r = door(op.app, frm=IP).post("/agent/checkin", content=shut(), headers=key(token))
    assert 400 <= r.status_code < 500 and "not available" in r.text                   # the plain answer, not an error of the program


# ---- the real web server, over real connections -------------------------------------------------------------------------------------------
def own_address():
    """An address of this computer that is not its loopback one, or None."""
    for far in ("192.0.2.1", "10.255.255.255", "8.8.8.8"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((far, 9))                                                       # (nothing is sent: this only asks which address would be used)
            a = s.getsockname()[0]
            if not ipaddress.ip_address(a).is_loopback:
                return a
        except OSError:
            pass
        finally:
            s.close()
    return None


class Up:
    """The program under the real web server, started the way `vmos serve` starts it (uvicorn's own defaults for forwarded addresses), listening on exactly the addresses asked for and on no
    other, each on a free port: .port[address]."""

    def __init__(self, app, *hosts, cert=None, keyfile=None):
        import uvicorn
        self.socks, self.port = [], {}
        for host in hosts or ("127.0.0.1",):
            s = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((host, 0))
            self.socks.append(s)
            self.port[host] = s.getsockname()[1]
        kw = dict(ssl_certfile=str(cert), ssl_keyfile=str(keyfile)) if cert else {}
        self.server = uvicorn.Server(uvicorn.Config(app, log_level="warning", lifespan="off", ws_per_message_deflate=False, **kw))
        self.t = threading.Thread(target=self.server.run, kwargs={"sockets": self.socks}, daemon=True)

    def __enter__(self):
        self.t.start()
        for _ in range(400):
            if self.server.started:
                return self
            time.sleep(0.025)
        raise RuntimeError("the web server did not start")

    def __exit__(self, *a):
        self.server.should_exit = True
        self.t.join(15)
        for s in self.socks:
            s.close()


def watch(monkeypatch):
    """What the doors made of each request: [(how it arrived, the address it arrived on, the address it seems to come from)]."""
    seen = []

    def spy(request):
        d = VI.arrival(request)
        seen.append((d, (request.scope.get("server") or [None])[0], request.client.host if request.client else None))
        return d
    monkeypatch.setattr(HA, "arrival", spy)
    return seen


def send(host, port, path, body, headers):
    c = http.client.HTTPConnection(host, port, timeout=30)
    try:
        c.request("POST", path, json.dumps(body).encode(), {"Content-Type": "application/json", "X-VMOS": "1", **headers})
        r = c.getresponse()
        raw = r.read()
        return r.status, (json.loads(raw) if raw[:1] == b"{" else {})
    finally:
        c.close()


def test_what_the_real_web_server_makes_of_each_way_in_a_cut_off_stays_and_the_list_is_never_jammed(lab, monkeypatch):
    op, core, h = lab
    me = own_address()
    if not me:
        pytest.skip("this computer has no address but its loopback one")
    seen = watch(monkeypatch)
    cid, token = enrol(h)                                                             # on record at 192.168.1.50
    h.seclude(ADM, cid, "Seen scanning the network")
    other, tok2 = enrol(h, "Second", "192.168.1.51")
    h.checkin(tok2, "192.168.1.51", {"health": hl_ok(), "report": win_report([upd([KEV])])})
    with Up(op.app, "127.0.0.1", me) as s:
        def at(host, **hdr):
            st, d = send(host, s.port[host], "/agent/checkin", BODY, {"Authorization": "Bearer " + token, **{k.replace("_", "-"): v for k, v in hdr.items()}})
            return st, d.get("status"), h.computer(cid)["ip"]
        cut = (200, "secluded", IP)
        assert at("127.0.0.1") == cut                                                                  # a program on the server itself, no header: "127.0.0.1" was written down before
        assert at("127.0.0.1", X_Forwarded_For=f"192.168.1.77, {INTERNET}") == cut                     # a tunnel that adds the visitor's real address after a local one the visitor wrote in front
        assert at("127.0.0.1", **{k.replace("-", "_"): v for k, v in CF.items()}) == cut               # as Cloudflare hands on an ordinary visitor
        assert at("127.0.0.1", X_Forwarded_For="2a02:1234:5678::9", CF_Connecting_IP="2a02:1234:5678::9", CF_Ray="8f1c-LHR") == cut      # ...one on IPv6: this jammed the list
        assert at("127.0.0.1", X_Forwarded_For="not an address") == cut
        assert at("127.0.0.1", X_Forwarded_For=f"{INTERNET}:443") == cut
        assert at("127.0.0.1", X_Forwarded_For="") == cut
        assert h.firewall_plan()["secluded"] == [IP, "192.168.1.51"]
        assert SC.check(core.fw.state()["secluded"])["secluded"] == [IP, "192.168.1.51"]               # the root helper takes what it is handed, both computers in it
        # what the server itself saw of those: none of them direct, all arrived on its loopback address, and the address the web server made of each header (the last entry)
        assert [x[0] for x in seen] == ["passed", "passed", "public", "public", "passed", "passed", "passed"] and {x[1] for x in seen} == {"127.0.0.1"}
        assert [x[2] for x in seen[:4]] == ["127.0.0.1", INTERNET, INTERNET, "2a02:1234:5678::9"]
        # straight to one of the server's own network addresses. What a header says is not believed at all there (the web server only reads it on a request from the server's own loopback
        # address). Carrying one, the request still counts as handed on, so its real address is followed only if it is one on a local network
        st, status, now_at = at(me, X_Forwarded_For="192.168.1.77")
        assert (st, status) == (200, "secluded") and now_at == (me if HE.own_network(me) else IP) and seen[-1] == ("passed", me, me)
        st, status, now_at = at(me)
        assert (st, status, now_at) == (200, "secluded", me) and seen[-1] == ("direct", me, me)        # its own connection: the record, and the cut-off with it, go where the computer is
        assert h.firewall_plan()["secluded"] == sorted([me, "192.168.1.51"]) and SC.check(core.fw.state()["secluded"])["secluded"] == h.firewall_plan()["secluded"]
        # a visitor with a valid code for a waiting computer, through a tunnel: the last entry is the visitor's real address, so it is refused as before, and the code is not used up
        code = h.enrol(ADM, "Third", "192.168.1.60", "linux", URL)["code"]
        st, d = send("127.0.0.1", s.port["127.0.0.1"], "/agent/enrol", {"code": code, "host": "x"}, {"X-Forwarded-For": f"192.168.1.60, {INTERNET}"})
        assert st == 403 and INTERNET in d["error"] and h.code_info(code, "linux")["url"] == URL
        st, d = send("127.0.0.1", s.port["127.0.0.1"], "/agent/enrol", {"code": code, "host": "x"}, {**CF, "X-Forwarded-For": f"192.168.1.60, {INTERNET}"})
        assert st == 403 and "public address" in d["error"] and h.code_info(code, "linux")["url"] == URL


def pour(port, token, megabytes, host="127.0.0.1"):
    """Offers a check-in of `megabytes` with no stated length, a quarter of a megabyte at a time, and stops as soon as the server answers. (bytes it took, status)"""
    s = socket.create_connection((host, port), timeout=30)
    s.sendall(f"POST /agent/checkin HTTP/1.1\r\nHost: {host}:{port}\r\nX-VMOS: 1\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n".encode())
    piece = b" " * (256 << 10)
    frame = b"%x\r\n" % len(piece) + piece + b"\r\n"
    took, left, answer, end = 0, b"", b"", time.time() + 60
    s.setblocking(False)
    try:
        while time.time() < end and took < megabytes << 20:
            r, w, _ = select.select([s], [s], [], 2)
            if r:
                try:
                    answer = s.recv(65536)
                except OSError:
                    pass
                break
            if w:
                left = left or frame
                try:
                    n = s.send(left)
                except (BlockingIOError, InterruptedError):
                    continue
                except OSError:
                    break                                                              # the server closed the connection under it
                took, left = took + n, left[n:]
        if not answer:
            s.setblocking(True)
            s.settimeout(10)
            try:
                answer = s.recv(65536)
            except OSError:
                answer = b""
    finally:
        s.close()
    return took, (int(answer.split()[1]) if answer.startswith(b"HTTP/") else 0)


def test_the_real_web_server_answers_a_key_nobody_has_at_once_and_stops_taking_a_report_in_at_the_limit(lab):
    """96 MB are offered each time. Before, all of it was read into memory before any answer. (How much the sender got rid of includes what the two ends' network buffers hold, so the bounds
    are loose; that nothing at all is asked of a sender with nobody's key is shown exactly in the test above.)"""
    op, core, h = lab
    cid, token = enrol(h)
    with Up(op.app, "127.0.0.1") as s:
        port = s.port["127.0.0.1"]
        took, status = pour(port, "a.b", 96)
        assert status == 401 and took < 16 << 20, (took, status)
        took, status = pour(port, token, 96)
        assert status == 413 and took < HE.MAX_BODY + (24 << 20), (took, status)
        assert send("127.0.0.1", port, "/agent/checkin", BODY, {"Authorization": "Bearer " + token})[0] == 200          # and the door still works afterwards


def talk(port, token, body, expect=True):
    """A check-in sent the way Windows PowerShell 5.1 sends one: the headers first with 'Expect: 100-continue', the report only when told to go on (PowerShell waits a third of a second and then
    sends anyway; this waits longer, to see that the go-ahead really comes). Over a plain connection, closed afterwards: it plays the order of things, not Windows. The status lines, in order."""
    s = socket.create_connection(("127.0.0.1", port), timeout=15)
    try:
        s.sendall((f"POST /agent/checkin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-VMOS: 1\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\n"
                   f"Content-Length: {len(body)}\r\n" + ("Expect: 100-continue\r\n" if expect else "") + "Connection: close\r\n\r\n").encode())
        got, lines = b"", []
        s.settimeout(3)
        try:
            while b"\r\n\r\n" not in got:
                piece = s.recv(65536)
                if not piece:
                    break
                got += piece
        except socket.timeout:
            pass
        if got.startswith(b"HTTP/1.1 100"):
            lines.append(100)
            got = got.split(b"\r\n\r\n", 1)[1]
        if not got.startswith(b"HTTP/"):
            s.sendall(body)                                                             # told to go on (or, like PowerShell, tired of waiting)
            s.settimeout(15)
            while b"\r\n\r\n" not in got:
                piece = s.recv(65536)
                if not piece:
                    break
                got += piece
        if got.startswith(b"HTTP/"):
            lines.append(int(got.split()[1]))
        return lines
    finally:
        s.close()


def test_a_computer_that_waits_for_the_go_ahead_before_it_sends_its_report_gets_it_and_a_stranger_is_told_no_at_once(lab):
    op, core, h = lab
    cid, token = enrol(h)
    body = json.dumps(BODY).encode()
    with Up(op.app, "127.0.0.1") as s:
        port = s.port["127.0.0.1"]
        assert talk(port, token, body) == [100, 200]                                     # asked to go on, then answered
        assert talk(port, token, body, expect=False) == [200]
        assert talk(port, "a.b", body) == [401]                                          # nobody's key: no go-ahead, the answer straight away
        assert talk(port, token, b"x" * 10, expect=True) == [100, 400]
    assert h.computer(cid)["seen"]


# ---- the real Linux check-in program against the real web server ------------------------------------------------------------------------------
def make_cert(tmp_path, name="yado"):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    cert = x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(x509.random_serial_number()) \
        .not_valid_before(dt.datetime(2026, 1, 1)).not_valid_after(dt.datetime(2036, 1, 1)).sign(k, hashes.SHA256())
    c, kf = tmp_path / f"{name}.pem", tmp_path / f"{name}.key"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kf.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return c, kf


def load_linux(tmp_path, monkeypatch, url, code, pin):
    monkeypatch.setenv("VMOS_AGENT_CONF", str(tmp_path / "conf"))
    monkeypatch.setenv("VMOS_AGENT_DIR", str(tmp_path / "lib"))
    monkeypatch.setenv("VMOS_AGENT_NOSERVICE", "1")
    src = tmp_path / "vmos-health.py"
    src.write_text(AG.render("linux", url, code, pin))
    ns = {"__name__": "agent", "__file__": str(src)}
    exec(compile(src.read_text(), str(src), "exec"), ns)
    return ns


def test_the_real_linux_program_enrols_and_checks_in_over_its_pinned_connection_with_nothing_replaced(lab, tmp_path, monkeypatch):
    op, core, h = lab
    seen_by_door = watch(monkeypatch)
    if not os.path.exists("/usr/bin/dpkg-query"):
        pytest.skip("needs a Debian or Ubuntu computer")
    me = own_address()
    if not me or not HE.own_network(me):
        pytest.skip("this computer has no address on a local network to check in from")
    cert, keyfile = make_cert(tmp_path)
    pin = AG.pins(cert)
    assert pin["sha256"]
    h.now = time.time
    with Up(op.app, me, cert=cert, keyfile=keyfile) as s:
        url = f"https://{me}:{s.port[me]}"
        code = h.enrol(ADM, "Build box", me, "linux", url)["code"]
        ns = load_linux(tmp_path, monkeypatch, url, code, pin)
        os.makedirs(tmp_path / "conf", exist_ok=True)
        (tmp_path / "conf" / ".apt-updated").write_text("")                           # do not run apt-get update in the test
        assert ns["install"]() == 0                                                    # enrols, then checks in: the program's own connection, to the real server
        c = h.overview()["computers"][0]
        assert c["status"] in ("healthy", "warning") and c["seen"] and c["ip"] == me and c["agent"] == 1 and c["os"]        # which of the two depends on this computer's own waiting updates
        assert len(core.vuln._mdoc("oc-" + c["id"])["report"]["items"]) > 50           # the whole report arrived (some hundreds of kilobytes)
        last = c["seen"]
        time.sleep(1.1)
        assert ns["run"]() == 0 and h.overview()["computers"][0]["seen"] > last        # and the check-in it does by itself every quarter of an hour
        assert seen_by_door == [("direct", me, me)] * 3                                 # the server took all three (enrolling, and two check-ins) for what they were: the computer's own connection
        conf = json.loads((tmp_path / "conf" / "agent.json").read_text())
        # a second computer, on record somewhere else, checks in from here over the same protected connection: its own connection is followed (the server can tell it is direct there too)
        cid2, tok2 = enrol(h, "Second", "192.168.1.51")
        assert ns["post"](conf, "/agent/checkin", BODY, tok2)["status"] == "healthy" and h.computer(cid2)["ip"] == me
        # the program does not talk to a server that shows another certificate. The public address shows Cloudflare's, so no real check-in ever arrives that way
        other, _ = make_cert(tmp_path, "other")
        with pytest.raises(RuntimeError, match="not the VMOS server"):
            ns["post"]({**conf, "pin": AG.pins(other)["sha256"]}, "/agent/checkin", BODY, conf["token"])
