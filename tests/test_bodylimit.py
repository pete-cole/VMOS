"""How much a request may send before it is answered (vmos/bodylimit.py).

Before, what a request sent was read into memory whole before the program looked at it: also on the sign-in pages, which are open to the public address, and on every door that asks for a
sign-in, because that is only checked after what was sent has been read. These tests look at the table (who may send how much where), at every door the program really has (so that an
upload is never cut off, now or when a door is added), at the layer on its own with stand-in programs inside it, at the real program through its doors, and at the real web server over real
connections.

Not tried here: Cloudflare in front, a real browser uploading a disc of many gigabytes (the upload doors are left exactly as they were, and that is what is checked)."""
import inspect
import os
import re
from pathlib import Path

import anyio
import pytest
from fastapi.testclient import TestClient
from pydantic import BaseModel

import realserver as RS
from conftest import ADM
from realserver import Up
from test_console_api import site                                   # noqa: F401,F811  (fixture)
from test_portal_api import ALICE, H, post, setup_two
from test_previewer import web, world                               # noqa: F401,F811  (fixtures, for pv)
from test_previewer_console import pv                               # noqa: F401,F811  (fixture)
from vmos import bodylimit as BL, devapi, dirapi

BIG = {"/api/dev/config/check": devapi.MAX_CONFIG_B64 + BL.SLACK, "/api/directory/policies/templates/import": dirapi.MAX_TEMPLATES_B64 + BL.SLACK}
OWN = {("PUT", "/api/images/{name}"), ("PUT", "/api/vms/{vid}/fs/upload/{batch}"), ("PUT", "/api/drop/{batch}"), ("PUT", "/api/portal/drop/{batch}"),
       ("POST", "/agent/enrol"), ("POST", "/agent/domain"), ("POST", "/agent/checkin"), ("POST", "/smart/enrol"), ("POST", "/smart/enrol/auto"), ("POST", "/smart/report")}          # the only doors that are left to limits of their own
JSON = {**H, "Content-Type": "application/json"}
READS = re.compile(r"\.(?:stream|body|form)\(\)|await\s+[\w.]+\.json\(\)")       # reading what a request sent, whatever the request is called there


# ---- the table --------------------------------------------------------------------------------------------------------------------------------------
def test_the_table_says_how_much_each_kind_of_request_may_send():
    L = BL.limit_for
    assert L("GET", "/api/vms", False) is None and L("HEAD", "/x", True) is None and L("OPTIONS", "/api/users", False) is None
    for p in ("/api/images/ubuntu-24.04.iso", "/api/vms/abc123/fs/upload/b1", "/api/drop/b1", "/api/portal/drop/b1"):
        assert L("PUT", p, False) is None and L("PUT", p, True) is None                       # an upload: written to a drive as it arrives, by a door that checks the sign-in first
        assert L("POST", p, False) == BL.SMALL and L("DELETE", p, True) == BL.ADMIN            # ...and only the upload itself
    for near in ("/api/drop/b1/finish", "/api/images/a/b", "/api/images/", "/api/imagesx/a", "/x/api/drop/b1", "/api/vms/abc/fs/upload", "/api/portal/drop/b1/", "/api/drop/", "/api/vms//fs/upload/b"):
        assert L("PUT", near, False) == BL.SMALL, near
    for p in BL.SELF:
        assert L("POST", p, False) is None and L("PUT", p, False) == BL.SMALL                 # the check-in programs and the watchers: their own proof and their own limit
    for near in ("/agent/enrolx", "/agent/checkin/", "/agent/", "/smart/report/x", "/agent/script/linux/ABCD"):
        assert L("POST", near, False) == BL.SMALL, near
    assert L("POST", "/api/portal/login", False) == BL.SMALL and L("POST", "/api/users", True) == BL.ADMIN and L("PATCH", "/api/vms/x", True) == BL.ADMIN
    for path, most in BIG.items():                                                             # a whole file as one piece: an administrator only, and as much as the door's own limit
        assert L("POST", path, True, BIG) == most > 50_000_000 and L("POST", path, False, BIG) == BL.SMALL and L("POST", path, True) == BL.ADMIN
    assert BL.SMALL == 1 << 20 and BL.ADMIN == 16 << 20


# ---- every door the program really has ------------------------------------------------------------------------------------------------------------------
def doors(app):
    """(method, the route's path as written, a path that fits it, the route) for everything that can be sent something."""
    for r in app.routes:
        for m in sorted((getattr(r, "methods", None) or set()) - set(BL.QUIET)):
            yield m, r.path, re.sub(r"\{[^}]+\}", "x1", r.path), r


def model_of(r):
    bf = getattr(r, "body_field", None)
    tp = getattr(getattr(bf, "field_info", None), "annotation", None)
    return tp if isinstance(tp, type) and issubclass(tp, BaseModel) else None


def largest_field(model) -> int:
    """The longest text any one field of what a door takes may hold, by the door's own word."""
    return max([m.max_length for f in model.model_fields.values() for m in f.metadata if isinstance(getattr(m, "max_length", None), int)] or [0])


def test_every_door_of_the_program_is_under_a_limit_except_the_ten_that_keep_their_own(site):
    app, op, core, g = site
    own, by_hand, seen = set(), set(), 0
    for m, written, path, r in doors(app):
        seen += 1
        src = inspect.getsource(r.endpoint)
        reads = bool(READS.search(src)) or "body_of(" in src or "drop_receive(" in src
        anybody, admin = BL.limit_for(m, path, False, BIG), BL.limit_for(m, path, True, BIG)
        if admin is None:
            own.add((m, written))
            assert anybody is None
        else:
            assert anybody == BL.SMALL and admin >= BL.ADMIN, (m, written)
        if reads:
            by_hand.add((m, written))
            assert getattr(r, "body_field", None) is None, (m, written)                       # nothing is read for it before it has done its own checking
        model = model_of(r)
        if model is not None:
            assert admin is not None and admin >= largest_field(model) + 1024, (m, written)   # a door that says it takes a long text is given at least that much
    assert seen > 350 and own == OWN and by_hand == OWN
    for m, written, path, r in doors(app):                                                     # an upload door checks the sign-in itself, before it reads: that is why it can be left alone
        if (m, written) in OWN and m == "PUT":
            assert r.dependant.dependencies, written
    said = {written for m, written, path, r in doors(app) if model_of(r) is not None and largest_field(model_of(r)) > BL.ADMIN}
    assert said == set(BIG)                                                                    # and the doors for whole files are exactly those that say they take that much
    # "an upload" is told from the address alone, so the table must take an address for an upload exactly when the program itself would hand it to one of the four upload doors
    from starlette.routing import Match
    uploads = [r for m, written, path, r in doors(app) if (m, written) in OWN and m == "PUT"]
    odd = ["/api/images/a.iso", "/api/images/a b.iso", "/api/images/a.iso\n", "/api/images/a.iso/", "/api/images/a/b.iso", "/api/images/", "/api/images", "//api/images/a.iso", "/api/images/..",
           "/api/Images/a.iso", "/api/images/a.iso?x=1", "/api/drop/b1", "/api/drop/b1/finish", "/api/drop/b1/", "/api/drop/", "/api/portal/drop/b1", "/api/portal/drop/b1/finish",
           "/api/vms/v1/fs/upload/b1", "/api/vms/v1/fs/upload/b1/finish", "/api/vms/v1/fs/upload", "/api/vms//fs/upload/b1", "/api/vms/v1/fs/upload/b1\r\n", "/static/../api/images/a.iso",
           "/api/images/%2e%2e", "/api/drop/b1;x", "/api/portal/drop/\x00"]
    for path in odd:
        theirs = any(r.matches({"type": "http", "method": "PUT", "path": path})[0] == Match.FULL for r in uploads)
        assert (BL.limit_for("PUT", path, True, BIG) is None) == theirs, repr(path)


def test_nothing_else_in_the_program_reads_what_is_sent_by_hand():
    """A new place that reads a request for itself has to be given its place in the table: this fails until somebody has decided how much it may take."""
    root = Path(BL.__file__).parent
    found = {}
    for f in sorted(root.rglob("*.py")):
        n = len(READS.findall(f.read_text()))
        if n and "static" not in f.parts:
            found[str(f.relative_to(root))] = n
    assert found == {"api.py": 3, "healthapi.py": 1, "smartapi.py": 1}, found


# ---- the layer on its own -----------------------------------------------------------------------------------------------------------------------------
def drive(mw, pieces=(), method="POST", path="/api/x", headers=(), kind="http"):
    """Sends one request through the layer. pieces: what is sent, in parts. Returns (what was sent back, in order; how many times more was asked for)."""
    sent, asked, parts = [], [0], list(pieces)

    async def receive():
        asked[0] += 1
        if parts:
            return {"type": "http.request", "body": parts.pop(0), "more_body": bool(parts)}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(m):
        sent.append(m)

    async def go():
        await mw({"type": kind, "method": method, "path": path, "headers": [(k.lower().encode(), str(v).encode()) for k, v in headers]}, receive, send)
    anyio.run(go)
    return sent, asked[0]


def reader(got, answer=200):
    """A program that reads everything it is sent and then answers."""
    async def app(scope, receive, send):
        while True:
            m = await receive()
            got.append(len(m.get("body") or b""))
            if not m.get("more_body"):
                break
        await send({"type": "http.response.start", "status": answer, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})
    return app


def status(sent):
    return [m["status"] for m in sent if m["type"] == "http.response.start"]


def test_the_layer_lets_through_what_fits_and_stops_reading_at_the_limit():
    got = []
    mw = BL.BodyLimit(reader(got))
    sent, _ = drive(mw, [b"a" * BL.SMALL])                                                    # exactly the limit: through, untouched
    assert status(sent) == [200] and sum(got) == BL.SMALL and sent[-1]["body"] == b"ok"
    got.clear()
    sent, asked = drive(mw, [b"a" * (1 << 18)] * 40)                                          # ten megabytes with no stated length, a quarter of a megabyte at a time
    assert status(sent) == [413] and sum(got) == BL.SMALL and asked == 5                       # the program inside saw a megabyte and not a byte more; nothing further was asked for
    body = [m for m in sent if m["type"] == "http.response.body"]
    assert len(body) == 1 and b'"code": "too-much"' in body[0]["body"] and b"sign in again" in body[0]["body"]
    got.clear()
    sent, asked = drive(mw, [b"a" * 10], headers=[("Content-Length", BL.SMALL + 1)])           # it says itself that it is too much
    assert status(sent) == [413] and got == [] and asked == 0                                   # the program inside was not even started
    sent, _ = drive(mw, [b"a" * 10], headers=[("Content-Length", "not a number")])
    assert status(sent) == [200]


def test_the_answer_is_the_same_whatever_the_program_inside_makes_of_the_interruption():
    async def swallows(scope, receive, send):                                                 # like the pages' own doors: "there was an error parsing the body"
        try:
            while (await receive()).get("more_body"):
                pass
        except Exception:
            await send({"type": "http.response.start", "status": 400, "headers": []})
            await send({"type": "http.response.body", "body": b"There was an error parsing the body"})

    async def says_nothing(scope, receive, send):
        try:
            while (await receive()).get("more_body"):
                pass
        except Exception:
            return

    async def keeps_asking(scope, receive, send):
        for _ in range(50):
            try:
                await receive()
            except Exception:
                pass
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"read it all"})

    async def falls_over(scope, receive, send):
        while (await receive()).get("more_body"):
            pass
    for inner in (swallows, says_nothing, keeps_asking, falls_over):
        sent, _ = drive(BL.BodyLimit(inner), [b"a" * (1 << 19)] * 8)
        assert status(sent) == [413] and len(sent) == 2, inner.__name__                        # one answer, the layer's own


def test_the_layer_does_not_touch_what_is_not_its_business():
    async def answers_first(scope, receive, send):                                            # "you are not signed in", before a byte is read
        await send({"type": "http.response.start", "status": 401, "headers": []})
        await send({"type": "http.response.body", "body": b"locked"})
    sent, asked = drive(BL.BodyLimit(answers_first), [b"a" * (1 << 20)] * 8)
    assert status(sent) == [401] and asked == 0

    seen = {}

    async def same(scope, receive, send):
        seen["receive"], seen["send"] = receive, send
    for kind, method, path in (("websocket", "GET", "/api/console/ws"), ("http", "GET", "/api/vms"), ("http", "HEAD", "/"), ("http", "PUT", "/api/images/disc.iso"),
                               ("http", "POST", "/agent/checkin"), ("lifespan", "", "")):
        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(m):
            pass

        async def go():
            await BL.BodyLimit(same)({"type": kind, "method": method, "path": path, "headers": []}, receive, send)
        anyio.run(go)
        assert seen["receive"] is receive and seen["send"] is send, (kind, method, path)       # handed on exactly as they came: screens, pages, uploads, the check-in programs

    async def broken(scope, receive, send):
        raise RuntimeError("something else went wrong")
    with pytest.raises(RuntimeError, match="something else"):
        drive(BL.BodyLimit(broken), [b"a"])                                                   # another fault is not hidden

    async def started_then_reads(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        while (await receive()).get("more_body"):
            pass
    with pytest.raises(BL.TooMuch):
        drive(BL.BodyLimit(started_then_reads), [b"a" * (1 << 19)] * 8)                        # an answer that was already on its way is not replaced by a second one


def test_who_is_an_administrator_decides_and_not_knowing_means_anybody():
    got = []
    two = [b"a" * (1 << 20)] * 2
    assert status(drive(BL.BodyLimit(reader(got), admin=lambda scope: True), two)[0]) == [200]
    assert status(drive(BL.BodyLimit(reader(got), admin=lambda scope: False), two)[0]) == [413]
    assert status(drive(BL.BodyLimit(reader(got), admin=lambda scope: 1 / 0), two)[0]) == [413]
    admin = BL.BodyLimit(reader(got), admin=lambda scope: True, big={"/api/big": 40 << 20})
    assert status(drive(admin, [b"a" * (1 << 20)] * 17)[0]) == [413]                           # an administrator, an ordinary door: sixteen megabytes
    sent, _ = drive(admin, [b"a" * (1 << 20)] * 17)
    assert b"sign in again" not in sent[-1]["body"]
    assert status(drive(admin, [b"a" * (1 << 20)] * 30, path="/api/big")[0]) == [200]           # a door that takes a whole file
    assert status(drive(admin, [b"a" * (1 << 20)] * 41, path="/api/big")[0]) == [413]
    assert status(drive(BL.BodyLimit(reader(got), big={"/api/big": 40 << 20}), two, path="/api/big")[0]) == [413]         # ...but not from just anybody


# ---- the real program, through its doors ------------------------------------------------------------------------------------------------------------------
def pieces(n, poured):
    """n megabytes with no stated length; poured grows by one for each megabyte the program asked for."""
    for _ in range(n):
        poured.append(1)
        yield b" " * (1 << 20)


def test_anybody_is_stopped_at_a_megabyte_on_every_kind_of_door_before_the_program_checks_who_it_is(site):
    app, op, core, g = site
    anon = TestClient(app)
    long = {"name": "x" * (BL.SMALL + 10), "password": "x"}
    for path in ("/api/portal/login", "/api/preview/signup", "/api/unlock", "/api/init", "/app/api/enroll", "/api/approve/window",          # open doors
                 "/api/users", "/api/fw/rules", "/api/dev/config/check", "/api/directory/policies/templates/import"):                         # doors that ask for a sign-in: only after reading
        r = anon.post(path, json=long, headers=H)                                             # it says how long it is
        assert r.status_code == 413 and r.json()["code"] == "too-much" and "sign in again" in r.json()["error"], path
        r = anon.post(path, content=pieces(8, []), headers=JSON)                              # it does not say
        assert r.status_code == 413, path
    for path, own in ((f"/api/vms/{g}", 405), ("/api/no/such/door", 404), ("/api/portal/logout", 200)):                                        # a door that reads nothing (or no door at all)
        assert anon.post(path, json=long, headers=H).status_code == 413, path                 # ...saying it will send too much is still answered at once
        poured = []
        assert anon.post(path, content=pieces(8, poured), headers=JSON).status_code == own and not poured, path      # not saying gets the door's own answer, and none of it is read
    r = anon.post("/api/portal/login", json=long, headers=H)
    for name in ("x-content-type-options", "content-security-policy", "x-frame-options", "referrer-policy"):                                # the answer carries what every answer of the program carries
        assert name in r.headers
    assert r.headers["cache-control"] == "no-store"
    assert anon.post("/api/portal/login", json=long).status_code == 403                        # (a request from another site's page is still turned away first, unread)
    # and what is small is answered exactly as before
    assert post(anon, "/api/portal/login", name="nobody", password="Nope-Nope-2026!x").status_code == 401
    assert anon.post("/api/users", json={"name": "x" * 100_000, "password": "x", "role": "user", "admin_password": "x"}, headers=H).status_code == 401
    assert anon.post("/api/portal/login", content=b"x" * BL.SMALL, headers=JSON).status_code != 413


def test_an_administrator_sends_what_the_work_needs_and_the_two_doors_for_whole_files_take_them(site):
    app, op, core, g = site
    r = op.post("/api/users", json={"name": "x" * (2 << 20), "password": "x", "role": "user", "admin_password": ADM}, headers=H)             # two megabytes to an ordinary door
    assert r.status_code in (400, 422) and r.json().get("code") != "too-much"                  # read, and answered by the door itself
    r = op.post("/api/users", content=b"x" * (BL.ADMIN + 1), headers=JSON)
    assert r.status_code == 413 and "sign in again" not in r.json()["error"]
    twenty = "A" * (20 << 20)
    r = op.post("/api/directory/policies/templates/import", json={"file": twenty, "admin_password": ADM}, headers=H)
    assert r.status_code != 413 and r.json().get("code") != "too-much"                         # the door's own answer: this is not a zip
    r = op.post("/api/dev/config/check", json={"file": twenty, "volume_password": "x"}, headers=H)
    assert r.status_code != 413 and r.json().get("code") != "too-much"                         # (its own answer: the Developers page is not open)
    r = op.post("/api/dev/config/check", content=pieces(72, []), headers=JSON)
    assert r.status_code == 413                                                                # even these stop at their own limit


def test_a_person_at_the_portal_is_anybody_and_still_does_everything_a_person_does(site):
    app, op, core, g = site
    setup_two(app, op)
    alice = TestClient(app)
    assert post(alice, "/api/portal/login", name="alice", password=ALICE).status_code == 200
    assert alice.post("/api/portal/comments", content=b"x" * (BL.SMALL + 1), headers=JSON).status_code == 413
    names = ["\u4e2d" * 250 + f"{n}.txt" for n in range(200)]                                  # the most a person ever sends: the names of 200 files, as long as Windows lets a name be
    r = alice.post("/api/portal/drop/b1/finish", json={"names": names}, headers=H)
    assert r.status_code != 413 and len(r.request.content) > 150_000


def takes(c, path="/api/users", megabytes=2):
    """Is this much read from this sender at this door? (What the door then says to it does not matter here.)"""
    return c.post(path, content=b"x" * (megabytes << 20), headers=JSON).status_code != 413


def test_a_visitor_of_the_public_preview_is_anybody_even_in_its_console_and_after_its_sign_in_has_ended(pv):
    c, v, core, mid = pv
    assert v.get("/api/vms").status_code == 200                                                # it does have a console of its own
    r = v.post("/api/fw/test", content=b"x" * (BL.SMALL + 1), headers=JSON)                    # one of the few things it may ask
    assert r.status_code == 413 and "sign in again" in r.json()["error"]
    assert v.post("/api/fw/test", json={"src": "x"}, headers=H).status_code != 413
    assert takes(c, "/api/fw/test")                                                            # the administrator beside it
    # its sign-in ends (a new link for the same address, a revert, the Preview switched off...) while its console's cookie is still in the browser. The console is then no longer known as
    # the Preview's, and it passed for an administrator's: sixteen megabytes at every door, and seventy at the door for a saved set-up
    for uid in list(core.previewer.members()):
        core.previewer.end_sessions(uid)
    for path in ("/api/users", "/api/fw/test", "/api/portal/login", "/api/dev/config/check", "/api/directory/policies/templates/import"):
        assert not takes(v, path), path
    assert takes(c) and takes(c, "/api/dev/config/check", 40)


def test_only_a_console_that_is_an_administrators_right_now_may_send_more(site):
    app, op, core, g = site
    assert takes(op) and takes(op, megabytes=15) and not takes(op, megabytes=17)                # signed in with the volume password itself
    erin = core.create_user("erin", "Erin-Pass-2026!xyz", "admin", ADM)
    c = TestClient(app)
    assert post(c, "/api/portal/login", name="erin", password="Erin-Pass-2026!xyz").status_code == 200
    assert c.get("/api/window").status_code == 200 and takes(c) and takes(c, "/api/dev/config/check", 40)          # an administrator who came in through the portal
    core.set_user(erin["id"], ADM, None, "user")                                               # no longer an administrator: from the next request on
    assert not takes(c)
    core.set_user(erin["id"], ADM, None, "admin")
    assert takes(c)
    for s in list(core.portal.sessions.values()):                                              # the portal sign-in is ended; the console's cookie stays in the browser
        core.portal.end_by_sid(s.sid)
    assert not takes(c)
    nobody, forged = TestClient(app), TestClient(app)
    forged.cookies.set("vmos", "x" * 43)
    forged.cookies.set("vmos_u", "y" * 43)
    assert not takes(nobody) and not takes(forged)
    core.lock()                                                                                # sealed: nobody is an administrator until it is opened again
    assert not takes(op)


def test_uploads_are_left_exactly_as_they_were(site):
    app, op, core, g = site
    data = os.urandom(BL.ADMIN + (1 << 20))                                                    # seventeen megabytes: more than any other request may send
    r = op.put("/api/images/big.iso", content=data, headers=H)
    assert r.status_code == 200 and r.json()["size"] == len(data)
    poured = []
    r = op.put("/api/images/pieces.iso", content=pieces(20, poured), headers=H)                # and with no stated length
    assert r.status_code == 200 and r.json()["size"] == 20 << 20
    r = op.put(f"/api/vms/{g}/fs/upload/0123456789abcdef", content=data, headers=H)           # files on their way into a machine's disk
    assert r.status_code == 200 and r.json()["size"] == len(data)
    r = op.put("/api/drop/0123456789abcdef?name=big.bin", content=data, headers=H)             # dropped into the machine that is awake: here none is, and the door says so itself
    assert r.status_code == 400 and r.json().get("code") != "too-much"                         # (tests/test_drop.py drops more than a megabyte into a machine that is awake)
    anon, poured = TestClient(app), []
    assert anon.put("/api/images/x.iso", content=pieces(4, poured), headers=H).status_code == 401 and not poured          # nobody signed in: said at once, nothing read
    assert anon.put(f"/api/vms/{g}/fs/upload/0123456789abcdef", content=pieces(4, poured), headers=H).status_code == 401 and not poured
    assert anon.put("/api/portal/drop/b1?name=x.txt", content=pieces(4, poured), headers=H).status_code == 401 and not poured
    assert anon.put("/api/drop/b1?name=x.txt", content=pieces(4, poured), headers=H).status_code == 401 and not poured


# ---- the real web server -------------------------------------------------------------------------------------------------------------------------------
def test_the_real_web_server_stops_taking_in_at_the_limit_on_the_sign_in_doors_and_answers_as_before_otherwise(site):
    """64 MB are offered to each door with no stated length. Before, every one of them was read into memory before any answer."""
    app, op, core, g = site
    with Up(app, "127.0.0.1") as s:
        port = s.port["127.0.0.1"]
        for path in ("/api/portal/login", "/api/preview/signup", "/api/unlock", "/api/users", "/api/dev/config/check"):
            took, st = RS.pour(port, path, 64)
            assert st == 413 and took < BL.SMALL + (24 << 20), (path, took, st)               # (what the two ends' network buffers hold comes on top of the megabyte that is read)
        st, d, hdr = RS.send("127.0.0.1", port, "/api/portal/login", {"name": "nobody", "password": "Nope-Nope-2026!x"})
        assert st == 401 and "content-security-policy" in hdr
        st, text = RS.announce(port, "/api/portal/login", BL.SMALL + 1)                        # it only says how much is coming: answered on that alone
        assert st == 413 and '"code": "too-much"' in text and "x-content-type-options: nosniff" in text.lower()
        st, text = RS.announce(port, "/api/dev/config/check", 5_000_000_000)
        assert st == 413
