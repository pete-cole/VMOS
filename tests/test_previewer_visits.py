"""The Public Preview's visitor log: every sign-in by a visitor who joined by e-mail is written down with the time, the real IP address and the place Cloudflare gives for it; comments carry
the same; the Developers page counts the different addresses, lists the lines, saves them as spreadsheet files and deletes them.

What is promised: the address and place come from the Cloudflare headers only when the request really arrives from this server (cloudflared); from anywhere else the headers are ignored;
private addresses are named for what they are; nothing is sent to any other company; a spreadsheet cell a visitor wrote can never be read as a formula; the log survives a revert; it is
limited in size; and only the administrator, with the Developers page open, can read, save or delete it."""
import csv
import io
import itertools

from fastapi.testclient import TestClient

import vmos.previewer as pvm
from conftest import ADM
from test_previewer import H, PW, join, web, world          # noqa: F401  (the fixtures)
from vmos.signup import member_name

GOOD = "8.8.4.4"
OTHER = "1.1.1.1"
THIRD = "9.9.9.9"

_emails = (f"visitor{n}@example.com" for n in itertools.count(1))


def peer(app, ip="127.0.0.1", **headers):
    """A visitor's browser as the program sees it: the connection comes from `ip` (this server's own address when it is cloudflared), with these headers."""
    v = TestClient(app, base_url="https://testserver", client=(ip, 50000))
    v.headers.update(H)
    v.headers.update({k.replace("_", "-"): val for k, val in headers.items()})
    return v


def on(c):
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    assert c.post("/api/dev/preview/on", json={"role": "user"}).status_code == 200


def sign_in(app, core, ip=GOOD, email=None, **headers):
    """A visitor who joins the Public Preview by e-mail (a new one each time unless `email` is given, as when the same visitor returns) and signs in from `ip`."""
    fresh, email = email is None, email or next(_emails)
    if fresh:
        join(core, email, PW)
    v = peer(app, cf_connecting_ip=ip, **headers)
    assert v.post("/api/portal/login", json={"name": email, "password": PW}).status_code == 200
    return v, email


def rows(r):
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv") and r.content.startswith(b"\xef\xbb\xbf")
    return list(csv.reader(io.StringIO(r.content[3:].decode("utf-8"))))


def test_each_sign_in_is_logged_with_the_address_and_the_place_cloudflare_gave(web, world):
    c, app = web
    core, _ = world
    on(c)
    t = {"now": 2_000_000.0}
    core.previewer.now = lambda: t["now"]
    _, sam = sign_in(app, core, GOOD, cf_ipcountry="UA", cf_ipcity="Kyiv", cf_region="Kyiv City")
    t["now"] += 60
    sign_in(app, core, GOOD, email=sam, cf_ipcountry="UA", cf_ipcity="Kyiv", cf_region="Kyiv City")                  # the same visitor again
    t["now"] += 60
    _, zur = sign_in(app, core, OTHER, cf_ipcountry="CH", cf_ipcity="Zürich".encode("utf-8"), cf_region="Zurich")      # a city with an accent: the header is UTF-8 bytes
    t["now"] += 60
    _, tor = sign_in(app, core, THIRD, cf_ipcountry="T1")
    t["now"] += 60
    _, ipv6 = sign_in(app, core, "2606:4700:4700::1111", cf_ipcountry="XX")
    bad = peer(app, cf_connecting_ip="5.5.5.5", cf_ipcountry="FR")
    assert bad.post("/api/portal/login", json={"name": "nobody@example.com", "password": "not-the-password-1!"}).status_code in (400, 401, 403)      # a wrong password is not a visit
    v = c.get("/api/dev/preview").json()["visits"]
    assert (v["unique"], v["signins"], v["last"]) == (4, 5, 2_000_240.0)
    got = [(i["ip"], i["place"], i["at"], i["who"]) for i in v["items"]]
    assert got == [("2606:4700:4700::1111", "Unknown", 2_000_240.0, member_name(ipv6)), (THIRD, "Tor network", 2_000_180.0, member_name(tor)),
                   (OTHER, "Zürich, Zurich, Switzerland", 2_000_120.0, member_name(zur)), (GOOD, "Kyiv, Kyiv City, Ukraine", 2_000_060.0, member_name(sam)),
                   (GOOD, "Kyiv, Kyiv City, Ukraine", 2_000_000.0, member_name(sam))]


def test_the_cloudflare_headers_are_believed_only_when_the_request_comes_from_this_server(web, world):
    c, app = web
    core, _ = world
    on(c)

    def sign_in_direct(ip, **h):
        email = next(_emails)
        join(core, email, PW)
        return peer(app, ip, **h).post("/api/portal/login", json={"name": email, "password": PW}).status_code == 200

    assert sign_in_direct("9.9.9.9", cf_connecting_ip="1.1.1.1", cf_ipcountry="UA", cf_ipcity="Kyiv")       # somebody reaching the program directly, writing the headers themselves
    assert sign_in_direct("192.168.1.20", cf_connecting_ip="1.1.1.1", cf_ipcountry="UA")
    assert sign_in_direct("127.0.0.1")                                                                      # the administrator at this server itself
    assert sign_in_direct("127.0.0.1", cf_connecting_ip="10.1.2.3", cf_ipcountry="UA")                       # a private address in the header is not taken
    got = {(i["ip"], i["place"]) for i in c.get("/api/dev/preview").json()["visits"]["items"]}
    assert got == {("9.9.9.9", "Unknown"), ("192.168.1.20", "Local network"), ("127.0.0.1", "This server")}
    assert c.get("/api/dev/preview").json()["visits"]["unique"] == 3


def test_a_visitor_through_the_tunnel_is_placed_under_the_real_web_server_which_has_already_swapped_the_address_in(web, world):
    """The log said "Unknown" for every visitor through the public address: the web server (uvicorn, as `vmos serve` starts it) replaces the tunnel's own address with the visitor's before the
    program sees the request, and the place was only believed for a request that still showed the tunnel's address. Tried here with the real web server over real connections."""
    import realserver as RS
    c, app = web
    core, _ = world
    on(c)
    me = RS.own_address()
    sam, zoe, ann = next(_emails), next(_emails), next(_emails)
    for e in (sam, zoe, ann):
        join(core, e, PW)
    with RS.Up(app, "127.0.0.1", *([me] if me else [])) as s:
        tunnel = {"X-Forwarded-For": GOOD, "CF-Connecting-IP": GOOD, "CF-Ray": "8f1c2d3e-KBP", "CF-IPCountry": "UA", "CF-IPCity": "Kyiv", "CF-Region": "Kyiv City"}
        assert RS.send("127.0.0.1", s.port["127.0.0.1"], "/api/portal/login", {"name": sam, "password": PW}, tunnel)[0] == 200
        six = {"X-Forwarded-For": "2606:4700:4700::1111", "CF-Connecting-IP": "2606:4700:4700::1111", "CF-Ray": "8f1c2d3e-ZRH", "CF-IPCountry": "CH"}
        assert RS.send("127.0.0.1", s.port["127.0.0.1"], "/api/portal/login", {"name": zoe, "password": PW}, six)[0] == 200
        if me:                                                              # somebody on the network who writes the same headers on a request of their own: not believed
            assert RS.send(me, s.port[me], "/api/portal/login", {"name": ann, "password": PW}, {**tunnel, "CF-Connecting-IP": OTHER, "X-Forwarded-For": OTHER})[0] == 200
    got = [(i["ip"], i["place"], i["who"]) for i in c.get("/api/dev/preview").json()["visits"]["items"]]
    assert got[-2:] == [("2606:4700:4700::1111", "Switzerland", member_name(zoe)), (GOOD, "Kyiv, Kyiv City, Ukraine", member_name(sam))]
    if me:
        import ipaddress
        assert got[0] == (me, "Unknown" if ipaddress.ip_address(me).is_global else "Local network", member_name(ann))


def test_comments_carry_the_time_the_address_and_the_place(web, world):
    c, app = web
    core, _ = world
    on(c)
    v, sam = sign_in(app, core, GOOD, cf_ipcountry="PT", cf_ipcity="Lisbon", cf_region="Lisbon")
    assert v.post("/api/portal/comments", json={"kind": "idea", "text": "Make the menu smaller", "name": "Sam"}).status_code == 200
    w, _ = sign_in(app, core, OTHER, cf_ipcountry="CA", cf_ipcity="Toronto", cf_region="Ontario")      # a visitor in the Preview's own console writes from the Home page
    assert w.post("/api/preview/comments", json={"kind": "comment", "text": "from the console"}).status_code == 200
    assert c.post("/api/preview/comments", json={"kind": "comment", "text": "from the administrator"}).status_code == 200
    notes = {n["body"]: (n["who"], n["ip"], n["place"], n["created"] > 0) for n in c.get("/api/dev/preview").json()["comments"]}
    assert notes == {"Make the menu smaller": (member_name(sam), GOOD, "Lisbon, Portugal", True),            # the portal's own comment box: signed with whoever is actually signed in
                     "from the console": ("Preview", OTHER, "Toronto, Ontario, Canada", True),               # the console's shared comment box: always "Preview", whoever is behind it
                     "from the administrator": ("Administrator", "testclient", "", True)}


def test_the_log_and_the_comments_save_as_spreadsheet_files_and_a_visitor_cannot_plant_a_formula(web, world):
    c, app = web
    core, _ = world
    on(c)
    core.previewer.now = lambda: 3_000_000.0
    v, sam = sign_in(app, core, GOOD, cf_ipcountry="UA", cf_ipcity="=HYPERLINK(\"http://x\")", cf_region="Kyiv")
    _, zur = sign_in(app, core, OTHER, cf_ipcountry="CH")
    assert v.post("/api/portal/comments", json={"kind": "comment", "text": "=cmd|' /C calc'!A1", "name": "+SUM(A1)"}).status_code == 200
    r = c.post("/api/dev/preview/visits/download")
    assert r.headers["content-disposition"] == 'attachment; filename="Yado-One-Preview-visitors-1970-02-04.csv"' and r.headers["cache-control"] == "no-store"
    table = rows(r)
    assert table[0] == ["Date and time (UTC)", "IP address", "Location", "Signed in as"]
    assert sorted(table[1:]) == sorted([["1970-02-04 17:20:00", GOOD, "'=HYPERLINK(\"http://x\"), Kyiv, Ukraine", member_name(sam)],
                                        ["1970-02-04 17:20:00", OTHER, "Switzerland", member_name(zur)]])
    r = c.post("/api/dev/preview/comments/download")
    assert r.headers["content-disposition"] == 'attachment; filename="Yado-One-Preview-comments-1970-02-04.csv"'
    table = rows(r)
    assert table[0] == ["Date and time (UTC)", "Type", "Name given", "Signed in as", "IP address", "Location", "Page", "Comment"]
    assert table[1][1:3] == ["comment", "'+SUM(A1)"] and table[1][3] == member_name(sam) and table[1][4:6] == [GOOD, "'=HYPERLINK(\"http://x\"), Kyiv, Ukraine"] and table[1][6] == "" and table[1][7] == "'=cmd|' /C calc'!A1"


def test_the_log_can_be_deleted_one_line_or_all_with_the_tick_and_comes_back_with_new_sign_ins(web, world):
    c, app = web
    core, _ = world
    on(c)
    sign_in(app, core, GOOD)
    sign_in(app, core, OTHER)
    items = c.get("/api/dev/preview").json()["visits"]["items"]
    assert c.post("/api/dev/preview/visits/delete", json={"id": items[0]["id"]}).json() == {"deleted": 1}
    assert c.post("/api/dev/preview/visits/delete", json={"id": items[0]["id"]}).json() == {"deleted": 0}
    no = c.post("/api/dev/preview/visits/delete", json={"all": True})
    assert no.status_code == 400 and "Tick the box" in no.json()["error"] and c.get("/api/dev/preview").json()["visits"]["signins"] == 1
    assert c.post("/api/dev/preview/visits/delete", json={"all": True, "approved": True}).json() == {"deleted": 1}
    assert c.get("/api/dev/preview").json()["visits"] == {"unique": 0, "signins": 0, "last": 0, "items": []}
    assert len(rows(c.post("/api/dev/preview/visits/download"))) == 1                                       # just the header line
    sign_in(app, core, THIRD)
    assert c.get("/api/dev/preview").json()["visits"]["unique"] == 1


def test_the_log_survives_a_revert_and_is_kept_to_a_size(web, world, monkeypatch):
    c, app = web
    core, _ = world
    on(c)
    sign_in(app, core, GOOD)
    assert c.post("/api/dev/preview/revert", json={"approved": True}).status_code == 200
    assert c.get("/api/dev/preview").json()["visits"]["signins"] == 1
    monkeypatch.setattr(pvm, "MAX_VISITS", 3)
    for n in range(5):
        core.previewer.now = lambda n=n: 4_000_000_000.0 + n
        core.previewer.record_visit(f"8.8.8.{n}", "x")
    got = [i["ip"] for i in c.get("/api/dev/preview").json()["visits"]["items"]]
    assert got == ["8.8.8.4", "8.8.8.3", "8.8.8.2"]                                                         # the oldest lines went first


def test_only_the_administrator_with_the_developers_page_open_can_read_save_or_delete_the_log(web, world):
    c, app = web
    core, _ = world
    on(c)
    v, _ = sign_in(app, core, GOOD)
    for path in ("/api/dev/preview/visits/download", "/api/dev/preview/comments/download", "/api/dev/preview/visits/delete"):
        r = v.post(path, json={"all": True, "approved": True})
        assert r.status_code == 403 and r.json()["error"] == "This Action is Not Allowed", path           # Preview's own console is never let in
        assert peer(app).post(path, json={}).status_code in (401, 403), path                                # nor anybody who has not signed in


def test_an_older_vault_gains_the_new_columns(tmp_path):
    from vmos.index import Index
    key, path = b"k" * 32, tmp_path / "idx"
    ix = Index(path, key)
    ix.x("DROP TABLE preview_notes")
    ix.x("CREATE TABLE preview_notes(id TEXT PRIMARY KEY, created REAL, kind TEXT, name TEXT DEFAULT '', who TEXT DEFAULT '', body TEXT)")
    ix.x("INSERT INTO preview_notes(id,created,kind,body) VALUES('a',1,'comment','old note')")
    ix.save()
    again = Index(path, key)
    assert again.q("SELECT body, ip, place FROM preview_notes") == [{"body": "old note", "ip": "", "place": ""}]
    assert again.q("SELECT COUNT(*) n FROM preview_visits")[0]["n"] == 0


class Req:                                                           # just enough of a request for visitor.who: where it came from, which of the server's addresses it arrived on, and what it said
    def __init__(self, host, on=None, **headers):
        self.client = type("C", (), {"host": host})() if host else None
        self.headers = {k.replace("_", "-"): v for k, v in headers.items()}
        if on is not None:
            self.scope = {"server": on}


def test_what_each_kind_of_address_is_called():
    from vmos.visitor import client_ip, place_of, who
    assert who(Req("127.0.0.1")) == ("127.0.0.1", "This server")
    assert who(Req("::1")) == ("::1", "This server")
    assert who(Req("192.168.1.20")) == ("192.168.1.20", "Local network")
    assert who(Req("fd00::5")) == ("fd00::5", "Local network")
    assert who(Req("fe80::1%eth0")) == ("fe80::1%eth0", "Local network")
    assert who(Req("100.101.102.103")) == ("100.101.102.103", "Tailscale network")
    assert who(Req("127.0.0.1", cf_connecting_ip="8.8.4.4", cf_ipcountry="de", cf_ipcity="Berlin", cf_region="Berlin")) == ("8.8.4.4", "Berlin, Germany")
    assert who(Req("127.0.0.1", cf_connecting_ip="8.8.4.4", cf_ipcountry="GB")) == ("8.8.4.4", "United Kingdom")
    assert who(Req("127.0.0.1", cf_connecting_ip="8.8.4.4")) == ("8.8.4.4", "Unknown")
    assert who(Req("127.0.0.1", cf_connecting_ip="8.8.4.4", cf_ipcountry="ZZ", cf_ipcity="<b>Oslo</b>\x07")) == ("8.8.4.4", "bOslo/b")        # no markup, no control characters
    assert who(Req("127.0.0.1", cf_connecting_ip="not an address", cf_ipcountry="UA")) == ("127.0.0.1", "This server")
    assert who(Req("8.8.8.8", cf_connecting_ip="1.1.1.1", cf_ipcountry="UA")) == ("8.8.8.8", "Unknown")                                      # written by somebody who reached us directly
    assert who(Req(None)) == ("", "")
    # as the real web server hands a tunnel visitor on: it has already put the visitor's address in place of the tunnel's own, so the request is known by the address it ARRIVED ON
    kyiv = dict(cf_connecting_ip="8.8.4.4", cf_ipcountry="UA", cf_ipcity="Kyiv", cf_region="Kyiv City")
    assert who(Req("8.8.4.4", on=("127.0.0.1", 8443), **kyiv)) == ("8.8.4.4", "Kyiv, Kyiv City, Ukraine")
    assert who(Req("2606:4700:4700::1111", on=("::1", 8443), cf_connecting_ip="2606:4700:4700::1111", cf_ipcountry="DE")) == ("2606:4700:4700::1111", "Germany")
    assert who(Req("8.8.4.4", on=("127.0.0.1", 8443))) == ("8.8.4.4", "Unknown")                                                              # (the tunnel said nothing about the place)
    assert who(Req("8.8.4.4", on=("192.168.1.10", 8443), **kyiv)) == ("8.8.4.4", "Unknown")                                                   # straight from outside, the headers written by the sender
    assert who(Req("192.168.1.20", on=("192.168.1.10", 8443), **kyiv)) == ("192.168.1.20", "Local network")
    for odd in (None, (), ("",), [None, 1], "x", ("not an address", 1)):                                                                      # where it arrived cannot be told: nothing is believed
        assert who(Req("8.8.4.4", on=odd, **kyiv)) == ("8.8.4.4", "Unknown"), odd
    # a forwarder on this server other than Cloudflare gave 9.9.9.9, and the sender wrote Cloudflare's headers about somebody else: the address stays the forwarder's (the limits on
    # signing in are counted by it), and a place that is about another address is not shown for this one
    other = dict(cf_connecting_ip="8.8.4.4", cf_ipcountry="UA", cf_ipcity="Kyiv")
    assert who(Req("9.9.9.9", on=("127.0.0.1", 8443), **other)) == ("9.9.9.9", "Unknown") and client_ip(Req("9.9.9.9", on=("127.0.0.1", 8443), **other)) == "9.9.9.9"
    assert who(Req("9.9.9.9", on=("127.0.0.1", 8443), cf_connecting_ip="junk", cf_ipcountry="UA")) == ("9.9.9.9", "Unknown")
    assert who(Req("9.9.9.9", on=("127.0.0.1", 8443), cf_ipcountry="UA")) == ("9.9.9.9", "Ukraine")                                           # (Cloudflare set to keep the address to itself)
    none = Req(None, on=("127.0.0.1", 8443))
    none.client = type("C", (), {"host": None})()                                                                                             # (an older web server can hand on no address at all)
    assert who(none) == ("", "")
    assert client_ip(Req("127.0.0.1", cf_connecting_ip="100.64.0.9")) == "127.0.0.1" and place_of(Req(None), "junk") == ""
