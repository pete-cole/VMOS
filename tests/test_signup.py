"""Joining the Public Preview by e-mail, and the switch for the portal sign-in page: the one answer for every address, the limits, the single-use link, the password chosen on the page,
what a visitor who joined this way may and may not do, and the Developers page's side. Mail is a pretend transport; everything else is the real program."""
import re

import pytest

from conftest import ADM
from test_previewer import PW, H, visitor, web, world            # noqa: F401
from vmos import previewgate
from vmos.previewer import NOT_ALLOWED
from vmos.signup import SAME, TTL, ACCESS_TTL_DEFAULT_HOURS, member_name

MINE = "Visitor-Own-2026!xy"
IP = "203.0.113.7"


class Clock:
    t = 1_800_000_000.0

    def __call__(self):
        return self.t


@pytest.fixture
def su(web, world):
    c, app = web
    core, _ = world
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    assert c.post("/api/dev/preview/on", json={"password": PW, "role": "user"}).status_code == 200
    s = core.signup
    s.clock = Clock()
    s.now = s.lim.now = s.clock
    s.sent = []
    s.mail.transport = lambda cfg, pw, msg: s.sent.append(msg)
    s.background = lambda fn: fn()                                          # mail goes out at once, so the tests can read it
    s.mail.save("smtp.example.net", 587, "starttls", "yado@yado.one", "mail-pass-secret", "yado@yado.one", "Yado One")
    s.set_settings(True, "https://yado.test")
    assert c.post("/api/dev/portal", json={"open": False}).status_code == 200            # what a real server starts with (the tests' own default is open)
    return c, app, core, s


def link_of(msg) -> str:
    return re.search(r"https://yado\.test/preview#t=([A-Za-z0-9_-]+)", msg.get_content()).group(1)


def join(app, s, email="Visitor@Example.com", pw=MINE):
    v = visitor(app)
    assert v.post("/api/preview/signup", json={"email": email}).json()["message"] == SAME
    tok = link_of(s.sent[-1])
    r = v.post("/api/preview/claim", json={"token": tok, "password": pw})
    assert r.status_code == 200, r.text
    return v


# ---- one answer for every address, nothing secret in the mail -------------------------------------------------------------------------------------------

def test_the_answer_is_the_same_for_a_new_a_known_and_a_bad_address(su):
    c, app, core, s = su
    v = visitor(app)
    first = v.post("/api/preview/signup", json={"email": "new@example.com"})
    assert first.status_code == 200 and first.json() == {"ok": True, "message": SAME}
    join(app, s, "known@example.com")
    s.clock.t += 400
    again = v.post("/api/preview/signup", json={"email": "known@example.com"})
    bad = v.post("/api/preview/signup", json={"email": "not an address"})
    assert again.json() == first.json() == bad.json()
    assert "known@example.com" not in again.text


def test_the_mail_holds_a_link_with_no_password_and_uses_the_saved_address_not_the_hosts(su):
    c, app, core, s = su
    v = visitor(app)
    v.post("/api/preview/signup", json={"email": "a@example.com"}, headers={"Host": "evil.example", "X-Forwarded-Host": "evil.example"})
    m = s.sent[-1]
    body = m.get_content()
    assert m["To"] == "a@example.com" and "https://yado.test/preview#t=" in body and "evil.example" not in body
    assert "mail-pass-secret" not in body
    assert "Auto-Submitted" in m


def test_the_mail_says_how_long_the_password_lasts(su):
    c, app, core, s = su
    v = visitor(app)
    v.post("/api/preview/signup", json={"email": "a@example.com"})
    assert "it works for 24 hours; after that you will need to ask for a new link" in s.sent[-1].get_content()
    s.set_settings(True, None, ttl_hours=1)
    v.post("/api/preview/signup", json={"email": "b@example.com"})
    assert "it works for 1 hour;" in s.sent[-1].get_content()                                # singular, not "1 hours"
    s.set_settings(True, None, ttl_hours=0)
    v.post("/api/preview/signup", json={"email": "c@example.com"})
    assert "ask for a new link" not in s.sent[-1].get_content()                              # never expires: nothing said about it


def test_nothing_is_sent_when_sign_up_is_off_or_mail_is_not_set_up_and_the_answer_does_not_change(su):
    c, app, core, s = su
    v = visitor(app)
    s.set_settings(False, None)
    assert v.post("/api/preview/signup", json={"email": "a@example.com"}).json()["message"] == SAME and not s.sent
    s.set_settings(True, None)
    core.index.kv_set("mail:cfg", "{}")
    assert v.post("/api/preview/signup", json={"email": "a@example.com"}).json()["message"] == SAME and not s.sent
    assert v.get("/api/preview/page").json()["signup"] is False


def test_a_bot_that_fills_the_hidden_box_gets_the_same_answer_and_no_mail(su):
    c, app, core, s = su
    r = visitor(app).post("/api/preview/signup", json={"email": "a@example.com", "website": "http://spam.example"})
    assert r.json()["message"] == SAME and not s.sent


# ---- limits ---------------------------------------------------------------------------------------------------------------------------------------

def test_one_address_cannot_flood_a_strangers_inbox(su):
    c, app, core, s = su
    for i in range(6):                                                              # six different networks, one victim
        assert s.request_link("victim@example.com", f"198.51.100.{i}")["message"] == SAME
    assert len(s.sent) == 1                                                         # the two-minute gap: the other five sent nothing
    for i in range(5):
        s.clock.t += 130
        s.request_link("victim@example.com", f"192.0.2.{i}")
    assert len(s.sent) == 3                                                         # and three a day at most


def test_one_network_address_is_held_back_with_the_same_words_for_every_e_mail(su):
    c, app, core, s = su
    v = visitor(app)
    for i in range(5):
        assert v.post("/api/preview/signup", json={"email": f"p{i}@example.com"}).status_code == 200
    r = v.post("/api/preview/signup", json={"email": "known-or-not@example.com"})
    assert r.status_code == 429 and "network" in r.json()["detail"]


def test_the_whole_page_has_an_hourly_cap(su):
    c, app, core, s = su
    for i in range(60):
        try:
            s.request_link(f"u{i}@example.com", f"198.51.100.{i}")
        except Exception:
            pass
    assert len(s.sent) == 40


def test_the_limiter_forgets_old_keys_and_stays_bounded():
    from vmos.limits import Limiter
    t = [0.0]
    lim = Limiter(lambda: t[0], max_keys=50)
    for i in range(500):
        lim.allow(f"k{i}", 1, 10)
    assert len(lim.hits) <= 50
    assert lim.allow("x", 1, 10) and not lim.allow("x", 1, 10)
    t[0] += 11
    assert lim.allow("x", 1, 10)


# ---- the link -------------------------------------------------------------------------------------------------------------------------------------

def test_the_visitor_chooses_a_password_and_signs_in_with_the_e_mail_address(su):
    c, app, core, s = su
    v = join(app, s)
    r = v.post("/api/portal/login", json={"name": "visitor@example.com", "password": MINE})
    assert r.status_code == 200
    me = core.accounts.by_name(member_name("visitor@example.com"))
    assert me and me["hidden"] and core.previewer.is_preview(me["id"])
    assert "visitor@example.com" not in [u["name"] for u in c.get("/api/users").json()["users"]]
    assert core.previewer.visit_summary()["signins"] >= 1                           # the visitor log counts them too
    assert "visitor@example.com" not in str(core.accounts.get(me["id"]))            # the address is only in the Preview's own list


def test_the_link_works_once(su):
    c, app, core, s = su
    v = visitor(app)
    v.post("/api/preview/signup", json={"email": "a@example.com"})
    tok = link_of(s.sent[-1])
    assert v.post("/api/preview/claim", json={"token": tok, "password": MINE}).status_code == 200
    r = v.post("/api/preview/claim", json={"token": tok, "password": "Another-Own-2026!xy"})
    assert r.status_code == 400 and "expired or was already used" in r.json()["detail"]


def test_the_link_dies_after_fifteen_minutes(su):
    c, app, core, s = su
    v = visitor(app)
    v.post("/api/preview/signup", json={"email": "a@example.com"})
    tok = link_of(s.sent[-1])
    s.clock.t += TTL + 1
    assert v.post("/api/preview/claim", json={"token": tok, "password": MINE}).status_code == 400
    assert not core.previewer.members()


def test_a_weak_password_keeps_the_link_but_five_of_them_burn_it(su):
    c, app, core, s = su
    v = visitor(app)
    v.post("/api/preview/signup", json={"email": "a@example.com"})
    tok = link_of(s.sent[-1])
    r = v.post("/api/preview/claim", json={"token": tok, "password": "short"})
    assert r.status_code == 400 and "12 characters" in r.json()["detail"]
    for _ in range(4):
        v.post("/api/preview/claim", json={"token": tok, "password": "short"})
    assert v.post("/api/preview/claim", json={"token": tok, "password": MINE}).status_code == 400


def test_a_made_up_token_does_nothing_and_attempts_are_limited_per_network(su):
    c, app, core, s = su
    v = visitor(app)
    for _ in range(20):
        assert v.post("/api/preview/claim", json={"token": "x" * 43, "password": MINE}).status_code == 400
    r = v.post("/api/preview/claim", json={"token": "x" * 43, "password": MINE})
    assert r.status_code == 400 and "Too many" in r.json()["detail"]
    assert not core.previewer.members()


def test_only_a_hash_of_the_token_is_kept(su):
    c, app, core, s = su
    visitor(app).post("/api/preview/signup", json={"email": "a@example.com"})
    tok = link_of(s.sent[-1])
    assert tok not in core.index.kv_get("signup:pending", "")


def test_a_known_address_gets_a_link_that_sets_a_new_password_and_the_old_one_stops_working(su):
    c, app, core, s = su
    join(app, s)
    s.clock.t += 400
    v = visitor(app)
    v.post("/api/preview/signup", json={"email": "visitor@example.com"})
    assert "new password" in s.sent[-1].get_content()
    assert v.post("/api/preview/claim", json={"token": link_of(s.sent[-1]), "password": "Brand-New-2026!xyz"}).status_code == 200
    assert v.post("/api/portal/login", json={"name": "visitor@example.com", "password": MINE}).status_code == 401
    assert v.post("/api/portal/login", json={"name": "visitor@example.com", "password": "Brand-New-2026!xyz"}).status_code == 200
    assert len(core.previewer.members()) == 1


# ---- what a visitor who joined this way is, and is not ---------------------------------------------------------------------------------------------

def test_such_a_visitor_has_the_previews_limited_console_and_cannot_make_machines(su):
    c, app, core, s = su
    v = join(app, s)
    assert v.post("/api/portal/login", json={"name": "visitor@example.com", "password": MINE}).status_code == 200
    for method, path in (("GET", "/api/users"), ("GET", "/api/dev/state"), ("POST", "/api/lock"), ("GET", "/api/audit"), ("GET", "/api/fw/hub"), ("GET", "/api/fw/threat"),
                         ("GET", "/api/fw/stats"), ("GET", "/api/fw/filter"), ("POST", "/api/dev/preview/off"), ("POST", "/api/dev/portal")):
        r = v.request(method, path, json={})
        assert r.status_code == 403 and r.json()["detail"] == NOT_ALLOWED, (method, path)
    r = v.post("/api/vms", json={"name": "Mine", "size_gb": 0.02, "mem_mb": 512, "cpus": 1})
    assert r.status_code == 403 and r.json()["detail"] == NOT_ALLOWED
    assert not core.previewer.made()


def test_the_preview_never_sees_the_clouds_address_or_the_banned_machines():
    for p in ("/api/fw/hub", "/api/fw/threat", "/api/fw/stats", "/api/fw/filter"):
        assert p not in previewgate.OPEN_GET


def test_turning_the_preview_off_signs_members_out_and_blocks_them(su):
    c, app, core, s = su
    v = join(app, s)
    assert v.post("/api/portal/login", json={"name": "visitor@example.com", "password": MINE}).status_code == 200
    assert c.post("/api/dev/preview/off", json={}).json()["signed_out"] >= 1
    assert v.get("/api/portal/me").status_code == 401
    assert v.post("/api/portal/login", json={"name": "visitor@example.com", "password": MINE}).status_code == 401
    assert c.post("/api/dev/preview/on", json={}).status_code == 200
    assert v.post("/api/portal/login", json={"name": "visitor@example.com", "password": MINE}).status_code == 200


def test_removing_a_visitor_deletes_the_account(su):
    c, app, core, s = su
    join(app, s)
    uid = next(iter(core.previewer.members()))
    assert c.post("/api/dev/signup/remove", json={"id": uid}).json() == {"removed": True}
    assert not core.previewer.members() and core.accounts.by_name(member_name("visitor@example.com")) is None
    assert visitor(app).post("/api/portal/login", json={"name": "visitor@example.com", "password": MINE}).status_code == 401


# ---- a visitor's own access expires after the window (default 24 hours), the same as a manual removal ---------------------------------------------

def test_access_expires_after_the_window_and_not_before(su):
    c, app, core, s = su
    core.previewer.now = s.clock                                           # join() records "at" with the same frozen clock expire_stale() reads
    join(app, s, "stays@example.com", MINE)
    s.clock.t += 3600                                                      # an hour later, a second visitor joins
    join(app, s, "leaves@example.com", "Visitor-Two-2026!xy")
    assert s.ttl_hours() == 24                                             # the default, unset
    s.clock.t += 23 * 3600 + 60                                            # just past 24h for the first, just under for the second: only the first is stale
    assert s.expire_stale() == 1
    left = {m["email"] for m in core.previewer.members().values()}
    assert left == {"leaves@example.com"}
    assert core.accounts.by_name(member_name("stays@example.com")) is None
    assert visitor(app).post("/api/portal/login", json={"name": "stays@example.com", "password": MINE}).status_code == 401
    assert visitor(app).post("/api/portal/login", json={"name": "leaves@example.com", "password": "Visitor-Two-2026!xy"}).status_code == 200
    s.clock.t += 3600                                                      # now the second one is stale too
    assert s.expire_stale() == 1
    assert not core.previewer.members()


def test_a_zero_hour_window_means_access_never_expires_on_its_own(su):
    c, app, core, s = su
    core.previewer.now = s.clock
    join(app, s)
    s.set_settings(True, None, ttl_hours=0)
    s.clock.t += 365 * 24 * 3600
    assert s.expire_stale() == 0
    assert len(core.previewer.members()) == 1


def test_the_access_window_is_validated_and_saved(su):
    c, app, core, s = su
    s.set_settings(True, None, ttl_hours=1.5)
    assert s.ttl_hours() == 1.5
    with pytest.raises(Exception):
        s.set_settings(True, None, ttl_hours=-1)
    with pytest.raises(Exception):
        s.set_settings(True, None, ttl_hours=24 * 91)
    assert s.ttl_hours() == 1.5                                           # the bad values were refused, not saved
    assert c.post("/api/dev/signup/settings", json={"on": True, "ttl_hours": 48}).json()["ttl_hours"] == 48


def test_expiring_ends_the_visitors_open_session_too(su):
    c, app, core, s = su
    core.previewer.now = s.clock
    v = join(app, s)
    assert v.post("/api/portal/login", json={"name": "visitor@example.com", "password": MINE}).status_code == 200
    assert v.get("/api/portal/me").status_code == 200
    s.clock.t += 25 * 3600
    assert s.expire_stale() == 1
    assert v.get("/api/portal/me").status_code == 401


# ---- the portal sign-in page switch ---------------------------------------------------------------------------------------------------------------

def test_with_the_portal_page_off_an_ordinary_account_gets_the_same_answer_as_a_wrong_password(su):
    c, app, core, s = su
    core.create_user("alice", "Alice-Own-2026!xyz", "user", ADM)
    v = visitor(app)
    off = v.post("/api/portal/login", json={"name": "alice", "password": "Alice-Own-2026!xyz"})
    bad = v.post("/api/portal/login", json={"name": "alice", "password": "Wrong-Pass-2026!xyz"})
    assert off.status_code == bad.status_code == 401 and off.json() == bad.json()
    assert c.post("/api/dev/portal", json={"open": True}).json()["portal_open"] is True
    assert v.post("/api/portal/login", json={"name": "alice", "password": "Alice-Own-2026!xyz"}).status_code == 200


def test_switching_the_portal_page_off_signs_ordinary_people_out_but_not_visitors(su):
    c, app, core, s = su
    core.create_user("alice", "Alice-Own-2026!xyz", "user", ADM)
    c.post("/api/dev/portal", json={"open": True})
    a, pvv = visitor(app), join(app, s)
    assert a.post("/api/portal/login", json={"name": "alice", "password": "Alice-Own-2026!xyz"}).status_code == 200
    assert pvv.post("/api/portal/login", json={"name": "visitor@example.com", "password": MINE}).status_code == 200
    assert c.post("/api/dev/portal", json={"open": False}).status_code == 200
    assert a.get("/api/portal/me").status_code == 401
    assert pvv.get("/api/portal/me").status_code == 200


def test_the_portal_page_and_the_main_address_go_to_the_preview_page(su):
    c, app, core, s = su
    v = visitor(app)
    for path in ("/portal", "/"):
        r = v.get(path, follow_redirects=False)
        assert r.status_code == 302 and r.headers["location"] == "/preview", path
    assert v.get("/preview").status_code == 200 and "Public Preview" in v.get("/preview").text
    c.post("/api/dev/portal", json={"open": True})
    c.post("/api/dev/preview/off", json={})
    assert v.get("/portal", follow_redirects=False).status_code == 200                     # on, and the Preview is off: the old page again
    assert v.get("/", follow_redirects=False).headers["location"] == "/portal"


def test_a_signed_in_visitor_still_gets_the_portal_page_while_it_is_off(su):
    c, app, core, s = su
    v = join(app, s)
    v.post("/api/portal/login", json={"name": "visitor@example.com", "password": MINE})
    assert v.get("/portal", follow_redirects=False).status_code == 200


def test_the_administrators_own_door_is_not_touched(su):
    c, app, core, s = su
    assert visitor(app).get("/admin", follow_redirects=False).status_code == 200


# ---- the Developers page's side -------------------------------------------------------------------------------------------------------------------

def test_the_mail_password_is_never_returned_and_the_calls_need_the_developers_gate(su):
    c, app, core, s = su
    st = c.get("/api/dev/signup").json()
    assert st["mail"]["has_password"] is True and "mail-pass-secret" not in str(st) and st["mail"]["host"] == "smtp.example.net"
    r = c.post("/api/dev/signup/mail", json={"host": "smtp.example.net", "port": 465, "security": "ssl", "user": "u", "password": "", "from_addr": "yado@yado.one"})
    assert r.status_code == 200 and "mail-pass-secret" not in r.text and core.index.kv_get("mail:pw") == "mail-pass-secret"
    other = visitor(app)
    for method, path in (("GET", "/api/dev/signup"), ("POST", "/api/dev/signup/settings"), ("POST", "/api/dev/signup/mail"), ("POST", "/api/dev/signup/test"), ("POST", "/api/dev/signup/remove"), ("POST", "/api/dev/portal")):
        assert other.request(method, path, json={}).status_code in (401, 403), path


def test_bad_mail_settings_and_public_addresses_are_refused(su):
    c, app, core, s = su
    base = {"host": "smtp.example.net", "port": 587, "security": "starttls", "user": "", "password": "", "from_addr": "yado@yado.one"}
    for bad in ({"host": "bad host!"}, {"port": 70000}, {"security": "none"}, {"from_addr": "not-an-address"}, {"user": "a\r\nBcc: x@example.com"}):
        assert c.post("/api/dev/signup/mail", json={**base, **bad}).status_code in (400, 422), bad
    for url in ("http://yado.one", "https://yado.one/path", "https://user:pw@yado.one", "yado.one"):
        assert c.post("/api/dev/signup/settings", json={"on": True, "base": url}).status_code == 400, url


def test_a_test_message_goes_through_the_mail_settings(su):
    c, app, core, s = su
    assert c.post("/api/dev/signup/test", json={"to": "me@example.com"}).json() == {"sent": True}
    assert s.sent[-1]["To"] == "me@example.com" and s.sent[-1]["From"] == "Yado One <yado@yado.one>"


def test_a_failing_mail_server_never_shows_its_error_or_the_password_to_the_visitor(su):
    c, app, core, s = su
    def boom(cfg, pw, msg):
        raise OSError("535 bad login mail-pass-secret")
    s.mail.transport = boom
    r = visitor(app).post("/api/preview/signup", json={"email": "a@example.com"})
    assert r.status_code == 200 and r.json()["message"] == SAME and "secret" not in r.text
    t = c.post("/api/dev/signup/test", json={"to": "me@example.com"})
    assert "mail-pass-secret" not in t.text and "OSError" in t.text


def test_a_real_server_starts_with_the_portal_page_off(web, world, monkeypatch):
    core, _ = world
    assert core.signup.portal_open() is True                                           # the tests' default (conftest) is open
    monkeypatch.setattr(core.cfg, "portal_default_open", False)
    assert core.signup.portal_open() is False


def test_the_failed_login_table_cannot_grow_without_end(world):
    core, _ = world
    ac = core.accounts
    ac.WINDOW = 0.01
    for i in range(6000):
        ac._fails[f"n{i}"] = [0.0]
    ac._throttle("someone")
    assert len(ac._fails) < 10


def test_share_paths_with_line_breaks_or_option_characters_are_refused():
    from vmos.stor import netcmds
    for bad in ("/srv/yado/a\tb", "/srv/yado/a\rb", "/srv/yado/a;b", "/srv/yado/a\x00b", "/srv/yado/a{b}", "/srv/yado/a\"b"):
        assert netcmds.allowed_share_path(bad) is False, repr(bad)
    assert netcmds.allowed_share_path("/srv/yado/photos") is True


def test_the_shared_preview_password_can_be_switched_off_leaving_only_visitors_with_their_own_address(su):
    c, app, core, s = su
    own = join(app, s)
    assert own.post("/api/portal/login", json={"name": "visitor@example.com", "password": MINE}).status_code == 200
    shared = visitor(app)
    assert shared.post("/api/portal/login", json={"name": "Preview", "password": PW}).status_code == 200
    r = c.post("/api/dev/signup/settings", json={"on": True, "base": None, "shared": False})
    assert r.status_code == 200 and r.json()["shared"] is False
    assert shared.get("/api/portal/me").status_code == 401                                   # signed out at once
    bad = visitor(app).post("/api/portal/login", json={"name": "Preview", "password": "Wrong-Pass-2026!xyz"})
    refused = visitor(app).post("/api/portal/login", json={"name": "Preview", "password": PW})
    assert refused.status_code == bad.status_code == 401 and refused.json() == bad.json()      # the same words as a wrong password
    assert own.get("/api/portal/me").status_code == 200                                      # visitors with their own address are untouched
    assert visitor(app).get("/api/preview/page").json()["shared"] is False
    assert c.post("/api/dev/signup/settings", json={"on": True, "base": None, "shared": True}).json()["shared"] is True
    assert visitor(app).post("/api/portal/login", json={"name": "Preview", "password": PW}).status_code == 200


def test_the_front_door_page_can_see_the_access_window(su):
    c, app, core, s = su
    assert visitor(app).get("/api/preview/page").json()["ttl_hours"] == ACCESS_TTL_DEFAULT_HOURS
    c.post("/api/dev/signup/settings", json={"on": True, "base": None, "ttl_hours": 48})
    assert visitor(app).get("/api/preview/page").json()["ttl_hours"] == 48
    c.post("/api/dev/signup/settings", json={"on": True, "base": None, "ttl_hours": 0})
    assert visitor(app).get("/api/preview/page").json()["ttl_hours"] == 0
