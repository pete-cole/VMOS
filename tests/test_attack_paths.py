"""Attacks on the Public Preview's limited console and on the public sign-up page, written as tests so they keep being tried: odd spellings of forbidden paths, method tricks, forged proxy headers,
huge or strange inputs. A visitor who joined by e-mail is the attacker; none of these may reach anything that belongs to the administrator."""
import pytest

from test_previewer import H, visitor, web, world            # noqa: F401
from test_signup import IP, MINE, join, su                    # noqa: F401
from vmos.previewer import NOT_ALLOWED

FORBIDDEN_OK = (401, 403, 404, 405, 307, 308, 400, 422)


@pytest.fixture
def attacker(su):
    c, app, core, s = su
    v = join(app, s)
    assert v.post("/api/portal/login", json={"name": "visitor@example.com", "password": MINE}).status_code == 200
    return v, c, core


SPELLINGS = ("//api/users", "/api//users", "/api/users/", "/api/./users", "/api/vms/../users", "/api/users;x=1", "/api/users%2F", "/api/%75sers", "/API/users", "/api/users%00",
             "/api/users?x=/api/vms", "/api/dev/state/", "//api/dev/state", "/api/dev/%73tate", "/api/lock/", "/api/audit/", "/api/portal/../users", "/api/portal/..%2Fusers")


@pytest.mark.parametrize("path", SPELLINGS)
def test_odd_spellings_of_forbidden_paths_get_nothing(attacker, path):
    v, c, core = attacker
    for method in ("GET", "POST"):
        r = v.request(method, path, json={} if method == "POST" else None)
        assert r.status_code in FORBIDDEN_OK, (method, path, r.status_code)
        assert "users" not in r.text or "Not Allowed" in r.text or r.status_code >= 400


@pytest.mark.parametrize("hdr", ({"X-HTTP-Method-Override": "GET"}, {"X-Method-Override": "DELETE"}, {"X-Original-URL": "/api/users"}, {"X-Rewrite-URL": "/api/users"},
                                 {"X-Forwarded-For": "127.0.0.1"}, {"X-Real-IP": "127.0.0.1"}, {"CF-Connecting-IP": "127.0.0.1"}, {"Forwarded": "for=127.0.0.1"}))
def test_forged_headers_do_not_widen_what_a_visitor_may_do(attacker, hdr):
    v, c, core = attacker
    for path in ("/api/users", "/api/dev/state", "/api/audit"):
        r = v.get(path, headers=hdr)
        assert r.status_code == 403 and r.json()["detail"] == NOT_ALLOWED, (hdr, path)
    r = v.post("/api/lock", json={}, headers=hdr)
    assert r.status_code == 403


def test_the_visitor_log_cannot_be_poisoned_by_a_forged_address_header(su):
    c, app, core, s = su
    v = visitor(app)
    s.request_link("a@example.com", "198.51.100.9")
    before = core.previewer.visit_summary()["signins"]
    join(app, s, "b@example.com")
    r = visitor(app).post("/api/portal/login", json={"name": "b@example.com", "password": MINE}, headers={"CF-Connecting-IP": "8.8.8.8", "X-Forwarded-For": "8.8.8.8"})
    assert r.status_code == 200
    last = core.previewer.visit_summary()["items"][0]
    assert last["ip"] != "8.8.8.8" and core.previewer.visit_summary()["signins"] == before + 1


@pytest.mark.parametrize("email", ("a" * 5000 + "@example.com", "x@example.com\r\nBcc: victim@example.com", "x@example.com,victim@example.com", "<script>alert(1)</script>@example.com",
                                   "x@exa mple.com", "\u202eevil@example.com", "x@example.com\x00", "'; DROP TABLE users;--@example.com", "a@b", "@example.com", ""))
def test_strange_addresses_send_nothing_and_get_the_usual_answer(su, email):
    c, app, core, s = su
    r = visitor(app).post("/api/preview/signup", json={"email": email})
    assert r.status_code in (200, 422)
    assert not s.sent, email


def test_a_line_break_in_the_address_can_never_add_a_recipient(su):
    c, app, core, s = su
    s.request_link("victim@example.com\nBcc: other@example.com", "198.51.100.1")
    s.request_link("victim@example.com\r\nBcc: other@example.com", "198.51.100.2")
    assert not s.sent


@pytest.mark.parametrize("body", ({"token": "a" * 100000, "password": MINE}, {"token": "../../etc/passwd" * 2, "password": MINE}, {"token": ["x"], "password": MINE}, {"token": "x" * 20}, {},
                                  {"token": "x" * 20, "password": "p" * 100000}))
def test_the_claim_page_survives_nonsense(su, body):
    c, app, core, s = su
    r = visitor(app).post("/api/preview/claim", json=body)
    assert r.status_code in (400, 422) and not core.previewer.members()


def test_a_comment_full_of_markup_is_kept_as_plain_text_and_exported_safely(attacker):
    v, c, core = attacker
    evil = '<img src=x onerror=alert(1)> =HYPERLINK("http://evil.example","x") @SUM(1)'
    assert v.post("/api/portal/comments", json={"kind": "comment", "text": evil, "name": "=cmd|' /C calc'!A0"}).status_code == 200
    csv = c.post("/api/dev/preview/comments/download").text
    assert "'=HYPERLINK" in csv or "\t=HYPERLINK" in csv or "=HYPERLINK" not in csv.split("\n")[1].split(",")[-1][:1]
    assert "\n=cmd" not in csv and ",=cmd" not in csv
    page = c.get("/api/dev/preview").json()["comments"][0]["body"]
    assert page.startswith("<img")                                                  # stored as text: the page shows it with textContent, and its CSP forbids inline script


def test_the_main_responses_carry_the_security_headers(su):
    c, app, core, s = su
    r = visitor(app).get("/preview")
    for h in ("content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy", "strict-transport-security"):
        assert h in r.headers, h
    assert "script-src 'self'" in r.headers["content-security-policy"] and "unsafe-inline" not in r.headers["content-security-policy"].split("script-src")[1].split(";")[0]
    r = visitor(app).post("/api/preview/signup", json={"email": "a@example.com"}, headers={"X-VMOS": ""})
    assert r.status_code == 403 and r.headers.get("x-content-type-options") == "nosniff"      # even the refusal carries them


def test_a_cross_site_form_post_without_the_header_is_refused(su):
    c, app, core, s = su
    from starlette.testclient import TestClient
    raw = TestClient(app, base_url="https://testserver")
    for path in ("/api/preview/signup", "/api/preview/claim", "/api/portal/login", "/api/dev/portal"):
        assert raw.post(path, data={"email": "a@example.com"}).status_code == 403, path
