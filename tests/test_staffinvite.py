"""Inviting a real local account (administrator or person) by e-mail: the admin sends a one-time link, the new person sets their own password on the /join page, the key pair
is made then, the link is single-use and expires in an hour, and the account is flagged for first-login phone enrollment. Mail is a pretend transport; everything else is real."""
import re

import pytest

from conftest import ADM
from test_previewer import H, visitor, web, world            # noqa: F401
from vmos.staffinvite import TTL, TRIES

GOOD = "Str0ng-Admin-Passphrase-2026!"
IP = "203.0.113.9"


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t


@pytest.fixture
def si(web, world):
    c, app = web
    core, _ = world
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    s = core.staff_invite
    s.now = Clock()
    s.lim.now = s.now
    s.sent = []
    s.mail.transport = lambda cfg, pw, msg: s.sent.append(msg)
    s.background = lambda fn: fn()                                     # mail goes out at once, so the tests can read it
    s.mail.save("smtp.example.net", 587, "starttls", "yado@yado.one", "mail-pass-secret", "yado@yado.one", "Yado One")
    core.signup.set_settings(True, "https://yado.test")               # sets signup:base, which staff invites also build links from
    return c, app, core, s


def link_of(msg) -> str:
    return re.search(r"https://yado\.test/join#t=([A-Za-z0-9_-]+)", msg.get_content()).group(1)


def invite(c, email="newadmin@example.test", role="admin", name="newadmin"):
    return c.post("/api/people/invite-email", json={"name": name, "role": role, "email": email, "admin_password": ADM})


def test_invite_emails_a_join_link_and_makes_an_invited_account(si):
    c, app, core, s = si
    r = invite(c)
    assert r.status_code == 200, r.text
    uid = r.json()["id"]
    assert core.accounts.get(uid)["state"] == "invited"               # no key pair yet
    assert len(s.sent) == 1
    msg = s.sent[0].get_content()
    assert "/join#t=" in msg and GOOD not in msg                      # the link is there; no password is e-mailed
    assert "yado@yado.one" not in msg or "password" not in msg.lower().split("link")[0]


def test_claim_sets_password_activates_and_burns_the_link(si):
    c, app, core, s = si
    uid = invite(c).json()["id"]
    tok = link_of(s.sent[0])
    r = c.post("/api/join/claim", json={"token": tok, "password": GOOD})
    assert r.status_code == 200, r.text
    assert core.accounts.get(uid)["state"] == "active"                # the key pair is made now
    assert s.wants_enroll(uid)                                        # flagged for first-login phone enrollment
    # the same person can now sign in at the portal with their chosen password
    assert core.accounts.authenticate("newadmin", GOOD)
    # the link is dead
    r = c.post("/api/join/claim", json={"token": tok, "password": GOOD})
    assert r.status_code == 400


def test_link_expires_after_one_hour(si):
    c, app, core, s = si
    uid = invite(c).json()["id"]
    tok = link_of(s.sent[0])
    s.now.t += TTL + 1
    r = c.post("/api/join/claim", json={"token": tok, "password": GOOD})
    assert r.status_code == 400
    assert core.accounts.get(uid)["state"] == "invited"               # still not set up


def test_weak_password_is_refused_and_burns_the_link_after_tries(si):
    c, app, core, s = si
    invite(c)
    tok = link_of(s.sent[0])
    for _ in range(TRIES):
        r = c.post("/api/join/claim", json={"token": tok, "password": "weak"})
        assert r.status_code == 400
    # burned: even a good password no longer works on this link
    r = c.post("/api/join/claim", json={"token": tok, "password": GOOD})
    assert r.status_code == 400


def test_resend_issues_a_fresh_link_and_kills_the_old_one(si):
    c, app, core, s = si
    uid = invite(c).json()["id"]
    old = link_of(s.sent[0])
    r = c.post(f"/api/people/{uid}/invite-resend", json={"admin_password": ADM})
    assert r.status_code == 200, r.text
    assert len(s.sent) == 2
    new = link_of(s.sent[1])
    assert new != old
    # the old link is dead; the new one works
    assert c.post("/api/join/claim", json={"token": old, "password": GOOD}).status_code == 400
    assert c.post("/api/join/claim", json={"token": new, "password": GOOD}).status_code == 200
    assert core.accounts.get(uid)["state"] == "active"


def test_invite_needs_the_admin_password(si):
    c, app, core, s = si
    r = c.post("/api/people/invite-email", json={"name": "x", "role": "user", "email": "x@example.test", "admin_password": "wrong"})
    assert r.status_code in (401, 403)
    assert s.sent == []
