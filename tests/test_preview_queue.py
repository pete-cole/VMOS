"""The Public Preview concurrency cap, waiting queue and idle kick (vmos/pvqueue.py), against light stand-ins for the core, a controllable clock and fake sessions."""
import pytest

from vmos.pvqueue import ACTIVE_TTL, IDLE_KICK, MAX_DEFAULT, WAIT_TTL, PreviewQueue


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t

    def advance(self, dt):
        self.t += dt


class Sess:
    def __init__(self, uid, name="v"):
        self.uid = uid
        self.sid = "sid-" + uid
        self.token = "tok-" + uid
        self.name = name
        self.active = 0.0


class FakeIndex:
    def __init__(self):
        self.kv = {}

    def kv_get(self, k, d=""):
        return self.kv.get(k, d)

    def kv_set(self, k, v):
        self.kv[k] = v

    def save(self):
        pass


class FakePrev:
    def __init__(self):
        self._members = {}
        self.ended = []

    def members(self):
        return self._members

    def end_sessions(self, uid):
        self.ended.append(uid)
        return 0


class FakeSignup:
    def __init__(self, prev):
        self.prev, self.removed = prev, []

    def remove(self, uid):
        self.removed.append(uid)
        self.prev._members.pop(uid, None)
        return True


class FakePortal:
    def __init__(self):
        self.sessions = {}
        self.touched = []

    def touch(self, s):
        self.touched.append(s.token)

    def logout(self, token):
        self.sessions.pop(token, None)


class FakeAudit:
    def log(self, *a, **k):
        pass


class FakeCore:
    def __init__(self):
        self.index = FakeIndex()
        self.previewer = FakePrev()
        self.signup = FakeSignup(self.previewer)
        self.portal = FakePortal()
        self.audit = FakeAudit()


def make():
    clk = Clock()
    c = FakeCore()
    return PreviewQueue(c, clock=clk), c, clk


def signin(q, c, uid, name="v"):
    """What portal_login does: a validated (held) session exists, the visitor is a member, then the gate runs."""
    s = Sess(uid, name=name)
    c.portal.sessions[s.token] = s
    c.previewer._members[uid] = {"email": uid + "@x", "at": 0}
    return s, q.admit(s)


def test_admit_under_cap_counts_the_visitor():
    q, c, _ = make()
    s, v = signin(q, c, "u1")
    assert v == {"in": True}
    assert q.status()["active"] == 1


def test_sixth_visitor_is_queued_at_default_cap_of_five():
    q, c, _ = make()
    for i in range(5):
        assert signin(q, c, f"u{i}")[1]["in"]
    _, v6 = signin(q, c, "u6")
    assert v6["queued"] and v6["position"] == 1 and v6["max"] == MAX_DEFAULT
    assert q.status() == {"max": 5, "active": 5, "waiting": 1}


def test_poll_admits_the_front_when_a_slot_frees():
    q, c, _ = make()
    sess = [signin(q, c, f"u{i}")[0] for i in range(5)]
    s6, v6 = signin(q, c, "u6")
    assert q.poll(v6["ticket"]) == ("waiting", {"position": 1, "max": 5})
    q.leave(sess[0].sid)                                   # u0 signs out
    kind, token = q.poll(v6["ticket"])
    assert kind == "admitted" and token == s6.token        # the held session's cookie is handed over
    assert s6.token in c.portal.touched                    # a long wait does not land them on an idle session
    assert q.status()["active"] == 5 and q.status()["waiting"] == 0


def test_queue_is_first_come_first_served():
    q, c, _ = make()
    q.set_max_users(1)
    s0, v0 = signin(q, c, "u0")
    assert v0["in"]
    _, va = signin(q, c, "ua")
    _, vb = signin(q, c, "ub")
    assert va["position"] == 1 and vb["position"] == 2
    q.leave(s0.sid)
    assert q.poll(va["ticket"])[0] == "admitted"           # the first waiter, not the second
    assert q.poll(vb["ticket"]) == ("waiting", {"position": 1, "max": 1})


def test_a_gone_browser_frees_its_slot():
    q, c, clk = make()
    signin(q, c, "u1")
    assert q.status()["active"] == 1
    clk.advance(ACTIVE_TTL + 1)                            # the heartbeat has stopped
    assert q.status()["active"] == 0


def test_a_heartbeat_keeps_the_slot():
    q, c, clk = make()
    s, _ = signin(q, c, "u1")
    clk.advance(ACTIVE_TTL - 5)
    assert q.beat(s)["ok"]
    clk.advance(ACTIVE_TTL - 5)                            # more than ACTIVE_TTL since sign-in, but not since the last beat
    assert q.status()["active"] == 1


def test_idle_visitor_is_kicked_and_cleaned_up():
    q, c, clk = make()
    s, _ = signin(q, c, "u1")
    for _ in range(50):                                   # ~1000s of open browser (beats < ACTIVE_TTL apart keep the slot) but the person does nothing (act never refreshed)
        clk.advance(20)
        q.beat(s, active=False)
    q.tick()
    assert q.status()["active"] == 0
    assert c.signup.removed == ["u1"]                     # their machine and downloads go with the member (previewer.expire_made)


def test_real_activity_prevents_the_idle_kick():
    q, c, clk = make()
    s, _ = signin(q, c, "u1")
    for _ in range(int(IDLE_KICK // 20) + 5):
        clk.advance(20)
        q.beat(s, active=True)
    q.tick()
    assert q.status()["active"] == 1
    assert c.signup.removed == []


def test_a_returning_visitor_is_readmitted_when_there_is_room():
    q, c, clk = make()
    s, _ = signin(q, c, "u1")
    clk.advance(ACTIVE_TTL + 1)                            # their slot was freed while the browser was away
    assert q.status()["active"] == 0
    assert q.beat(s)["ok"]                                 # they come back
    assert q.status()["active"] == 1


def test_a_returning_visitor_with_no_room_is_told_it_is_full():
    q, c, _ = make()
    q.set_max_users(1)
    signin(q, c, "u1")                                     # the one slot is taken
    s2 = Sess("u2")
    c.portal.sessions[s2.token] = s2
    assert q.beat(s2).get("full")


def test_an_abandoned_ticket_expires_and_then_reads_gone():
    q, c, clk = make()
    q.set_max_users(1)
    signin(q, c, "u0")
    _, v = signin(q, c, "ua")
    assert q.status()["waiting"] == 1
    clk.advance(WAIT_TTL + 1)                              # the queue page stopped polling
    assert q.status()["waiting"] == 0
    assert q.poll(v["ticket"]) == ("gone", None)


def test_max_users_setting_is_read_and_clamped():
    q, c, _ = make()
    assert q.max_users() == MAX_DEFAULT
    assert q.set_max_users(3) == 3 and q.max_users() == 3
    assert c.index.kv["preview:max_users"] == "3"
    assert q.set_max_users(0) == 1                         # clamped up
    assert q.set_max_users(9999) == 100                   # clamped down
    with pytest.raises(ValueError):
        q.set_max_users("not a number")


def test_lowering_the_cap_does_not_evict_anyone_mid_use():
    q, c, _ = make()
    for i in range(5):
        signin(q, c, f"u{i}")
    q.set_max_users(2)                                     # tighten it
    assert q.status()["active"] == 5                       # nobody is thrown out; it tightens as they leave
