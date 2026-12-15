"""The terminal on the Developers page, and the Update button's server side.

The SSH here is real: a second program (asyncssh's server, standing in for Ubuntu's sshd, which the build tools do not have) listens on a local port with a made-up host key; VMOS's
terminal logs in to it for real with the key it made, checks the host key against files in a folder that plays /etc/ssh, asks for a terminal of the size the browser has, and
relays bytes both ways over the real WebSocket route. What is promised: off until switched on with the admin password after a successful check; the line to authorize is restricted to
this machine; the key is never shown after it is made; one terminal at a time; 15 minutes without typing closes it; locking the page closes it; every open and close is logged and nothing
typed is; it never works in the Hot Staging Zone; and the Update button asks the root helper for the same update as the command, only when the site is quiet."""
import asyncio
import dataclasses
import json
import threading
import time

import pytest
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from test_portal import FakeRuntime
from vmos import devterm as dt
from vmos.api import create_app
from vmos.core import VMOS
from vmos.dev import Dev, DevError
from vmos.vault import AuthError

asyncssh = pytest.importorskip("asyncssh")
H = {"X-VMOS": "1"}


class Sshd:
    """A small SSH server on a local port: a login called pete, authorized_keys in a file we rewrite, a shell that echoes what it is sent."""

    def __init__(self, root):
        self.root = root
        self.hostdir = root / "etc-ssh"
        self.hostdir.mkdir()
        self.hostkey = asyncssh.generate_private_key("ssh-ed25519")
        (self.hostdir / "ssh_host_ed25519_key.pub").write_bytes(self.hostkey.export_public_key("openssh"))
        self.auth = root / "authorized_keys"
        self.auth.write_text("")
        self.sizes, self.types, self.logins = [], [], []
        self.loop = asyncio.new_event_loop()
        self.ready = threading.Event()
        self.port = 0
        self.t = threading.Thread(target=self._run, daemon=True)

    def authorize(self, line):
        self.auth.write_text(line + "\n")

    async def _shell(self, process):
        self.logins.append(process.get_extra_info("username"))
        if process.command:
            process.stdout.write(b"pete\ntestbox\n")
            process.exit(0)
            return
        self.sizes.append(tuple(process.get_terminal_size()[:2]))
        self.types.append(process.get_terminal_type())
        process.stdout.write(b"READY\r\n")
        line = b""                                                                                               # a real terminal sends one key at a time: the line is complete at Enter
        while True:
            try:
                data = await process.stdin.read(4096)
            except asyncssh.TerminalSizeChanged as e:
                self.sizes.append((e.width, e.height))
                continue
            except asyncssh.BreakReceived:
                continue
            if not data:
                break
            line += data
            process.stdout.write(b"echo:" + data)
            if b"\r" in data or b"\n" in data:
                if line.strip() == b"exit":
                    process.exit(0)
                    return
                line = b""
        process.exit(0)

    def _run(self):
        asyncio.set_event_loop(self.loop)

        async def go():
            auth = self.auth

            class Srv(asyncssh.SSHServer):                                                                       # the file is read afresh for every login, so the test can change it
                def connection_made(self, conn):
                    self.conn = conn

                def begin_auth(self, username):
                    try:
                        self.conn.set_authorized_keys(str(auth))
                    except Exception:
                        pass
                    return True

                def public_key_auth_supported(self):
                    return True

            self.server = await asyncssh.listen("127.0.0.1", 0, server_factory=Srv, server_host_keys=[self.hostkey], process_factory=self._shell, encoding=None)
            self.port = self.server.sockets[0].getsockname()[1]
            self.ready.set()
        self.loop.run_until_complete(go())
        self.loop.run_forever()

    def start(self):
        self.t.start()
        assert self.ready.wait(10)
        return self

    def stop(self):
        self.loop.call_soon_threadsafe(lambda: (self.server.close(), self.loop.stop()))
        self.t.join(5)


@pytest.fixture
def sshd(tmp_path):
    s = Sshd(tmp_path).start()
    yield s
    s.stop()


@pytest.fixture
def world(cfg, tmp_path, sshd, monkeypatch):
    """A real vault and program with the Developers module; its SSH looks in sshd's folder for the host keys."""
    monkeypatch.setenv("VMOS_SSH_HOSTKEY_DIR", str(sshd.hostdir))
    ops = tmp_path / "ops"
    (ops / "request").mkdir(parents=True)
    c = dataclasses.replace(cfg, dev_dir=tmp_path / "dev", devops_dir=ops, live_app=tmp_path / "live", staging_app=tmp_path / "stg")
    (ops / "conf.json").write_text(json.dumps({"checkout": str(tmp_path / "co"), "owner": "pete", "origin": "https://github.com/pete-cole/vmos.git"}))
    core = VMOS(c, runtime=FakeRuntime(c))
    core.init(VOL, ADM)
    w = type("W", (), {})()
    w.core, w.cfg, w.ops, w.sshd = core, c, ops, sshd
    w.dev = Dev(core)
    w.term = w.dev.term = dt.DevTerm(w.dev, core, idle_s=900)
    yield w
    try:
        core.lock()
    except Exception:
        pass


def set_up(w, user="pete", port=None, authorize=True):
    """Make the key, add it to the server's authorized_keys the way the page tells the administrator to, name the login, check."""
    info = w.term.make_key()
    if authorize:
        w.sshd.authorize(dt.DevTerm.authorize_line(info["key"]["public"]))
    w.term.set_login(user, port or w.sshd.port)
    return info


def run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def audit_text(w):
    return json.dumps(w.core.audit.read(200))


# ---- setting it up -----------------------------------------------------------------------------------------------------------------------------------------
def test_the_key_is_made_in_the_vault_and_only_its_public_half_is_ever_shown(world):
    i = world.term.info()
    assert i["key"] is None and i["enabled"] is False and i["can_open"] is False and "key first" in i["why"] and i["user"] == "pete" and i["port"] == 22   # the login defaults to whoever owns ~/VMOS
    i = world.term.make_key()
    k = i["key"]
    assert k["public"].startswith("ssh-ed25519 ") and k["public"].endswith(" vmos-terminal") and k["fingerprint"].startswith("SHA256:")
    assert 'restrict,pty,from="127.0.0.1,::1" ' + k["public"] in k["command"] and "authorized_keys" in k["command"] and "chmod 600" in k["command"]
    blob = json.dumps(world.term.info()) + audit_text(world)
    assert "PRIVATE KEY" not in blob and "BEGIN" not in blob
    raw = world.core.index.kv_get("devterm:key")
    assert "OPENSSH PRIVATE KEY" in raw                                                                      # it is kept in the (encrypted) vault index, nowhere else
    assert "dev.term.key.created" in audit_text(world)


def test_the_login_is_checked_and_root_is_refused(world):
    t = world.term
    for bad in ("", "Pete", "a b", "pete;rm", "../x", "x" * 40, "1abc"):
        with pytest.raises(DevError):
            t.set_login(bad, 22)
    with pytest.raises(DevError, match="root"):
        t.set_login("root", 22)
    for bad_port in (0, 70000, True, "22"):
        with pytest.raises(DevError, match="port"):
            t.set_login("pete", bad_port)
    assert t.set_login("pete", 2222)["port"] == 2222


def test_it_cannot_be_switched_on_before_a_check_has_worked_or_without_the_admin_password(world):
    t = world.term
    with pytest.raises(DevError, match="key first"):
        t.enable(True, ADM)
    set_up(world)
    with pytest.raises(AuthError):
        t.enable(True, "wrong-Admin-1!zz")
    with pytest.raises(DevError, match="Check the connection first"):
        t.enable(True, ADM)
    assert t.info()["enabled"] is False
    r = run(t.check())
    assert r["ok"] is True and "Connected as pete on testbox" in r["message"]
    assert t.enable(True, ADM)["can_open"] is True
    assert t.enable(False)["enabled"] is False                                                                  # switching off asks for nothing
    assert "dev.term.on" in audit_text(world) and "dev.term.off" in audit_text(world)


def test_the_check_says_in_plain_words_why_it_failed(world):
    t = world.term
    set_up(world, authorize=False)                                                                              # the key was never added to the server
    r = run(t.check())
    assert r["ok"] is False and "did not accept the terminal key for “pete”" in r["message"] and "Run the command shown above" in r["message"]
    assert t.info()["checked"]["ok"] is False and t.info()["enabled"] is False
    t.set_login("pete", 1)                                                                                      # nothing listens there
    r = run(t.check())
    assert r["ok"] is False and "Nothing is listening for SSH on port 1" in r["message"] and "openssh-server" in r["message"]
    (world.sshd.hostdir / "ssh_host_ed25519_key.pub").unlink()
    t.set_login("pete", world.sshd.port)
    r = run(t.check())
    assert r["ok"] is False and "cannot read this server's SSH host keys" in r["message"]


def test_something_else_on_the_port_is_refused_because_the_host_key_is_pinned(world):
    t = world.term
    set_up(world)
    other = asyncssh.generate_private_key("ssh-ed25519")                                                        # a different machine answers on that port
    (world.sshd.hostdir / "ssh_host_ed25519_key.pub").write_bytes(other.export_public_key("openssh"))
    r = run(t.check())
    assert r["ok"] is False and "not this server" in r["message"] and world.sshd.logins == []


def test_the_line_that_is_authorized_works_and_is_restricted_to_this_machine(world):
    """The exact line the page hands out (restrict,pty,from=...) is what the server reads: from 127.0.0.1 it lets the key in. A server that reads from= would refuse any other address."""
    i = set_up(world)
    assert world.sshd.auth.read_text().startswith('restrict,pty,from="127.0.0.1,::1" ssh-ed25519 ')
    assert run(world.term.check())["ok"] is True
    keys = asyncssh.read_authorized_keys(str(world.sshd.auth))
    assert i["key"]["public"].split()[1] in world.sshd.auth.read_text()
    assert keys is not None


def test_changing_the_login_or_the_key_switches_the_terminal_off_again(world):
    t = world.term
    set_up(world)
    assert run(t.check())["ok"] and t.enable(True, ADM)["enabled"]
    t.set_login("pete", world.sshd.port)                                                                        # nothing changed: stays on
    assert t.info()["enabled"] is True
    t.set_login("other", world.sshd.port)
    assert t.info()["enabled"] is False and t.info()["checked"] is None
    set_up(world)
    assert run(t.check())["ok"] and t.enable(True, ADM)["enabled"]
    t.make_key()
    assert t.info()["enabled"] is False and t.info()["checked"] is None
    t.forget_key()
    assert t.info()["key"] is None and world.core.index.kv_get("devterm:key") is None


# ---- the Update button -----------------------------------------------------------------------------------------------------------------------------------
def test_update_asks_the_helper_for_the_same_update_as_the_command_and_needs_the_tick(world):
    d = world.dev
    with pytest.raises(DevError, match="Tick the box"):
        d.update(False)
    out = d.update(True)
    q = json.loads((world.ops / "request" / "req.json").read_text())
    assert q["action"] == "deploy" and q["kind"] == "pull" and q["id"] == out["job"] and "expect" not in q          # whatever GitHub's main is now
    assert "dev.update" in audit_text(world)
    with pytest.raises(DevError, match="already running|already starting"):
        (world.ops / "status.json").write_text(json.dumps({"state": "running", "action": "deploy", "job": "j1", "updated": time.time()}))
        d.update(True)


def test_update_waits_for_a_quiet_site_and_for_the_helper(world, tmp_path):
    d, core = world.dev, world.core
    vm = core.create_vm("Desk", 0.01, 256, 1)
    core.runtime.vm = vm["id"]
    with pytest.raises(DevError, match="Desk.*running"):
        d.update(True)
    assert d.state()["update"] == {"can": False, "why": d.blockers()[0]}
    core.runtime.vm = None
    assert d.state()["update"] == {"can": True, "why": ""}
    (world.ops / "conf.json").unlink()
    with pytest.raises(DevError, match="not installed"):
        d.update(True)
    assert d.state()["update"]["can"] is False and "not installed" in d.state()["update"]["why"]


def test_the_helper_understands_a_pull_request_and_nothing_new():
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location("devops_helper", Path(__file__).resolve().parent.parent / "deploy" / "devops.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    src = Path(m.__file__).read_text()
    assert '("publish", "rollback", "pull")' in src and "do_deploy" in src


# ---- over the real route ---------------------------------------------------------------------------------------------------------------------------------
@pytest.fixture
def web(world):
    app = create_app(world.cfg, world.core)
    c = TestClient(app, base_url="https://testserver")
    c.headers.update(H)
    assert c.post("/api/unlock", json={"volume_password": VOL}).status_code == 200
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    app.state.devterm.hostkey_dir = world.sshd.hostdir
    world.term = app.state.devterm
    world.dev = app.state.dev
    return c


def turn_on(web, world):
    k = web.post("/api/dev/term/key").json()["key"]
    world.sshd.authorize(dt.DevTerm.authorize_line(k["public"]))
    assert web.post("/api/dev/term/login", json={"user": "pete", "port": world.sshd.port}).status_code == 200
    assert web.post("/api/dev/term/check").json()["ok"] is True
    assert web.post("/api/dev/term/enable", json={"enabled": True, "admin_password": ADM}).json()["enabled"] is True


def frames(w, until, n=40):
    """Read WebSocket frames until `until(text_events, bytes_so_far)` is true: returns (events, output)."""
    ev, out = [], b""
    for _ in range(n):
        m = w.receive()
        if m["type"] == "websocket.close":
            break
        if m.get("bytes") is not None:
            out += m["bytes"]
        elif m.get("text") is not None:
            ev.append(json.loads(m["text"]))
        if until(ev, out):
            break
    return ev, out


def test_everything_here_needs_the_developers_page_to_be_open(web, world):
    web.post("/api/dev/leave")
    for m, u, b in (("post", "/api/dev/term/key", {}), ("delete", "/api/dev/term/key", None), ("post", "/api/dev/term/login", {"user": "pete", "port": 22}), ("post", "/api/dev/term/check", {}),
                    ("post", "/api/dev/term/enable", {"enabled": False}), ("post", "/api/dev/update", {"approved": True})):
        r = getattr(web, m)(u, **({"json": b} if b is not None else {}))
        assert r.status_code == 403 and r.json()["code"] == "dev-locked", (u, r.status_code)
    with web.websocket_connect("/api/dev/term/ws") as w:                                                      # signed in to the console but the Developers page is locked: told so, nothing opened
        m = json.loads(w.receive()["text"])
    assert m["ev"] == "closed" and m["why"] == "refused" and "locked" in m["message"] and world.sshd.logins == []
    anon = TestClient(web.app, base_url="https://testserver")
    with pytest.raises(Exception):
        with anon.websocket_connect("/api/dev/term/ws") as w:
            w.receive()


def test_a_terminal_opens_relays_both_ways_resizes_and_ends_with_the_shell(web, world):
    turn_on(web, world)
    st = web.get("/api/dev/state").json()["term"]
    assert st["can_open"] is True and st["user"] == "pete" and "PRIVATE" not in json.dumps(st)
    with web.websocket_connect("/api/dev/term/ws") as w:
        ev, out = frames(w, lambda e, o: b"READY" in o)
        assert ev[0]["ev"] == "open" and ev[0]["user"] == "pete" and ev[0]["idle_s"] == 900 and b"READY" in out
        w.send_text(json.dumps({"t": "size", "cols": 132, "rows": 43}))
        w.send_bytes(b"ls -l\n")
        ev, out = frames(w, lambda e, o: b"echo:ls -l" in o)
        assert b"echo:ls -l\n" in out
        w.send_text(json.dumps({"t": "size", "cols": 5, "rows": 5}))                                         # nonsense sizes are ignored
        w.send_text("not json")
        time.sleep(0.5)
        w.send_bytes(b"exit\n")
        ev, out = frames(w, lambda e, o: any(x["ev"] == "closed" for x in e))
        assert [x for x in ev if x["ev"] == "closed"][0]["why"] == "exit"
    assert (132, 43) in world.sshd.sizes and (5, 5) not in world.sshd.sizes and world.sshd.types[0] == "xterm-256color"
    a = audit_text(world)
    assert "dev.term.open" in a and "dev.term.close" in a and "ls -l" not in a and "echo" not in a                # opens and closes are logged, what was typed is not
    assert world.term.info()["open"] is False


def test_it_is_refused_while_switched_off_and_never_connects(web, world):
    k = web.post("/api/dev/term/key").json()["key"]
    world.sshd.authorize(dt.DevTerm.authorize_line(k["public"]))
    with web.websocket_connect("/api/dev/term/ws") as w:
        m = json.loads(w.receive()["text"])
    assert m["ev"] == "closed" and m["why"] == "refused" and "switched off" in m["message"]
    assert world.sshd.logins == [] and world.sshd.sizes == []
    turn_on(web, world)                                                                                          # (the connection check logs in once to ask who it is)
    web.post("/api/dev/term/enable", json={"enabled": False})
    before = len(world.sshd.logins)
    with web.websocket_connect("/api/dev/term/ws") as w:
        m = json.loads(w.receive()["text"])
    assert m["why"] == "refused" and "switched off" in m["message"] and len(world.sshd.logins) == before and world.sshd.sizes == []


def test_a_second_terminal_closes_the_first(web, world):
    turn_on(web, world)
    with web.websocket_connect("/api/dev/term/ws") as a:
        frames(a, lambda e, o: b"READY" in o)
        with web.websocket_connect("/api/dev/term/ws") as b:
            ev, _ = frames(b, lambda e, o: b"READY" in o)
            assert ev[0]["ev"] == "open"
            ev, _ = frames(a, lambda e, o: any(x["ev"] == "closed" for x in e))
            assert [x for x in ev if x["ev"] == "closed"][0]["why"] == "replaced"
            assert world.term.info()["open"] is True
    assert world.term.info()["open"] is False


def test_fifteen_minutes_without_typing_closes_it_but_typing_keeps_it(web, world):
    turn_on(web, world)
    world.term.idle_s = 2
    with web.websocket_connect("/api/dev/term/ws") as w:
        frames(w, lambda e, o: b"READY" in o)
        for _ in range(3):
            time.sleep(1)
            w.send_bytes(b"x\n")
            frames(w, lambda e, o: b"echo:x" in o)
        ev, _ = frames(w, lambda e, o: any(x["ev"] == "closed" for x in e), n=60)
        c = [x for x in ev if x["ev"] == "closed"][0]
        assert c["why"] == "idle" and "15 minutes" in c["message"]
    assert '"idle"' in audit_text(world)


def test_locking_the_page_closes_the_terminal(web, world):
    turn_on(web, world)
    with web.websocket_connect("/api/dev/term/ws") as w:
        frames(w, lambda e, o: b"READY" in o)
        assert web.post("/api/dev/leave").status_code == 200
        ev, _ = frames(w, lambda e, o: any(x["ev"] == "closed" for x in e), n=60)
        assert [x for x in ev if x["ev"] == "closed"][0]["why"] == "locked"


def test_switching_it_off_or_removing_the_key_closes_an_open_terminal(web, world):
    turn_on(web, world)
    with web.websocket_connect("/api/dev/term/ws") as w:
        frames(w, lambda e, o: b"READY" in o)
        assert web.post("/api/dev/term/enable", json={"enabled": False}).json()["enabled"] is False
        ev, _ = frames(w, lambda e, o: any(x["ev"] == "closed" for x in e), n=60)
        assert [x for x in ev if x["ev"] == "closed"][0]["why"] == "off"


def test_the_password_is_needed_to_switch_it_on_over_the_route(web, world):
    k = web.post("/api/dev/term/key").json()["key"]
    world.sshd.authorize(dt.DevTerm.authorize_line(k["public"]))
    web.post("/api/dev/term/login", json={"user": "pete", "port": world.sshd.port})
    assert web.post("/api/dev/term/check").json()["ok"] is True
    r = web.post("/api/dev/term/enable", json={"enabled": True, "admin_password": "nope-Nope-1234!"})
    assert r.status_code in (400, 401, 403) and web.get("/api/dev/state").json()["term"]["enabled"] is False
    assert web.post("/api/dev/term/login", json={"user": "root", "port": 22}).status_code == 400
    assert web.post("/api/dev/term/login", json={"user": "pete", "port": 0}).status_code == 422


def test_update_over_the_route_and_the_state_says_whether_it_can_run(web, world):
    st = web.get("/api/dev/state").json()
    assert st["update"]["can"] is True
    bad = web.post("/api/dev/update", json={"approved": False})
    assert bad.status_code == 400 and "Tick the box" in bad.json()["error"]
    ok = web.post("/api/dev/update", json={"approved": True})
    assert ok.status_code == 200 and ok.json()["job"]
    (world.ops / "status.json").write_text(json.dumps({"state": "running", "action": "deploy", "job": ok.json()["job"], "updated": time.time()}))     # the helper has started
    again = web.post("/api/dev/update", json={"approved": True})
    assert again.status_code == 400 and "already" in again.json()["error"]


def test_the_hot_staging_zone_cannot_make_keys_or_open_a_shell_or_update(world, tmp_path):
    scfg = dataclasses.replace(world.cfg, staging=True, vault_dir=tmp_path / "svault", run_dir=tmp_path / "srun", ram_dir=tmp_path / "sram")
    core = VMOS(scfg, runtime=FakeRuntime(scfg))
    core.init(VOL, ADM)
    try:
        app = create_app(scfg, core)
        c = TestClient(app, base_url="https://testserver")
        c.headers.update(H)
        assert c.post("/api/unlock", json={"volume_password": VOL}).status_code == 200
        assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
        t = c.get("/api/dev/state").json()
        assert t["term"]["live"] is False and "Hot Staging Zone" in t["term"]["why"] and t["term"]["can_open"] is False and t["update"]["can"] is False and "Hot Staging Zone" in t["update"]["why"]
        for u, b in (("/api/dev/term/key", {}), ("/api/dev/term/check", {}), ("/api/dev/term/login", {"user": "pete", "port": 22}), ("/api/dev/term/enable", {"enabled": True, "admin_password": ADM}), ("/api/dev/update", {"approved": True})):
            r = c.post(u, json=b)
            assert r.status_code == 400 and "Hot Staging Zone" in r.json()["error"], u
        with c.websocket_connect("/api/dev/term/ws") as w:
            m = json.loads(w.receive()["text"])
        assert m["why"] == "refused" and "Hot Staging Zone" in m["message"]
    finally:
        core.lock()
