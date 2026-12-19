"""The terminal on the Developers page: a shell on this server, inside the browser, so an update or a look at a log does not need a separate SSH program.

How it works, and why it is built this way. VMOS makes its own SSH key (like the GitHub key: made inside VMOS, kept in the encrypted vault, only the public half is ever shown).
The administrator adds that public half to their own Ubuntu login with one command, and the page then opens an ordinary SSH session to this same server (127.0.0.1, never any other
address) and shows it in a box. So the shell is the administrator's own login with its own rights, Ubuntu's SSH server decides what it may do and writes its usual log line, and
nothing in VMOS runs as root or starts a shell by itself.

What keeps it from being a door for anyone else:
  * Off until the administrator switches it on, with the admin password, after a successful connection test.
  * The key is only worth anything on this machine: the line to add to authorized_keys starts with  restrict,pty,from="127.0.0.1,::1"  so the key is refused from anywhere else
    and cannot forward ports, agents or X11, even if the vault were copied.
  * The server's SSH identity is checked against the host keys in /etc/ssh (pinned), so something else on port 22 cannot answer.
  * Only a Developers page that is open (admin password typed in the last 20 minutes, and still in use) can open it, and locking the page or signing out closes the terminal.
  * One terminal at a time (opening another closes the first) and 15 minutes without typing closes it.
  * Every open and close goes to the activity log (who from, how long, why it ended). What is typed or shown is not recorded.
  * It never works in the Hot Staging Zone: a preview must not be able to open a shell on the machine.
"""
from __future__ import annotations

import asyncio
import json
import re
import time
from pathlib import Path

from .dev import DevError, _fingerprint

IDLE_S = 900                                              # a terminal nobody types in is closed after this long
LOGIN_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}\Z")
KEY_COMMENT = "vmos-terminal"
KEY_OPTIONS = 'restrict,pty,from="127.0.0.1,::1"'         # restrict: no forwarding of ports, agents or X11, no ~/.ssh/rc;  pty: but a terminal is what this key is for
HOSTKEY_FILES = ("ssh_host_ed25519_key.pub", "ssh_host_ecdsa_key.pub", "ssh_host_rsa_key.pub")
MAX_FRAME = 1 << 18
NOT_LIVE = "The terminal only works on the live site. This is the Hot Staging Zone: a preview must not be able to open a shell on this machine."


def _lib():
    try:
        import asyncssh
        return asyncssh
    except ImportError:
        return None


class _Sess:
    def __init__(self, tok, ip, user, loop):
        self.id = time.strftime("%H%M%S") + "-" + format(id(self) & 0xFFFF, "04x")
        self.tok, self.ip, self.user, self.loop = tok, ip, user, loop
        self.started = self.last = time.time()
        self.why = ""
        self.done = asyncio.Event()
        self.finished = asyncio.Event()

    def stop(self, why):
        """Safe to call from any thread."""
        def go():
            if not self.why:
                self.why = why
            self.done.set()
        try:
            self.loop.call_soon_threadsafe(go)
        except RuntimeError:                              # the loop has already gone
            pass


class DevTerm:
    def __init__(self, dev, core, hostkey_dir=None, host="127.0.0.1", idle_s=IDLE_S, now=time.time, hooks=None):
        import os
        self.dev, self.c, self.host, self.idle_s, self.now = dev, core, host, idle_s, now
        self.hostkey_dir = Path(hostkey_dir or os.environ.get("VMOS_SSH_HOSTKEY_DIR") or "/etc/ssh")
        self.hooks = hooks or {}                          # alive(tok): console still signed in (does not count as use);  touch(tok): count it as use
        self.sess: _Sess | None = None

    # ---- stored settings and key -------------------------------------------------------------------------------------------------
    def _kv(self, name):
        raw = self.c.index.kv_get(name) if self.c.index else None
        try:
            d = json.loads(raw) if raw else None
        except ValueError:
            return None
        return d if isinstance(d, dict) else None

    def _put(self, name, doc):
        self.c.index.kv_set(name, json.dumps(doc))
        self.c.index.save()

    def _key(self):
        d = self._kv("devterm:key")
        return d if d and d.get("private") and d.get("public") else None

    def default_user(self) -> str:
        o = str(self.dev.conf().get("owner") or "")                    # whoever owns the VMOS folder is who updates it by hand
        return o if LOGIN_RE.match(o) and o != "root" else ""

    def cfg(self) -> dict:
        d = self._kv("devterm:cfg") or {}
        user = d.get("user") if LOGIN_RE.match(str(d.get("user") or "")) else self.default_user()
        port = d.get("port") if isinstance(d.get("port"), int) and not isinstance(d.get("port"), bool) and 1 <= d["port"] <= 65535 else 22
        chk = d.get("checked") if isinstance(d.get("checked"), dict) else None
        return {"enabled": bool(d.get("enabled")) and bool(self._key()), "user": user, "port": port,
                "checked": {"ok": bool(chk.get("ok")), "at": chk.get("at"), "message": str(chk.get("message") or "")[:300]} if chk else None}

    def _save(self, **ch):
        d = self.cfg()
        d.update(ch)
        self._put("devterm:cfg", {k: d[k] for k in ("enabled", "user", "port", "checked")})

    @staticmethod
    def authorize_line(pub: str) -> str:
        return f"{KEY_OPTIONS} {pub}"

    @staticmethod
    def authorize_command(pub: str) -> str:
        return ("mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo '" + DevTerm.authorize_line(pub) + "' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys")

    def info(self) -> dict:
        live = not self.c.cfg.staging
        k, c = self._key(), self.cfg()
        s = self.sess
        out = {"live": live, "lib": _lib() is not None, "user": c["user"], "port": c["port"], "enabled": c["enabled"] and live, "checked": c["checked"], "idle_s": self.idle_s,
               "key": None, "open": bool(s), "can_open": False, "why": ""}
        if k:
            out["key"] = {"public": k["public"], "fingerprint": _fingerprint(k["public"]), "created": k.get("created"), "command": self.authorize_command(k["public"])}
        if not live:
            out["why"] = NOT_LIVE
        elif not out["lib"]:
            out["why"] = "The SSH library Yado One needs for this is not installed yet. Run the update command on the server once, and it will be."
        elif not k:
            out["why"] = "Make the terminal key first."
        elif not c["enabled"]:
            out["why"] = "The terminal is switched off."
        else:
            out["can_open"] = True
        return out

    # ---- setting it up -----------------------------------------------------------------------------------------------------------
    def need_live(self):
        if self.c.cfg.staging:
            raise DevError(NOT_LIVE)

    def make_key(self) -> dict:
        self.need_live()
        from cryptography.hazmat.primitives import serialization as S
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        k = Ed25519PrivateKey.generate()
        pem = k.private_bytes(S.Encoding.PEM, S.PrivateFormat.OpenSSH, S.NoEncryption()).decode()
        pub = k.public_key().public_bytes(S.Encoding.OpenSSH, S.PublicFormat.OpenSSH).decode() + " " + KEY_COMMENT
        self.close_all("key")
        self._put("devterm:key", {"private": pem, "public": pub, "created": int(self.now())})
        self._save(enabled=False, checked=None)
        self.c.audit.log("dev.term.key.created", fingerprint=_fingerprint(pub))
        return self.info()

    def forget_key(self) -> dict:
        self.need_live()
        self.close_all("key")
        self._save(enabled=False, checked=None)
        self.c.index.kv_del("devterm:key")
        self.c.index.save()
        self.c.audit.log("dev.term.key.removed")
        return self.info()

    def set_login(self, user, port) -> dict:
        self.need_live()
        user = str(user or "").strip()
        if not LOGIN_RE.match(user):
            raise DevError("The login name is the one you use to sign in to this server, in lower case (for example pete).")
        if user == "root":
            raise DevError("The terminal does not log in as root. Use your own login: it can use sudo when it needs to.")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise DevError("The SSH port is a number from 1 to 65535 (normally 22).")
        c = self.cfg()
        if (user, port) != (c["user"], c["port"]):
            self.close_all("settings")
            self._save(user=user, port=port, enabled=False, checked=None)
            self.c.audit.log("dev.term.login", user=user, port=port)
        return self.info()

    def enable(self, on: bool, admin_pw: str = "") -> dict:
        self.need_live()
        if not on:
            self.close_all("off")
            self._save(enabled=False)
            self.c.audit.log("dev.term.off")
            return self.info()
        self.c.admin(admin_pw, "dev.term.on", strict=True)
        c = self.cfg()
        if not self._key():
            raise DevError("Make the terminal key first.")
        if not c["user"]:
            raise DevError("Say which login the terminal should use, and check the connection.")
        if not (c["checked"] and c["checked"]["ok"]):
            raise DevError("Check the connection first: the terminal is only switched on once it has worked.")
        self._save(enabled=True)
        self.c.audit.log("dev.term.on", user=c["user"])
        return self.info()

    # ---- talking to this server's SSH ---------------------------------------------------------------------------------------------
    def _known_hosts(self, port):
        ssh = _lib()
        lines = []
        pat = self.host if port == 22 else f"[{self.host}]:{port}"
        for n in HOSTKEY_FILES:
            try:
                parts = (self.hostkey_dir / n).read_text().split()
            except OSError:
                continue
            if len(parts) >= 2:
                lines.append(f"{pat} {parts[0]} {parts[1]}")
        if not lines:
            raise DevError("Yado One cannot read this server's SSH host keys (in /etc/ssh), so it cannot be sure it is talking to this server. Is the SSH server installed?  sudo apt install openssh-server")
        try:
            return ssh.import_known_hosts("\n".join(lines) + "\n")
        except Exception:
            raise DevError("This server's SSH host keys could not be read.") from None

    async def _connect(self, cfg):
        ssh = _lib()
        if not ssh:
            raise DevError("The SSH library Yado One needs for this is not installed yet. Run the update command on the server once, and it will be.")
        key = self._key()
        if not key or not cfg["user"]:
            raise DevError("The terminal is not set up yet.")
        kh = self._known_hosts(cfg["port"])
        try:
            pk = ssh.import_private_key(key["private"])
        except Exception:
            raise DevError("The terminal key in the vault cannot be read. Remove it and make a new one.") from None
        try:
            return await asyncio.wait_for(ssh.connect(self.host, cfg["port"], username=cfg["user"], client_keys=[pk], known_hosts=kh, password=None, agent_path=None,
                                                      preferred_auth="publickey", password_auth=False, kbdint_auth=False, login_timeout=15, keepalive_interval=30, keepalive_count_max=3), 25)
        except ssh.PermissionDenied:
            raise DevError(f"This server did not accept the terminal key for “{cfg['user']}”. Run the command shown above on the server, signed in as {cfg['user']}, then check again.") from None
        except ssh.HostKeyNotVerifiable:
            raise DevError("What answered is not this server (its SSH identity does not match the host keys in /etc/ssh). Nothing was sent.") from None
        except asyncio.TimeoutError:                                                    # before OSError: since Python 3.11 a timeout is an OSError too
            raise DevError("This server's SSH did not answer in time.") from None
        except (ConnectionRefusedError, ssh.ConnectionLost, ssh.DisconnectError, OSError) as e:
            if isinstance(e, ConnectionRefusedError) or getattr(e, "errno", None) in (111, 113):
                raise DevError(f"Nothing is listening for SSH on port {cfg['port']} of this server. Install and start it:  sudo apt install openssh-server") from None
            raise DevError("The SSH connection to this server was cut off: " + (str(e)[:120] or type(e).__name__)) from None

    async def check(self) -> dict:
        """Log in once, ask who we are, and write the result down. Switching the terminal on needs this to have worked."""
        self.need_live()
        cfg = self.cfg()
        if not self._key():
            raise DevError("Make the terminal key first.")
        if not cfg["user"]:
            raise DevError("Say which login the terminal should use first.")
        ok, msg = False, ""
        try:
            conn = await self._connect(cfg)
            try:
                r = await asyncio.wait_for(conn.run("id -un && hostname", check=False), 15)
                lines = [x.strip() for x in str(r.stdout or "").splitlines() if x.strip()]
                if r.exit_status == 0 and lines and lines[0] == cfg["user"]:
                    ok, msg = True, f"Connected as {lines[0]}" + (f" on {lines[1]}" if len(lines) > 1 else "") + "."
                else:
                    msg = "The server answered, but not as the login you named. Check the login name."
            finally:
                conn.close()
        except DevError as e:
            msg = str(e)
        except Exception as e:
            msg = "The check did not finish: " + (str(e)[:120] or type(e).__name__)
        self._save(checked={"ok": ok, "at": int(self.now()), "message": msg}, **({} if ok else {"enabled": False}))
        if not ok:
            self.close_all("check")
        self.c.audit.log("dev.term.check", ok=ok, user=cfg["user"])
        return {"ok": ok, "message": msg, "info": self.info()}

    # ---- the terminal itself ------------------------------------------------------------------------------------------------------
    def close_for(self, tok, why):
        s = self.sess
        if s and s.tok == tok:
            s.stop(why)

    def close_all(self, why):
        s = self.sess
        if s:
            s.stop(why)

    @staticmethod
    async def _say(ws, ev, **kw):
        try:
            await ws.send_text(json.dumps({"ev": ev, **kw}))
        except Exception:
            pass

    REASONS = {"idle": "Closed: nobody typed for 15 minutes.", "replaced": "Closed: a newer terminal was opened.", "locked": "Closed: the Developers page was locked or the console signed out.",
               "off": "Closed: the terminal was switched off.", "key": "Closed: the terminal key was changed.", "settings": "Closed: the login settings were changed.", "check": "Closed: the connection check failed.",
               "exit": "The shell ended.", "closed": "Closed.", "error": "The connection to the shell was lost."}

    async def serve(self, ws, tok, ip):
        """One terminal over a WebSocket. The browser sends keystrokes as binary frames and {"t":"size","cols":n,"rows":n} as text; it gets the shell's output as binary frames and {"ev":...} text."""
        await ws.accept()
        loop = asyncio.get_running_loop()
        try:
            if not self.dev.ok(tok):
                raise DevError("The Developers page is locked. Type the admin password to open it again.")
            i = self.info()
            if not i["can_open"]:
                raise DevError(i["why"] or "The terminal is not available.")
        except DevError as e:
            await self._say(ws, "closed", why="refused", message=str(e))
            return await self._close(ws)
        old = self.sess
        if old:
            old.stop("replaced")
            try:
                await asyncio.wait_for(old.finished.wait(), 5)
            except asyncio.TimeoutError:
                pass
        cfg = self.cfg()
        s = _Sess(tok, ip, cfg["user"], loop)
        self.sess = s
        conn = proc = None
        tasks = []
        try:
            try:
                conn = await self._connect(cfg)
                proc = await conn.create_process(term_type="xterm-256color", term_size=(80, 24), encoding=None)
            except DevError as e:
                await self._say(ws, "closed", why="error", message=str(e))
                return
            except Exception as e:
                await self._say(ws, "closed", why="error", message="The shell could not be started: " + (str(e)[:120] or type(e).__name__))
                return
            self.c.audit.log("dev.term.open", user=s.user, ip=s.ip, session=s.id)
            await self._say(ws, "open", user=s.user, idle_s=self.idle_s)
            touched = [0.0]

            def touch():
                t = time.time()
                if t - touched[0] > 30:                                              # typing keeps the console and the Developers page signed in, like any other use
                    touched[0] = t
                    self.dev.ok(tok)
                    if self.hooks.get("touch"):
                        self.hooks["touch"](tok)

            async def up():
                while True:
                    msg = await ws.receive()
                    if msg["type"] == "websocket.disconnect":
                        return s.stop("closed")
                    b = msg.get("bytes")
                    if b is not None:
                        if 0 < len(b) <= MAX_FRAME:
                            proc.stdin.write(b)
                            s.last = time.time()
                            touch()
                        continue
                    try:
                        m = json.loads(msg.get("text") or "")
                    except ValueError:
                        continue
                    if isinstance(m, dict) and m.get("t") == "size":
                        c, r = m.get("cols"), m.get("rows")
                        if isinstance(c, int) and isinstance(r, int) and 10 <= c <= 500 and 3 <= r <= 200:
                            proc.change_terminal_size(c, r)

            async def down():
                while True:
                    data = await proc.stdout.read(65536)
                    if not data:
                        return s.stop("exit")
                    await ws.send_bytes(data)

            async def watch():
                n = 0
                while not s.done.is_set():
                    await asyncio.sleep(1)
                    n += 1
                    if time.time() - s.last >= self.idle_s:
                        return s.stop("idle")
                    alive = self.hooks.get("alive")
                    if not self.dev.alive(tok) or (alive and not alive(tok)):
                        return s.stop("locked")
                    if n % 5 == 0 and (self.c.cfg.staging or not self.cfg()["enabled"]):
                        return s.stop("off")

            tasks = [asyncio.create_task(f()) for f in (up, down, watch)]
            tasks.append(asyncio.create_task(s.done.wait()))
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            if not s.why:
                s.why = "error"
            await self._say(ws, "closed", why=s.why, message=self.REASONS.get(s.why, "Closed."))
        finally:
            for t in tasks:
                t.cancel()
            for x in (proc, conn):
                try:
                    x and x.close()
                except Exception:
                    pass
            if s.why or proc:
                self.c.audit.log("dev.term.close", user=s.user, ip=s.ip, session=s.id, seconds=int(time.time() - s.started), why=s.why or "error")
            if self.sess is s:
                self.sess = None
            s.finished.set()
            await self._close(ws)

    @staticmethod
    async def _close(ws):
        try:
            await ws.close()
        except Exception:
            pass
