"""The /blood pages: a small part of Yado One written in Blood (https://blood-lang.org), to see with real work whether it would be better than the Python it is written in now.

The source is in vmos/blood/ and the built program in vmos/blood/bin/. This file starts that program, stands in front of it, and runs the Python half of the race on the same input.

Blood is very young (0.0.x: its checks have known gaps and its web and cryptography code is unaudited), so it is kept at arm's length:
  * it listens on 127.0.0.1 only, and is asked for exactly the addresses in PAGES. Nothing a visitor sends (address, headers, cookies, body) is ever passed on to it;
  * it is started with an empty environment, without the service's network privilege, and with limits on memory and files;
  * it is given one made-up file, never anything from the vault or the server;
  * if it is missing, will not start or stops, /blood says so and the rest of Yado One does not notice."""
import atexit
import http.client
import json
import os
import platform
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).parent / "blood"
PAGES = {"": ("/", "text/html; charset=utf-8"), "app.js": ("/app.js", "text/javascript; charset=utf-8")}
LINES = 2000                    # made-up connections in the race
ROUNDS = 5                      # the same number as ROUNDS in vmos/blood/main.blood
KEEP = 5.0                      # one result is shown to everybody for this long, so that pressing the button (or a crowd) cannot keep the server busy
RETRY = 15.0                    # a program that would not start is not tried again before this


class BloodDown(Exception):
    pass


def binary() -> Path:
    return HERE / "bin" / f"yadoblood-linux-{platform.machine()}"


def sample(lines: int = LINES, seed: int = 1) -> str:
    """Made-up lines in the form `conntrack -L` prints them (example addresses only)."""
    r = random.Random(seed)
    out = []
    for _ in range(lines):
        src, dst = f"10.77.{r.randrange(4)}.{r.randrange(2, 250)}", f"{r.choice(('192.0.2', '198.51.100', '203.0.113'))}.{r.randrange(1, 255)}"
        sp, dp = r.randrange(32768, 61000), r.choice((443, 443, 443, 80, 22, 53, 3389))
        o, b = r.randrange(60, 9_000_000), r.randrange(60, 90_000_000)
        if dp == 53:
            out.append(f"udp      17 {r.randrange(1, 180)} src={src} dst={dst} sport={sp} dport={dp} packets=1 bytes={o % 900} [UNREPLIED] src={dst} dst=192.168.1.50 sport={dp} dport={sp} packets=0 bytes=0 mark=0 use=1")
        else:
            out.append(f"tcp      6 {r.randrange(1, 432000)} {r.choice(('ESTABLISHED', 'ESTABLISHED', 'TIME_WAIT', 'CLOSE_WAIT'))} src={src} dst={dst} sport={sp} dport={dp} packets={o // 900 + 1} bytes={o} "
                       f"src={dst} dst=192.168.1.50 sport={dp} dport={sp} packets={b // 1200 + 1} bytes={b} [ASSURED] mark=0 use=1")
    return "\n".join(out) + "\n"


def python_race(text: str) -> dict:
    """The Python half: Yado One's own parse_conntrack, exactly as SmartSecurity and the Connections page use it."""
    from .fw.store import parse_conntrack
    ms, found = [], []
    for i in range(ROUNDS):
        t0 = time.perf_counter()
        got = parse_conntrack(text)
        ms.append((time.perf_counter() - t0) * 1000)
        found = found or got
    return {"ms": ms, "connections": len(found), "bytes_out": sum(c["bytes_out"] or 0 for c in found), "bytes_in": sum(c["bytes_in"] or 0 for c in found),
            "unanswered": sum(not c["replied"] for c in found)}


class Blood:
    def __init__(self):
        self.mu, self.race_mu = threading.Lock(), threading.Lock()
        self.proc, self.port, self.dir = None, 0, None
        self.tried = -1e9
        self.last, self.last_at = None, -1e9
        self.text = sample()

    def _command(self, port: int, path: str) -> list[str]:
        cmd = [str(binary()), str(port), path]
        if shutil.which("prlimit"):
            cmd = ["prlimit", f"--as={2 << 30}", "--nofile=256", "--core=0", "--", *cmd]
        if shutil.which("setpriv"):
            cmd = ["setpriv", "--no-new-privs", "--inh-caps=-all", "--ambient-caps=-all", "--", *cmd]
        return cmd

    def _start(self):
        """Under self.mu."""
        if self.proc and self.proc.poll() is None:
            return
        if not binary().is_file():
            raise BloodDown(f"the Blood program has not been built for this kind of processor ({platform.machine()})")
        if time.monotonic() - self.tried < RETRY:
            raise BloodDown("the Blood program stopped and is about to be started again")
        self.tried = time.monotonic()
        if self.dir is None:
            self.dir = tempfile.mkdtemp(prefix="yado-blood-")
            atexit.register(self.stop)
        path = os.path.join(self.dir, "connections.txt")
        Path(path).write_text(self.text)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        errors = os.path.join(self.dir, "errors.txt")
        try:
            with open(errors, "wb") as err:
                self.proc = subprocess.Popen(self._command(self.port, path), env={}, cwd=self.dir, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=err)
        except OSError as e:
            print(f"/blood: could not start the Blood program: {e}", file=sys.stderr, flush=True)
            raise BloodDown("the Blood program would not start") from e
        end = time.monotonic() + 5
        while time.monotonic() < end and self.proc.poll() is None:
            try:
                socket.create_connection(("127.0.0.1", self.port), 0.5).close()
                return
            except OSError:
                time.sleep(0.02)
        code = self.proc.poll()
        self._kill()
        said = Path(errors).read_text(errors="replace").strip()[-400:]                # for the service's own log (journalctl -u vmos), never for the visitor
        print(f"/blood: the Blood program would not start (exit code {code}): {said}", file=sys.stderr, flush=True)
        raise BloodDown("the Blood program would not start")

    def _kill(self):
        p, self.proc = self.proc, None
        if p and p.poll() is None:
            p.kill()
        if p:
            p.wait(5)

    def stop(self):
        with self.mu:
            self._kill()
            if self.dir:
                shutil.rmtree(self.dir, ignore_errors=True)
                self.dir = None

    def ask(self, path: str) -> bytes:
        with self.mu:
            self._start()
            port = self.port
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            c.request("GET", path)
            r = c.getresponse()
            body = r.read(4 << 20)
        except (OSError, http.client.HTTPException) as e:
            raise BloodDown("the Blood program did not answer") from e
        finally:
            c.close()
        if r.status != 200:
            raise BloodDown("the Blood program could not answer")
        return body

    def race(self) -> dict:
        with self.race_mu:
            if self.last is None or time.monotonic() - self.last_at > KEEP:
                try:
                    b = json.loads(self.ask("/race"))
                except ValueError as e:
                    raise BloodDown("the Blood program gave an answer that makes no sense") from e
                p = python_race(self.text)
                same = all(b.get(k) == p[k] for k in ("connections", "bytes_out", "bytes_in", "unanswered"))
                self.last = {"lines": LINES, "same": same, "python": p, "blood": b}
                self.last_at = time.monotonic()
            return self.last
