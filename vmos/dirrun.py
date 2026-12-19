"""The directory server's runner: the one small program that holds the directory's disk key, its encrypted data disk, the disk server and the QEMU process.

Why it is apart from the rest of VMOS. An Active Directory has to stay up. VMOS locks (every lock forgets the vault's keys), VMOS is updated and restarted (every restart
begins locked), and the control service can crash: none of that may take the domain controller down. So the machine does not belong to the control service. It belongs to this
runner, which is its own always-on service (vmos-directory, started at boot and restarted by systemd if it ever stops):

    the control service  --(a unix socket, same user only)-->  the runner  --> disk key (memory only), data disk, disk server, QEMU
    the control service  --(the machine's own serial channel)-->  the directory server           (users, groups, health: unchanged)

The runner never writes its key anywhere. The control service keeps a copy of the key wrapped with the vault's key (so only an unlocked VMOS can unwrap it) and hands it over
after a restart of the whole server; while the runner lives, the key is in its memory and VMOS locking or restarting changes nothing. In the tests and the preview the same
Runner object is simply used inside the control service ("local"), so both ways run the very same code.

The runner accepts structured requests only: the machine's command line is built here from a few checked numbers and names, never taken from the socket."""
from __future__ import annotations

import base64
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .blockstore import DiskStore
from .crypto import hkdf
from .dirmodel import DIR_VID
from .fw import compile as C
from .nbd import Export, NbdServer
from .runtime import Qmp

PROTO = 1                                   # the control service and the runner must speak the same version; a runner that is older waits for its next restart (see status)
STORE = "data"                              # the data disk's store (vault/directory/data) and its disk server export
SERIAL = "vmosdir"                          # the data disk's serial number: the guest finds its disk by it
NAME = "dir"                                # QEMU -name, and the stem of its pid, control and disk-server files in the run folder
IMAGE_RE = re.compile(r"^vmos-dir-[A-Za-z0-9._-]{1,48}\.iso$")
MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
MAX_LINE = 1 << 20


@dataclass(frozen=True)
class Profile:
    """What makes one appliance different from another: the directory server and the database server run on this very code, each with its own names, key, disk and files."""
    name: str                      # QEMU -name, and the stem of its pid, control and disk-server files in the run folder
    vid: str                       # its id inside VMOS (10 hex digits, so the firewall treats it as a machine)
    serial: str                    # the data disk's serial number: the guest finds its disk by it
    subdir: str                    # its folder in the vault (the data disk's store lives there)
    image_re: re.Pattern
    run_dir: Callable              # cfg -> the folder for its run files
    images_dir: Callable           # cfg -> the folder that holds its system discs
    chan: str                      # the name of its virtio serial port
    label: str = "directory server"
    svc: str = "directory service"
    unit: str = "vmos-directory"
    poss: str = "directory's"
    thread: str = "dir"
    store: str = "data"


class RunnerError(Exception):
    """code: down (the runner cannot be reached), nokey, nostore, busy, bad, spawn, snap, or error."""

    def __init__(self, message, code="error"):
        super().__init__(message)
        self.code = code


DIR = Profile(name=NAME, vid=DIR_VID, serial=SERIAL, subdir="directory", image_re=IMAGE_RE, run_dir=lambda cfg: Path(cfg.dir_run_dir), images_dir=lambda cfg: Path(cfg.dir_dir) / "images",
              chan="org.vmos.directory")


def build_dir_cmd(cfg, mem: int, cpus: int, iso: str, nbd_sock, qmp_path, ctl_path, serial_path, netdev: dict, prof: Profile | None = None) -> list[str]:
    """The QEMU command line of the directory server. The system disc is read-only; the data disk comes from VMOS's disk server (encrypted at rest, decrypted sector by sector);
    the control channel is a virtio serial port that is a unix socket on the host: no network between the guest and VMOS exists."""
    prof = prof or DIR
    c = [cfg.qemu_bin, "-name", prof.name, "-pidfile", f"{prof.run_dir(cfg)}/{prof.name}.pid", "-accel", "kvm", "-accel", "tcg", "-machine", "q35", "-cpu", "max",
         "-m", str(int(mem)), "-smp", str(int(cpus)), "-display", "none", "-vga", "none", "-monitor", "none", "-no-reboot", "-rtc", "base=utc,clock=host",
         "-qmp", f"unix:{qmp_path},server=on,wait=off",
         "-blockdev", f"driver=file,node-name=iso,filename={iso},read-only=on", "-device", "ide-cd,drive=iso,bus=ide.0,bootindex=1",
         "-blockdev", f"driver=nbd,node-name=data,server.type=unix,server.path={nbd_sock},export={prof.store}", "-device", f"virtio-blk-pci,drive=data,serial={prof.serial}",
         "-netdev", (f"tap,id=n0,ifname={netdev['ifname']},script=no,downscript=no" if netdev.get("ifname") else "user,id=n0,restrict=on"), "-device", f"virtio-net-pci,netdev=n0,mac={netdev['mac']}",
         "-chardev", f"socket,id=ctl,path={ctl_path},server=on,wait=off", "-device", "virtio-serial-pci", "-device", f"virtserialport,chardev=ctl,name={prof.chan}",
         "-object", "rng-random,filename=/dev/urandom,id=rng0", "-device", "virtio-rng-pci,rng=rng0",
         "-serial", f"file:{serial_path}"]
    if cfg.qemu_sandbox:
        c += ["-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"]
    return c


class Runner:
    def __init__(self, cfg, spawn=subprocess.Popen, qmp=Qmp, sleep=time.sleep, now=time.time, prof: Profile | None = None):
        self.cfg, self.spawn, self.mkqmp, self.sleep, self.now = cfg, spawn, qmp, sleep, now
        self.prof = prof or DIR
        self.mu = threading.RLock()               # the few fields below
        self.lifecycle = threading.Lock()         # one start, stop, create or restore at a time (they can take minutes; reading the status never waits for them)
        self.key = self.admin_pub = None
        self.store = self.nbd = self.proc = self.q = None
        self.since = 0.0
        self.exit_code = None
        self.op = {"name": "", "state": "idle", "detail": "", "error": ""}
        self.quit = threading.Event()
        self.closing = False                      # the server is shutting down: the machine is powered off and nothing may start it again
        self.powerdown_wait = 20                  # seconds the machine gets after the power button before it is forced off

    # ---- places ---------------------------------------------------------------------------------------------------------------------
    @property
    def run_dir(self) -> Path:
        return self.prof.run_dir(self.cfg)

    def p(self, ext: str) -> str:
        return str(self.run_dir / f"{self.prof.name}.{ext}")

    @property
    def vm_dir(self) -> Path:
        return Path(self.cfg.vault_dir) / self.prof.subdir

    @property
    def images_dir(self) -> Path:
        return self.prof.images_dir(self.cfg)

    # ---- one entry point, the same for a call inside the program and for one over the socket --------------------------------------------------
    def call(self, cmd: str, args: dict | None = None, timeout=None) -> dict:
        fn = getattr(self, "c_" + str(cmd).replace(".", "_"), None) if re.fullmatch(r"[a-z]+\.[a-z]+", str(cmd)) else None
        if fn is None:
            raise RunnerError(f"The {self.prof.svc} does not know “{str(cmd)[:30]}”.", "bad")
        args = args if isinstance(args, dict) else {}
        try:
            return fn(**args) or {}
        except RunnerError:
            raise
        except TypeError as e:
            raise RunnerError(f"The request was not understood ({str(e)[:80]}).", "bad") from None
        except Exception as e:  # noqa: BLE001 - one failed request must never end the service that keeps the domain controller up
            raise RunnerError(f"{type(e).__name__}: {str(e)[:200]}", "error") from None

    # ---- the key (memory only) --------------------------------------------------------------------------------------------------------------
    def c_key_set(self, key: str, admin_pub: str = "") -> dict:
        try:
            raw = base64.b64decode(str(key), validate=True)
        except ValueError:
            raise RunnerError("The key is not valid.", "bad") from None
        if len(raw) != 32:
            raise RunnerError("The key must be 32 bytes.", "bad")
        with self.mu:
            if self.key is not None and self.key != raw and self.alive():
                raise RunnerError(f"The {self.prof.label} is running with another key. Stop it first.", "busy")
            self.key, self.admin_pub = raw, str(admin_pub)[:200]
        return {}

    def c_key_get(self) -> dict:
        if self.key is None:
            raise RunnerError("The runner does not hold the key right now.", "nokey")
        return {"key": base64.b64encode(self.key).decode(), "admin_pub": self.admin_pub or ""}

    def c_key_drop(self) -> dict:
        with self.lifecycle:
            if self.alive():
                raise RunnerError(f"The {self.prof.label} is running. Stop it before the key is forgotten.", "busy")
            self._teardown()
            with self.mu:
                self.key = self.admin_pub = None
        return {}

    def _keys(self):
        k = self.key
        if k is None:
            raise RunnerError(f"The {self.prof.poss} key is not available, so its data disk cannot be opened. It is given to the runner when Yado One is unlocked.", "nokey")
        v = self.prof.vid
        return hkdf(k, f"disk:{v}:{self.prof.store}", 64), hkdf(k, f"mac:{v}", 32), hkdf(k, f"meta:{v}", 32), self.admin_pub

    # ---- the data disk ------------------------------------------------------------------------------------------------------------------------
    def _exists(self) -> bool:
        return (self.vm_dir / self.prof.store / "meta.enc").exists()

    def _open_store(self) -> DiskStore:
        with self.mu:
            if self.store is not None:
                return self.store
            keys = self._keys()
            if not self._exists():
                raise RunnerError(f"The {self.prof.poss} data disk is missing, so it cannot start.", "nostore")
            self.vm_dir.mkdir(parents=True, exist_ok=True)
            self.store = DiskStore.open(self.vm_dir, self.prof.vid, *keys, name=self.prof.store, max_snaps=8)
            return self.store

    def _close_store(self):
        with self.mu:
            s, self.store = self.store, None
        if s is not None:
            s.close()

    def c_store_create(self, size_gb: int) -> dict:
        """Makes the encrypted data disk, or finds it again (a job that is repeated after an interruption)."""
        with self.lifecycle:
            keys = self._keys()
            self.vm_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(self.vm_dir, 0o700)
            if self._exists():
                return {"created": False}
            if not 1 <= int(size_gb) <= 512:
                raise RunnerError("The data disk must be 1 to 512 GB.", "bad")
            s = DiskStore.create(self.vm_dir, self.prof.vid, int(size_gb) << 30, *keys, name=self.prof.store, max_snaps=8)
            s.close()
            return {"created": True}

    def c_store_snaps(self) -> dict:
        s = self.store
        return {"snaps": [{"id": x["id"], "created": x["created"], "kind": x.get("kind", "auto")} for x in (s.snaps if s is not None else [])]}

    def c_store_snapshot(self, kind: str = "auto", overflow: bool = False) -> dict:
        kind = str(kind)
        if kind not in ("auto", "manual", "pre-patch"):
            raise RunnerError("Unknown kind of restore point.", "bad")
        try:
            s = self._open_store()
            snap = s.take_snapshot(kind, overflow=True) if overflow else s.take_snapshot(kind)
        except RunnerError:
            raise
        except Exception as e:  # noqa: BLE001 - e.g. the oldest restore point is protected
            raise RunnerError(str(e)[:200], "snap") from None
        return {"id": snap["id"] if snap else ""}

    def c_store_restore(self, id: str) -> dict:
        """Puts the data back from a restore point, in the background (it takes a while): ask for the progress with vm.status."""
        with self.mu:
            if self.op["state"] == "running":
                raise RunnerError("Another job is running.", "busy")
            if self.alive():
                raise RunnerError(f"The {self.prof.label} is running. Stop it before its data is put back.", "busy")
            self.op = {"name": "restore", "state": "running", "detail": "", "error": ""}
        threading.Thread(target=self._restore, args=(str(id),), daemon=True, name=f"{self.prof.thread}-restore").start()
        return {"started": True}

    def _restore(self, sid):
        try:
            with self.lifecycle:
                s = self._open_store()

                def prog(step, done, total):
                    self.op["detail"] = f"{step}: {int(done * 100 / max(1, total))}%"
                s.restore(sid, progress=prog)
                self._close_store()
            self.op = {"name": "restore", "state": "done", "detail": "", "error": ""}
        except Exception as e:  # noqa: BLE001
            self.op = {"name": "restore", "state": "failed", "detail": "", "error": (e.args[0] if isinstance(e, RunnerError) else str(e))[:200]}

    # ---- the machine -----------------------------------------------------------------------------------------------------------------------------------
    def alive(self) -> bool:
        p = self.proc
        return bool(p is not None and p.poll() is None)

    def _clean_run(self):
        for ext in ("pid", "qmp", "ctl", "nbd"):
            try:
                os.unlink(self.p(ext))
            except OSError:
                pass

    def _qmp(self):
        if self.q is None and os.path.exists(self.p("qmp")):
            try:
                self.q = self.mkqmp(self.p("qmp"), 5)
            except Exception:  # noqa: BLE001
                self.q = None
        return self.q

    def _teardown(self):
        """Everything of a machine that is not running any more (or never started): its control connection, disk server and open disk, and the files in the run folder."""
        with self.mu:
            q, nbd, self.q, self.nbd = self.q, self.nbd, None, None
        for obj, how in ((q, "close"), (nbd, "stop")):
            try:
                if obj is not None:
                    getattr(obj, how)()
            except Exception:  # noqa: BLE001
                pass
        try:
            self._close_store()
        except Exception:  # noqa: BLE001
            pass
        self._clean_run()

    def c_vm_start(self, mem: int, cpus: int, iso: str, ifname: str = "", mac: str = "") -> dict:
        if self.closing:
            raise RunnerError(f"The {self.prof.svc} is shutting down.", "busy")
        with self.lifecycle:
            if self.closing:
                raise RunnerError(f"The {self.prof.svc} is shutting down.", "busy")
            if self.alive():
                return {"pid": getattr(self.proc, "pid", 0), "already": True}
            mem, cpus = int(mem), int(cpus)
            if not 512 <= mem <= 16384 or not 1 <= cpus <= 8:
                raise RunnerError("Memory or processors out of range.", "bad")
            if not self.prof.image_re.match(str(iso)) or not (self.images_dir / str(iso)).is_file():
                raise RunnerError("The system disc is not there.", "bad")
            if ifname not in ("", C.tap_name(self.prof.vid)) or not MAC_RE.match(str(mac).lower()):
                raise RunnerError(f"The network port or address is not the {self.prof.poss[:-2]}'s.", "bad")
            self._teardown()                                                    # what an earlier run that ended by itself left behind
            store = self._open_store()
            self.run_dir.mkdir(parents=True, exist_ok=True)
            ser = Path(self.p("serial"))
            try:
                if ser.exists() and ser.stat().st_size > 8 << 20:
                    ser.unlink()
            except OSError:
                pass
            nbd = NbdServer(self.p("nbd"))
            nbd.exports[self.prof.store] = Export(store)
            nbd.start()
            cmd = build_dir_cmd(self.cfg, mem, cpus, str(self.images_dir / str(iso)), self.p("nbd"), self.p("qmp"), self.p("ctl"), str(ser), {"ifname": ifname, "mac": str(mac).lower()}, self.prof)
            err = open(self.p("err"), "wb")
            try:
                proc = self.spawn(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=err, close_fds=True)
            except OSError as e:
                nbd.stop()
                self._close_store()
                raise RunnerError(f"QEMU could not be started: {e}", "spawn") from None
            finally:
                err.close()
            with self.mu:
                self.proc, self.nbd, self.since, self.exit_code = proc, nbd, self.now(), None
            return {"pid": getattr(proc, "pid", 0)}

    def c_vm_status(self) -> dict:
        p = self.proc
        if p is not None and p.poll() is not None:
            self.exit_code = getattr(p, "returncode", None)
        return {"proto": PROTO, "alive": self.alive(), "pid": getattr(p, "pid", 0) if self.alive() else 0, "since": self.since if self.alive() else 0.0, "exit": self.exit_code,
                "key": self.key is not None, "store": self.store is not None, "op": dict(self.op)}

    def c_vm_stop(self, graceful: bool = True, timeout: int = 60, asked: bool = False) -> dict:
        """asked: the control service has already asked the machine to shut itself down, so wait for that first."""
        timeout = max(0, min(int(timeout), 300))
        with self.lifecycle:
            proc = self.proc
            if proc is not None and proc.poll() is None:
                if asked and graceful:
                    self._wait_exit(proc, timeout)
                if proc.poll() is None:
                    q = self._qmp()
                    if q is not None and graceful:
                        try:
                            q.cmd("system_powerdown")
                        except Exception:  # noqa: BLE001
                            pass
                        self._wait_exit(proc, max(self.powerdown_wait, 0 if asked else timeout))
                if proc.poll() is None:
                    try:
                        proc.kill()
                        proc.wait(10)
                    except Exception:  # noqa: BLE001
                        pass
            if proc is not None:
                self.exit_code = getattr(proc, "returncode", None) if proc.poll() is not None else self.exit_code
            self._teardown()
            with self.mu:
                self.proc = None
        return {}

    def _wait_exit(self, proc, timeout):
        end = self.now() + timeout
        while self.now() < end and proc.poll() is None:
            self.sleep(0.5)

    def c_vm_hello(self) -> dict:
        return {"proto": PROTO}

    def c_run_quit(self) -> dict:
        """Stops the machine cleanly and ends the runner (systemd starts it again by itself)."""
        self.quit.set()
        return {}

    def shutdown(self):
        """The server is shutting down, or the runner was asked to end: the machine is asked to power off, so that its database is written out. Nothing can start it again after this."""
        self.closing = True
        self.powerdown_wait = max(self.powerdown_wait, 90)
        self.c_vm_stop(graceful=True, timeout=90, asked=False)


# ---- the socket: one request line, one answer line -----------------------------------------------------------------------------------------------------------------------------
class Server:
    def __init__(self, runner: Runner, path):
        self.r, self.path = runner, str(path)
        self.sock = None
        self.thread = None
        self.stopping = False

    def start(self):
        d = os.path.dirname(self.path)
        os.makedirs(d, mode=0o700, exist_ok=True)
        try:
            os.unlink(self.path)
        except OSError:
            pass
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old = os.umask(0o177)
        try:
            s.bind(self.path)
        finally:
            os.umask(old)
        os.chmod(self.path, 0o600)
        s.listen(16)
        self.sock = s
        self.thread = threading.Thread(target=self._accept, daemon=True, name="dirrun-accept")
        self.thread.start()

    def stop(self):
        self.stopping = True
        try:
            if self.sock is not None:
                self.sock.close()
        finally:
            try:
                os.unlink(self.path)
            except OSError:
                pass

    def _accept(self):
        while not self.stopping:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True, name="dirrun-conn").start()

    @staticmethod
    def _allowed(c) -> bool:
        try:
            _pid, uid, _gid = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
        except OSError:
            return False
        return uid in (os.geteuid(), 0)

    def _serve(self, c):
        try:
            c.settimeout(10)
            if not self._allowed(c):
                return
            buf = b""
            while b"\n" not in buf and len(buf) < MAX_LINE:
                chunk = c.recv(65536)
                if not chunk:
                    return
                buf += chunk
            c.settimeout(None)
            try:
                req = json.loads(buf.split(b"\n", 1)[0])
                out = {"ok": True, "result": self.r.call(req.get("cmd"), req.get("args"))}
            except RunnerError as e:
                out = {"ok": False, "code": e.code, "error": str(e)}
            except (ValueError, AttributeError):
                out = {"ok": False, "code": "bad", "error": "The request was not understood."}
            c.sendall(json.dumps(out).encode() + b"\n")
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass


class RunnerClient:
    """How the control service talks to a runner that is a separate service. Same call() as a Runner inside the program."""

    def __init__(self, path, timeout=10.0, prof: Profile | None = None):
        self.path, self.timeout, self.prof = str(path), timeout, prof or DIR

    def call(self, cmd: str, args: dict | None = None, timeout=None) -> dict:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout or self.timeout)
        try:
            try:
                s.connect(self.path)
            except OSError:
                raise RunnerError(f"The {self.prof.svc} ({self.prof.unit}) is not running.", "down") from None
            try:
                s.sendall(json.dumps({"cmd": cmd, "args": args or {}}).encode() + b"\n")
                buf = b""
                while b"\n" not in buf and len(buf) < MAX_LINE:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
            except OSError:
                raise RunnerError(f"The {self.prof.svc} did not answer.", "down") from None
        finally:
            s.close()
        try:
            out = json.loads(buf.split(b"\n", 1)[0])
        except ValueError:
            raise RunnerError(f"The {self.prof.svc} gave an answer that could not be read.", "down") from None
        if not out.get("ok"):
            raise RunnerError(str(out.get("error") or f"The {self.prof.svc} refused.")[:300], str(out.get("code") or "error"))
        return out.get("result") or {}


def main(argv=None, prof: Profile | None = None) -> int:
    from .config import Config
    prof = prof or DIR
    cfg = Config()
    r = Runner(cfg, prof=prof)
    srv = Server(r, prof.run_dir(cfg) / "runner.sock")
    srv.start()
    term = threading.Event()

    def on_signal(*_):
        term.set()
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    print(f"{prof.unit}: ready", flush=True)
    while not (term.is_set() or r.quit.is_set()):
        term.wait(1)
    print(f"{prof.unit}: shutting down (the {prof.label} is powered off cleanly)", flush=True)
    r.shutdown()
    srv.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
