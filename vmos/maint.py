"""Changing a machine that is SWITCHED OFF, from the host, with nothing installed in it.

This is how updates are installed, a file you edited is written and a transferred or uploaded file is delivered. No program runs inside the machine: VMOS opens the machine's disk itself, while the machine is off, with libguestfs (the tool the virtualisation world uses
for exactly this: virt-customize, virt-v2v). libguestfs starts a small throw-away Linux, hands it the disk over VMOS's own encrypted disk server, and
that Linux mounts the machine's file systems with its own drivers and does the work:

    updates (Debian, Ubuntu...)   the machine's own package manager runs inside the machine's file system (a chroot), exactly as it would at its console
    files                         copied in, with a "did the file change meanwhile?" check

The disk stays encrypted at rest: libguestfs reads and writes through VMOS's disk server, so what lands on the host's disk is ciphertext. Its small Linux
lives in memory (a temporary folder on the RAM disk), not on the disk.

Needs the machine to be fully off. A machine that is frozen (its memory saved) cannot be changed behind its back, so it is switched off first (that
closes what is open in it); a machine that is running is asked to shut itself down.
"""
from __future__ import annotations

import glob
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from .nbd import Export

DEB_NAME = re.compile(r"^[a-z0-9][a-z0-9+.\-]{0,99}\Z")
WORKER = Path(__file__).with_name("maint_worker.py")
PY_CANDIDATES = ("/usr/bin/python3", "/usr/bin/python3.13", "/usr/bin/python3.12", "/usr/bin/python3.11", "/usr/bin/python3.10", "/usr/bin/python3.9", "/usr/bin/python3.8")
APT_ENV = "DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none NEEDRESTART_MODE=a"


class MaintError(Exception):
    """A reason to show to the person."""


def tail(text: str, n: int = 1500) -> str:
    return text[-n:].strip()


class Maintenance:
    def __init__(self, core, which=shutil.which, popen=subprocess.Popen, run=subprocess.run):
        self.c, self.which, self.popen, self.run = core, which, popen, run
        self._py, self._py_at, self.lock = None, 0.0, threading.Lock()
        self.busy: set[str] = set()                    # machines whose disk is being changed right now: nobody may start, restore or copy them meanwhile

    # ------------------------------------------------------------------------------------------------ is it there
    def python(self) -> str | None:
        """A Python that can import libguestfs (the system one: the packaged binding is built for it, not for VMOS's own environment)."""
        if not self._py and (self._py is None or time.time() - self._py_at > 30):       # a missing tool is looked for again soon: installing it needs no restart
            self._py, self._py_at = "", time.time()
            for p in PY_CANDIDATES:
                if os.path.exists(p) and self.run([p, "-I", "-c", "import guestfs"], capture_output=True, timeout=30).returncode == 0:
                    self._py = p
                    break
        return self._py or None

    def problem(self) -> str:
        """Why changes to a switched-off machine cannot be made on this server, or '' when they can."""
        if not getattr(self.c.cfg, "maint", True):
            return "Changing a switched-off machine from the host is turned off on this server (VMOS_MAINT=0)."
        if not (self.which("virt-customize") and self.which("guestfish")):
            return "The tools that change a switched-off machine from the host (libguestfs) are not installed on this server. Run the Yado One installer again, or: sudo apt-get install libguestfs-tools python3-guestfs"
        if not self.python():
            return "libguestfs is installed, but its Python part is not (sudo apt-get install python3-guestfs)."
        if not self.appliance():
            return ("libguestfs is installed, but it has no small Linux it may read to open a disk with (Ubuntu keeps its kernel private). Run the Yado One installer again, or: "
                    "sudo libguestfs-make-fixed-appliance /var/lib/vmos/guestfs-appliance && sudo chmod a+r /var/lib/vmos/guestfs-appliance/*")
        return ""

    def appliance(self) -> str:
        """The folder of a ready-made appliance (made once, by the installer), 'host' when the host's own kernel can be read, or '' when neither can."""
        d = getattr(self.c.cfg, "guestfs_dir", None)
        if d and all(os.access(os.path.join(d, f), os.R_OK) for f in ("kernel", "initrd", "root")):
            return str(d)
        if any(os.access(k, os.R_OK) for k in glob.glob("/boot/vmlinuz-*")):
            return "host"
        return ""

    def available(self) -> bool:
        return not self.problem()

    # ------------------------------------------------------------------------------------------------ the disk
    def cold(self, vid) -> str:
        """'' when the machine is completely off, otherwise what has to happen first."""
        if self.c.is_running(vid):
            return "awake"
        if (self.c._vmdir(vid) / "ram.state.enc").exists():
            return "frozen"
        return ""

    def busy_with(self, vid) -> bool:
        return vid in self.busy

    @contextmanager
    def exported(self, vid):
        """The machine's disk on VMOS's disk server for the time of one job. Refuses unless the machine is completely off."""
        with self.c.mu:                                  # the lock open_vm holds while it checks: a machine cannot start between "it is off" and "it is being changed"
            self.c._not_handing_over(vid)
            why = self.cold(vid)
            if why:
                raise MaintError("The machine has to be switched off completely first." if why == "awake" else "The machine is frozen (its memory is saved). It has to be switched off first, which closes what is open in it.")
            store = self.c._store(vid)
            self.busy.add(vid)
        name = "m-" + secrets.token_hex(4)
        try:
            self.c.nbd.exports[name] = Export(store)
            yield name
        finally:
            self.c.nbd.exports.pop(name, None)
            try:
                store.flush()
            finally:
                self.busy.discard(vid)

    def _env(self, tmp: str) -> dict:
        env = dict(os.environ, LIBGUESTFS_BACKEND="direct", TMPDIR=tmp, LIBGUESTFS_TMPDIR=tmp, LC_ALL="C.UTF-8")
        a = self.appliance()
        if a and a != "host":
            env["LIBGUESTFS_PATH"] = a                                                  # starts at once: nothing is built for each run
        q = getattr(self.c.cfg, "qemu_bin", "")
        if q and (os.path.isabs(q) or self.which(q)):
            env["LIBGUESTFS_QEMU"] = q if os.path.isabs(q) else self.which(q)
        return env

    def _tmp(self) -> str:
        base = Path(self.c.cfg.ram_dir)
        base.mkdir(parents=True, exist_ok=True)
        return tempfile.mkdtemp(prefix="maint-", dir=base)

    def _stream(self, argv, env, on_line, timeout):
        """Run a command, hand each line of its output to on_line, and give back (exit code, all output). -2 means it ran out of time."""
        p = self.popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env, errors="replace")
        fired = threading.Event()

        def kill():
            fired.set()
            p.kill()

        timer = threading.Timer(timeout, kill)
        timer.start()
        out = []
        try:
            for line in p.stdout:
                out.append(line)
                if on_line:
                    on_line(line.rstrip("\n"))
            p.wait()
        except BaseException:
            p.kill()                                                    # whatever went wrong here, never leave the disk tool running behind us
            p.wait()
            raise
        finally:
            timer.cancel()
        text = "".join(out)
        return (-2 if fired.is_set() else p.returncode), text

    # ------------------------------------------------------------------------------------------------ run commands inside the machine
    def run_commands(self, vid, commands: list[str], on_line=None, network=True, timeout=3600) -> tuple[int, str]:
        """Run shell commands inside the switched-off machine's own file system (virt-customize --run-command). Returns (exit code, output)."""
        why = self.problem()
        if why:
            raise MaintError(why)
        with self.lock, self.exported(vid) as name:
            tmp = self._tmp()
            try:
                argv = ["virt-customize", "-a", f"nbd:///{name}?socket={self.c.nbd.path}", "-m", "1024", "--no-selinux-relabel"] + ([] if network else ["--no-network"])
                for c in commands:
                    argv += ["--run-command", c]
                return self._stream(argv, self._env(tmp), on_line, timeout)
            finally:
                shutil.rmtree(tmp, ignore_errors=True)

    def apt_commands(self, debs: list[str], refresh=True, full=True) -> list[str]:
        """What the machine's package manager is asked to do: the same two steps a person would run, with names that were checked first.
        `full` (the default) brings everything installed up to what the machine's package sources offer, the way `apt-get dist-upgrade` does. Naming only the
        packages that carry a weakness cannot work for a kernel (its packages carry the version in their name, so there is never a newer one of the same
        name) and leaves libraries that the named ones need behind. `full=False` is the narrow form, kept for a caller that asks for exactly these names."""
        bad = [d for d in debs if not DEB_NAME.match(d)]
        if bad or not debs:
            raise MaintError("The list of packages to update was not in the expected form.")
        cmds = [f"{APT_ENV} apt-get update -q"] if refresh else []
        keep = "-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"
        if full:
            cmds.append(f"{APT_ENV} apt-get dist-upgrade -y -q {keep}")
        else:
            cmds.append(f"{APT_ENV} apt-get install -y -q --only-upgrade {keep} -- " + " ".join(debs))
        return cmds

    # ------------------------------------------------------------------------------------------------ write files into the machine
    def write_files(self, vid, items: list[dict], on_event=None, timeout=900, ops=None) -> list[dict]:
        """items: [{id, kind, fsid, rel, data (bytes), sha, base_sha, version}]. Returns [{id, status, detail}] (status: applied, conflict, unmapped, error).
        ops: changes inside the installed operating system after the files: {"op": "remove", "rel"} or {"op": "reg_set"|"reg_delete", "hive", "path", "values"} (Windows registry)."""
        why = self.problem()
        if why:
            raise MaintError(why)
        if not items and not ops:
            return []
        items = [dict(it, id=it.get("id", f"f{i}")) for i, it in enumerate(items)]
        ops = [dict(op, id=op.get("id", f"op{i}")) for i, op in enumerate(ops or [])]
        with self.lock, self.exported(vid) as name:
            tmp = self._tmp()
            try:
                job = {"socket": self.c.nbd.path, "export": name, "memsize": 1024, "items": [], "ops": ops}
                for i, it in enumerate(items):
                    blob = os.path.join(tmp, f"blob{i}")
                    with open(blob, "wb") as f:
                        f.write(it["data"])
                    job["items"].append({k: it.get(k, "") for k in ("id", "kind", "fsid", "rel", "sha", "base_sha", "version")} | {"blob": blob})
                jf = os.path.join(tmp, "job.json")
                with open(jf, "w") as f:
                    json.dump(job, f)
                last = {}

                def line(s):
                    try:
                        ev = json.loads(s)
                    except ValueError:
                        return
                    if isinstance(ev, dict):
                        last.update(ev)
                        if on_event:
                            on_event(ev)

                rc, out = self._stream([self.python(), "-I", str(WORKER), jf], self._env(tmp), line, timeout)
                if last.get("event") != "done":
                    raise MaintError(last.get("error") or ("The disk tool ran out of time." if rc == -2 else f"The disk tool stopped without finishing: {tail(out, 400)}"))
                return last["results"]
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
