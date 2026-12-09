#!/usr/bin/env python3
"""VMOS guest agent. Runs INSIDE a guest VM and talks to the VMOS host over a virtio-serial port (org.vmos.agent).

What it does
  host -> guest   writes files you edited offline (or transferred from another VM) straight into the guest filesystem
  guest -> host   anything you drop into the outbox folder is offered to the host (an admin still approves any transfer)

What it deliberately does NOT do: run commands, open shells, or read files the host did not ask it to write. The channel
cannot execute anything, so a compromised host-side parser cannot become remote code execution inside the guest.

Standard library only. Python 3.8+. Linux (tested) and Windows (written, untested).
"""
import base64
import hashlib
import json
import os
import shutil
import socket
import stat
import struct
import sys
import threading
import time

VERSION = 1
MAX_FRAME = 512 * 1024
CHUNK = 96 * 1024
IS_WIN = os.name == "nt"
DEFAULT_PORT = r"\\.\Global\org.vmos.agent" if IS_WIN else "/dev/virtio-ports/org.vmos.agent"
DEFAULT_CONF = r"C:\ProgramData\VMOS\agent.json" if IS_WIN else "/etc/vmos-agent.json"
DEFAULT_INBOX = r"C:\ProgramData\VMOS\Inbox" if IS_WIN else "/var/lib/vmos-agent/inbox"
DEFAULT_OUTBOX = r"C:\ProgramData\VMOS\Outbox" if IS_WIN else "/var/spool/vmos/outbox"
MAX_PUT = 512 << 20


def log(*a):
    print("vmos-agent:", *a, file=sys.stderr, flush=True)


class ProtocolError(Exception):
    pass


# ---------------------------------------------------------------------------------------------------- transport
class Chan:
    """Length-prefixed JSON frames over a char device or a connected socket."""

    def __init__(self, port=None, sock=None):
        self.lock = threading.Lock()
        if sock is None and not IS_WIN and os.path.exists(port) and stat.S_ISSOCK(os.stat(port).st_mode):
            sock = socket.socket(socket.AF_UNIX)
            sock.connect(port)
        if sock is not None:
            self.sock, self.f = sock, None
        else:
            self.sock, self.f = None, open(port, "r+b", buffering=0)

    def _readn(self, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf)) if self.sock else self.f.read(n - len(buf))
            if not chunk:
                raise EOFError("channel closed")
            buf += chunk
        return bytes(buf)

    def recv(self):
        ln = struct.unpack(">I", self._readn(4))[0]
        if ln > MAX_FRAME:
            raise ProtocolError("frame too large")
        try:
            msg = json.loads(self._readn(ln))
        except ValueError:
            raise ProtocolError("bad json")
        if not isinstance(msg, dict) or not isinstance(msg.get("t"), str):
            raise ProtocolError("bad message")
        return msg

    def send(self, obj):
        data = json.dumps(obj, separators=(",", ":")).encode()
        data = struct.pack(">I", len(data)) + data
        with self.lock:
            if self.sock:
                self.sock.sendall(data)
            else:
                mv = memoryview(data)
                while mv:
                    mv = mv[self.f.write(mv):]

    def close(self):
        try:
            (self.sock or self.f).close()
        except Exception:
            pass


# ------------------------------------------------------------------------------------------ filesystem mapping
def variants(h):
    """A filesystem id may be reported with either byte order by different tools; try both."""
    h = h.lower().replace("-", "")
    try:
        return {h, bytes(reversed(bytes.fromhex(h))).hex()}
    except ValueError:
        return {h}


def linux_roots(mountinfo="/proc/self/mountinfo", by_uuid="/dev/disk/by-uuid"):
    """{fsid_hex: mount point}. fsid is the filesystem UUID, the same value the host read from the disk."""
    uuid_of = {}
    try:
        for name in os.listdir(by_uuid):
            uuid_of[os.path.realpath(os.path.join(by_uuid, name))] = name
    except OSError:
        pass
    roots = {}
    try:
        lines = open(mountinfo).read().splitlines()
    except OSError:
        return roots
    for ln in lines:
        left, _, right = ln.partition(" - ")
        f, r = left.split(), right.split()
        if len(f) < 5 or len(r) < 2:
            continue
        mp, dev = f[4].replace("\\040", " "), os.path.realpath(r[1])
        u = uuid_of.get(dev)
        if u:
            for v in variants(u):
                if v not in roots or len(mp) < len(roots[v]):      # bind mounts: prefer the shallowest mount point
                    roots[v] = mp
    return roots


def windows_roots():  # pragma: no cover - untested: needs a Windows guest
    import ctypes
    roots = {}
    mask = ctypes.windll.kernel32.GetLogicalDrives()
    for i in range(26):
        if mask >> i & 1:
            drive = f"{chr(65 + i)}:\\"
            serial = ctypes.c_uint32()
            if ctypes.windll.kernel32.GetVolumeInformationW(drive, None, 0, ctypes.byref(serial), None, None, None, 0):
                for v in variants(f"{serial.value:08x}"):
                    roots[v] = drive
    return roots


def safe_join(root, rel):
    rel = rel.replace("\\", "/").replace("\x00", "")
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if not parts or ".." in parts:
        raise ValueError("unsafe path")
    return os.path.join(root, *parts)


def sha_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def atomic_write(dest, data):
    d = os.path.dirname(dest)
    os.makedirs(d, exist_ok=True)
    tmp = os.path.join(d, "." + os.path.basename(dest) + ".vmos-tmp")
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if os.path.exists(dest):                                   # keep the permissions and owner of the file being replaced
            shutil.copystat(dest, tmp)
            if not IS_WIN and os.geteuid() == 0:
                st = os.stat(dest)
                os.chown(tmp, st.st_uid, st.st_gid)
        os.replace(tmp, dest)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


# ------------------------------------------------------------------------------------------------------ agent
class Agent:
    def __init__(self, chan, conf_path=DEFAULT_CONF, inbox=DEFAULT_INBOX, outbox=DEFAULT_OUTBOX, roots_fn=None):
        self.ch, self.inbox, self.outbox, self.conf_path = chan, inbox, outbox, conf_path
        self.roots_fn = roots_fn or (windows_roots if IS_WIN else linux_roots)
        self.puts, self.sending, self.xid, self.stop = {}, {}, 0, False
        self.session = os.urandom(8).hex()                       # lets the host tell "same agent said hello again" from "agent restarted"

    # -- discovery
    def conf(self):
        try:                                                      # re-read every time: fixing the config needs no restart
            return json.load(open(self.conf_path))
        except (OSError, ValueError):
            return {}

    def root_for(self, fsid):
        manual = {k.lower().replace("-", ""): v for k, v in self.conf().get("roots", {}).items()}
        for v in variants(fsid):
            if v in manual:
                return manual[v]
        auto = self.roots_fn()
        for v in variants(fsid):
            if v in auto:
                return auto[v]
        if len(fsid) > 8:                                         # NTFS/FAT: the OS may report only part of the serial
            for k, root in auto.items():
                if len(k) == 8 and any(v.startswith(k) or v.endswith(k) for v in variants(fsid)):
                    return root
        return None

    def hello(self):
        self.ch.send({"t": "hello", "v": VERSION, "os": "windows" if IS_WIN else "linux", "host": socket.gethostname(), "session": self.session})

    # -- main loop
    def run(self):
        self.hello()
        threading.Thread(target=self._watch_outbox, daemon=True).start()
        while not self.stop:
            m = self.ch.recv()
            t = m["t"]
            if t == "hello_req":
                self.hello()
            elif t == "put_begin":
                self._put_begin(m)
            elif t == "put_chunk":
                self._put_chunk(m)
            elif t == "put_end":
                self._put_end(m)
            elif t == "send_ack":
                self._send_ack(m)
            # hello_ack and unknown types are ignored

    # -- host -> guest
    def _ack(self, pid, status, detail="", sha=""):
        self.ch.send({"t": "ack", "id": pid, "status": status, "detail": detail[:300], "sha256": sha})

    def _put_begin(self, m):
        pid = m.get("id")
        if not isinstance(pid, int) or not isinstance(m.get("size"), int) or not 0 <= m["size"] <= MAX_PUT or len(self.puts) > 4:
            return self._ack(pid, "error", "bad put_begin")
        self.puts[pid] = {"meta": m, "buf": bytearray()}

    def _put_chunk(self, m):
        p = self.puts.get(m.get("id"))
        if not p:
            return
        try:
            data = base64.b64decode(m["b64"], validate=True)
        except Exception:
            self.puts.pop(m.get("id"))
            return self._ack(m.get("id"), "error", "bad chunk")
        if m.get("off") != len(p["buf"]) or len(p["buf"]) + len(data) > p["meta"]["size"]:
            self.puts.pop(m["id"])
            return self._ack(m["id"], "error", "chunk out of order")
        p["buf"] += data

    def _put_end(self, m):
        p = self.puts.pop(m.get("id"), None)
        if not p:
            return
        meta, data = p["meta"], bytes(p["buf"])
        try:
            status, detail, sha = self.apply(meta, data)
        except Exception as e:
            status, detail, sha = "error", f"{type(e).__name__}: {e}", ""
        log(f"put {meta.get('rel')} -> {status} {detail}")
        self._ack(meta["id"], status, detail, sha)

    def apply(self, meta, data):
        sha = hashlib.sha256(data).hexdigest()
        if len(data) != meta["size"] or sha != meta.get("sha256"):
            return "error", "checksum mismatch in transit", ""
        rel, kind = str(meta.get("rel", "")), meta.get("kind", "edit")
        if kind == "inbox":
            dest = safe_join(self.inbox, rel)
        else:
            fsid = str(meta.get("fsid", ""))
            if not fsid:
                return "unmapped", "host sent no filesystem id; re-index the VM and commit again", ""
            root = self.root_for(fsid)
            if not root:
                return "unmapped", f"no mounted filesystem with id {fsid}. Mount it, or add it under \"roots\" in {DEFAULT_CONF}", ""
            dest = safe_join(root, rel)
        dest = os.path.realpath(dest) if os.path.islink(dest) else dest
        if os.path.isfile(dest):
            cur = sha_file(dest)
            if cur == sha:
                return "applied", "already up to date", sha
            base = meta.get("base_sha256")
            if kind == "edit" and base and cur != base:           # the guest changed the file after the host's copy was read
                alt = f"{dest}.vmos-conflict-v{meta.get('version', 0)}"
                atomic_write(alt, data)
                return "conflict", f"guest file changed since your edit began; your version saved as {alt}", sha
            atomic_write(dest, data)
            return "applied", "replaced", sha
        atomic_write(dest, data)
        return "applied", "created", sha

    # -- guest -> host
    def _watch_outbox(self):
        os.makedirs(self.outbox, exist_ok=True)
        while not self.stop:
            try:
                for name in sorted(os.listdir(self.outbox)):
                    p = os.path.join(self.outbox, name)
                    if name.startswith(".") or not os.path.isfile(p) or time.time() - os.path.getmtime(p) < 1.5:
                        continue
                    if p in self.sending.values():
                        continue
                    self._send_file(p)
            except (OSError, EOFError, BrokenPipeError):
                return
            time.sleep(2)

    def _send_file(self, path):
        data = open(path, "rb").read()
        self.xid += 1
        xid = self.xid
        self.sending[xid] = path
        self.ch.send({"t": "send_begin", "xid": xid, "name": os.path.basename(path), "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
        for off in range(0, len(data), CHUNK):
            self.ch.send({"t": "send_chunk", "xid": xid, "off": off, "b64": base64.b64encode(data[off:off + CHUNK]).decode()})
        self.ch.send({"t": "send_end", "xid": xid})

    def _send_ack(self, m):
        path = self.sending.pop(m.get("xid"), None)
        if not path or not os.path.exists(path):
            return
        sub = ".sent" if m.get("ok") else ".rejected"
        os.makedirs(os.path.join(self.outbox, sub), exist_ok=True)
        os.replace(path, os.path.join(self.outbox, sub, os.path.basename(path)))
        if not m.get("ok"):
            log(f"host rejected {os.path.basename(path)}: {m.get('detail')}")


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="VMOS guest agent")
    ap.add_argument("--port", default=DEFAULT_PORT)
    ap.add_argument("--conf", default=DEFAULT_CONF)
    ap.add_argument("--inbox", default=DEFAULT_INBOX)
    ap.add_argument("--outbox", default=DEFAULT_OUTBOX)
    a = ap.parse_args(argv)
    while True:
        try:
            log("connecting to", a.port)
            Agent(Chan(a.port), a.conf, a.inbox, a.outbox).run()
        except (OSError, EOFError, ProtocolError) as e:
            log("channel lost:", e)
        time.sleep(3)


if __name__ == "__main__":
    main()
