"""Host side of the guest-agent channel (virtio-serial 'org.vmos.agent').

Trust model: the HOST is trusted by the guest; the GUEST is NOT trusted by the host. Anything a guest process sends is
treated as hostile input: strict JSON schema, frame/size caps, names reduced to a safe basename, writes only into this VM's
RAM outbox. The channel has no command-execution message in either direction.
"""
import base64
import hashlib
import json
import os
import re
import select
import socket
import struct
import threading
import time

MAX_FRAME = 512 * 1024
CHUNK = 96 * 1024
MAX_FILE = 256 << 20
MAX_VIOLATIONS = 10
STATUSES = {"applied", "conflict", "unmapped", "error"}


def safe_name(name):
    name = os.path.basename(str(name).replace("\\", "/"))
    name = re.sub(r"[\x00-\x1f\x7f/\\:*?\"<>|]", "_", name).strip()
    if not name or name.startswith(".") or len(name) > 200:
        return None
    return name


class AgentLink:
    def __init__(self, sock, provider, vm_id):
        """provider: pending() -> rows, data(row) -> bytes, mark(id, status, detail, sha), accept_file(name, data) -> error|None"""
        self.s, self.p, self.vm = sock, provider, vm_id
        self.info, self.inflight, self.xfers, self.session = None, set(), {}, None
        self.wlock, self.closed, self.violations = threading.Lock(), False, 0
        self.thread = threading.Thread(target=self._loop, daemon=True)

    @property
    def connected(self):
        return bool(self.info) and not self.closed

    def start(self):
        self.thread.start()
        return self

    def close(self):
        self.closed = True
        try:
            self.s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.s.close()

    # ---- framing ------------------------------------------------------------------------------------------------
    def _send(self, obj):
        data = json.dumps(obj, separators=(",", ":")).encode()
        with self.wlock:
            self.s.sendall(struct.pack(">I", len(data)) + data)

    def _readn(self, n, timeout=30):
        buf = bytearray()
        end = time.time() + timeout
        while len(buf) < n:
            r, _, _ = select.select([self.s], [], [], max(0.1, end - time.time()))
            if not r:
                if time.time() > end:
                    raise TimeoutError("guest stalled mid-frame")
                continue
            chunk = self.s.recv(n - len(buf))
            if not chunk:
                raise EOFError("guest closed channel")
            buf += chunk
        return bytes(buf)

    def _recv(self):
        """Returns a message, or None on idle tick."""
        r, _, _ = select.select([self.s], [], [], 4)
        if not r:
            return None
        ln = struct.unpack(">I", self._readn(4))[0]
        if ln > MAX_FRAME:
            raise ValueError("oversized frame")
        msg = json.loads(self._readn(ln))
        if not isinstance(msg, dict) or not isinstance(msg.get("t"), str):
            raise ValueError("malformed message")
        return msg

    def _loop(self):
        try:
            self._send({"t": "hello_req"})
            while not self.closed:
                try:
                    m = self._recv()
                except (json.JSONDecodeError, UnicodeDecodeError):
                    self._violation()
                    continue
                if m is None:
                    if not self.info:
                        self._send({"t": "hello_req"})      # the guest agent may not be up yet / frames sent before it opened the port are lost
                    continue
                self._dispatch(m)
        except (OSError, EOFError, TimeoutError, ValueError):
            pass
        finally:
            self.closed = True
            self.xfers.clear()

    def _violation(self):
        self.violations += 1
        if self.violations > MAX_VIOLATIONS:
            raise ValueError("too many protocol violations")

    # ---- messages ---------------------------------------------------------------------------------------------------
    def _dispatch(self, m):
        t = m["t"]
        if t == "hello":
            self.info = {"os": str(m.get("os", "?"))[:20], "host": str(m.get("host", "?"))[:80], "v": m.get("v")}
            sess = str(m.get("session", ""))[:32]
            if sess != self.session:                         # only a restarted agent has forgotten what we sent; a repeat hello must not cause a re-send
                self.inflight.clear()
                self.session = sess
            self._send({"t": "hello_ack"})
            if hasattr(self.p, "hello"):
                self.p.hello(self.info)
            self.push()
        elif t == "ack":
            self._on_ack(m)
        elif t == "send_begin":
            self._send_begin(m)
        elif t == "send_chunk":
            self._send_chunk(m)
        elif t == "send_end":
            self._send_end(m)
        else:
            self._violation()

    def _on_ack(self, m):
        rid = m.get("id")
        if rid not in self.inflight or m.get("status") not in STATUSES:
            return self._violation()
        self.inflight.discard(rid)
        self.p.mark(rid, m["status"], str(m.get("detail", ""))[:300], str(m.get("sha256", ""))[:64])

    def push(self):
        """Send every overlay entry the guest has not confirmed. Safe to call repeatedly."""
        if not self.info or self.closed:
            return 0
        n = 0
        for row in self.p.pending():
            if row["id"] in self.inflight:
                continue
            data = self.p.data(row)
            self.inflight.add(row["id"])
            self._send({"t": "put_begin", "id": row["id"], "kind": row.get("kind", "edit"), "fsid": row.get("fsid", ""), "rel": row.get("rel", ""),
                        "size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "base_sha256": row.get("base_sha", ""), "version": row.get("version", 0)})
            for off in range(0, len(data), CHUNK):
                self._send({"t": "put_chunk", "id": row["id"], "off": off, "b64": base64.b64encode(data[off:off + CHUNK]).decode()})
            self._send({"t": "put_end", "id": row["id"]})
            n += 1
        return n

    # ---- guest -> host files (hostile input) --------------------------------------------------------------------------
    def _reject(self, xid, why):
        self.xfers.pop(xid, None)
        self._send({"t": "send_ack", "xid": xid, "ok": False, "detail": why})

    def _send_begin(self, m):
        xid, name, size = m.get("xid"), safe_name(m.get("name", "")), m.get("size")
        if not isinstance(xid, int) or isinstance(size, bool) or not isinstance(size, int):
            return self._violation()
        if not name or not 0 <= size <= MAX_FILE or len(self.xfers) >= 4 or not re.fullmatch(r"[0-9a-f]{64}", str(m.get("sha256", ""))):
            return self._reject(xid, "refused: bad name, size, checksum or too many transfers")
        self.xfers[xid] = {"name": name, "size": size, "sha": m["sha256"], "buf": bytearray()}

    def _send_chunk(self, m):
        x = self.xfers.get(m.get("xid"))
        if x is None:
            return self._violation()
        try:
            data = base64.b64decode(m["b64"], validate=True)
        except Exception:
            return self._reject(m["xid"], "bad chunk encoding")
        if m.get("off") != len(x["buf"]) or len(x["buf"]) + len(data) > x["size"]:
            return self._reject(m["xid"], "chunk out of order or over declared size")
        x["buf"] += data

    def _send_end(self, m):
        x = self.xfers.pop(m.get("xid"), None)
        if x is None:
            return self._violation()
        data = bytes(x["buf"])
        if len(data) != x["size"] or hashlib.sha256(data).hexdigest() != x["sha"]:
            return self._send({"t": "send_ack", "xid": m["xid"], "ok": False, "detail": "checksum mismatch"})
        err = self.p.accept_file(x["name"], data)
        self._send({"t": "send_ack", "xid": m["xid"], "ok": err is None, "detail": err or "accepted"})
