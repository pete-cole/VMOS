"""Host side of the guest-agent channel (virtio-serial 'org.vmos.agent').

Trust model: the HOST is trusted by the guest; the GUEST is NOT trusted by the host. Anything a guest process sends is
treated as hostile input: strict JSON schema, frame/size caps, names reduced to a safe basename, writes only into this VM's
RAM outbox. The channel has no command-execution message in either direction. (Version 2 of the guest helper adds three FIXED requests - scan, patch,
restart - with strictly checked arguments; request() below is the only way they are sent, and a guest's answer to one is bounded in size
(compressed and when unpacked), checksummed, and accepted only for a request that is actually waiting. Version 3 adds one more fixed thing, drop: the host hands the helper
a file the person dropped on the screen, to be saved where the person will find it; the guest still cannot ask the host for anything.)
"""
import base64
import collections
import hashlib
import json
import os
import re
import select
import socket
import struct
import threading
import time
import zlib

MAX_FRAME = 512 * 1024
CHUNK = 96 * 1024
MAX_FILE = 256 << 20
MAX_VIOLATIONS = 10
STATUSES = {"applied", "conflict", "unmapped", "error"}
DROP_ID_BASE = 1 << 40                   # ids of files being handed over for a drop: far above the ids of saved edits, so the two can never be mixed up
HELPER_VERSION = 3                       # the version of agent/vmos_agent.py that ships with this release
KNOWN_CAPS = ("scan", "patch", "restart", "drop")
MAX_RPC = 4 << 20                        # an answer to a request: compressed size ...
MAX_RPC_RAW = 16 << 20                   # ... and size once unpacked
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


class AgentError(Exception):
    """Something went wrong asking the machine's helper to do something. The message is fit to show to the person."""


class _Call:
    def __init__(self, kind, on_progress):
        self.kind, self.on_progress, self.ev = kind, on_progress, threading.Event()
        self.buf, self.size, self.sha, self.raw, self.error = None, 0, "", None, ""
        self.last, self.log = time.time(), collections.deque(maxlen=40)

    def result(self):
        if self.error:
            raise AgentError(self.error)
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            out = d.decompress(self.raw or b"", MAX_RPC_RAW + 1)
            if len(out) > MAX_RPC_RAW or d.unconsumed_tail:
                raise AgentError("The machine's answer was far larger than allowed, so it was refused.")
            if not d.eof:
                raise AgentError("The machine's answer was cut short.")
            res = json.loads(out)
        except (zlib.error, ValueError):
            raise AgentError("The machine's answer could not be read.")
        if not isinstance(res, dict):
            raise AgentError("The machine's answer was not in the expected form.")
        return res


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
        self.calls, self.clock, self._rid, self.done = {}, threading.Lock(), 0, collections.deque(maxlen=32)
        self.drops, self._did = {}, DROP_ID_BASE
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
            self._fail_calls("The connection to the machine's helper closed.")

    def _violation(self):
        self.violations += 1
        if self.violations > MAX_VIOLATIONS:
            raise ValueError("too many protocol violations")

    # ---- messages ---------------------------------------------------------------------------------------------------
    def _dispatch(self, m):
        t = m["t"]
        if t == "hello":
            v = m.get("v")
            caps = [c for c in (m.get("caps") if isinstance(m.get("caps"), list) else []) if c in KNOWN_CAPS]
            self.info = {"os": str(m.get("os", "?"))[:20], "host": str(m.get("host", "?"))[:80], "v": v if isinstance(v, int) and not isinstance(v, bool) else 0, "caps": caps}
            sess = str(m.get("session", ""))[:32]
            if sess != self.session:                         # only a restarted agent has forgotten what we sent; a repeat hello must not cause a re-send
                self.inflight.clear()
                if self.session is not None:
                    self._fail_calls("The machine restarted while it was working.")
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
        elif t in ("rpc_begin", "rpc_chunk", "rpc_end", "rpc_err", "progress"):
            self._rpc(t, m)
        else:
            self._violation()

    def _on_ack(self, m):
        rid = m.get("id")
        with self.clock:
            w = self.drops.get(rid)
        if w is not None:                                    # the answer to a file handed over for a drop: nobody else's business
            w["status"], w["detail"] = m.get("status"), str(m.get("detail", ""))[:300]
            w["ev"].set()
            return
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

    def deliver(self, name, path, size, sha256, timeout=None):
        """Hand one file (read from `path`, which holds `size` bytes with this checksum) to the machine's helper, to be saved where the person will find it
        (their Desktop, in Windows). Returns the helper's own words for where it went. Raises AgentError, with a message fit to show."""
        if not self.connected:
            raise AgentError("The machine's helper is not connected.")
        if "drop" not in (self.info.get("caps") or []):
            raise AgentError("The helper in this machine is too old to receive files. Update it (Help explains how).")
        with self.clock:
            self._did += 1
            rid = self._did
            w = self.drops[rid] = {"ev": threading.Event(), "status": None, "detail": ""}
        try:
            try:
                self._send({"t": "put_begin", "id": rid, "kind": "drop", "fsid": "", "rel": name, "size": size, "sha256": sha256, "base_sha256": "", "version": 0})
                with open(path, "rb") as f:
                    for off in range(0, size, CHUNK):
                        self._send({"t": "put_chunk", "id": rid, "off": off, "b64": base64.b64encode(f.read(CHUNK)).decode()})
                self._send({"t": "put_end", "id": rid})
            except OSError:
                raise AgentError("The connection to the machine's helper closed.")
            end = time.time() + (timeout if timeout else 60 + size / (1 << 20))     # a megabyte a second is the least the link manages
            while not w["ev"].wait(1):
                if self.closed:
                    raise AgentError("The connection to the machine's helper closed.")
                if time.time() > end:
                    raise AgentError("The machine's helper did not answer in time.")
        finally:
            with self.clock:
                self.drops.pop(rid, None)
        if w["status"] != "applied":
            raise AgentError(w["detail"] or "The machine's helper could not save the file.")
        return w["detail"]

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

    # ---- requests the host makes of the guest (the guest's answers are hostile input too) ------------------------------
    def _fail_calls(self, why):
        with self.clock:
            calls, drops = list(self.calls.values()), list(self.drops.values())
        for c in calls:
            if not c.ev.is_set():
                c.error = c.error or why
                c.ev.set()
        for w in drops:
            if not w["ev"].is_set():
                w["status"], w["detail"] = "error", why
                w["ev"].set()

    def request(self, kind, params=None, timeout=900, idle=150, on_progress=None):
        """Ask the helper for a scan, a patch or a restart, and wait for its answer (a dict). Raises AgentError with a message for the person."""
        req = {"scan": "scan_req", "patch": "patch_req", "restart": "restart_req"}.get(kind)
        if req is None:
            raise AgentError("That is not something the helper can be asked.")
        if not self.connected:
            raise AgentError("The machine's helper is not connected.")
        if kind not in (self.info.get("caps") or []):
            raise AgentError("The helper in this machine is too old for that. Update it (Help explains how) and try again.")
        for attempt in range(6):
            try:
                return self._request_once(kind, req, params, timeout, idle, on_progress)
            except AgentError as e:
                if not str(e).startswith("busy:") or attempt == 5:           # the helper was a moment slower to finish its last job than we were to ask: ask again, briefly
                    raise
                time.sleep(0.4)

    def _request_once(self, kind, req, params, timeout, idle, on_progress):
        with self.clock:
            if self.calls:
                raise AgentError("The helper is busy with another job.")
            self._rid += 1
            rid = self._rid
            call = self.calls[rid] = _Call(kind, on_progress)
        try:
            try:
                self._send(dict(params or {}, t=req, id=rid))
            except OSError:
                raise AgentError("The connection to the machine's helper closed.")
            end = time.time() + timeout
            while not call.ev.wait(1):
                if self.closed:
                    raise AgentError("The connection to the machine's helper closed.")
                if time.time() > end:
                    raise AgentError("The helper did not finish in time.")
                if time.time() - call.last > idle:
                    raise AgentError("The helper went quiet and was given up on.")
        finally:
            with self.clock:
                self.calls.pop(rid, None)
                self.done.append(rid)
        return call.result()

    def _rpc(self, t, m):
        with self.clock:
            c = self.calls.get(m.get("id"))
            late = c is None and m.get("id") in self.done
        if late or (c is not None and c.ev.is_set() and t == "progress"):
            return                                           # a straggler from a request that has already ended (a heartbeat, or an answer after a time-out)
        if c is None or c.ev.is_set():
            return self._violation()                         # an answer nobody asked for
        c.last = time.time()
        if t == "progress":
            text = _CTRL.sub(" ", str(m.get("text", "")))[:200].strip()
            pct = m.get("pct")
            if text:
                c.log.append(text)
                if c.on_progress:
                    try:
                        c.on_progress(text, pct if isinstance(pct, int) and not isinstance(pct, bool) and 0 <= pct <= 100 else None)
                    except Exception:
                        pass
        elif t == "rpc_err":
            c.error = _CTRL.sub(" ", str(m.get("error", "The helper reported a problem.")))[:300].strip() or "The helper reported a problem."
            c.ev.set()
        elif t == "rpc_begin":
            size = m.get("size")
            if c.buf is not None or isinstance(size, bool) or not isinstance(size, int) or not 0 < size <= MAX_RPC or not re.fullmatch(r"[0-9a-f]{64}", str(m.get("sha256", ""))) or m.get("kind") != c.kind:
                c.error = "The machine's answer was refused (wrong size, checksum or kind)."
                return c.ev.set()
            c.buf, c.size, c.sha = bytearray(), size, m["sha256"]
        elif t == "rpc_chunk":
            try:
                data = base64.b64decode(m["b64"], validate=True)
            except Exception:
                data = None
            if c.buf is None or data is None or m.get("off") != len(c.buf) or len(c.buf) + len(data) > c.size:
                c.error = "The machine's answer arrived damaged."
                return c.ev.set()
            c.buf += data
        else:                                                 # rpc_end
            if c.buf is None or len(c.buf) != c.size or hashlib.sha256(bytes(c.buf)).hexdigest() != c.sha:
                c.error = "The machine's answer arrived damaged (checksum)."
            else:
                c.raw = bytes(c.buf)
            c.ev.set()
