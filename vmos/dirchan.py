"""The conversation with the directory server's agent over its one virtio-serial port (a unix socket on the host: QEMU is the server, VMOS connects).

The guest is treated as untrusted: every line is size-limited and must be JSON of the exact expected shape, anything else is dropped, and a reply is
only ever matched to a request that VMOS itself sent. The caller still checks the *content* of each result before using it."""
import json
import socket
import threading
import time

MAX_LINE = 1 << 20


class ChanError(Exception):
    """The request failed. .code is 'bad' (the request was wrong), 'busy', 'failed' (it could not be done), 'down' (no answer) or 'timeout'."""

    def __init__(self, msg, code="failed"):
        super().__init__(msg)
        self.code = code


class Channel:
    def __init__(self, path, label="directory server"):
        self.path, self.label = str(path), label
        self.sock = None
        self.mu = threading.Lock()                 # one writer at a time
        self.cv = threading.Condition()
        self.pending = {}                          # id -> {"done": bool, "reply": dict|None, "on_event": fn|None}
        self.next_id = 0
        self.thread = None
        self.alive = False

    # ---- connection -------------------------------------------------------------------------------------------------------------
    def connect(self, timeout=10.0) -> bool:
        """Connects (QEMU makes the socket a moment after it starts). True when connected."""
        end = time.monotonic() + timeout
        while True:
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.connect(self.path)
                break
            except OSError:
                try:
                    s.close()
                except OSError:
                    pass
                if time.monotonic() >= end:
                    return False
                time.sleep(0.2)
        s.settimeout(None)
        self.close()
        self.sock, self.alive = s, True
        self.thread = threading.Thread(target=self._read, args=(s,), daemon=True)
        self.thread.start()
        return True

    def close(self):
        s, self.sock, self.alive = self.sock, None, False
        if s:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass
        with self.cv:
            for p in self.pending.values():
                p["done"] = True
            self.cv.notify_all()

    def _read(self, s):
        buf = b""
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    self._line(line)
                if len(buf) > MAX_LINE:                # a line this long is not ours: drop the whole connection
                    break
        except OSError:
            pass
        finally:
            if self.sock is s:
                self.alive = False
            with self.cv:
                for p in self.pending.values():
                    if not p["done"]:
                        p["reply"] = None
                        p["done"] = True
                self.cv.notify_all()

    def _line(self, line: bytes):
        if len(line) > MAX_LINE:
            return
        try:
            j = json.loads(line)
        except ValueError:
            return
        if not isinstance(j, dict) or isinstance(j.get("id"), bool) or not isinstance(j.get("id"), int):
            return
        with self.cv:
            p = self.pending.get(j["id"])
            if p is None:
                return                                  # an answer to nothing we asked: ignore it
            if j.get("event") == "progress":
                cb = p["on_event"]
                step, msg = j.get("step"), j.get("msg")
                if cb and isinstance(step, str) and isinstance(msg, str):
                    try:
                        cb(step[:40], msg[:200])
                    except Exception:  # noqa: BLE001
                        pass
                return
            if isinstance(j.get("ok"), bool):
                p["reply"], p["done"] = j, True
                self.cv.notify_all()

    # ---- asking ---------------------------------------------------------------------------------------------------------------------
    def request(self, cmd: str, args=None, timeout=30.0, on_event=None):
        """Sends one request and waits for its reply. Returns the result dict. Raises ChanError."""
        if not self.alive or self.sock is None:
            raise ChanError(f"The {self.label} is not answering.", "down")
        with self.cv:
            self.next_id += 1
            rid = self.next_id
            self.pending[rid] = {"done": False, "reply": None, "on_event": on_event}
        data = (json.dumps({"id": rid, "cmd": cmd, "args": args or {}}, separators=(",", ":")) + "\n").encode()
        if len(data) > MAX_LINE:
            raise ChanError("The request was too large.", "bad")
        try:
            with self.mu:
                self.sock.sendall(data)
        except (OSError, AttributeError):
            with self.cv:
                self.pending.pop(rid, None)
            raise ChanError(f"The {self.label} is not answering.", "down") from None
        end = time.monotonic() + timeout
        with self.cv:
            while not self.pending[rid]["done"]:
                left = end - time.monotonic()
                if left <= 0:
                    self.pending.pop(rid, None)
                    raise ChanError(f"The {self.label} took too long to answer.", "timeout")
                self.cv.wait(min(left, 1.0))
            reply = self.pending.pop(rid)["reply"]
        if reply is None:
            raise ChanError(f"The {self.label} stopped answering.", "down")
        if not reply["ok"]:
            err = reply.get("error") if isinstance(reply.get("error"), str) else "The request failed."
            code = reply.get("code") if reply.get("code") in ("bad", "busy", "failed") else "failed"
            raise ChanError(err[:400], code)
        res = reply.get("result")
        return res if isinstance(res, dict) else {}
