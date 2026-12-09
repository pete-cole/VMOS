import base64
import hashlib
import json
import threading
import time
from pathlib import Path
from .crypto import unwrap, wrap


class Audit:
    """Append-only, encrypted, hash-chained event log. Each line: <sha256(prev_hash+ciphertext)> <b64 ciphertext>."""

    def __init__(self, path: Path, key: bytes):
        self.path, self.key, self.lock = Path(path), key, threading.Lock()
        self.prev = "0" * 64
        if self.path.exists():
            lines = self.path.read_text().splitlines()
            if lines:
                self.prev = lines[-1].split(" ", 1)[0]

    def log(self, event: str, **detail):
        rec = json.dumps({"ts": time.time(), "event": event, **detail}, default=str).encode()
        ct = wrap(self.key, rec)
        with self.lock:
            h = hashlib.sha256(self.prev.encode() + ct).hexdigest()
            with open(self.path, "a") as f:
                f.write(f"{h} {base64.b64encode(ct).decode()}\n")
            self.prev = h

    def read(self, limit: int = 200):
        out = []
        if not self.path.exists():
            return out
        for ln in self.path.read_text().splitlines()[-limit:]:
            _, b = ln.split(" ", 1)
            out.append(json.loads(unwrap(self.key, base64.b64decode(b))))
        return out

    def verify(self):
        prev = "0" * 64
        if not self.path.exists():
            return True, None
        for i, ln in enumerate(self.path.read_text().splitlines()):
            h, b = ln.split(" ", 1)
            if hashlib.sha256(prev.encode() + base64.b64decode(b)).hexdigest() != h:
                return False, i
            prev = h
        return True, None
