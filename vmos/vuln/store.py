"""Where the vulnerability check keeps what it learns about the machines (what is installed, what is wrong, what the administrator decided).

All of it is encrypted with a key derived from the vault's master key, one small file per subject, written atomically. The advisory database
(public information about CVEs) is kept apart, in the clear, because it says nothing about the machines.
"""
from __future__ import annotations

import json
import os
import re
import threading
import zlib
from pathlib import Path

from ..crypto import unwrap, wrap

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9\-]{0,79}\Z")
MAX_RAW = 64 << 20


class Store:
    def __init__(self, directory, key: bytes):
        self.d, self.key = Path(directory), key
        self.d.mkdir(parents=True, exist_ok=True)
        os.chmod(self.d, 0o700)
        self.mu = threading.Lock()

    def _path(self, name: str) -> Path:
        if not NAME_RE.match(name):
            raise ValueError("bad name")
        return self.d / f"{name}.enc"

    def load(self, name: str, default=None):
        """The saved document, or `default` when there is none or it cannot be read (a damaged file is set aside, never silently reused)."""
        p = self._path(name)
        try:
            blob = p.read_bytes()
        except OSError:
            return default
        try:
            d = zlib.decompressobj()
            raw = d.decompress(unwrap(self.key, blob, name.encode()), MAX_RAW)
            return json.loads(raw)
        except Exception:
            try:
                p.replace(p.with_suffix(".damaged"))
            except OSError:
                pass
            return default

    def save(self, name: str, obj) -> None:
        p = self._path(name)
        blob = wrap(self.key, zlib.compress(json.dumps(obj, separators=(",", ":")).encode(), 6), name.encode())
        tmp = p.with_suffix(".tmp")
        with self.mu:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(blob)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, p)

    def delete(self, name: str) -> None:
        self._path(name).unlink(missing_ok=True)

    def names(self, prefix: str = "") -> list[str]:
        return sorted(p.stem for p in self.d.glob("*.enc") if p.stem.startswith(prefix))
