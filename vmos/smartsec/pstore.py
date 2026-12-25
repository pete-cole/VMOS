"""Where the behaviour engine's pictures are kept: one small encrypted file per machine, beside the vault (not inside the index, which is written whole at every change and must stay small).

A picture says which places a machine and its programs deal with, so it is private: each file is sealed with a key of its own made from the vault (the same sealing as everything else), and
is only readable while Yado One is unlocked. Losing a file loses nothing but habits: the machine is simply learned again.

    <vault_dir>/smartsec/<machine id>.prof      {"v": 1, "m": the machine's picture, "a": {program: picture}, "names": {address: [name, when]}}   (the names its own watcher gave and the server confirmed)
    <vault_dir>/smartsec/_names.prof            {"chk": {name: where the server's own look-ups of it led}}: what a watcher's names are checked against
"""
from __future__ import annotations

import json
import os
import re
import threading
from pathlib import Path

from ..crypto import unwrap, wrap

ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}\Z")


class ProfileStore:
    def __init__(self, folder=None, key: bytes | None = None):
        """folder None (or no key): kept in memory only (tests, and the Hot Staging Zone's example data)."""
        self.dir = Path(folder) if folder and key else None
        self.key = key
        self.mu = threading.RLock()
        self.cache: dict[str, dict] = {}
        self.dirty: set[str] = set()
        if self.dir:
            try:
                self.dir.mkdir(parents=True, exist_ok=True)
                os.chmod(self.dir, 0o700)
            except OSError:
                self.dir = None                                   # a disk that cannot be written must not stop protection: memory only

    def _path(self, vid: str) -> Path:
        return self.dir / f"{vid}.prof"

    def get(self, vid: str) -> dict:
        """The pictures of one machine (made empty when there are none, or when the file cannot be read)."""
        if not ID_RE.match(vid or ""):
            raise ValueError("not a machine id")
        with self.mu:
            if vid not in self.cache:
                d = None
                if self.dir:
                    try:
                        d = json.loads(unwrap(self.key, self._path(vid).read_bytes(), b"smart-profile:" + vid.encode()))
                    except Exception:  # noqa: BLE001 (missing, cut short or from another vault: learned again)
                        d = None
                self.cache[vid] = d if isinstance(d, dict) and d.get("v") == 1 else {"v": 1, "m": None, "a": {}}
            return self.cache[vid]

    def touch(self, vid: str):
        with self.mu:
            self.dirty.add(vid)

    def flush(self) -> int:
        """Write what changed. Returns how many files were written."""
        n = 0
        with self.mu:
            todo, self.dirty = list(self.dirty), set()
            for vid in todo:
                if not self.dir or vid not in self.cache:
                    continue
                try:
                    tmp = self._path(vid).with_suffix(".tmp")
                    tmp.write_bytes(wrap(self.key, json.dumps(self.cache[vid], separators=(",", ":")).encode(), b"smart-profile:" + vid.encode()))
                    os.chmod(tmp, 0o600)
                    os.replace(tmp, self._path(vid))
                    n += 1
                except OSError:
                    self.dirty.add(vid)                           # tried again at the next flush
        return n

    def drop(self, vid: str):
        with self.mu:
            self.cache.pop(vid, None)
            self.dirty.discard(vid)
            if self.dir and ID_RE.match(vid or ""):
                try:
                    self._path(vid).unlink()
                except OSError:
                    pass

    def known(self) -> list[str]:
        """Every machine a picture is kept for (on disk or in memory)."""
        with self.mu:
            ids = set(self.cache)
            if self.dir:
                try:
                    ids |= {p.stem for p in self.dir.glob("*.prof")}
                except OSError:
                    pass
            return sorted(i for i in ids if ID_RE.match(i))
