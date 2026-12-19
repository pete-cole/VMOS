"""The public lists of domain names behind the web-filter categories.

The control service downloads them (plain text over HTTPS), keeps one cleaned file per list, and can look a name up in them. The root helper reads those files
again and checks every line itself (see read_domains), so a damaged or hostile file can at worst be a short list: nothing in it is ever used as configuration text."""
from __future__ import annotations

import hashlib
import json
import mmap
import os
import re
import stat
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

from ..crypto import PolicyError
from . import model as M

MAX_FILE_BYTES = 150 << 20             # one downloaded list
MAX_LINE = 300
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")      # a real host name: at least two labels, a letter-led last label
FILE_RE = re.compile(r"^[a-z0-9-]{1,30}$")
IPS = {"0.0.0.0", "127.0.0.1", "::", "::1"}


def clean_line(raw) -> str | None:
    """One line of a list in "hosts" form ("0.0.0.0 name") or plain form ("name") -> a lower-case name, or None for comments and anything unusual."""
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("ascii")
        except UnicodeDecodeError:
            return None
    if len(raw) > MAX_LINE:
        return None
    parts = raw.split("#", 1)[0].split()
    if len(parts) == 2 and parts[0] in IPS:
        parts = parts[1:]
    if len(parts) != 1:
        return None
    d = parts[0].lower().rstrip(".")
    return d if DOMAIN_RE.match(d) else None


def read_domains(directory, name: str):
    """What the root helper does with a list: open it without following links, require a plain file of sensible size, and yield only lines that are valid names."""
    if not FILE_RE.match(name):
        return
    try:
        dfd = os.open(str(directory), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        return
    try:
        try:
            fd = os.open(f"{name}.lst", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)      # non-blocking: a pipe planted in its place must not stall the helper
        except OSError:
            return
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
                return
            for raw in f:
                d = clean_line(raw)
                if d:
                    yield d
    finally:
        os.close(dfd)


def file_stamp(directory, name: str) -> tuple:
    """(size, modification time) of a list, so unchanged lists are not rebuilt."""
    try:
        st = os.stat(Path(directory) / f"{name}.lst", follow_symlinks=False)
        return (st.st_size, st.st_mtime_ns) if stat.S_ISREG(st.st_mode) else (0, 0)
    except OSError:
        return (0, 0)


def parents(domain: str) -> list[str]:
    """The name and each name above it, down to (not including) the last label: a.b.example.com -> a.b.example.com, b.example.com, example.com."""
    p = domain.split(".")
    return [".".join(p[i:]) for i in range(len(p) - 1)]


class Lists:
    """Service side. Files live in `directory` (writable by the service), one `<name>.lst` per list with one domain per line, plus meta.json."""

    def __init__(self, directory, source=None):
        self.dir = Path(directory)
        self.source = source or os.environ.get("VMOS_FILTER_SOURCE") or M.WEB_SOURCE
        u = urllib.parse.urlparse(self.source)
        if not (u.scheme == "https" or (u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost"))):
            raise PolicyError("Web-filter lists can only be fetched over https.")
        self.mu = threading.Lock()
        self.job = {"running": False, "done": 0, "total": 0, "current": "", "errors": {}, "started": 0.0, "finished": 0.0}

    # ---- what is here
    def meta(self) -> dict:
        try:
            m = json.loads((self.dir / "meta.json").read_text())
            return m if isinstance(m, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save_meta(self, m: dict):
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.dir / "meta.json.tmp"
        tmp.write_text(json.dumps(m))
        os.replace(tmp, self.dir / "meta.json")

    def status(self) -> dict:
        meta = self.meta()
        cats = {}
        for cid, c in M.WEB_CATS.items():
            have = [meta.get(f) for f in c["files"]]
            cats[cid] = {"entries": sum(h["entries"] for h in have if h), "bytes": sum(h["bytes"] for h in have if h), "ready": all(have),
                         "at": min((h["at"] for h in have if h), default=0)}
        return {"categories": cats, "job": dict(self.job), "source": self.source}

    def stamp(self, files) -> str:
        """Changes whenever one of these lists is replaced (feeds the 'has anything changed' test of the firewall)."""
        meta = self.meta()
        return hashlib.sha256(json.dumps([(f, (meta.get(f) or {}).get("sha", "")) for f in sorted(files)]).encode()).hexdigest()[:16]

    def stale(self, files, older_than_s: float) -> bool:
        meta = self.meta()
        return any(time.time() - (meta.get(f) or {}).get("at", 0) > older_than_s for f in files)

    # ---- downloading
    def fetch_one(self, name: str) -> dict:
        if name not in M.WEB_FILES:
            raise PolicyError("Unknown list.")
        url = self.source.rstrip("/") + f"/{name}.txt"
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.dir / f"{name}.lst.part"
        n, size, h = 0, 0, hashlib.sha256()
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "vmos-web-filter"})
            with urllib.request.urlopen(req, timeout=30) as resp, open(tmp, "wb") as out:
                if int(resp.headers.get("Content-Length") or 0) > MAX_FILE_BYTES:
                    raise PolicyError("The list is bigger than Yado One is willing to load.")
                pending = b""
                while True:
                    chunk = resp.read(1 << 20)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > MAX_FILE_BYTES:
                        raise PolicyError("The list is bigger than Yado One is willing to load.")
                    pending += chunk
                    *lines, pending = pending.split(b"\n")
                    if len(pending) > 4 * MAX_LINE:
                        pending = b""                                   # a line that long is not a list entry
                    buf = []
                    for ln in lines:
                        d = clean_line(ln)
                        if d:
                            buf.append(d)
                    if buf:
                        data = ("\n".join(buf) + "\n").encode()
                        out.write(data); h.update(data); n += len(buf)
                d = clean_line(pending)
                if d:
                    data = (d + "\n").encode(); out.write(data); h.update(data); n += 1
            if n == 0:
                raise PolicyError("The list had no usable names.")
            os.replace(tmp, self.dir / f"{name}.lst")
        finally:
            tmp.unlink(missing_ok=True)
        return {"entries": n, "bytes": (self.dir / f"{name}.lst").stat().st_size, "at": time.time(), "sha": h.hexdigest()[:32]}

    def update(self, files):
        """Download these lists one after the other (blocking). A list that fails keeps its old copy."""
        files = [f for f in files if f in M.WEB_FILES]
        with self.mu:
            if self.job["running"]:
                return
            self.job = {"running": True, "done": 0, "total": len(files), "current": "", "errors": {}, "started": time.time(), "finished": 0.0}
        try:
            for f in files:
                self.job["current"] = f
                try:
                    info = self.fetch_one(f)
                    meta = self.meta(); meta[f] = info; self._save_meta(meta)
                except Exception as e:                                     # keep the old copy, remember why
                    self.job["errors"][f] = str(e)[:200]
                self.job["done"] += 1
        finally:
            self.job.update(running=False, current="", finished=time.time())

    def start_update(self, files) -> bool:
        if self.job["running"]:
            return False
        threading.Thread(target=self.update, args=(list(files),), daemon=True, name="web-lists").start()
        for _ in range(100):                                               # let the job record itself as running before answering
            if self.job["running"]:
                break
            time.sleep(0.01)
        return True

    # ---- looking a name up
    def check(self, domain: str) -> tuple[str, list[dict]]:
        """Which lists contain this name, or a name above it (blocking example.com blocks www.example.com only if the list says so for each name: lists hold exact names)."""
        d = str(domain or "").strip().lower().rstrip(".")
        if "://" in d:
            d = urllib.parse.urlparse(d).hostname or d
        if not DOMAIN_RE.match(d):
            raise PolicyError("Enter a website name such as www.example.com.")
        cands = parents(d)
        rx = re.compile(rb"(?m)^(?:" + b"|".join(re.escape(c.encode()) for c in cands) + rb")$")
        out = []
        for f in M.WEB_FILES:
            p = self.dir / f"{f}.lst"
            try:
                if p.stat().st_size == 0:
                    continue
                with open(p, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    hits = sorted({m.group(0).decode() for m in rx.finditer(mm)})
            except (OSError, ValueError):
                continue
            if hits:
                out.append({"file": f, "names": hits})
        return d, out
