"""The lists of addresses behind threat blocking: known-bad addresses and the address blocks of countries.

The control service downloads them (plain text over HTTPS), keeps one cleaned file per list, and can look an address up in them. The root helper reads those files
again and checks every line itself (see read_nets), so a damaged or hostile file can at worst be a short or wrong list: nothing in it is ever used as configuration
text, and an entry that would cover the local network, this server or too much of the Internet is dropped."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import stat
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from ..crypto import PolicyError
from . import model as M

MAX_FILE_BYTES = 40 << 20              # one downloaded list
MAX_FILE_ENTRIES = 400_000
MAX_LINE = 100
MIN_PREFIX = 5                         # a single entry may not cover more than 1/32 of the whole Internet
NET_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:/(\d{1,2}))?$")
FILE_RE = re.compile(r"^(?:[a-z0-9]{1,20}|cc-[a-z]{2})$")
RESERVED = [ipaddress.ip_network(n) for n in M.RESERVED_NETS]


def file_ok(name: str) -> bool:
    return bool(FILE_RE.match(name)) and (name in M.THREAT_LISTS or (name.startswith("cc-") and name[3:].upper() in M.COUNTRIES))


def clean_net(raw) -> str | None:
    """One line of a list -> "a.b.c.d/n", or None for comments and anything unusual (a name, IPv6, a private or reserved range, a block that is far too big)."""
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("ascii")
        except UnicodeDecodeError:
            return None
    if len(raw) > MAX_LINE:
        return None
    parts = raw.split("#", 1)[0].split(";", 1)[0].split()
    if len(parts) != 1 or not NET_RE.match(parts[0]):
        return None
    try:
        n = ipaddress.ip_network(parts[0], strict=True)
    except ValueError:
        return None
    if n.prefixlen < MIN_PREFIX or any(n.overlaps(r) for r in RESERVED):
        return None
    return str(n)


def read_nets(directory, name: str):
    """What the root helper does with a list: open it without following links, require a plain file of sensible size, and yield only lines that are valid public networks."""
    if not FILE_RE.match(name):
        return
    try:
        dfd = os.open(str(directory), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        return
    try:
        try:
            fd = os.open(f"{name}.net", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)      # non-blocking: a pipe planted in its place must not stall the helper
        except OSError:
            return
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:                # looked at before it is read: a folder or a device in a list's place is not opened as a file at all
                os.close(fd)
                return
        except OSError:
            os.close(fd)
            return
        with os.fdopen(fd, "rb") as f:
            n = 0
            for raw in f:
                d = clean_net(raw)
                if d:
                    n += 1
                    if n > MAX_FILE_ENTRIES:
                        return
                    yield d
    finally:
        os.close(dfd)


def file_stamp(directory, name: str) -> tuple:
    """(size, modification time) of a list; (0, 0) when there is none yet, so a downloaded but empty list differs from a missing one."""
    try:
        st = os.stat(Path(directory) / f"{name}.net", follow_symlinks=False)
        return (st.st_size, st.st_mtime_ns) if stat.S_ISREG(st.st_mode) else (0, 0)
    except OSError:
        return (0, 0)


def collapse(nets) -> list[str]:
    """Merge neighbours and overlaps, so the same coverage takes fewer entries."""
    return [str(n) for n in ipaddress.collapse_addresses(ipaddress.ip_network(x) for x in set(nets))]


class ThreatLists:
    """Service side. Files live in `directory` (writable by the service), one `<id>.net` per list, plus meta.json."""

    def __init__(self, directory, source=None):
        self.dir = Path(directory)
        self.source = source or os.environ.get("VMOS_THREAT_SOURCE") or ""        # normally each list has its own address; tests point everything at one folder
        if self.source:
            u = urllib.parse.urlparse(self.source)
            if not (u.scheme == "https" or (u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost"))):
                raise PolicyError("Threat lists can only be fetched over https.")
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

    def status(self, files) -> dict:
        meta = self.meta()
        have = {f: {"entries": (meta.get(f) or {}).get("entries", 0), "at": (meta.get(f) or {}).get("at", 0), "ready": f in meta} for f in files}
        return {"files": have, "job": dict(self.job), "errors": dict(self.job["errors"])}

    def stamp(self, files) -> str:
        """Changes whenever one of these lists is replaced (feeds the 'has anything changed' test of the firewall)."""
        meta = self.meta()
        return hashlib.sha256(json.dumps([(f, (meta.get(f) or {}).get("sha", "")) for f in sorted(files)]).encode()).hexdigest()[:16]

    def stale(self, files) -> bool:
        meta = self.meta()
        return any(time.time() - (meta.get(f) or {}).get("at", 0) > refresh_s(f) for f in files)

    # ---- downloading
    def url(self, name: str) -> str:
        if self.source:
            return self.source.rstrip("/") + f"/{name}.txt"
        if name in M.THREAT_LISTS:
            return M.THREAT_LISTS[name]["url"]
        return M.THREAT_GEO_URL.format(cc=name[3:])

    def fetch_one(self, name: str) -> dict:
        if not file_ok(name):
            raise PolicyError("Unknown list.")
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.dir / f"{name}.net.part"
        n, size, h = 0, 0, hashlib.sha256()
        try:
            req = urllib.request.Request(self.url(name), headers={"User-Agent": "vmos-threat-lists"})
            try:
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
                            pending = b""
                        buf = [d for d in (clean_net(ln) for ln in lines) if d]
                        if buf:
                            data = ("\n".join(buf) + "\n").encode()
                            out.write(data); h.update(data); n += len(buf)
                    d = clean_net(pending)
                    if d:
                        data = (d + "\n").encode(); out.write(data); h.update(data); n += 1
            except urllib.error.HTTPError as e:
                if e.code != 404 or not name.startswith("cc-"):
                    raise PolicyError(f"The server answered {e.code}.") from None
                tmp.write_bytes(b"")                                       # a country with no address blocks of its own: an empty list, not an error
            if n == 0 and not name.startswith("cc-"):                          # a country may really have no address blocks; a list of attackers that is empty is a broken download
                raise PolicyError("The list had no usable addresses.")
            if n > M.MAX_THREAT_ENTRIES:
                raise PolicyError("The list is bigger than Yado One is willing to load.")
            os.replace(tmp, self.dir / f"{name}.net")
        finally:
            tmp.unlink(missing_ok=True)
        return {"entries": n, "bytes": (self.dir / f"{name}.net").stat().st_size, "at": time.time(), "sha": h.hexdigest()[:32]}

    def update(self, files):
        """Download these lists one after the other (blocking). A list that fails keeps its old copy."""
        files = [f for f in files if file_ok(f)]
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
        threading.Thread(target=self.update, args=(list(files),), daemon=True, name="threat-lists").start()
        for _ in range(100):                                               # let the job record itself as running before answering
            if self.job["running"]:
                break
            time.sleep(0.01)
        return True

    # ---- looking an address up
    def check(self, files, addr: str) -> list[str]:
        """Which of these downloaded lists contain this address."""
        a = ipaddress.ip_address(M.host_ok(addr))
        out = []
        for f in files:
            if not file_ok(f):
                continue
            p = self.dir / f"{f}.net"
            try:
                with open(p, "rb") as fh:
                    if any(a in ipaddress.ip_network(d) for d in (clean_net(ln) for ln in fh) if d):
                        out.append(f)
            except OSError:
                continue
        return out


def refresh_s(name: str) -> float:
    if name.startswith("cc-"):
        return M.THREAT_REFRESH_S["country"]
    return M.THREAT_REFRESH_S[M.THREAT_LISTS[name]["group"]] if name in M.THREAT_LISTS else 86400
