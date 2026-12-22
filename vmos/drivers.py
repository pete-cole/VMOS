"""The Windows drivers disc: the free "virtio-win" disc that Red Hat publishes (it is what Proxmox, oVirt and libvirt give their Windows machines).

VMOS downloads it once, keeps it on the server, and once it is here builds the combined, self-installing Drivers Disk from it (driverdisc.py) -- the one actually attached to every
Windows machine as a second CD drive. The small setup disc of a new Windows machine (see unattend.py) copies the drivers in during setup from that same combined disc. Windows checks
the Microsoft signature on each one itself, so nothing on either disc is trusted just because it was downloaded. Both are public software, not a secret, so unlike installers neither
is sealed in the vault.
"""
import hashlib
import json
import os
import threading
import time
from pathlib import Path

from . import driverdisc
from .catalog import NetError, open_url

BASE = "https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/"
# Tried in this order until one works: the release the Proxmox project points people to (the "stable" link is older and has known disk-speed problems with Windows Server 2025),
# then Red Hat's own "latest" and "stable" links. Red Hat publishes all of them from the same place.
URLS = (BASE + "archive-virtio/virtio-win-0.1.302-1/virtio-win-0.1.302.iso", BASE + "latest-virtio/virtio-win.iso", BASE + "stable-virtio/virtio-win.iso")
URL = URLS[-1]
NAME = "virtio-win.iso"
MAX_BYTES = 2 << 30
NEEDED = ("netkvm", "viogpudo")                      # folders the disc must have, or it is not the drivers disc


def _top_names(path) -> set:
    """The names in the root folder of a disc, however it was written (Joliet, Rock Ridge or plain). Empty if the file cannot be read as a disc."""
    import pycdlib
    iso = pycdlib.PyCdlib()
    iso.open(str(path))
    try:
        out = set()
        if iso.has_joliet():
            kind, dec = "joliet_path", lambda c: c.file_identifier().decode("utf-16-be", "replace")
        elif iso.has_rock_ridge():
            kind, dec = "rr_path", lambda c: c.rock_ridge.name().decode("utf-8", "replace") if c.rock_ridge else c.file_identifier().decode("utf-8", "replace")
        else:
            kind, dec = "iso_path", lambda c: c.file_identifier().decode("utf-8", "replace")
        for c in iso.list_children(**{kind: "/"}):
            if c is None or c.is_dot() or c.is_dotdot():
                continue
            out.add(dec(c).split(";")[0].strip("/").lower())
        return out
    finally:
        iso.close()


def _raw_has(path, words) -> list:
    """Words that appear in the first part of the file, as plain text or as the two-byte text Joliet uses: a last look when the disc cannot be listed."""
    with open(path, "rb") as f:
        head = f.read(24 << 20).lower()
    return [w for w in words if w.encode() in head or w.encode("utf-16-be") in head]


def looks_like_drivers_disc(path) -> str:
    """"" if the file is the virtio-win disc, otherwise why not. Reads only the directory records, so it is quick."""
    try:
        names = _top_names(path)
        found = [n for n in NEEDED if n in names]
    except Exception:
        found = _raw_has(path, NEEDED)
    missing = [n for n in NEEDED if n not in found]
    return "" if not missing else "This is not the Windows drivers disc: it has no " + " or ".join(missing) + " folder."


class Drivers:
    def __init__(self, cfg):
        self.cfg = cfg
        self.mu = threading.Lock()
        self.job = {"state": "idle", "got": 0, "total": 0, "speed": 0, "error": ""}
        self.ibuild = {"state": "idle", "error": ""}            # building the combined, self-installing disc (driverdisc.py) from the download above
        self._cancel = threading.Event()

    # ---- where it lives
    @property
    def dir(self) -> Path:
        return Path(self.cfg.images_dir) / "drivers"           # a folder of its own: the image library only lists the files directly in images/

    @property
    def path(self) -> Path:
        return self.dir / NAME

    def ready(self) -> bool:
        return self.path.is_file() and self.path.stat().st_size > (1 << 20)

    def info(self) -> dict:
        try:
            return json.loads((self.dir / (NAME + ".json")).read_text())
        except (OSError, ValueError):
            return {}

    def status(self) -> dict:
        with self.mu:
            j = dict(self.job)
        out = {**j, "source": URL, "folder": str(self.dir)}
        if j["state"] in ("idle", "done", "error") and self.ready():
            i = self.info()
            out = {**j, "state": "ready", "size": self.path.stat().st_size, "sha256": i.get("sha256", ""), "at": i.get("at", 0), "source": i.get("url") or URL, "folder": str(self.dir)}
        out["installer"] = self.installer_status()
        return out

    def busy(self) -> bool:
        return self.job["state"] in ("downloading", "verifying")

    # ---- the combined, self-installing disc built from it (driverdisc.py)
    @property
    def installer_path(self) -> Path:
        return self.dir / driverdisc.NAME

    def installer_ready(self) -> bool:
        return self.installer_path.is_file() and self.installer_path.stat().st_size > (1 << 20)

    def installer_status(self) -> dict:
        with self.mu:
            j = dict(self.ibuild)
        if j["state"] in ("idle", "done", "error") and self.installer_ready():
            return {**j, "state": "ready", "size": self.installer_path.stat().st_size}
        return j

    def start_installer_build(self) -> dict:
        """Build the combined Drivers Disk from the download above, in the background. Does nothing if it is already built, already building, or the download itself is not ready yet
        (in which case it is tried again, automatically, once the download finishes -- see the end of _run below)."""
        with self.mu:
            if self.ibuild["state"] == "building" or self.installer_ready() or not self.ready():
                return dict(self.ibuild)
            self.ibuild = {"state": "building", "error": ""}
        threading.Thread(target=self._build_installer, name="drivers-install-build", daemon=True).start()
        return dict(self.ibuild)

    def _build_installer(self):
        try:
            free = os.statvfs(self.dir).f_bavail * os.statvfs(self.dir).f_frsize
            need = self.path.stat().st_size * 3                           # the extracted copy, then the new disc, while it is built
            if free < need:
                raise OSError(f"Not enough free space to build the Drivers Disk ({need / (1 << 20):.0f} MB needed, {free / (1 << 20):.0f} MB free).")
            driverdisc.build(self.path, self.installer_path)
            with self.mu:
                self.ibuild = {"state": "done", "error": ""}
        except Exception as e:
            with self.mu:
                self.ibuild = {"state": "error", "error": (str(e) or type(e).__name__)[:400]}

    # ---- fetching it
    def start(self) -> dict:
        """Begin the one-time download in the background (does nothing if it is already there or already running)."""
        with self.mu:
            if self.job["state"] in ("downloading", "verifying") or self.ready():
                return dict(self.job)
            self.job = {"state": "downloading", "got": 0, "total": 0, "speed": 0, "error": ""}
            self._cancel.clear()
        threading.Thread(target=self._run, name="drivers-download", daemon=True).start()
        return dict(self.job)

    def _set(self, **kw):
        with self.mu:
            self.job.update(kw)

    def _fetch(self, url, part):
        """One download of the disc from one address into `part`. Returns (bytes, sha256). Raises NetError (or an OSError) when it cannot be had."""
        with open_url(url, timeout=30) as r:
            total = int(r.headers.get("Content-Length") or 0)
            if total > MAX_BYTES:
                raise NetError("The drivers disc is larger than 2 GB, which is more than it should be.")
            self._set(total=total, got=0)
            free = os.statvfs(self.dir).f_bavail * os.statvfs(self.dir).f_frsize
            if total and free < total + (1 << 29):
                raise NetError(f"Not enough free space for the Windows drivers disc: {total / (1 << 20):.0f} MB is needed and {free / (1 << 20):.0f} MB is free.")
            h, got, tl, last = hashlib.sha256(), 0, time.time(), 0
            with open(part, "wb") as f:
                while True:
                    if self._cancel.is_set():
                        raise NetError("Cancelled.")
                    chunk = r.read(1 << 20)
                    if not chunk:
                        break
                    got += len(chunk)
                    if got > MAX_BYTES:
                        raise NetError("The download is larger than 2 GB; stopping.")
                    f.write(chunk)
                    h.update(chunk)
                    now = time.time()
                    if now - tl >= 1:
                        self._set(got=got, speed=int((got - last) / (now - tl)))
                        tl, last = now, got
            if total and got != total:
                raise NetError(f"The download ended early ({got} of {total} bytes). Try again.")
        self._set(got=got, state="verifying", speed=0)
        why = looks_like_drivers_disc(part)
        if why:
            raise NetError(why + " Nothing was kept.")
        return got, h.hexdigest()

    def _run(self):
        part = self.dir / (".dl-" + NAME + ".part")
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
            why = []
            for url in URLS:
                try:
                    self._set(state="downloading", speed=0)
                    got, digest = self._fetch(url, part)
                except (NetError, OSError) as e:
                    msg = str(e) or type(e).__name__
                    if self._cancel.is_set():
                        raise NetError("Cancelled.")
                    if msg not in why:
                        why.append(msg)
                    part.unlink(missing_ok=True)
                    continue
                os.chmod(part, 0o644)
                os.replace(part, self.path)
                (self.dir / (NAME + ".json")).write_text(json.dumps({"sha256": digest, "at": int(time.time()), "url": url, "size": got}))
                self._set(state="done", got=got)
                self.start_installer_build()                      # now that the raw disc is here, build the combined, self-installing one from it
                return
            raise NetError(" ".join(why))
        except Exception as e:
            self._set(state="error", error=(str(e) or type(e).__name__)[:400], speed=0)
        finally:
            part.unlink(missing_ok=True)

    def remove(self):
        self.path.unlink(missing_ok=True)
        (self.dir / (NAME + ".json")).unlink(missing_ok=True)
        self.installer_path.unlink(missing_ok=True)
        self._set(state="idle", got=0, total=0, error="")
        with self.mu:
            self.ibuild = {"state": "idle", "error": ""}
