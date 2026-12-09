"""Downloads an installer ISO, checks it, seals it into the encrypted vault as a new machine, and deletes the plain ISO.

Everything the download needs comes from the server-side catalog (or, for custom links, is validated here): the browser only
ever sends an entry id, so it cannot make the server fetch an arbitrary address on its own.
"""
import hashlib
import os
import re
import shutil
import threading
import time
import urllib.parse
import uuid

from . import catalog
from .catalog import NetError

MAX_ISO = 20 << 30


class Cancelled(Exception):
    pass


def _safe_name(s: str) -> str:
    s = re.sub(r"[^A-Za-z0-9._ \-]+", " ", s)
    return re.sub(r"\s+", " ", s).strip(" .-")[:100] or "installer"


class Downloads:
    def __init__(self, core):
        self.core = core
        self.jobs: dict[str, dict] = {}
        self.cancel: dict[str, threading.Event] = {}
        self.mu = threading.Lock()

    # ---- public --------------------------------------------------------------------------------------------------------
    def start(self, entry: dict, name: str, size_gb: float, mem_mb: int, cpus: int, profile: str, url: str | None = None,
              sha256: str = "", keep_iso: bool = False) -> dict:
        if entry.get("guided"):
            url = self._check_guided(entry, url)
        else:
            url = entry["url"]
        catalog.check_url(url)
        with self.mu:
            if sum(1 for j in self.jobs.values() if j["state"] in ("preparing", "downloading", "verifying", "sealing")) >= 2:
                raise NetError("Two downloads are already running. Wait for one to finish or cancel it.")
            jid = uuid.uuid4().hex[:10]
            job = {"id": jid, "title": f'{catalog.LABEL.get(entry["family"], entry.get("label", entry["family"]))} {entry["version"]} – {entry["edition"]}', "name": name, "state": "preparing",
                   "got": 0, "total": entry.get("size") or 0, "speed": 0, "error": "", "vm_id": None, "started": time.time(), "keep_iso": keep_iso}
            self.jobs[jid] = job
            self.cancel[jid] = threading.Event()
        args = dict(url=url, sha256=(sha256 or entry.get("sha256") or "").lower(), sha_url=entry.get("sha_url", ""),
                    size_gb=size_gb, mem_mb=mem_mb, cpus=cpus, profile=profile, family=entry["family"])
        threading.Thread(target=self._run, args=(jid, args), daemon=True, name=f"vmos-dl-{jid}").start()
        return dict(job)

    def list(self):
        with self.mu:
            return [dict(j) for j in sorted(self.jobs.values(), key=lambda j: j["started"], reverse=True)]

    def cancel_job(self, jid):
        ev = self.cancel.get(jid)
        if not ev:
            raise NetError("No such download.")
        ev.set()

    def dismiss(self, jid):
        with self.mu:
            j = self.jobs.get(jid)
            if j and j["state"] in ("done", "error", "cancelled"):
                self.jobs.pop(jid)
                self.cancel.pop(jid, None)

    # ---- internals -----------------------------------------------------------------------------------------------------
    @staticmethod
    def _check_guided(entry, url):
        u = urllib.parse.urlsplit(url or "")
        host = (u.hostname or "").lower()
        if u.scheme != "https" or not any(host == h or host.endswith("." + h) for h in entry.get("accept_hosts", [])):
            raise NetError("Paste the download link that Microsoft's page gives you (it starts with https:// and belongs to a microsoft.com address).")
        return url

    def _set(self, jid, **kw):
        with self.mu:
            if jid in self.jobs:
                self.jobs[jid].update(kw)

    def _run(self, jid, a):
        cfg, ev = self.core.cfg, self.cancel[jid]
        job = self.jobs[jid]
        part = cfg.images_dir / f".dl-{jid}.part"
        final = None
        try:
            cfg.images_dir.mkdir(parents=True, exist_ok=True)
            sha = a["sha256"]
            if not sha and a["sha_url"]:
                try:
                    sums = catalog.parse_sums(catalog.get_text(a["sha_url"], 1 << 20))
                    sha = next(iter(sums.values()), "")
                    if not sha:
                        m = re.match(r"\s*([0-9a-fA-F]{64})", catalog.get_text(a["sha_url"], 1 << 20))
                        sha = m.group(1).lower() if m else ""
                except NetError:
                    sha = ""
            with catalog.open_url(a["url"], timeout=30) as r:
                total = int(r.headers.get("Content-Length") or 0) or job["total"]
                if total > MAX_ISO:
                    raise NetError("That file is larger than 20 GB, which is more than an installer should be.")
                self._room(total)
                self._set(jid, state="downloading", total=total)
                h, got, t0, tl, lastgot = hashlib.sha256(), 0, time.time(), time.time(), 0
                with open(part, "wb") as f:
                    while True:
                        if ev.is_set():
                            raise Cancelled()
                        chunk = r.read(1 << 20)
                        if not chunk:
                            break
                        got += len(chunk)
                        if got > MAX_ISO:
                            raise NetError("The download is larger than 20 GB; stopping.")
                        f.write(chunk)
                        h.update(chunk)
                        now = time.time()
                        if now - tl >= 1:
                            self._set(jid, got=got, speed=int((got - lastgot) / (now - tl)))
                            tl, lastgot = now, got
                if total and got != total:
                    raise NetError(f"The download ended early ({got} of {total} bytes). Try again.")
            self._set(jid, got=got, state="verifying", speed=0)
            if sha:
                if h.hexdigest() != sha:
                    raise NetError("The downloaded file does not match the publisher's checksum, so it was thrown away. Try again, or try later (a mirror may be mid-update).")
            name = _safe_name(f'{a["family"]}-{job["title"]}') + ".iso"
            final = cfg.images_dir / name
            os.replace(part, final)
            if job["keep_iso"]:
                self._set(jid, state="done", checked=bool(sha))
                return
            self._set(jid, state="sealing", checked=bool(sha))
            if ev.is_set():
                raise Cancelled()
            vm = self.core.create_vm(job["name"], a["size_gb"], a["mem_mb"], a["cpus"], str(final), a["profile"])
            self.core.mark_install_disc(vm["id"], job["title"])
            final.unlink(missing_ok=True)                  # the sealed, encrypted copy inside the vault is now the only one
            final = None
            self._set(jid, state="done", vm_id=vm["id"])
        except Cancelled:
            self._set(jid, state="cancelled", error="Cancelled.")
        except Exception as e:
            kept = final is not None and final.exists()
            msg = str(e) or type(e).__name__
            if kept:
                msg += f" The downloaded installer was kept in the Image library as “{final.name}” so you can retry without downloading it again."
            self._set(jid, state="error", error=msg)
        finally:
            part.unlink(missing_ok=True)

    def _room(self, total):
        """Peak need is the ISO itself plus its sealed copy in the vault; if both live on one drive, that is twice."""
        imgs, vault = self.core.cfg.images_dir, self.core.cfg.vault_dir
        free_i = shutil.disk_usage(imgs).free
        same = os.stat(imgs).st_dev == os.stat(vault).st_dev if vault.exists() else True
        need = total * (2.1 if same else 1.1) + (1 << 30)
        if free_i < need:
            raise NetError(f"Not enough free space: about {need / (1 << 30):.1f} GB is needed while installing, and only {free_i / (1 << 30):.1f} GB is free. "
                           "Free some space or point VMOS_IMAGES at a bigger drive.")
