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
from .runtime import find_ovmf
from .catalog import NetError

MAX_ISO = 20 << 30
# Pieces the Windows helper needs inside the guest. They are fetched by the host (https only, public addresses only), cached, and placed on the helper disc.
PYTHON_URL = "https://www.python.org/ftp/python/3.12.10/python-3.12.10-amd64.exe"
VIRTIO_URL = "https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win-gt-x64.msi"
VENDOR = {"python-3.12.10-amd64.exe": PYTHON_URL, "virtio-win-gt-x64.msi": VIRTIO_URL}
VENDOR_MAX = 120 << 20


def _lead(entry) -> str:
    """"Ubuntu " before "24.04", but not "Windows " before "Windows Server 2022"."""
    label = catalog.LABEL.get(entry["family"], entry.get("label", entry["family"]))
    return "" if entry["version"].lower().startswith(label.lower()) else label + " "


def _safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", s).strip("-.")[:120] or "image"


class Cancelled(Exception):
    pass


def fair_caps(speeds: dict, peak: float, hard: float = 0.0, reserve: float = 0.5) -> dict:
    """Bytes/s each running download may use, or None for no limit.
    speeds: what each is getting now. peak: the best total the line has shown. hard: an optional total cap set by the owner.
    Every download is guaranteed an equal share, and a fast one is held back just enough to leave each of the others room to grow to
    at least `reserve` of its share, because a download from a slow, distant server will not take bandwidth a fast one is hogging."""
    n = len(speeds)
    total = hard or peak
    if n == 0 or total <= 0:
        return {k: None for k in speeds}
    if n == 1:
        return {k: (hard or None) for k in speeds}
    fair = total / n
    return {k: max(fair, total - sum(max(v, reserve * fair) for j, v in speeds.items() if j != k)) for k in speeds}


def disc_label(path) -> str:
    """The volume label stored in sector 16 (e.g. SSS_X64FREE_EN-US_DV9 for a Windows Server installer), or ""."""
    try:
        with open(path, "rb") as f:
            f.seek(16 * 2048)
            d = f.read(2048)
    except OSError:
        return ""
    return d[40:72].decode("latin1").strip() if d[1:6] == b"CD001" else ""


def not_installer(path) -> str:
    """Microsoft publishes several look-alike discs. Features on Demand / Language Pack discs are data, not installers, and cannot boot."""
    label = disc_label(path).upper()
    if "FOD" in label.replace("-", "_").split("_") or "_LP_" in label or label.endswith("_LP"):
        return (f"This is a Features-on-Demand / Language Pack disc (“{disc_label(path)}”), not an installer, so nothing can start from it. "
                "Use the Windows installer ISO instead.")
    return ""


def disc_problem(path, size: int | None = None) -> str:
    """Why this file cannot be a CD/DVD image, or "" if it looks fine. Every real installer ISO has the ISO 9660 marker "CD001" (or UDF's "BEA01") in sector 16."""
    size = os.path.getsize(path) if size is None else size
    with open(path, "rb") as f:
        head = f.read(0x8800)
    sample = head[:300].lstrip().lower()
    if sample.startswith((b"<!doctype", b"<html", b"<?xml", b"{")) or b"<html" in sample:
        return f"This is a web page, not an installer ({size} bytes). The download link probably expired or was blocked."
    if size < 1 << 20:
        return f"Only {size} bytes: far too small to be an installer."
    if head[0x8001:0x8006] not in (b"CD001", b"BEA01"):
        return f"This file ({size / 2**20:.0f} MB) has no CD/DVD signature, so it is not a disc image and a machine will not boot from it."
    why = not_installer(path)
    if why:
        return why
    return ""
    if lay["descriptors"] and not lay["bios"] and not lay["uefi"]:
        return "This disc has no boot entry at all. It may be a data disc."
    if lay["descriptors"] and not lay["boot_at_17"] and lay["bios"]:
        return "This disc's boot record is not in the place old-style (BIOS) firmware reads, so it may not start in the Windows profile. Descriptors: " + ", ".join(f"{a}:{b}" for a, b in lay["descriptors"]) + "."
    if lay["descriptors"] and lay["uefi"] and not lay["bios"]:
        return "This disc can only start with UEFI firmware, which the Windows profile does not use yet."
    return ""


def disc_warning(path) -> str:
    """Softer than disc_problem: the file is a disc, but it may not start in the Windows (BIOS) profile."""
    try:
        lay = disc_layout(path)
    except (OSError, ValueError, IndexError):
        return ""
    if not lay["descriptors"]:
        return ""
    if firmware_for(path) == "uefi":
        return "" if find_ovmf() else "This disc only starts with UEFI firmware, which is not installed on this server. Run: sudo apt install ovmf"
    if not lay["bios"] and not lay["uefi"]:
        return "This disc has no boot entry at all. It may be a data disc."
    if lay["bios"] and not lay["boot_at_17"]:
        return "This disc's boot record is not where old-style (BIOS) firmware looks for it, so it may not start. Descriptors: " + ", ".join(f"{a}:{b}" for a, b in lay["descriptors"]) + "."
    return ""


def disc_layout(path) -> dict:
    """What a firmware sees on this disc: the volume descriptors (sector 16 on) and the El Torito boot entries. SeaBIOS (what the Windows profile uses) only
    looks at sector 17 for the boot record, so a disc whose boot record is elsewhere, or that only has a UEFI entry, cannot start there."""
    import struct
    out = {"descriptors": [], "bios": False, "uefi": False, "boot_at_17": False, "udf": False}
    with open(path, "rb") as f:
        for i in range(16, 24):
            f.seek(i * 2048)
            d = f.read(2048)
            if len(d) < 2048 or d[1:6] != b"CD001":
                break
            out["descriptors"].append((i, d[0]))
            if d[0] == 0 and d[7:30] == b"EL TORITO SPECIFICATION":
                out["boot_at_17"] = i == 17
                cat = struct.unpack("<I", d[0x47:0x4B])[0]
                f.seek(cat * 2048)
                c = f.read(2048)
                plat = c[1]
                ents = [(plat, c[32])]                           # default entry; platform comes from the validation entry
                j = 64
                while j + 32 <= len(c) and c[j] in (0x90, 0x91):  # section headers: 0x91 = last
                    ents.append((c[j + 1], c[j + 32] if j + 32 < len(c) else 0))
                    if c[j] == 0x91:
                        break
                    j += 32 + 32 * struct.unpack("<H", c[j + 2:j + 4])[0]
                for pl, boot in ents:
                    out["bios"] |= pl == 0
                    out["uefi"] |= pl == 0xEF
            if d[0] == 255:
                f.seek((i + 1) * 2048)
                out["udf"] = f.read(6)[1:6] == b"BEA01"        # newer Microsoft discs: no El Torito record, a UDF volume that only UEFI firmware can start from
                break
    return out


def firmware_for(path) -> str:
    """"uefi" when the disc cannot start with old-style BIOS but can with UEFI; otherwise "bios" (the default, and what every Linux disc here uses)."""
    try:
        lay = disc_layout(path)
    except (OSError, ValueError, IndexError):
        return "bios"
    if lay["bios"] and lay["boot_at_17"]:
        return "bios"
    return "uefi" if (lay["uefi"] or lay["udf"]) else "bios"


def check_disc_image(path, got: int):
    why = disc_problem(path, got)
    if why:
        raise NetError(why + " Nothing was installed.")


class Downloads:
    def __init__(self, core):
        self.core = core
        self.jobs: dict[str, dict] = {}
        self.cancel: dict[str, threading.Event] = {}
        self.mu = threading.Lock()
        self.cv = threading.Condition(self.mu)
        self.queue: list[str] = []            # waiting for a download slot, oldest first
        self.slots: set[str] = set()          # downloads currently holding one
        self.reserved: dict[str, int] = {}    # disk each running job still needs, so two big jobs cannot both be promised the same free space
        self.peak = 0.0

    # ---- public --------------------------------------------------------------------------------------------------------
    def start(self, entry: dict, name: str, size_gb: float, mem_mb: int, cpus: int, profile: str, url: str | None = None,
              sha256: str = "", keep_iso: bool = False, win11_helper: bool = False, windows_helper: bool = False,
              owner: str | None = None, recovery: bool = False) -> dict:
        if entry.get("guided"):
            url = self._check_guided(entry, url)
        else:
            url = entry["url"]
        catalog.check_url(url)
        with self.mu:
            if sum(1 for j in self.jobs.values() if j["state"] not in ("done", "error", "cancelled")) >= 20:
                raise NetError("Too many downloads are waiting. Cancel some or wait for them to finish.")
            jid = uuid.uuid4().hex[:10]
            job = {"id": jid, "title": f'{_lead(entry)}{entry["version"]} – {entry["edition"]}', "name": name, "state": "queued", "queue_pos": 0,
                   "got": 0, "total": entry.get("size") or 0, "speed": 0, "error": "", "vm_id": None, "started": time.time(), "keep_iso": keep_iso}
            self.jobs[jid] = job
            self.cancel[jid] = threading.Event()
        args = dict(url=url, sha256=(sha256 or entry.get("sha256") or "").lower(), sha_url=entry.get("sha_url", ""),
                    size_gb=size_gb, mem_mb=mem_mb, cpus=cpus, profile=profile, family=entry["family"],
                    bypass=bool(win11_helper and entry.get("win11")), agent=bool(windows_helper and entry.get("family") == "windows"),
                    owner=owner, recovery=bool(recovery))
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

    # ---- scheduling ----------------------------------------------------------------------------------------------------
    def _wait_slot(self, jid, ev):
        """First come, first served; at most cfg.max_downloads transfer at once, the rest show as queued."""
        limit = max(1, int(getattr(self.core.cfg, "max_downloads", 2)))
        with self.cv:
            self.queue.append(jid)
            try:
                while True:
                    if ev.is_set():
                        raise Cancelled()
                    if len(self.slots) < limit and self.queue[0] == jid:
                        self.slots.add(jid)
                        self.jobs[jid].update(state="preparing", queue_pos=0)
                        return
                    self.jobs[jid]["queue_pos"] = self.queue.index(jid) + 1
                    self.cv.wait(0.5)
            finally:
                if jid in self.queue:
                    self.queue.remove(jid)
                self.cv.notify_all()

    def _free_slot(self, jid):
        with self.cv:
            self.slots.discard(jid)
            self.cv.notify_all()

    def _reserve(self, jid, total, ev):
        """Reserve the disk this job needs. If other running jobs have already been promised the free space, wait for them instead of failing."""
        imgs, vault = self.core.cfg.images_dir, self.core.cfg.vault_dir
        same = os.stat(imgs).st_dev == os.stat(vault).st_dev if vault.exists() else True
        need = int(total * (2.1 if same else 1.1)) + (1 << 30)
        with self.cv:
            try:
                while True:
                    if ev.is_set():
                        raise Cancelled()
                    free = shutil.disk_usage(imgs).free
                    others = sum(max(0, n - min(self.jobs[j]["got"], self.jobs[j]["total"] or n)) for j, n in self.reserved.items() if j != jid and j in self.jobs)
                    if free - others >= need:
                        self.reserved[jid] = need
                        return
                    if not others:
                        raise NetError(f"Not enough free space: about {need / (1 << 30):.1f} GB is needed while installing, and only {free / (1 << 30):.1f} GB is free. "
                                       "Free some space or point VMOS_IMAGES at a bigger drive.")
                    self.jobs[jid]["state"] = "waiting"
                    self.cv.wait(1.0)
            finally:
                self.cv.notify_all()

    def _cap(self, jid):
        """Bytes/s this download may use right now (None = unlimited). Called about once a second by each running download."""
        cfg = self.core.cfg
        with self.mu:
            run = {j: float(self.jobs[j].get("speed") or 0) for j in self.slots if j in self.jobs and self.jobs[j]["state"] == "downloading"}
            # The best total the line has shown while downloads were running. It only goes up (a fast download that is being held back must not
            # make the line look slower, which would hold it back further) and starts over once nothing is downloading.
            self.peak = max(self.peak, sum(run.values())) if run else 0.0
            return fair_caps(run, self.peak, hard=float(getattr(cfg, "dl_mbit", 0) or 0) * 125_000).get(jid)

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
            self._wait_slot(jid, ev)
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
                self._set(jid, total=total)
                self._reserve(jid, total, ev)
                self._set(jid, state="downloading")
                h, got, t0, tl, lastgot = hashlib.sha256(), 0, time.time(), time.time(), 0
                cap, win_t, win_n = self._cap(jid), time.time(), 0
                with open(part, "wb") as f:
                    while True:
                        if ev.is_set():
                            raise Cancelled()
                        chunk = r.read((256 << 10) if cap else (1 << 20))
                        if not chunk:
                            break
                        if cap:                                  # pace to this download's fair share of the line
                            win_n += len(chunk)
                            due = win_t + win_n / cap
                            while (wait := due - time.time()) > 0 and not ev.is_set():
                                time.sleep(min(wait, 0.2))
                        got += len(chunk)
                        if got > MAX_ISO:
                            raise NetError("The download is larger than 20 GB; stopping.")
                        f.write(chunk)
                        h.update(chunk)
                        now = time.time()
                        if now - tl >= 1:
                            self._set(jid, got=got, speed=int((got - lastgot) / (now - tl)))
                            tl, lastgot = now, got
                            cap = self._cap(jid)
                            win_t, win_n = time.time(), 0
                if total and got != total:
                    raise NetError(f"The download ended early ({got} of {total} bytes). Try again.")
            self._set(jid, got=got, state="verifying", speed=0)
            self._free_slot(jid)                                 # the line is free again: the next queued download can start while this one is checked and sealed
            check_disc_image(part, got)
            if sha:
                if h.hexdigest() != sha:
                    raise NetError("The downloaded file does not match the publisher's checksum, so it was thrown away. Try again, or try later (a mirror may be mid-update).")
            name = _safe_name(f'{a["family"]}-{job["title"]}') + ".iso"
            final = cfg.images_dir / name
            os.replace(part, final)
            if job["keep_iso"]:
                self._set(jid, state="done", checked=bool(sha), sha256=h.hexdigest())
                return
            self._set(jid, state="sealing", checked=bool(sha), sha256=h.hexdigest())
            if ev.is_set():
                raise Cancelled()
            helper = None
            if a["bypass"] or a["agent"]:
                self._set(jid, state="helper")
                files, missing = self._helper_files(ev) if a["agent"] else ({}, [])
                helper = {"bypass": a["bypass"], "first_logon": a["agent"] and not missing, "files": files}
                if missing:
                    self._set(jid, warning="Could not download " + ", ".join(missing) + ", so the helper will not install by itself at first login. The Windows 11 check bypass is still applied. You can install the helper later from the agent folder.")
                self._set(jid, state="sealing")
            vm = self.core.create_vm(job["name"], a["size_gb"], a["mem_mb"], a["cpus"], str(final), a["profile"], helper=helper,
                                     owner=a.get("owner"), recovery=a.get("recovery", False))
            self.core.mark_install_disc(vm["id"], job["title"])
            final.unlink(missing_ok=True)                  # the sealed, encrypted copy inside the vault is now the only one
            final = None
            self._set(jid, state="done", vm_id=vm["id"], recovery_code=vm.get("recovery_code", ""))     # shown to the person once, then gone with the job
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
            self._free_slot(jid)
            with self.cv:
                self.reserved.pop(jid, None)
                self.cv.notify_all()

    def _helper_files(self, ev) -> dict:
        from pathlib import Path
        agent = Path(__file__).resolve().parent.parent / "agent"
        files = {"/agent/vmos_agent.py": agent / "vmos_agent.py", "/agent/install-windows.ps1": agent / "install-windows.ps1",
                 "/setup/windows-first-logon.ps1": agent / "windows-first-logon.ps1"}
        for p in files.values():
            if not p.is_file():
                raise NetError(f"The helper file {p.name} is missing from this VMOS installation.")
        cache = self.core.cfg.cache_dir / "vendor"
        cache.mkdir(parents=True, exist_ok=True)
        missing = []
        for name, url in VENDOR.items():
            dest = cache / name
            if not dest.is_file() or dest.stat().st_size < 1 << 20:
                try:
                    self._fetch_vendor(name, url, dest, ev)
                except NetError as e:
                    missing.append(f"{name} ({e})")
                    continue
            files["/vendor/" + name] = dest
        return files, missing

    @staticmethod
    def _fetch_vendor(name, url, dest, ev):
        tmp = dest.with_name(f".{name}.part")
        try:
            with catalog.open_url(url, timeout=30) as r, open(tmp, "wb") as f:
                n = 0
                while chunk := r.read(1 << 20):
                    if ev.is_set():
                        raise Cancelled()
                    n += len(chunk)
                    if n > VENDOR_MAX:
                        raise NetError("larger than expected")
                    f.write(chunk)
            if n < 1 << 20:
                raise NetError(f"only {n} bytes")
            os.replace(tmp, dest)
        finally:
            tmp.unlink(missing_ok=True)
