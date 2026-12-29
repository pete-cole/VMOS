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
VISITOR_MAX_ISO, VISITOR_MAX_S = 8 << 30, 3600        # a Public Preview visitor's download: no larger, and no longer, than this
ACTIVE = ("queued", "waiting", "preparing", "downloading", "verifying", "sealing")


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


def is_windows_disc(path) -> bool:
    """True for a Windows installer disc (Windows 10 or 11, or a Server): it holds sources\\boot.wim and bootmgr, or its volume label is Microsoft's (CCCOMA_X64FRE_EN-US_DV9 and the like).
    Only the first 24 MB are read: the directory of a Microsoft disc is written before the files."""
    import re
    try:
        with open(path, "rb") as f:
            head = f.read(24 << 20)
    except OSError:
        return False
    if re.search(r"(?i)(^|[^a-z])win(dows)?[ _.-]?(10|11|server|20(19|22|25))", os.path.basename(str(path))):        # Win11_25H2_English_x64.iso, Windows 11.iso: what the maker named it
        return True
    low = head.lower()

    def has(word: str) -> bool:
        w = word.encode()
        return w in low or word.encode("utf-16-le") in low or word.encode("utf-16-be") in low        # Joliet and UDF store names in different ways
    if has("boot.wim") and (has("bootmgr") or has("install.wim") or has("install.esd")):
        return True
    label = head[16 * 2048 + 40:16 * 2048 + 72].decode("latin1", "replace").strip()
    return bool(re.search(r"(?i)^(CCCOMA|CCSA|SSS|SERVER|WIN(DOWS)?[_\d]).*(X64|X86|A64)FRE|^(CCCOMA|CCSA|CPBA|SSS)_(X64|X86|A64)FRE", label))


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
              sha256: str = "", keep_iso: bool = False, win11_bypass: bool = False,
              owner: str | None = None, recovery: bool = False, internet: bool = True, by: str = "") -> dict:
        """by: the Public Preview visitor it is for (previewer.start_download checks what they may ask for): it gets a slot of the visitors' own, and its machine is made with core.create_for_visitor."""
        if entry.get("guided"):
            url = self._check_guided(entry, url)
        else:
            url = entry["url"]
        catalog.check_url(url)
        with self.mu:
            if sum(1 for j in self.jobs.values() if j["state"] in ACTIVE and bool(j["by"]) == bool(by)) >= 20:
                raise NetError("Too many downloads are waiting. Cancel some or wait for them to finish.")
            jid = uuid.uuid4().hex[:10]
            job = {"id": jid, "title": f'{_lead(entry)}{entry["version"]} – {entry["edition"]}', "name": name, "state": "queued", "queue_pos": 0,
                   "got": 0, "total": entry.get("size") or 0, "speed": 0, "error": "", "vm_id": None, "started": time.time(), "keep_iso": keep_iso and not by, "by": by, "ended": 0}
            self.jobs[jid] = job
            self.cancel[jid] = threading.Event()
        args = dict(url=url, sha256=(sha256 or entry.get("sha256") or "").lower(), sha_url=entry.get("sha_url", ""),
                    size_gb=size_gb, mem_mb=mem_mb, cpus=cpus, profile=profile, family=entry["family"],
                    bypass=bool(win11_bypass and entry.get("win11")),
                    owner=owner, recovery=bool(recovery), internet=bool(internet))
        threading.Thread(target=self._run, args=(jid, args), daemon=True, name=f"vmos-dl-{jid}").start()
        if entry.get("family") == "windows":
            self.core.drivers.start()                      # the drivers disc comes down while the installer does, so it is here when the machine is made
        return dict(job)

    def active_by(self) -> list[str]:
        """The visitors with a download that has not ended, one entry for each download."""
        with self.mu:
            return [j["by"] for j in self.jobs.values() if j["by"] and j["state"] in ACTIVE]

    def tidy_visitors(self, gone, keep_s: float):
        """Stops the downloads of visitors who are gone (gone(person id) says so), forgets ended ones after a while, and deletes any installer file that no running download is using
        (one left behind by a power cut)."""
        now = time.time()
        with self.mu:
            mine = [j for j in self.jobs.values() if j["by"]]
            for j in mine:
                if j["state"] in ACTIVE:
                    if gone(j["by"]):
                        self.cancel[j["id"]].set()
                elif gone(j["by"]) or now - j["ended"] > keep_s:
                    self.jobs.pop(j["id"])
                    self.cancel.pop(j["id"], None)
            busy = {j["id"] for j in self.jobs.values() if j["state"] in ACTIVE}
            d = self.core.cfg.images_dir
            for p in d.glob(".dl-v-*") if d.is_dir() else []:
                if p.name[len(".dl-v-"):].split(".")[0] not in busy:
                    p.unlink(missing_ok=True)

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
        by = bool(self.jobs[jid]["by"])                         # visitors and the administrator wait in lines of their own
        limit = max(1, int(getattr(self.core.cfg, "max_visitor_downloads" if by else "max_downloads", 2)))
        def line(ids):
            return [i for i in ids if i in self.jobs and bool(self.jobs[i]["by"]) == by]
        with self.cv:
            self.queue.append(jid)
            try:
                while True:
                    if ev.is_set():
                        raise Cancelled()
                    if len(line(self.slots)) < limit and line(self.queue)[0] == jid:
                        self.slots.add(jid)
                        self.jobs[jid].update(state="preparing", queue_pos=0)
                        return
                    self.jobs[jid]["queue_pos"] = line(self.queue).index(jid) + 1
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
        by = job["by"]
        part = cfg.images_dir / f".dl-{'v-' if by else ''}{jid}.part"
        name = _safe_name(f'{a["family"]}-{job["title"]}') + ".iso"
        iso = part.with_name(f"{part.stem}.{name}")                  # its own file for each download: two people may be downloading the same system at once. Hidden, so it is not in the library; the
                                                                     # system's name stays in it, because is_windows_disc also goes by what a disc is called
        most = VISITOR_MAX_ISO if by else MAX_ISO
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
                if total > most:
                    raise NetError(f"That file is larger than {most >> 30} GB, which is more than " + ("the Public Preview allows. Pick a smaller one." if by else "an installer should be."))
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
                        if got > most:
                            raise NetError(f"The download is larger than {most >> 30} GB; stopping.")
                        if by and time.time() - t0 > VISITOR_MAX_S:
                            raise NetError("The download took more than an hour, so it was stopped. Try a smaller system.")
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
            if job["keep_iso"]:
                os.replace(part, cfg.images_dir / name)
                self._set(jid, state="done", checked=bool(sha), sha256=h.hexdigest())
                return
            os.replace(part, iso)
            self._set(jid, state="sealing", checked=bool(sha), sha256=h.hexdigest())
            if ev.is_set():
                raise Cancelled()
            if by:
                vm = self.core.create_for_visitor(by, job["name"], a["size_gb"], a["mem_mb"], a["cpus"], str(iso), a["profile"], downloaded=True)
            else:
                vm = self.core.create_vm(job["name"], a["size_gb"], a["mem_mb"], a["cpus"], str(iso), a["profile"], bypass=a["bypass"],
                                         owner=a.get("owner"), recovery=a.get("recovery", False), internet=a.get("internet", True))
            self.core.mark_install_disc(vm["id"], job["title"])
            iso.unlink(missing_ok=True)                    # the sealed, encrypted copy inside the vault is now the only one
            self._set(jid, state="done", vm_id=vm["id"], recovery_code=vm.get("recovery_code", ""))     # shown to the person once, then gone with the job
        except Cancelled:
            self._set(jid, state="cancelled", error="Cancelled.")
        except Exception as e:
            msg = str(e) or type(e).__name__
            if by and msg.startswith("Not enough free space"):
                msg = "The server does not have enough free space for this right now. Try a smaller system, or try again later."
            if iso.exists() and not by:
                final = cfg.images_dir / name
                os.replace(iso, final)
                msg += f" The downloaded installer was kept in the Image library as “{final.name}” so you can retry without downloading it again."
            self._set(jid, state="error", error=msg)
        finally:
            part.unlink(missing_ok=True)
            iso.unlink(missing_ok=True)
            self._set(jid, ended=time.time())
            self._free_slot(jid)
            with self.cv:
                self.reserved.pop(jid, None)
                self.cv.notify_all()
