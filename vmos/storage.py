"""Storage: how full the server's disk is, what is using it, and what VMOS can safely clear.

Sizes are what the files really take on the disk (their allocated blocks), not their length: a machine's disk is a sparse file that is far longer than what was ever written to it.
Reading costs a walk over VMOS's own folders (a few big files, not millions of small ones), so the answer is kept for a few seconds however many pages ask.

What VMOS offers to clear is deliberately short, and every item says what it is:
  * unfinished downloads and temporary files that nothing is using any more (safe),
  * folders in the vault that belong to no machine in the list (nothing can open them; reviewed first, because a restored older list would make them belong to a machine again),
  * machines that have not changed for a long time (erased for good, never pre-ticked, never a machine that belongs to a person or is a template),
  * big files in the image library (installer discs; never pre-ticked).
The weekly backups are only ever shown here: they are differences built on each other, so removing one by hand breaks every later one (VMOS itself folds old ones together, keeping the last two weeks). Nothing outside VMOS's own folders is touched; what is
outside (Ubuntu, logs, programs) is shown as one line with the commands that clean it.
"""
from __future__ import annotations

import os
import stat
import threading
import time
from pathlib import Path

GiB = 1 << 30
LOW_BYTES, LOW_PCT = 10 * GiB, 10          # "low" below this much available, or below this share of the disk, whichever is more
CRIT_BYTES, CRIT_PCT = 2 * GiB, 2          # "critical" likewise
CACHE_S = 15                               # a report is reused for this long
PART_AGE_S = 3600                          # an unfinished download not touched for this long is dead
TMP_AGE_S = 600                            # likewise a temporary file in the vault
ORPHAN_AGE_S = 86400                       # a folder with no machine is left alone for a day, in case it is being made right now
OLD_MACHINE_DAYS = 45                      # a machine that has not changed for this long is offered for review
TOP_IMAGES = 8
MIN_IMAGE = 64 << 20                        # smaller files in the image library are not worth a line
OUTSIDE_HINT = "Everything on this disk that Yado One does not own: Ubuntu itself, programs, logs, the Hot Staging Zone's copy. Yado One cannot clean it. In a terminal: sudo apt-get clean · sudo journalctl --vacuum-size=200M"


def _one(st, seen):
    if st.st_nlink > 1:                                    # a file with several names is counted once
        key = (st.st_dev, st.st_ino)
        if key in seen:
            return 0
        seen.add(key)
    return st.st_blocks * 512


def alloc(path, skip=(), seen=None):
    """Bytes a file or a whole folder really takes on the disk. Symbolic links are not followed; `skip` is a set of paths left out."""
    seen = set() if seen is None else seen
    try:
        st = os.lstat(path)
    except OSError:
        return 0
    if not stat.S_ISDIR(st.st_mode):
        return _one(st, seen)
    skip, total, stack = {str(s) for s in skip}, 0, [str(path)]
    while stack:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
                for e in it:
                    if e.path in skip:
                        continue
                    try:
                        s = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISDIR(s.st_mode):
                        stack.append(e.path)
                    else:
                        total += _one(s, seen)
        except OSError:
            continue
    return total


def newest(*paths) -> float:
    m = 0.0
    for p in paths:
        try:
            m = max(m, os.stat(p).st_mtime)
        except OSError:
            pass
    return m


def disk(path):
    """(total, used, available) of the disk holding `path`, as the unprivileged VMOS user sees it."""
    s = os.statvfs(path)
    return s.f_blocks * s.f_frsize, (s.f_blocks - s.f_bfree) * s.f_frsize, s.f_bavail * s.f_frsize


def level(total, available):
    if total <= 0:
        return "ok"
    if available < max(CRIT_BYTES, total * CRIT_PCT / 100):
        return "critical"
    if available < max(LOW_BYTES, total * LOW_PCT / 100):
        return "low"
    return "ok"


def machine_parts(d: Path) -> dict:
    """What one machine's folder in the vault holds, in bytes on disk."""
    disk_b = alloc(d / "disk0" / "disk.xts") + alloc(d / "nvram")
    restore = alloc(d / "disk0" / "snap") + alloc(d / "disk0" / "meta.enc")
    disc = alloc(d / "cdrom") + alloc(d / "unattend")
    frozen = alloc(d / "ram.state.enc")
    total = alloc(d)
    return {"total": total, "disk": disk_b, "restore": restore, "disc": disc, "frozen": frozen, "other": max(0, total - disk_b - restore - disc - frozen)}


class Storage:
    def __init__(self, core):
        self.c = core
        self.mu = threading.Lock()
        self._rep, self._at = None, 0.0

    # ---- reading -------------------------------------------------------------------------------------------------
    def report(self, force=False, now=None):
        now = time.time() if now is None else now
        with self.mu:
            if not force and self._rep and 0 <= now - self._at < CACHE_S:
                return self._rep
            self._rep, self._at = self._scan(now), now
            return self._rep

    def _roots(self):
        cfg = self.c.cfg
        return {"vault": Path(cfg.vault_dir), "vms": Path(cfg.vault_dir) / "vms", "backups": Path(cfg.backup_dir), "images": Path(cfg.images_dir), "cache": Path(cfg.cache_dir),
                "filters": Path(cfg.filter_dir), "dev": Path(cfg.dev_dir), "guestfs": Path(cfg.guestfs_dir)}

    def _machines(self, now):
        """One row for every machine in the list, with what it holds and whether it may be offered for erasing."""
        c, rows = self.c, []
        if not c.index:
            return rows
        from .selftest import NAME as SELFTEST
        tpls = {t["vm_id"]: t for t in c.templates()}
        names = {u["id"]: u["name"] for u in c.accounts.list(hidden=True)}
        for v in c.index.vms():
            if v["name"] == SELFTEST:
                continue
            vid, d = v["id"], c._vmdir(v["id"])
            p = machine_parts(d)
            last = newest(d / "disk0" / "disk.xts", d / "disk0" / "meta.enc", d / "ram.state.enc", d / "nvram") or float(v.get("created") or 0)
            private = bool(c.accounts.keyed(vid))
            why = ""
            if vid in tpls:
                roles = ", ".join(tpls[vid].get("roles") or [])
                why = f"It is a template{(' for ' + roles) if roles else ''}."
            elif private:
                owners = [names.get(u, "?") for u in c.accounts.holders(vid)]
                why = f"It belongs to {', '.join(owners) if owners else 'a person'}; only they can decide to remove it."
            elif c.is_running(vid):
                why = "It is awake now."
            elif vid in c._assigning or vid in c._cloning or vid in getattr(c, "_rolling", {}):
                why = "Yado One is working on it right now."
            age = max(0.0, (now - last) / 86400) if last else 0.0
            rows.append({"id": vid, "name": v["name"], "state": v["state"], "bytes": p["total"], "disk": p["disk"], "restore": p["restore"], "disc": p["disc"], "frozen": p["frozen"],
                         "other": p["other"], "last_change": last, "idle_days": round(age), "private": private, "template": vid in tpls, "can_erase": not why, "why_not": why})
        rows.sort(key=lambda r: -r["bytes"])
        return rows

    def _scan(self, now):
        R = self._roots()
        vault = R["vault"]
        total, used, avail = disk(vault)
        dev = os.stat(vault).st_dev

        def same_disk(p):
            try:
                return os.stat(p).st_dev == dev
            except OSError:
                return True

        machines = self._machines(now)
        part = lambda k: sum(m[k] for m in machines)                                   # noqa: E731
        sets = 0
        try:
            sets = sum(1 for e in os.scandir(R["backups"]) if e.is_dir())
        except OSError:
            pass
        lib_b, part_b, parts, images = 0, 0, [], []
        try:
            with os.scandir(R["images"]) as it:
                for e in it:
                    if not e.is_file(follow_symlinks=False):
                        continue
                    b = os.stat(e.path).st_blocks * 512
                    if e.name.startswith(".") and e.name.endswith(".part"):
                        part_b += b
                        parts.append((e.path, e.name, b, os.stat(e.path).st_mtime))
                    elif not e.name.startswith("."):
                        lib_b += b
                        images.append((e.name, b, os.stat(e.path).st_mtime))
        except OSError:
            pass
        nested = [R[k] for k in ("vms", "backups", "images", "cache", "filters", "dev", "guestfs") if str(R[k]).startswith(str(vault) + os.sep)]
        records = alloc(vault, skip=nested)

        def row(key, label, b, hint="", kind="vmos", link="", root=None):
            return {"key": key, "label": label, "bytes": b, "hint": hint, "kind": kind, "link": link, "elsewhere": bool(root is not None and not same_disk(root))}

        uses = [
            row("disks", "Machine disks", part("disk"), f"{len(machines)} machine{'s' if len(machines) != 1 else ''}. What each has written to its disk.", "machines", "machines", R["vms"]),
            row("restore", "Restore points", part("restore"), "The saved states you can go back to. Pruned automatically; review them per machine.", "machines", "restore", R["vms"]),
            row("discs", "Install discs kept inside machines", part("disc"), "Each machine keeps a sealed copy of the disc it was installed from. Eject it from the machine once the system is installed.", "machines", "machines", R["vms"]),
            row("frozen", "Frozen memory", part("frozen"), "Memory saved when a machine was frozen. Used up when it resumes.", "machines", "machines", R["vms"]),
            row("other", "Other machine data", part("other"), "Thumbnails, edited-file copies and the like.", "machines", "", R["vms"]),
            row("backups", "Weekly backups", alloc(R["backups"]), f"{sets} set{'s' if sets != 1 else ''}. One a week; they build on each other, so Yado One keeps the last two weeks and merges older ones into the oldest it keeps. Copy them to another disk.", "backups", "security", R["backups"]),
            row("library", "Image library", lib_b, "Installer discs and disk images you downloaded or uploaded.", "library", "machines", R["images"]),
            row("parts", "Unfinished downloads", part_b, "Pieces of downloads that did not finish.", "temp", "", R["images"]),
            row("cache", "Vulnerability database and system list", alloc(R["cache"]), "Public advisories, downloaded again when needed.", "cache", "security", R["cache"]),
            row("filters", "Web-filter and threat lists", alloc(R["filters"]), "Downloaded lists the firewall uses.", "cache", "share", R["filters"]),
            row("records", "Vault records", records, "Settings, people, the activity log. Never removed.", "records", "", vault),
            row("dev", "Developers page copy of the code", alloc(R["dev"]), "A copy of the public repository.", "cache", "developers", R["dev"]),
            row("guestfs", "Tool for opening switched-off machines", alloc(R["guestfs"]), "Made once by the installer.", "cache", "", R["guestfs"]),
        ]
        uses = [u for u in uses if u["bytes"] > 0 or u["key"] in ("disks", "backups")]
        mine = sum(u["bytes"] for u in uses if not u["elsewhere"])
        uses.sort(key=lambda u: -u["bytes"])
        rest = max(0, used - mine)
        uses.append({"key": "outside", "label": "Everything else on this disk", "bytes": rest, "hint": OUTSIDE_HINT, "kind": "outside", "link": "", "elsewhere": False})
        plan = self._plan(now, machines, parts, images)
        return {"time": round(now, 1), "path": str(vault), "total": total, "used": used, "available": avail, "level": level(total, avail), "uses": uses, "machines": machines,
                "cleanup": plan, "thresholds": {"low": max(LOW_BYTES, int(total * LOW_PCT / 100)), "critical": max(CRIT_BYTES, int(total * CRIT_PCT / 100))}}

    # ---- what can be cleared -------------------------------------------------------------------------------------
    def _plan(self, now, machines, parts, images):
        c, R, items = self.c, self._roots(), []
        stale = [p for p in parts if now - p[3] >= PART_AGE_S]
        tmps = []
        try:
            tmps = [(e.path, os.stat(e.path)) for e in os.scandir(R["vault"]) if e.is_file() and e.name.endswith(".tmp")]
        except OSError:
            pass
        tmps = [(p, s) for p, s in tmps if now - s.st_mtime >= TMP_AGE_S]
        tb = sum(p[2] for p in stale) + sum(s.st_blocks * 512 for _, s in tmps)
        if stale or tmps:
            items.append({"id": "temp", "label": "Unfinished downloads and temporary files", "detail": f"{len(stale) + len(tmps)} leftover file{'s' if len(stale) + len(tmps) != 1 else ''} that nothing is using.",
                          "bytes": tb, "risk": "safe", "default": True})
        known = {v["id"] for v in c.index.vms()}                                    # every machine in the list, the self-test one included
        orphans = []
        try:
            for e in os.scandir(R["vms"]):
                if e.is_dir() and e.name not in known and now - newest(e.path) >= ORPHAN_AGE_S and e.name not in c._assigning and e.name not in c._cloning:
                    orphans.append((e.name, alloc(e.path)))
        except OSError:
            pass
        for name, b in sorted(orphans, key=lambda o: -o[1]):
            if b > 0:
                items.append({"id": f"leftover:{name}", "label": "Leftover of a machine that is not in the list", "detail": f"Folder {name[:8]}…: nothing can open it. If you restored an older list of machines, it may belong to one of those: check first.",
                              "bytes": b, "risk": "review", "default": False})
        for m in machines:
            if m["can_erase"] and m["idle_days"] >= OLD_MACHINE_DAYS:
                items.append({"id": f"machine:{m['id']}", "label": f"Erase the machine “{m['name']}”", "detail": f"Unchanged for {m['idle_days']} days. Everything in it is erased and cannot be brought back.",
                              "bytes": m["bytes"], "risk": "erase", "default": False})
        for name, b, mt in sorted(images, key=lambda i: -i[1])[:TOP_IMAGES]:
            if b >= MIN_IMAGE:
                items.append({"id": f"image:{name}", "label": f"Remove “{name}” from the image library", "detail": "An installer disc or disk image. Machines already made from it do not need it.",
                              "bytes": b, "risk": "review", "default": False})
        order = {"safe": 0, "review": 1, "erase": 2}
        items.sort(key=lambda i: (order[i["risk"]], -i["bytes"]))
        return {"items": items, "safe_bytes": sum(i["bytes"] for i in items if i["risk"] == "safe")}

    # ---- clearing ------------------------------------------------------------------------------------------------
    def clean(self, ids, admin_pw, now=None):
        """Clear the chosen items. Only ids from a fresh plan are accepted; no path ever comes from the page."""
        c = self.c
        now = time.time() if now is None else now
        ids = list(dict.fromkeys(str(i) for i in ids))
        if not ids:
            from .core import VMOSError
            raise VMOSError("Nothing was chosen to clear.")
        if c.maint.busy or any(j.get("status") == "copying" for j in c._assigning.values()) or c._cloning:
            from .core import VMOSError
            raise VMOSError("Yado One is copying or changing machines right now. Try again when it has finished.")
        c.admin(admin_pw, "storage.clean", items=len(ids))
        plan = self.report(force=True, now=now)["cleanup"]["items"]
        offered = {i["id"]: i for i in plan}
        done, failed, freed = [], [], 0
        for i in ids:
            item = offered.get(i)
            if not item:
                failed.append({"id": i, "why": "That is not something that can be cleared any more."})
                continue
            try:
                self._do(i, admin_pw, now)
                done.append(i)
                freed += item["bytes"]
            except Exception as e:                                                 # one that cannot be cleared must not stop the others
                failed.append({"id": i, "why": str(e) or e.__class__.__name__})
        c.audit.log("storage.cleaned", done=len(done), failed=len(failed), bytes=freed, items=[i.split(":")[0] for i in done])
        return {"done": done, "failed": failed, "freed": freed, "report": self.report(force=True)}

    def _do(self, item_id, admin_pw, now):
        c, R = self.c, self._roots()
        kind, _, arg = item_id.partition(":")
        if kind == "temp":
            for folder, ext, age in ((R["images"], ".part", PART_AGE_S), (R["vault"], ".tmp", TMP_AGE_S)):
                for f in (folder.iterdir() if folder.is_dir() else []):
                    if f.is_file() and f.name.endswith(ext) and (ext == ".tmp" or f.name.startswith(".")) and now - f.stat().st_mtime >= age:
                        f.unlink()
        elif kind == "leftover":
            if "/" in arg or "\\" in arg or arg in ("", ".", ".."):
                raise ValueError("bad folder name")
            import shutil
            shutil.rmtree(R["vms"] / arg)
        elif kind == "machine":
            c.delete_vm(arg, admin_pw)
        elif kind == "image":
            c.image_delete(arg)
        else:
            raise ValueError("unknown item")
