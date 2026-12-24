"""VM Backup & Disaster Recovery: full/incremental/differential/new-full backups of a machine's disks, to any Storage destination the administrator has
opted in to (a pool, a NAS connection or a cloud connection) -- off this server entirely is the point of disaster recovery, not an afterthought.

The building blocks are the ones Yado One already uses for its own restore points and its weekly whole-vault backup: DiskStore's own changed-sector
tracking (export_diff_plain/export_full_plain in blockstore.py), and backups.py's record format and its merge_diffs, which knows nothing about keys and
can merge any file in that shape (see backups.py's own module docstring) -- reused here unchanged. Here, each record holds a sector's PLAINTEXT rather
than this disk's own ciphertext: plaintext compresses, ciphertext (indistinguishable from random) does not. The finished, merged record file is then
gzip-compressed and AES-GCM encrypted, in fixed-size chunks so nothing is ever held in memory at more than a few megabytes at a time, before it ever
reaches the destination. The key comes from this server's own vault (vault.subkey), one fixed key per machine, every time -- so decrypting a backup
later needs only the volume password, on this server or on a server that has had this one's Backup/Restore Config restored onto it first, exactly like
every other encrypted thing in Yado One. A VM Backup does not carry its own copy of the vault's key material the way the whole-vault backup does: it
relies on that existing, already-tested path for moving to a different server.

A "full" backup holds every sector the disk has; an "incremental" holds only what changed since the point before it; a "differential" is kept up to
date on every run by merging the newest incremental-since-the-full into the running differential (merge_diffs, newest first), so restoring it needs only
the full plus that one file. "New full (destroy dataset)" makes a fresh full backup and removes every earlier point for that machine at that
destination, so a chain that has grown long can be started over on purpose. A chain does not mix incremental and differential points between one full
and the next: the plan picks one, and switching requires a new full, which keeps "which points do I need to restore point X" unambiguous.

Nothing here talks to QEMU, core.py's machine list, or the vault directly: vmbackupsvc.py does that, passing in already-opened DiskStore objects and an
already-derived key, so this module stays plain data and file I/O and is easy to test on its own."""
from __future__ import annotations

import gzip
import json
import os
import re
import shutil
import struct
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo, available_timezones

from cryptography.exceptions import InvalidTag

from . import backups as B
from .blockstore import REC, SECTOR
from .crypto import PolicyError, unwrap, wrap

PACK_MAGIC = b"VMOSVMBK1\n"              # the file actually written to a destination: gzip-then-AEAD chunks of a VMOSBK1-format plaintext record stream
CHUNK_PLAIN = 16 << 20                   # 16 MiB of plaintext per compressed-and-encrypted chunk, so a multi-GB disk is never held whole in memory
POINT_MARKER = "point.json"              # written last, after every disk's .pack file -- a point without one was interrupted and is not a restore point
DISKS = ("disk0", "cdrom", "unattend", "nvram")          # the disk names a machine can have (core.py's own whole-vault backup copies the same set)
TYPES = ("full", "incremental", "differential")
NAME_RE = re.compile(r"^[^\s/\\][^/\\]{0,59}$")          # a reasonable machine name: 1-60 characters, not starting with whitespace, no path separators
VID_RE = re.compile(r"^[0-9a-f]{10}$")                    # exactly how core.py makes a machine id, always
MACHINE_DIR_RE = re.compile(r"^(?:.+_)?([0-9a-f]{10})$")  # machine_dir_name's own shape: an optional readable name, then "_", then the id -- or,
                                                           # from before machines had readable folders here, just the bare id on its own


class VMBackupError(PolicyError):
    """Something to say to the administrator as it stands. A PolicyError, like Storage's own errors, so the API layer's existing handler turns it
    into a plain 400 with this message, with nothing extra to wire up."""


class BackupCancelled(VMBackupError):
    """Raised from inside a Progress object once its cancel() has been called. run_backup's own cleanup (discarding the half-made point, below)
    handles this exactly like any other failure partway through -- nothing extra to add there."""
    def __init__(self):
        super().__init__("Cancelled.")


class Progress:
    """How much of a running backup has been written, against a total estimated before the slow part starts (see run_backup), and a way to stop
    it. One of these is shared between the background thread doing the actual work (which calls update() every megabyte or so) and whoever is
    watching progress or asking it to cancel (vmbackupsvc.py, from the request-handling thread) -- every method here is safe from either thread."""
    def __init__(self):
        self._lock = threading.Lock()
        self.done = 0
        self.total = 0
        self._cancel = threading.Event()

    def add_total(self, n: int) -> None:
        with self._lock:
            self.total += n

    def update(self, n: int) -> None:
        """Called by the slow work itself, with bytes just written. Raises BackupCancelled if cancel() was called meanwhile -- the caller does
        nothing special with that; it just propagates like any other error during the backup."""
        with self._lock:
            self.done += n
        if self._cancel.is_set():
            raise BackupCancelled()

    def cancel(self) -> None:
        self._cancel.set()

    def snapshot(self) -> tuple[int, int]:
        with self._lock:
            return self.done, self.total


# ---- destinations -----------------------------------------------------------------------------------------------------------------------------------
def eligible_destination(d: dict) -> tuple[bool, str]:
    """Whether a Storage destination (as core.stor describes a pool or a connection) could ever hold VM backups -- before the administrator's own
    opt-in is considered. A read-only connection cannot be written to; an iSCSI connection is a drive, not a folder."""
    if d.get("ro"):
        return False, "It is connected read-only."
    if d.get("kind") == "iscsi":
        return False, "An iSCSI connection is a drive, not a folder. Make a pool from it on the Drives tab first."
    return True, ""


def destination_list(pools: list[dict], conns: list[dict], allowed: set[str]) -> list[dict]:
    """One row per pool and per NAS/cloud connection: id, name, kind, whether it can ever hold VM backups, why not when it cannot, and whether the
    administrator has opted it in. `allowed` is the administrator's own opt-in set; nothing here stores anything."""
    out = []
    for p in pools:
        ok, why = eligible_destination(p)
        out.append({"id": p["id"], "name": p["name"], "kind": "pool", "mount": p.get("mount", ""), "eligible": ok, "why_not": why,
                    "allowed": ok and p["id"] in allowed})
    for c in conns:
        ok, why = eligible_destination(c)
        out.append({"id": c["id"], "name": c["name"], "kind": c["kind"], "mount": c.get("mount", ""), "eligible": ok, "why_not": why,
                    "allowed": ok and c["id"] in allowed})
    return out


def any_allowed(destinations: list[dict]) -> bool:
    return any(d["allowed"] for d in destinations)


# ---- the compressed, encrypted container ------------------------------------------------------------------------------------------------------------
def pack_encrypted(src_path: Path, dst_path: Path, key: bytes, aad: bytes, progress: "Progress | None" = None) -> int:
    """Compress src_path (a plain file) and encrypt it under key, in CHUNK_PLAIN-sized pieces so a large disk is never held whole in memory, writing
    dst_path. Returns the number of bytes written. A chunk's own gzip header costs a little ratio at the boundary; for 16 MiB chunks that is negligible.

    progress, if given, has update() called with each plaintext chunk's size as it's read -- this is usually the slowest part of a backup to a
    cloud or NAS destination, since dst_path is written there directly. update() may raise to stop early; the file this leaves behind is never a
    valid one, and the caller's own cleanup discards it along with everything else in that backup point."""
    n = 0
    with open(src_path, "rb") as f, open(dst_path, "wb") as out:
        out.write(PACK_MAGIC)
        n += len(PACK_MAGIC)
        while True:
            chunk = f.read(CHUNK_PLAIN)
            if not chunk:
                break
            blob = wrap(key, gzip.compress(chunk, compresslevel=6), aad)
            out.write(struct.pack(">I", len(blob)))
            out.write(blob)
            n += 4 + len(blob)
            if progress:
                progress.update(len(chunk))
    return n


def unpack_encrypted(src_path: Path, dst_path: Path, key: bytes, aad: bytes, progress: "Progress | None" = None) -> None:
    """Reverse of pack_encrypted. Raises VMBackupError if the file is not one of ours, is cut short, or does not decrypt under key -- a wrong volume
    password, a backup made for a different machine, or a damaged file all look the same here: wrong key or damaged data. progress, if given, has
    update() called with the number of bytes just read from src_path (the chunk's 4-byte length prefix included), one call per chunk -- same
    convention as pack_encrypted's own progress, so a caller sizing a total off src_path's own size on disk (cheap -- just a stat, no need to open
    and decrypt it first) sees it reached in full."""
    with open(src_path, "rb") as f, open(dst_path, "wb") as out:
        if f.read(len(PACK_MAGIC)) != PACK_MAGIC:
            raise VMBackupError(f"{Path(src_path).name} is not a VM Backup file")
        while True:
            lenb = f.read(4)
            if not lenb:
                break
            if len(lenb) != 4:
                raise VMBackupError(f"{Path(src_path).name} is damaged (cut short)")
            n = struct.unpack(">I", lenb)[0]
            blob = f.read(n)
            if len(blob) != n:
                raise VMBackupError(f"{Path(src_path).name} is damaged (cut short)")
            try:
                out.write(gzip.decompress(unwrap(key, blob, aad)))
            except InvalidTag:
                raise VMBackupError(f"{Path(src_path).name} could not be opened: the wrong volume password, or a backup made for a different machine") from None
            except OSError:
                raise VMBackupError(f"{Path(src_path).name} is damaged (it did not decompress)") from None
            if progress:
                progress.update(4 + n)


def merge_plain(newest_first_paths: list[Path], out_path: Path) -> int:
    """The running differential: every sector any of the given plain, VMOSBK1-format files has, the newest's copy where more than one does. This is
    backups.py's own merge_diffs, unchanged -- it was written to need no key at all, so it works just as well on plaintext records as on ciphertext ones."""
    return B.merge_diffs(newest_first_paths, out_path)


# ---- points (one machine's backups at one destination) -----------------------------------------------------------------------------------------------
_FOLDER_UNSAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")


def point_timestamp(t: float) -> str:
    """A time.time()-style moment, formatted the one way everywhere a backup's own time is shown or built into a name: in a point's own folder
    name (new_point_name, below) and in the name a restore suggests by default (vmbackupsvc.py's restore_now), so the two agree at a glance -- the
    backup folder Preview_2026-12-23_11-49-13_... and the machine it restores to by default, Preview_2026-12-23_11-49-13, name the same moment."""
    return time.strftime("%Y-%m-%d_%H-%M-%S", time.localtime(t))


def _folder_safe(name: str) -> str:
    """A machine's name, made safe to use as part of a folder name on any destination -- Dropbox, a NAS, S3 and the rest all differ on what
    they'll take verbatim: runs of anything but letters, digits, dot, dash and underscore become a single underscore, and the result is capped at
    40 characters, so a point's own folder name (this, an underscore, then the fixed 26-character timestamp) never grows past 67 characters --
    vmbackupapi.py's own point field allows a clear margin over that."""
    return _FOLDER_UNSAFE_RE.sub("_", name.strip()).strip("_")[:40] or "machine"


def new_point_name(machine_name: str = "") -> str:
    """A point's own folder name: the machine's own name (made folder-safe) leads, so a backup is recognizable at a glance at the destination --
    in Dropbox, on a NAS, wherever -- without opening it or already knowing which hex id is which machine; then the moment this point was
    started, to the microsecond, so a true collision (two points asked for within the same microsecond) is this close to impossible --
    run_backup still retries if one somehow happens, belt and braces. list_points no longer relies on this name alone to put points in order
    (a rename between two backups would otherwise leave them out of order by name alone, now that the part that can change leads): it sorts by
    each point's own recorded moment instead, so naming for a human to read and sorting correctly are no longer in tension."""
    ns = time.time_ns()
    stamp = point_timestamp(ns / 1e9) + f"-{(ns // 1000) % 1000000:06d}"
    return f"{_folder_safe(machine_name)}_{stamp}" if machine_name else stamp


def is_complete(p: Path) -> bool:
    """point.json is written last, after every disk's .pack file, so a point that has it was finished."""
    return (p / POINT_MARKER).is_file()


def clean_vid(vid) -> str:
    """A machine id, exactly as core.py always makes one -- ten lowercase hex characters -- and never anything else. This is what keeps a machine
    id safe to use as a path component: pathlib's own "/" operator replaces the left side outright if the right side looks absolute, and even a
    plain ".." would walk up and out of a destination's own backups folder, so every vmbackupsvc.py method that turns a vid into a path validates
    it with this first, rather than trusting it just because it came out of a URL that otherwise looked fine."""
    vid = str(vid or "")
    if not VID_RE.match(vid):
        raise VMBackupError("That is not a machine id Yado One recognizes.")
    return vid


def machine_dir_name(vid: str, machine_name: str = "") -> str:
    """The folder one machine's own VM Backups live under, directly inside a destination's own vmbackups folder: the machine's name, made
    folder-safe, then its id -- "Linux Mint 27_a1b2c3d4e5" in Dropbox or on a NAS, not a bare hex string nobody can place at a glance. The id
    stays on the end, and is never left off, so the folder's identity survives the machine being renamed later (vmbackupsvc.py's _machine_root
    always reuses whatever folder is already there -- see find_machine_dir -- rather than making a new one to match a new name), and two
    machines can never collide on name alone. With no name at hand (the machine has since been deleted, say), this is just the bare id, exactly
    the plain folder name this replaces."""
    vid = clean_vid(vid)
    return f"{_folder_safe(machine_name)}_{vid}" if machine_name else vid


def find_machine_dir(root: Path, vid: str) -> str | None:
    """The folder this machine's own backups already live in, directly under `root` (a destination's own vmbackups folder) -- however it
    happens to be named: machine_dir_name's own "name_id" shape, or a bare id left over from before folders here were named for anything but
    the id. None if this machine has no folder here yet. Looking at what is actually on disk, rather than only ever guessing a fresh
    name_id for the machine's current name, is what lets one machine keep a single, unbroken backup history in one folder across a rename --
    a folder, once made, is reused as it is for as long as it holds this machine's backups, never renamed out from under itself."""
    vid = clean_vid(vid)
    try:
        for e in os.scandir(root):
            if e.is_dir(follow_symlinks=False):
                m = MACHINE_DIR_RE.match(e.name)
                if m and m.group(1) == vid:
                    return e.name
    except OSError:
        return None
    return None


def list_machines(root: Path) -> list[str]:
    """Every machine id with a backup folder directly under `root` (a destination's own vmbackups folder) -- for searching "everywhere". Each
    folder is named for its machine (machine_dir_name) with the id always on the end, bare-id folders from before that included, so this is
    just every id that turns up that way; the destination's own scratch folder lives next to `root`, not inside it, but matching the shape
    folders here are actually named in is cheap insurance either way."""
    try:
        out = {m.group(1) for name in (e.name for e in os.scandir(root) if e.is_dir(follow_symlinks=False))
               for m in [MACHINE_DIR_RE.match(name)] if m}
    except OSError:
        return []
    return sorted(out)


def list_points(root: Path) -> list[dict]:
    """Every point under root (a machine's backup folder at one destination), oldest first: id, path, complete, and -- for a complete point -- its
    point.json contents merged in (time, type, vm_meta, disks). Ordered by each point's own actual moment -- point.json's own "time" for a
    finished one, or the folder's own creation time for one still being written (which has no point.json yet to read a moment from) -- rather
    than by comparing folder names as text: new_point_name leads a point's folder name with the machine's own name for a human to recognize at
    the destination, and that can change between one backup and the next, which would otherwise put two points out of order by name alone."""
    out = []
    try:
        entries = [e for e in os.scandir(root) if e.is_dir(follow_symlinks=False)]
    except OSError:
        return out
    for e in entries:
        p = Path(e.path)
        row = {"id": e.name, "path": p, "complete": is_complete(p)}
        if row["complete"]:
            try:
                row.update(json.loads((p / POINT_MARKER).read_text()))
            except (OSError, ValueError):
                row["complete"] = False
        if "time" not in row:
            try:
                row["time"] = e.stat().st_ctime
            except OSError:
                row["time"] = 0.0
        out.append(row)
    out.sort(key=lambda r: (r["time"], r["id"]))
    return out


def latest_point(points: list[dict]) -> dict | None:
    done = [p for p in points if p["complete"]]
    return done[-1] if done else None


def restore_plan(points: list[dict], target_id: str) -> list[dict]:
    """The points to apply, oldest first, to bring a disk to the state of `target_id`: the most recent full at or before it, then -- for an incremental
    chain -- every incremental after that full up to and including the target, or -- for a differential chain -- just the target itself (a differential
    point already holds everything since its full, by construction). Raises VMBackupError if target_id is not a complete point, or no full precedes it."""
    done = [p for p in points if p["complete"]]
    try:
        i = next(k for k, p in enumerate(done) if p["id"] == target_id)
    except StopIteration:
        raise VMBackupError(f"{target_id} is not a finished backup point here") from None
    target = done[i]
    j = next((k for k in range(i, -1, -1) if done[k]["type"] == "full"), None)
    if j is None:
        raise VMBackupError(f"{target_id} has no full backup before it to restore from")
    if target["type"] == "full":
        return [done[j]]
    if target["type"] == "differential":
        return [done[j], target]
    return done[j:i + 1]                 # incremental: the full, then every point up to and including the target (skips nothing in between)


def chains(points: list[dict]) -> list[list[dict]]:
    """Complete points grouped into chains, oldest first: a "full" point and every point after it up to (not including) the next "full". A disaster
    recovery restore of any point in a chain needs nothing from an earlier chain, which is what makes it safe for a retention policy to remove a
    whole expired chain at once rather than folding old points forward the way the whole-vault backup (backups.py) has to."""
    out = []
    for p in points:
        if not p["complete"]:
            continue
        if p["type"] == "full" or not out:
            out.append([p])
        else:
            out[-1].append(p)
    return out


def points_to_delete(points: list[dict], point_id: str) -> list[dict]:
    """Every point that must be deleted together with `point_id` so nothing is left behind unrestorable, oldest first: deleting a full takes its
    whole chain with it (every incremental or differential after it can only be restored by first replaying this one); deleting an incremental
    takes every incremental after it in the same chain too (each is only restorable by replaying every incremental between the chain's full and
    itself, in order -- but the full, and any earlier incremental, stay valid on their own and are left alone); deleting a differential takes
    only itself (a differential already holds everything since its own full, so the full and any other differential off it are untouched).
    Raises VMBackupError if point_id is not a complete point here."""
    for chain in chains(points):
        for i, p in enumerate(chain):
            if p["id"] == point_id:
                return [p] if p["type"] == "differential" else chain[i:]
    raise VMBackupError(f"{point_id} is not a finished backup point here")


DEFAULT_KEEP_DAYS = 30


def apply_retention(root: Path, keep_days: float, now: float | None = None) -> dict:
    """Delete whole chains (a full backup and everything after it, up to the next full) that are entirely older than keep_days -- except the most
    recent chain, which is kept no matter its age, so there is always at least one backup to fall back on. Returns {"removed": [chain id, ...],
    "kept": the number of chains left}. A chain still being written (its newest point is not yet complete) is never the one counted as "most recent"
    for this purpose, since it has no finished point to judge the age of or restore from yet."""
    now = time.time() if now is None else now
    cs = chains(list_points(root))
    if not cs:
        return {"removed": [], "kept": 0}
    removed = []
    for c in cs[:-1]:
        if now - max(p["time"] for p in c) > keep_days * 86400:
            for p in c:
                shutil.rmtree(p["path"], ignore_errors=True)
            removed.append(c[0]["id"])
    return {"removed": removed, "kept": len(cs) - len(removed)}


def clean_keep_days(value) -> float:
    try:
        n = float(value)
    except (TypeError, ValueError):
        raise VMBackupError("The number of days to keep backups must be a number.") from None
    if not (1 <= n <= 3650):
        raise VMBackupError("Keep backups for between 1 day and 10 years.")
    return n


def clean_new_full_days(value) -> float:
    """0 (or nothing): never automatically start a fresh full backup -- the chain just keeps growing until the administrator presses "New full"
    themselves. A number: after this many days since the newest full backup, the next scheduled or manual backup starts a fresh one on its own,
    so a long-lived incremental or differential chain does not grow forever unattended."""
    if value in (None, "", 0, "0"):
        return 0.0
    try:
        n = float(value)
    except (TypeError, ValueError):
        raise VMBackupError("How often to start a fresh full backup must be a number of days, or left at 0 for never.") from None
    if not (0 <= n <= 3650):
        raise VMBackupError("Start a fresh full backup between every day and every 10 years, or 0 for never.")
    return n


# ---- the schedule (days of the week, once weekly, once monthly, at a time, in a chosen time zone) -------------------------------------------------
DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
ZONEINFO_DIR = "/usr/share/zoneinfo/"


def system_tz_name() -> str:
    """The name (e.g. "Europe/Kiev") of whichever time zone this server's own clock -- and so every one of Python's own un-zoned time.localtime
    / time.mktime calls -- is already set to, so a schedule built with no zone of its own fires exactly where it always did before this had a
    zone at all. The standard Linux precedence, in order: the "TZ" environment variable, if one is set (this is what time.localtime itself
    honors first, ahead of the system's own file, whenever it is set); otherwise /etc/localtime, a symlink into the system's own copy of the
    IANA zone database, whose target's path past "zoneinfo/" is the zone's own name. Falls back to "UTC" if neither can be read, or names a
    zone this server's own copy of the database does not actually have, so there is always something usable either way -- this is only ever
    offered as a starting point a schedule can be built from, never relied on silently once a schedule has its own zone recorded."""
    tz = os.environ.get("TZ", "").strip()
    if tz in available_timezones():
        return tz
    try:
        target = os.path.realpath("/etc/localtime")
        name = target.split(ZONEINFO_DIR, 1)[1] if ZONEINFO_DIR in target else ""
    except OSError:
        name = ""
    return name if name in available_timezones() else "UTC"


def _valid_tz(tz) -> str | None:
    tz = str(tz or "").strip()
    return tz if tz in available_timezones() else None


def clean_schedule(s) -> dict:
    """{"on": bool, "every": "day"|"week"|"month", "day": 0-6 (week) or 1-28 (month), "time": "03:30", "tz": "Europe/Kiev"}. "day" is ignored (but
    still returned) when every is "day". Off by default: a VM Backups plan with no schedule simply waits for "Back up now".

    "tz" is whichever IANA time zone the day and time above are meant in -- not necessarily this server's own, and not necessarily whichever
    zone it is reckoned in by the time this is read back (a server can be moved, or just have its own clock's zone changed, long after a
    schedule was set): a schedule is self-contained, so it goes on firing at the same real, intended moment regardless of either. It defaults
    to this server's own zone (system_tz_name) the first time a schedule is turned on with none chosen; from then on it is only ever whatever
    the administrator last picked, carried forward as-is by every other field's own validation here."""
    if not isinstance(s, dict) or not s.get("on"):
        tz = (isinstance(s, dict) and _valid_tz(s.get("tz"))) or system_tz_name()
        return {"on": False, "every": "week", "day": 5, "time": "02:00", "tz": tz}  # Saturday at 2am once turned on, a reasonable quiet-hours default
    every = str(s.get("every") or "week")
    if every not in ("day", "week", "month"):
        raise VMBackupError("Choose daily, weekly or monthly.")
    tm = str(s.get("time") or "02:00")
    if not TIME_RE.match(tm):
        raise VMBackupError("The time must look like 02:00.")
    try:
        day = int(s.get("day", 5 if every == "week" else 1))
    except (TypeError, ValueError):
        raise VMBackupError("The day is not a number.") from None
    if every == "week" and not 0 <= day <= 6:
        raise VMBackupError("Pick a day of the week.")
    if every == "month" and not 1 <= day <= 28:
        raise VMBackupError("Pick a day from 1 to 28 (every month has those).")
    tz = _valid_tz(s.get("tz"))
    if s.get("tz") and not tz:
        raise VMBackupError("Choose a real time zone.")
    return {"on": True, "every": every, "day": day, "time": tm, "tz": tz or system_tz_name()}


def next_run(s: dict, after: float) -> float:
    """The next time (seconds since 1970) the schedule is due after `after`, reckoned in the schedule's own time zone ("tz") rather than
    whatever this server's own clock happens to be set to -- so "02:00 in Europe/Kiev" fires at the same real moment, and keeps firing at the
    same wall-clock time of day in that zone, across a daylight-saving change there, however this server itself is set or where it later moves
    to. 0 when it is off.

    Each candidate day is a plain calendar date (today's date in that zone, plus a whole number of days -- date arithmetic alone, never
    built by adding a day to an already-zoned moment), with its own fresh zoned 02:00 (or whatever the time is) built from scratch every time:
    that is what keeps a daylight-saving shift partway through the search from ever throwing a later candidate's wall-clock date off by one,
    the same way the server-local version this replaces relied on time.mktime to normalize a (year, month, day+N) tuple instead of walking the
    clock forward a day at a time."""
    if not s.get("on"):
        return 0.0
    hh, mm = (int(x) for x in s["time"].split(":"))
    try:
        tz = ZoneInfo(s.get("tz") or system_tz_name())
    except Exception:
        tz = ZoneInfo("UTC")
    start = datetime.fromtimestamp(after, tz).date()
    for add in range(0, 62):
        d = start + timedelta(days=add)
        ts = datetime(d.year, d.month, d.day, hh, mm, tzinfo=tz).timestamp()
        if ts <= after:
            continue
        if s["every"] == "day" or (s["every"] == "week" and d.weekday() == s["day"]) or (s["every"] == "month" and d.day == s["day"]):
            return ts
    return 0.0


def describe_schedule(s: dict) -> str:
    if not s.get("on"):
        return "Not scheduled -- only when you press “Back up now”"
    if s["every"] == "day":
        when = "Every day"
    elif s["every"] == "week":
        when = f"Every {DAYS[s['day']]}"
    else:
        when = f"On day {s['day']} of every month"
    return f"{when} at {s['time']} ({s.get('tz') or system_tz_name()})"


def list_timezones() -> list[str]:
    """Every time zone name this server's own copy of the IANA database knows, for a schedule's own picker -- alphabetical, same list every
    time (available_timezones() is a set, so the sort order is not otherwise guaranteed)."""
    return sorted(available_timezones())


def vm_meta_snapshot(vm_row: dict) -> dict:
    """What a restore needs to recreate an equivalent machine: not the live disk itself, just its shape."""
    return {"name": vm_row["name"], "mem_mb": vm_row["mem"], "cpus": vm_row["cpus"], "profile": vm_row.get("profile") or "virtio",
            "net": vm_row.get("net") or "nat", "size": vm_row["size"]}


def clean_machine_name(name) -> str:
    name = (name or "").strip()
    if not NAME_RE.match(name):
        raise VMBackupError("Give the new machine a name (up to 60 characters, no / or \\).")
    return name


# ---- running a backup ----------------------------------------------------------------------------------------------------------------------------
def run_backup(root: Path, disks: dict, key: bytes, vm_meta: dict, requested_type: str, source_vm_id: str, progress: "Progress | None" = None) -> dict:
    """Make one backup point of `disks` (name -> an already-open DiskStore for this machine) under `root` (this machine's own folder at one
    destination), of `requested_type` ("full", "incremental", "differential", or "new_full" to discard every earlier point first and start a fresh
    chain). Returns the finished point's own record (as list_points would show it). Raises VMBackupError if the requested type does not fit the
    existing chain (an incremental or differential with no full yet, or a steady-state type that does not match the chain's own).

    progress, if given, has its total set up front (each disk's full_export_bytes() or dirty_bytes(), whichever this run needs) before any disk's
    own work starts, so a percentage is available from the very first moment rather than only once the first disk's size happens to be known --
    and is shared by every disk here, not reset between them. For a differential with something to merge, the total only covers this run's own new
    changes and the final pack-and-encrypt, not the extra read-and-merge of the previous differential, so progress can look a little ahead of
    itself during that one step. If progress.update() raises (cancel() was called), the backup point started here is discarded below, like any
    other failure partway through -- nothing it already wrote anywhere is left behind."""
    if requested_type not in (*TYPES, "new_full"):
        raise VMBackupError(f"Unknown backup type: {requested_type}")
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    # A point folder with no point.json was never finished -- nothing ever writes into an existing point folder again once the run that made it
    # has ended one way or another (finished, or been cleaned up in the except below), so one found sitting here now is from a run that was killed
    # outright (the process itself died -- a crash, a restart -- rather than raising an exception this code could catch and clean up after).
    # Whatever it has on disk, including a full-sized plain, not-yet-packed copy of a disk, is permanently unusable and unrestorable; left alone it
    # only grows with every such interruption, silently wasting real space at the destination (this applies the same way whatever the destination
    # is -- this server's own drive, a NAS, or the cloud) forever. Sweep it before starting a new point.
    for p in list_points(root):
        if not p["complete"]:
            shutil.rmtree(p["path"], ignore_errors=True)
    if requested_type == "new_full":
        for p in list_points(root):
            shutil.rmtree(p["path"], ignore_errors=True)
        requested_type = "full"
    points = list_points(root)
    last = latest_point(points)
    if requested_type == "full":
        pass
    elif last is None:
        raise VMBackupError(f"There is no backup here yet to make a{'n' if requested_type == 'incremental' else ''} {requested_type} from. Run a full backup first.")
    elif last["type"] not in ("full", requested_type):
        raise VMBackupError(f"The backups here so far are {last['type']}; a {requested_type} cannot follow that without a new full backup first.")

    for _ in range(5):
        point_dir = root / new_point_name(vm_meta.get("name", ""))
        try:
            point_dir.mkdir()
            break
        except FileExistsError:
            continue
    else:
        raise VMBackupError("Could not start a new backup point (names collided repeatedly); try again.")
    try:
        if progress:
            for store in disks.values():
                # Every disk's data is read twice before it's finally at the destination: once to export its sectors to a plain file (export_full_plain
                # /export_diff_plain), again to compress and encrypt that file into its real .pack (pack_encrypted) -- both report to the same total, so
                # it's counted twice here too. full_export_bytes() and dirty_bytes() are each a reasonable guess at that doubled figure, not an exact
                # one (a record's own few bytes of overhead -- an 8-byte sector number and a MAC -- aren't costed the same way on both sides), so the
                # real total done can land a little either side of this estimate; that's also why pct is capped at 99 until the point is actually
                # finished, in jobs() below.
                bytes_per_pass = store.full_export_bytes() if requested_type == "full" else store.dirty_bytes()
                progress.add_total(2 * bytes_per_pass)
        disk_info = {}
        for name, store in disks.items():
            aad = f"vmbk:{source_vm_id}:{name}".encode()
            if requested_type == "full":
                tmp = point_dir / f".{name}.plain"
                n = store.export_full_plain(tmp, progress=progress.update if progress else None)
                disk_info[name] = {"records": n}
                pack_encrypted(tmp, point_dir / f"{name}.pack", key, aad, progress=progress)
                tmp.unlink()
            elif requested_type == "incremental":
                tmp = point_dir / f".{name}.plain"
                n = store.export_diff_plain(tmp, progress=progress.update if progress else None)
                disk_info[name] = {"records": n}
                pack_encrypted(tmp, point_dir / f"{name}.pack", key, aad, progress=progress)
                tmp.unlink()
            else:                                                     # differential: merge this run's changes into the running differential
                tmp_new = point_dir / f".{name}.new"
                n_new = store.export_diff_plain(tmp_new, progress=progress.update if progress else None)
                prev = next((p for p in reversed(points) if p["complete"] and (p["path"] / f"{name}.pack").exists()), None)
                if prev is None or prev["type"] == "full":
                    tmp_new.rename(point_dir / f".{name}.plain")
                    disk_info[name] = {"records": n_new}
                else:
                    tmp_prev = point_dir / f".{name}.prev"
                    unpack_encrypted(prev["path"] / f"{name}.pack", tmp_prev, key, aad)
                    tmp_merged = point_dir / f".{name}.plain"
                    n = merge_plain([tmp_new, tmp_prev], tmp_merged)
                    disk_info[name] = {"records": n}
                    tmp_new.unlink()
                    tmp_prev.unlink()
                pack_encrypted(point_dir / f".{name}.plain", point_dir / f"{name}.pack", key, aad, progress=progress)
                (point_dir / f".{name}.plain").unlink()
        record = {"id": point_dir.name, "time": time.time(), "type": requested_type, "vm_meta": vm_meta, "disks": disk_info}
        (point_dir / POINT_MARKER).write_text(json.dumps(record))
    except BaseException:
        shutil.rmtree(point_dir, ignore_errors=True)
        raise
    record["complete"], record["path"] = True, point_dir
    return record


def chain_pack_bytes(root: Path, target_id: str, disk_name: str = "disk0") -> int:
    """How much of target_id's chain ChainDisk will have to decrypt for disk_name: the sum of each plan point's own pack file size on disk (a cheap
    stat each, no need to open or decrypt any of them) -- a reasonable total for a progress indicator while one is built, in the same spirit as
    run_backup's own estimated total."""
    plan = restore_plan(list_points(root), target_id)
    total = 0
    for point in plan:
        pack = point["path"] / f"{disk_name}.pack"
        if pack.exists():
            total += pack.stat().st_size
    return total


class ChainDisk:
    """A read-only stand-in for a DiskStore, built straight from a backup chain's own records, for looking inside a backup (browsing its files in
    vmbackupsvc.py's browse_open, or searching across several in its search) without really restoring it. apply_restore writes every one of a
    disk's sectors into a fresh, real DiskStore, re-encrypting all of it again under a throwaway key -- the right thing for putting a backup back
    onto a machine, but needless work for a quick look inside one, and (for a destination that's slow to reach, like a NAS or the cloud) a second
    pass over however much of the chain there is, on top of the first. This decrypts each point in the chain once -- the very same unpack_encrypted
    step apply_restore itself does, so the base cost of actually reading the backup data is unchanged -- and then serves reads straight out of
    those plain files, through a sector index built the same pass, with nothing written to a new disk at all. prefetch.py (file recovery's own
    reader) only ever calls read(offset, length) and looks at size, the same as it would on a real DiskStore, so this is a drop-in stand-in for
    its purposes alone.

    Call close() once done with it -- it closes and removes the plain files this kept on scratch disk. Never used to put a backup back onto a real
    machine; that stays apply_restore's job, which writes to a real, persistent DiskStore instead."""

    def __init__(self, root: Path, target_id: str, key: bytes, source_vm_id: str, tmp_dir: Path, disk_name: str = "disk0", progress=None):
        plan = restore_plan(list_points(root), target_id)
        self.size = int((plan[-1].get("vm_meta") or {}).get("size") or (1 << 30))
        self._index: dict[int, tuple[int, int]] = {}      # sector -> (index into self._files, byte offset of its plaintext body in that file)
        self._files: list[tuple] = []                      # (open file handle, its path), in the order _index points into; closed/removed together
        tmp_dir = Path(tmp_dir)
        tmp_dir.mkdir(parents=True, exist_ok=True)
        try:
            for point in plan:                              # oldest first, so a later point's own record for a sector simply overwrites an earlier
                pack = point["path"] / f"{disk_name}.pack"    # one's in self._index below -- exactly the precedence apply_restore gets from writing
                if not pack.exists():                         # its own disk in this same order
                    continue
                plain = tmp_dir / f"browse-{disk_name}-{point['id']}-{os.urandom(4).hex()}.plain"
                # the decrypt is the one slow, crypto-heavy step; progress is reported against it (sized off each pack's own file size, which the
                # caller can add up across the whole plan with nothing more than a stat), not against the index build below, which is just reading
                # the plain file back off disk a moment later
                unpack_encrypted(pack, plain, key, f"vmbk:{source_vm_id}:{disk_name}".encode(), progress=progress)
                f = open(plain, "rb")
                try:
                    assert f.readline() == b"VMOSBK1\n"
                    f.readline()
                except BaseException:
                    f.close()
                    plain.unlink(missing_ok=True)
                    raise
                fi = len(self._files)
                self._files.append((f, plain))
                while len(b := f.read(REC)) == REC:          # a record cut short at the end (a backup that was killed) is ignored, same as apply_restore
                    n = int.from_bytes(b[:8], "little")
                    self._index[n] = (fi, f.tell() - REC + 8)
        except BaseException:
            self.close()
            raise

    def read(self, off: int, ln: int) -> bytes:
        if off < 0 or ln < 0 or off + ln > self.size:
            raise ValueError("read out of range")
        if not ln:
            return b""
        first, last = off // SECTOR, (off + ln - 1) // SECTOR
        out = bytearray()
        for n in range(first, last + 1):
            loc = self._index.get(n)
            if loc is None:
                out += bytes(SECTOR)                          # never written in this chain (or a full backup that skipped an all-zero sector)
                continue
            fi, pos = loc
            f, _ = self._files[fi]
            f.seek(pos)
            got = f.read(SECTOR)
            out += got if len(got) == SECTOR else got + bytes(SECTOR - len(got))
        skip = off - first * SECTOR
        return bytes(out[skip:skip + ln])

    def close(self) -> None:
        for f, path in self._files:
            try:
                f.close()
            except Exception:
                pass
            path.unlink(missing_ok=True)
        self._files = []


def apply_restore(root: Path, disks: dict, target_id: str, key: bytes, source_vm_id: str, tmp_dir: Path) -> None:
    """Bring `disks` (name -> an already-open DiskStore for the RESTORE TARGET -- an existing machine about to be overwritten, or a freshly created
    blank one) to the state recorded as `target_id` under `root`. Every disk the target has is restored from whichever of the backup's own disks share
    its name; a disk the backup does not have (e.g. the target has no CD-ROM) is left untouched. tmp_dir is scratch space for the decrypted records,
    on the destination's own storage if possible, removed again as each disk finishes."""
    points = list_points(root)
    plan = restore_plan(points, target_id)
    tmp_dir = Path(tmp_dir)
    tmp_dir.mkdir(parents=True, exist_ok=True)
    for name, store in disks.items():
        applied_any = False
        for point in plan:
            pack = point["path"] / f"{name}.pack"
            if not pack.exists():
                continue
            applied_any = True
            plain = tmp_dir / f"restore-{name}.plain"
            unpack_encrypted(pack, plain, key, f"vmbk:{source_vm_id}:{name}".encode())
            try:
                with open(plain, "rb") as f:
                    assert f.readline() == b"VMOSBK1\n"
                    f.readline()
                    # REC-sized records (8-byte sector + SECTOR bytes + a 32-byte MAC under the SOURCE disk's own mac key, which a restore onto a
                    # different machine or server has no way to re-derive); the MAC is for the merge step on the server that made the backup, not
                    # verified again here -- the outer AEAD (unpack_encrypted) already authenticates the whole file.
                    while len(b := f.read(REC)) == REC:
                        n = int.from_bytes(b[:8], "little")
                        store.write(n * SECTOR, b[8:8 + SECTOR])
            finally:
                plain.unlink(missing_ok=True)
        if not applied_any:
            pass            # this disk was not part of the backup (e.g. no CD-ROM then); leave the target's own disk as created
