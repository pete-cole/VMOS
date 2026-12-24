"""Backup sets on disk: what is in the backup folder, which sets were finished and which were interrupted, and keeping only the last two weeks.

A set is a folder named for the moment it was made (20261216-195456-939). It holds one "<machine>.<disk>.diff" file for every disk (the sectors that changed since the set before it), and,
written last, the copies the restore needs from the final set only (index.enc, header.json, the restore-point logs). To rebuild a vault, the diffs of the sets are applied oldest first.

Because every set builds on the one before it, an old set cannot simply be deleted. To keep only the last two weeks, an expired set is FOLDED into the next set: for each disk the two diff files
are merged (where both have a sector, the newer one wins) into the next set, and then the expired set goes. The oldest set that is kept then holds everything older as well, so it can be restored
on its own. A set that was interrupted (it has no index.enc) is never a restore point, but whatever diffs it finished are the only copy of those changes, so it is folded forward the same way.

Nothing here needs a key: every record is "sector number, the sector, a MAC" and is copied as it is, so a merge can never make a record that fails the check when it is restored.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import time
from pathlib import Path

from .blockstore import REC, SECTOR

NAME_RE = re.compile(r"^(\d{8})-(\d{6})-(\d{3})$")
MAGIC = b"VMOSBK1\n"
CHUNK = REC * 1024                       # about 4 MB at a time
TMP = ".merge-"                          # temporary files made while folding; they do not end in .diff, so the restore never sees them
MARGIN = 256 << 20                       # room left over when folding needs temporary space


class BackupError(Exception):
    pass


def set_time(name: str) -> float | None:
    """When a set was made, from its name. (The folder's own time changes whenever a fold touches it.)"""
    m = NAME_RE.match(name)
    if not m:
        return None
    try:
        return time.mktime(time.strptime(m.group(1) + m.group(2), "%Y%m%d%H%M%S")) + int(m.group(3)) / 1000
    except (ValueError, OverflowError):
        return None


def is_complete(p: Path) -> bool:
    """index.enc and header.json are copied last, so a set that has them was finished."""
    return (p / "index.enc").is_file() and (p / "header.json").is_file()


def tree_bytes(p: Path) -> int:
    n = 0
    try:
        for f in p.rglob("*"):
            try:
                if f.is_file():
                    n += f.stat().st_size
            except OSError:
                pass
    except OSError:
        pass
    return n


def list_sets(root: Path, sizes: bool = False) -> list[dict]:
    """Every set in the folder, oldest first."""
    out = []
    try:
        names = sorted(e.name for e in os.scandir(root) if e.is_dir(follow_symlinks=False) and NAME_RE.match(e.name))
    except OSError:
        return out
    for n in names:
        p = Path(root) / n
        t = set_time(n)
        if t is None:
            continue
        out.append({"name": n, "path": p, "time": t, "complete": is_complete(p), "bytes": tree_bytes(p) if sizes else 0})
    return out


def restore_chain(sets_oldest_first: list[dict]) -> list[str]:
    """The oldest-to-newest folder names `vmos restore-backup` needs, given `sets_oldest_first` (each with at least "name" and
    "complete", already oldest first -- list_sets()'s own order, and core.backups_list()'s reversed) -- every set up to and
    including the newest complete one, the same selection the Developers page's own terminal-restore modal makes in JS
    (vmbackup.js's howRestore()) and the DR runbook PDF makes again for its own commands. An interrupted tail set carries nothing
    a restore needs (see the module docstring), so it and anything after it are left out; with no complete set at all, there is
    no usable chain yet and this returns []."""
    last = -1
    for i, b in enumerate(sets_oldest_first):
        if b.get("complete", True) is not False:
            last = i
    return [b["name"] for b in sets_oldest_first[:last + 1]] if last >= 0 else []


def _head(path: Path):
    with open(path, "rb") as f:
        magic = f.readline()
        line = f.readline()
    if magic != MAGIC:
        raise BackupError(f"{path.name} is not a backup file")
    try:
        meta = json.loads(line)
        int(meta["size"])
    except (ValueError, KeyError, TypeError):
        raise BackupError(f"{path.name} has no readable header") from None
    return meta, len(magic) + len(line)


def merge_diffs(inputs_newest_first: list[Path], out: Path) -> int:
    """Write one diff file with every sector that any input has; where several do, the newest input's copy. Returns the number of records written.
    A record cut short at the end of an input (a backup that was killed) is ignored, as the restore ignores it."""
    heads = [_head(p) for p in inputs_newest_first]
    size = max(int(m["size"]) for m, _ in heads)
    meta = dict(heads[0][0])
    meta["size"] = size
    header = MAGIC + json.dumps(meta).encode() + b"\n"
    cap = size // SECTOR + 1
    seen = bytearray((cap + 7) // 8)
    n = 0
    try:
        with open(out, "wb") as w:
            w.write(header)
            for p, (_, skip) in zip(inputs_newest_first, heads):
                with open(p, "rb") as f:
                    f.seek(skip)
                    while True:
                        buf = f.read(CHUNK)
                        whole = len(buf) // REC
                        keep = []
                        for i in range(whole):
                            o = i * REC
                            s = int.from_bytes(buf[o:o + 8], "little")
                            if s >= cap or seen[s >> 3] >> (s & 7) & 1:
                                continue
                            seen[s >> 3] |= 1 << (s & 7)
                            keep.append(buf[o:o + REC])
                        if keep:
                            w.write(b"".join(keep))
                            n += len(keep)
                        if len(buf) < CHUNK:
                            break
            w.flush()
            os.fsync(w.fileno())
        if out.stat().st_size != len(header) + n * REC:
            raise BackupError("the merged file did not come out the size it should")
    except BaseException:
        out.unlink(missing_ok=True)
        raise
    return n


def plan(sets: list[dict], now: float, keep_days: float) -> list[tuple[dict, list[dict]]]:
    """[(the set that takes over, [the sets folded into it, oldest first])]. The newest finished set and anything made after it are never touched; a set is folded when it is
    older than keep_days or was never finished."""
    ok = [i for i, s in enumerate(sets) if s["complete"]]
    if not ok:
        return []
    last, keep_s, groups, pending = ok[-1], keep_days * 86400, [], []
    for i, s in enumerate(sets):
        if i < last and (not s["complete"] or now - s["time"] > keep_s):
            pending.append(s)
        else:
            if pending:
                groups.append((s, pending))
            pending = []
    return groups


def _fold_names(survivor: Path, gone: list[dict]) -> list[str]:
    return sorted({f.name for g in gone for f in g["path"].glob("*.diff")})


def _inputs(survivor: Path, gone: list[dict], name: str) -> list[Path]:
    ins = [survivor / name] if (survivor / name).exists() else []
    ins += [g["path"] / name for g in reversed(gone) if (g["path"] / name).exists()]
    return ins


def fold(survivor: dict, gone: list[dict], free=None) -> dict:
    """Fold the sets in `gone` (oldest first) into `survivor`, then remove them. Safe to be killed at any point: until the last step the sets still hold everything they did, and the
    survivor only ever gets more. Returns {"folded": number of disks merged, "freed": bytes}, or {"skipped": why} when there is not enough room for the temporary file."""
    sp = survivor["path"]
    before = sum(tree_bytes(g["path"]) for g in gone) + tree_bytes(sp)
    names = _fold_names(sp, gone)
    if free is not None:
        need = max((sum(p.stat().st_size for p in _inputs(sp, gone, n)) for n in names), default=0) + MARGIN
        if free() < need:
            return {"skipped": f"it needs about {need >> 20} MB of room to merge and the disk has {free() >> 20} MB"}
    for n in names:
        ins = _inputs(sp, gone, n)
        if len(ins) == 1:
            os.replace(ins[0], sp / n)                                  # only an old set has this disk: it moves up as it is
        else:
            tmp = sp / f"{TMP}{n}.tmp"
            merge_diffs(ins, tmp)
            os.replace(tmp, sp / n)
    for g in gone:
        shutil.rmtree(g["path"], ignore_errors=True)
    after = tree_bytes(sp)
    return {"folded": len(names), "freed": max(0, before - after)}


def clean_temp(root: Path) -> int:
    """Temporary merge files left by a fold that was killed."""
    n = 0
    for s in list_sets(root):
        for f in s["path"].glob(TMP + "*"):
            try:
                f.unlink()
                n += 1
            except OSError:
                pass
    return n


def tidy(root: Path, now: float, keep_days: float, free=None) -> dict:
    """Keep the last keep_days days of sets: fold everything older (and every interrupted set) into the first set that stays. Returns what was done."""
    clean_temp(root)
    done = {"removed": [], "folded": 0, "freed": 0, "skipped": ""}
    for survivor, gone in plan(list_sets(root), now, keep_days):
        r = fold(survivor, gone, free)
        if r.get("skipped"):
            done["skipped"] = r["skipped"]
            break
        done["removed"] += [g["name"] for g in gone]
        done["folded"] += r["folded"]
        done["freed"] += r["freed"]
    return done


def backup_free(root: Path):
    root = Path(root)
    return lambda: shutil.disk_usage(root).free
