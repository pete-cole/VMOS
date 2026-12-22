#!/usr/bin/python3
"""Yado One image-import helper: moves ISOs and disk images dropped in the incoming folder into the image library, owned by the vmos user --
so a large file can be copied straight into the server (scp, rsync, whatever reaches it) instead of uploaded through the browser. That matters
when the browser's own path to the server is slow for reasons that have nothing to do with the file's size: a Cloudflare Tunnel round trip from
the very machine the server runs on, a bad link, and so on.

It is started as root by vmos-images-import.timer, every 30 seconds, checks the incoming folder, imports anything ready, and exits. Standard
library only. It never trusts a name or size it is handed: the same checks the browser upload already applies (see vmos/core.py's image_name
and the VMOS_MAX_UPLOAD_GB cap) are repeated here from scratch, since a file here could have been dropped by anyone who can reach the server.

A file is "ready" once its name no longer ends in .part: drop it as <name>.part (scp's own partial name works, or rename it by hand), then
rename it to <name> once the copy is complete. Renaming is instant on the same filesystem, so this never acts on a file that is still being
written -- unlike, say, checking whether its size has stopped changing, which a slow transfer (exactly the case this exists for) could fool.
Anything that is not ready yet, or that fails the name/extension/size checks, is left alone and tried again next time; see log.txt in the
incoming folder for why something was skipped -- it is world-readable by its exact path even though the folder itself cannot be listed.

    imageshelper.py run        import everything in the incoming folder that is ready (what systemd runs)
"""
from __future__ import annotations

import os
import pwd
import re
import shutil
import sys
import time
from pathlib import Path

IMG_EXT = {".iso", ".img", ".raw", ".qcow2", ".vmdk", ".vhd", ".vhdx", ".vdi"}       # kept identical to vmos/core.py's VMOS.IMG_EXT
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ \-]{0,150}")                         # kept identical to vmos/core.py's VMOS.image_name

INCOMING = Path(os.environ.get("VMOS_IMAGES_INCOMING", "/var/lib/vmos-images/incoming"))
IMAGES = Path(os.environ.get("VMOS_IMAGES", "/var/lib/vmos/images"))
OWNER = os.environ.get("VMOS_IMAGES_OWNER", "vmos")
CAP_GB = int(os.environ.get("VMOS_MAX_UPLOAD_GB", "64"))


def _log(line):
    try:
        log = INCOMING / "log.txt"
        with open(log, "a") as f:
            f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')}  {line}\n")
        os.chmod(log, 0o644)             # readable by exact path even though the folder's own permissions keep it from being listed
    except OSError:
        pass


def _owner_ids():
    try:
        pw = pwd.getpwnam(OWNER)
        return pw.pw_uid, pw.pw_gid
    except KeyError:
        return None


def _same_device(a: Path, b: Path) -> bool:
    return a.stat().st_dev == b.stat().st_dev


def ready_files():
    """Files directly in the incoming folder that are not still being written: no leading dot, no .part suffix."""
    if not INCOMING.is_dir():
        return []
    return sorted(p for p in INCOMING.iterdir() if p.is_file() and not p.name.startswith(".") and not p.name.endswith(".part"))


def import_one(p: Path) -> bool:
    n = p.name
    if not NAME_RE.fullmatch(n) or Path(n).suffix.lower() not in IMG_EXT:
        _log(f"skipped {n!r}: names may use letters, digits, spaces, dots, dashes and underscores, and must end in " + ", ".join(sorted(IMG_EXT)))
        return False
    size = p.stat().st_size
    if size == 0:
        _log(f"skipped {n!r}: empty file")
        return False
    if size > CAP_GB << 30:
        _log(f"skipped {n!r}: {size} bytes is over the {CAP_GB} GB upload limit")
        return False
    IMAGES.mkdir(parents=True, exist_ok=True)
    dest = IMAGES / n
    if dest.exists():
        _log(f"skipped {n!r}: a file with that name is already in the library")
        return False
    try:
        if _same_device(p, IMAGES):
            os.replace(p, dest)                              # atomic rename, same filesystem: the common case
        else:
            tmp = IMAGES / f".{n}.importing"
            shutil.copy2(p, tmp)
            os.replace(tmp, dest)
            p.unlink()
    except OSError as e:
        _log(f"failed to move {n!r} into the library: {e}")
        return False
    ids = _owner_ids()
    if ids:
        try:
            os.chown(dest, *ids)
        except OSError as e:
            _log(f"imported {n!r} but could not set its owner to {OWNER!r}: {e}")
    os.chmod(dest, 0o644)
    _log(f"imported {n!r} ({size} bytes)")
    return True


def main_run():
    if not INCOMING.is_dir():
        return 0
    for p in ready_files():
        import_one(p)
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "run":
        sys.exit(main_run())
    print(__doc__)
