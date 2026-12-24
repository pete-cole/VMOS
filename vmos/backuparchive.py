"""Archive Backups: once a month, the weekly vault backups sitting in cfg.backup_dir are bundled into one encrypted file and copied out to a Storage destination the
administrator has chosen (a pool, a NAS connection or a cloud connection -- the same destinations VM Backup & Disaster Recovery can use), and the local copies are then
cleared, so the weekly backup folder does not grow without bound. The point is disk space, not disaster recovery off this server -- that already belongs to the weekly
backup itself (which still runs every week) and, for machine disks, to VM Backup & Disaster Recovery.

The archive is named the way the administrator asked: "YadoOne Backup_<when it was made>". What is inside it is unchanged by this module -- a plain tar of whatever
cfg.backup_dir holds at the moment -- compressed and encrypted exactly the way vmbackup.py already does it (pack_encrypted/unpack_encrypted, reused here rather than
copied): gzip-then-AEAD in fixed-size chunks, so a backup folder many gigabytes large is never held whole in memory either packing or unpacking it. The key is this
server's own vault (vault.subkey("backup-archive")) -- one fixed key, independent of any machine, since what is archived here is never a machine's disk (core.py's own
backup() no longer copies those into the weekly backup; see its docstring).

Nothing here talks to core.py, the vault, or Storage directly: core.py calls these as plain data/file functions, passing in the key and the destination paths it has
already resolved, the same division vmbackup.py keeps."""
from __future__ import annotations

import os
import re
import tarfile
import time
from pathlib import Path

from . import vmbackup as V
from .vmbackup import VMBackupError

ARCHIVE_AAD = b"backuparchive:v1"
ARCHIVE_PREFIX = "YadoOne Backup_"
ARCHIVE_EXT = ".yobk"
NAME_RE = re.compile(r"^YadoOne Backup_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}-[0-9a-f]{4}\.yobk\Z")
DEFAULT_ARCHIVE_INTERVAL_DAYS = 30            # "once a month"
DEFAULT_REMINDER_INTERVAL_DAYS = 90           # "every 3 months"


def archive_timestamp(t: float) -> str:
    return time.strftime("%Y-%m-%d_%H-%M-%S", time.localtime(t))


def archive_filename(t: float) -> str:
    """"YadoOne Backup_<when it was made>", the way the administrator asked -- plus four random hex characters, so two archives never collide
    even if "Archive now" is pressed twice within the same second (the monthly schedule never comes close to that)."""
    return f"{ARCHIVE_PREFIX}{archive_timestamp(t)}-{os.urandom(2).hex()}{ARCHIVE_EXT}"


def is_archive_filename(name: str) -> bool:
    """Whether `name` is one of ours -- used before ever treating a destination-listed name as something to download or delete, so a folder that
    happens to hold other files (or a name engineered to look like a path) is never acted on."""
    return bool(NAME_RE.match(name)) and "/" not in name and "\\" not in name


def due(last: float, now: float, interval_days: float) -> bool:
    """Whether `interval_days` have passed since `last` (0 meaning "never yet", which is always due)."""
    return not last or now - last >= interval_days * 86400


# ---- building and opening the one file ---------------------------------------------------------------------------------------------------------
def _safe_extract(tf: tarfile.TarFile, dst: Path) -> None:
    try:
        tf.extractall(dst, filter="data")        # Python 3.12+: refuses absolute paths, ".." members, device files and the like on its own
        return
    except TypeError:
        pass                                      # older Python: no filter= support at all -- fall through to the check done by hand, below
    except tarfile.FilterError:
        raise VMBackupError("That archive holds something unexpected, so it was not opened.") from None
    for m in tf.getmembers():                     # older Python: the same checks, by hand
        if m.issym() or m.islnk() or os.path.isabs(m.name) or ".." in Path(m.name).parts:
            raise VMBackupError("That archive holds something unexpected, so it was not opened.")
    tf.extractall(dst)                             # noqa: S202 -- every member was just checked above


def pack_archive(src_dir: Path, dst_path: Path, key: bytes, progress=None) -> int:
    """Tar whatever src_dir holds (its direct children, not a wrapping folder of its own name) and write it, compressed and encrypted, to dst_path.
    Returns the number of bytes written. progress, if given, is vmbackup.Progress-shaped: once the tar is built, its exact size is added as the
    total (update() is then called as that plaintext is read back for compression) -- so a percentage is available from the first chunk on,
    rather than only once the whole thing is done."""
    src_dir, dst_path = Path(src_dir), Path(dst_path)
    tmp = dst_path.with_name(f".{dst_path.name}.tar.tmp")
    with tarfile.open(tmp, "w") as tf:
        for child in sorted(src_dir.iterdir()):
            tf.add(child, arcname=child.name)
    try:
        if progress:
            progress.add_total(tmp.stat().st_size)
        return V.pack_encrypted(tmp, dst_path, key, ARCHIVE_AAD, progress=progress)
    finally:
        tmp.unlink(missing_ok=True)


def unpack_archive(src_path: Path, dst_dir: Path, key: bytes, progress=None) -> None:
    """Reverse of pack_archive: decrypt src_path and extract it into dst_dir (made fresh). Raises VMBackupError on a wrong key or a damaged file,
    exactly as vmbackup.unpack_encrypted does -- a wrong volume password, an archive made by a different server, or a cut-short download all look
    the same here: wrong key or damaged data."""
    src_path, dst_dir = Path(src_path), Path(dst_dir)
    dst_dir.mkdir(parents=True, exist_ok=True)
    tmp = dst_dir.parent / f".{dst_dir.name}.tar.tmp"
    try:
        V.unpack_encrypted(src_path, tmp, key, ARCHIVE_AAD, progress=progress)
        with tarfile.open(tmp, "r") as tf:
            _safe_extract(tf, dst_dir)
    finally:
        tmp.unlink(missing_ok=True)
