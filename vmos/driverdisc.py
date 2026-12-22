"""The Drivers Disk: one disc that both carries the Windows drivers (from the downloaded virtio-win disc, drivers.py) and installs them itself.

Built once, from the already-downloaded and already-verified virtio-win disc, and cached next to it (see Drivers.start_installer_build in drivers.py). Every driver file on it is a byte
for byte copy of what Red Hat published -- Windows checks the Microsoft signature on each one itself, so re-packing them into a new disc image changes nothing about what is trusted.
Three files are added at the disc's own root, alongside the copied driver folders: Install.bat (a person double-clicks it, or Windows offers to run it itself through autorun.inf) runs
vmos-drivers.ps1 (the same script in unattend.py that a brand-new machine's Setup answer-file disc runs on its own while Windows is being set up).

For a brand-new machine nothing here is used: the small Setup disc (unattend.py) carries its own copy of vmos-drivers.ps1 and Setup runs it unattended, before Windows is even installed.
This disc is for a Windows that is already installed."""
import io
import os
import resource
import shutil
import tempfile
from pathlib import Path

import pycdlib

from .drop import _iso9660, _joliet_unique
from .unattend import DRIVERS_SCRIPT

NAME = "vmos-drivers-install.iso"
VOL_IDENT = "VMOS_DRIVERS"

INSTALL_BAT = "@echo off\r\ntitle Yado One: install the Windows drivers\r\npowershell -NoProfile -ExecutionPolicy Bypass -File \"%~dp0vmos-drivers.ps1\" -Show\r\n"
AUTORUN_INF = "[autorun]\r\nopen=Install.bat\r\nicon=Install.bat,0\r\nlabel=Yado One drivers\r\naction=Install the Yado One drivers\r\n"


def _read_kind(iso) -> str:
    """Which path kind to read this source disc by: Joliet (long, mixed-case names, closest to what Windows itself would show) when it has one, Rock Ridge (the real
    POSIX names) when it doesn't, plain ISO9660 (upper-case 8.3 names with a trailing ";1") as a last resort -- not every virtio-win release carries a Joliet volume
    descriptor, and pycdlib refuses outright to read a disc by a naming it does not have. Same fallback order as drivers.py's own _top_names."""
    if iso.has_joliet():
        return "joliet_path"
    if iso.has_rock_ridge():
        return "rr_path"
    return "iso_path"


def _extract(src: Path, dest: Path):
    """Every file and folder on the ISO `src`, written out under `dest`, read by whichever naming it actually has (see _read_kind)."""
    iso = pycdlib.PyCdlib()
    iso.open(str(src))
    try:
        kind = _read_kind(iso)
        for dirpath, dirs, files in iso.walk(**{kind: "/"}):
            local = dest / dirpath.strip("/")
            local.mkdir(parents=True, exist_ok=True)
            for raw in files:
                name = raw.split(";")[0] if kind == "iso_path" else raw      # plain ISO9660 file names carry a ";1" version number Windows never sees
                full = dirpath.rstrip("/") + "/" + raw
                with open(local / name, "wb") as f:
                    iso.get_file_from_iso_fp(f, **{kind: full})
    finally:
        iso.close()


def _pack(src_dir: Path, extra: list, dest: Path):
    """A fresh disc (Joliet and Rock Ridge, so Windows and Linux both show the real names) with everything under `src_dir`, plus `extra` = [(name, bytes)] at its own root."""
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, rock_ridge="1.09", vol_ident=VOL_IDENT)
    handles = []
    try:
        iso_of, joliet_of = {"": ""}, {"": ""}            # real relative path ("" = root) -> the path already given to it on the new disc
        root_taken, root_joliet_taken = set(), set()       # kept alive past the loop, so the extra files below never collide with a top-level driver folder
        for root, dirs, files in os.walk(src_dir):
            rel = os.path.relpath(root, src_dir)
            rel = "" if rel == "." else rel
            parent_iso, parent_joliet = iso_of[rel], joliet_of[rel]
            taken, joliet_taken = (root_taken, root_joliet_taken) if rel == "" else (set(), set())
            for d in sorted(dirs):
                iso_path = parent_iso + "/" + _iso9660(d, taken, is_dir=True)
                joliet_path = parent_joliet + "/" + _joliet_unique(d, joliet_taken)
                iso.add_directory(iso_path, rr_name=d, joliet_path=joliet_path)
                iso_of[(rel + "/" + d) if rel else d] = iso_path
                joliet_of[(rel + "/" + d) if rel else d] = joliet_path
            for name in sorted(files):
                iso_path = parent_iso + "/" + _iso9660(name, taken) + ";1"
                joliet_path = parent_joliet + "/" + _joliet_unique(name, joliet_taken)
                p = Path(root) / name
                fp = open(p, "rb")
                handles.append(fp)
                iso.add_fp(fp, p.stat().st_size, iso_path, rr_name=name, joliet_path=joliet_path)
        for name, data in extra:
            iso_path = "/" + _iso9660(name, root_taken) + ";1"
            joliet_path = "/" + _joliet_unique(name, root_joliet_taken)
            buf = io.BytesIO(data)
            handles.append(buf)
            iso.add_fp(buf, len(data), iso_path, rr_name=name, joliet_path=joliet_path)
        tmp = str(dest) + ".part"
        iso.write(tmp)
        os.replace(tmp, dest)
    finally:
        iso.close()
        for fp in handles:
            fp.close()


def _room_for_many_open_files():
    """_pack keeps every driver file open at once -- pycdlib does not read a file's bytes until the whole disc is written at the very end, so every one of them (the real virtio-win
    disc holds well over a thousand) needs its own open handle until then. A freshly started process' default limit (1024 on most systemd setups) runs out partway through and fails
    with "Too many open files" -- raise the soft limit to whatever this process' own hard ceiling already allows, which is normally generous enough on its own."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft < hard:
        resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))


def build(src: Path, dest: Path):
    """Build the combined disc from the downloaded virtio-win disc `src`, writing it to `dest` (replacing it if it is already there). Needs roughly three times `src`'s size in free
    space while it runs (the extracted copy, then the new disc); nothing of that is left once it returns."""
    _room_for_many_open_files()
    work = Path(tempfile.mkdtemp(prefix="vmos-driverdisc-", dir=dest.parent))
    try:
        _extract(src, work)
        _pack(work, [("Install.bat", INSTALL_BAT.encode("ascii")), ("vmos-drivers.ps1", DRIVERS_SCRIPT.encode("ascii")), ("autorun.inf", AUTORUN_INF.encode("ascii"))], dest)
    finally:
        shutil.rmtree(work, ignore_errors=True)
