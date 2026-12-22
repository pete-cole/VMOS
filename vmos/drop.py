"""Sending files from your own computer into the machine that is awake, with nothing installed in it.

The files are put on a small disc image (ISO 9660 with Joliet and Rock Ridge names, so Windows and Linux both show the real names). The image lives only in RAM, and it is plugged into the
running machine as a USB CD drive, the way a real drive is plugged in. The machine can read it and cannot change it. Each drop replaces the previous disc. The disc is taken out before the
machine is frozen (a frozen machine could not be resumed with it plugged in) and everything is wiped when the machine stops.

This file only knows about names and discs. Where the files are kept and how the disc is plugged in is in core.py and runtime.py."""
import io
import re
from pathlib import Path

import pycdlib

MAX_FILES = 200
LABEL = "VMOS_DROP"
_BAD = re.compile(r'[\x00-\x1f\x7f*/:;?\\"<>|]')           # control characters and the characters Windows or a disc image cannot hold in a name


def clean_name(name: str) -> str:
    """A file name the machine can show: no folders, nothing a disc image or Windows refuses, never empty."""
    base = str(name or "").replace("\\", "/").rsplit("/", 1)[-1]
    n = _BAD.sub("_", base).lstrip(" ").rstrip(" .")          # Windows does not allow a name to end in a dot or a space
    if not n:
        n = "file"
    if len(n) > 180:                                         # keep the ending, so that "something-very-long.pdf" is still a .pdf
        stem, dot, ext = n.rpartition(".")
        n = (stem[:170 - len(ext)] + dot + ext) if dot and len(ext) <= 8 else n[:180]
    return n


def numbered(name: str, n: int) -> str:
    """`name` with a number added before its ending: report.pdf, 2 -> "report (2).pdf"."""
    stem, dot, ext = name.rpartition(".")
    return f"{stem} ({n}).{ext}" if dot and stem else f"{name} ({n})"


def unique_names(names):
    """The same names, cleaned, with " (2)", " (3)" added where two would otherwise be the same (a disc cannot hold two files of one name; case is ignored, as Windows does)."""
    seen, out = set(), []
    for raw in names:
        n = clean_name(raw)
        stem, dot, ext = n.rpartition(".") if "." in n[1:] else (n, "", "")
        k, cand = 1, n
        while cand.lower() in seen:
            k += 1
            cand = f"{stem} ({k}){dot}{ext}"
        seen.add(cand.lower())
        out.append(cand)
    return out


def _joliet(name: str) -> str:
    """Joliet holds 64 characters; a longer name keeps its ending (Linux reads the full name from Rock Ridge)."""
    if len(name) <= 64:
        return name
    stem, dot, ext = name.rpartition(".")
    return (stem[:63 - len(ext)] + dot + ext) if dot and len(ext) <= 8 else name[:64]


def _joliet_unique(name: str, taken: set) -> str:
    """The Joliet name for this file; two long names that are the same for their first 64 characters get " (2)" before the ending."""
    j, k = _joliet(name), 1
    while j.lower() in taken:
        k += 1
        stem, dot, ext = j.rpartition(".") if "." in j[1:] else (j, "", "")
        tail = f" ({k})"
        j = stem[:64 - len(tail) - len(dot) - len(ext)] + tail + dot + ext
    taken.add(j.lower())
    return j


def _iso9660(name: str, taken: set, is_dir: bool = False) -> str:
    """The plain 8.3-style name every reader falls back on; the numbers keep two long names that start alike apart. A directory identifier has no
    extension in ISO9660 at all, unlike a file's -- pass is_dir=True for one, or a real name with a dot in it (a Windows 8.1 driver folder is
    conventionally named "w8.1") is split into a name and an "extension" that are rejoined with the dot still in it, which ISO9660 refuses outright
    in a directory name."""
    clean = lambda t: re.sub(r"[^A-Z0-9_]", "_", t.upper())
    if is_dir:
        base, e = clean(name), ""
    else:
        stem, dot, ext = name.rpartition(".") if "." in name[1:] else (name, "", "")
        base, e = clean(stem), (clean(ext)[:3] if dot else "")
    k = 0
    while True:
        tail = f"_{k}" if k else ""
        cand = base[:24 - len(tail)] + tail + (("." + e) if e else "")
        if cand not in taken:
            taken.add(cand)
            return cand
        k += 1


def build_disc(files, dest: Path) -> list:
    """files: [(name, path)]. Writes the disc image to dest and returns [(name as shown, size)]. The names must already be unique (unique_names)."""
    if not 0 < len(files) <= MAX_FILES:
        raise ValueError(f"A drop holds 1 to {MAX_FILES} files.")
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, rock_ridge="1.09", vol_ident=LABEL)
    handles, shown, taken, joliet_taken = [], [], set(), set()
    try:
        for name, path in files:
            size = Path(path).stat().st_size
            fp = open(path, "rb")
            handles.append(fp)
            j = _joliet_unique(name, joliet_taken)
            iso.add_fp(fp, size, "/" + _iso9660(name, taken) + ";1", rr_name=name, joliet_path="/" + j)
            shown.append((name, size))
        with open(dest, "wb") as out:
            iso.write_fp(out)
    finally:
        iso.close()
        for fp in handles:
            fp.close()
    return shown


def read_back(iso_path: Path) -> list:
    """The names on a disc, as Windows (Joliet) shows them; used by the tests."""
    iso = pycdlib.PyCdlib()
    iso.open(str(iso_path))
    try:
        return sorted(c.file_identifier().decode("utf-16-be") for c in iso.list_children(joliet_path="/") if c.file_identifier().decode("utf-16-be") not in (".", "..", "\x00", "\x01"))
    finally:
        iso.close()
