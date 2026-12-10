"""Reading what is installed on a machine straight from its disk, with nothing running (or installed) inside it.

The disk is read the way "Find files" reads it (The Sleuth Kit over the decrypting block store), read-only:
  Debian, Ubuntu, Mint, Kali ...   /var/lib/dpkg/status (every installed package and its version) and /usr/lib/os-release
  Windows                          the SOFTWARE registry file (installed programs, build number, installed updates) and the .NET folders

It works whether the machine is switched off, frozen or running, and it never starts, freezes or touches the machine. What it cannot know
is what only the running machine knows: which updates Windows Update is offering right now, whether it is waiting for a restart, and which
kernel it booted. The report says it was read from the disk, and those fields are left empty rather than guessed.

The disk is read as it was last written: a change the machine still holds in memory (it was just updated, and has not written it yet) is not seen.
"""
from __future__ import annotations

import importlib.util
import re
from pathlib import Path

try:
    import pytsk3
except ImportError:  # pragma: no cover
    pytsk3 = None

from .. import prefetch
from .hive import Hive, HiveError, OfflineReg

MAX_FILE = 256 << 20
LINK_LIMIT = 20


class Unreadable(Exception):
    """The disk cannot be read from outside. The message is for the person."""


_agent = None


def agent():
    """The helper's own collectors (parsers for os-release, kernels, the Windows software list), reused so both ways of reading give the same answer."""
    global _agent
    if _agent is None:
        p = Path(__file__).resolve().parents[2] / "agent" / "vmos_agent.py"
        if not p.is_file():
            raise Unreadable("VMOS's own collectors are missing, so a disk cannot be read.")
        spec = importlib.util.spec_from_file_location("vmos_agent_offline", p)
        _agent = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(_agent)
    return _agent


class Files:
    """One file system, read-only, with symbolic links followed and (on Windows and FAT file systems) names matched without regard to case."""

    def __init__(self, img, fs, offset=0):
        self.img, self.fs, self.offset = img, fs, offset
        self.nocase = fs.info.ftype in (pytsk3.TSK_FS_TYPE_NTFS, pytsk3.TSK_FS_TYPE_FAT12, pytsk3.TSK_FS_TYPE_FAT16, pytsk3.TSK_FS_TYPE_FAT32, pytsk3.TSK_FS_TYPE_EXFAT)

    @staticmethod
    def _live(f) -> bool:
        """False for a name or file the file system has deleted but not yet overwritten: the reader would otherwise find files that are gone (NTFS keeps deleted names in its folder index)."""
        try:
            n, m = f.info.name, f.info.meta
            return not ((n is not None and n.flags & pytsk3.TSK_FS_NAME_FLAG_UNALLOC) or (m is not None and m.flags & pytsk3.TSK_FS_META_FLAG_UNALLOC))
        except AttributeError:
            return True

    def _open1(self, path):
        try:
            f = self.fs.open(path)
            if self._live(f):
                return f
        except (IOError, OSError):
            pass
        if not self.nocase or path == "/":
            return None
        parent, _, name = path.rpartition("/")
        try:
            for e in self.fs.open_dir(path=parent or "/"):
                if e.info.name.name.decode("utf-8", "replace").lower() == name.lower() and self._live(e):
                    return self.fs.open(f"{parent}/{e.info.name.name.decode('utf-8', 'replace')}")
        except (IOError, OSError):
            pass
        return None

    def _walk(self, path, follow_last=True):
        """The file at a path, following symbolic links, or None."""
        parts = [p for p in path.split("/") if p]
        cur, links, i = [], 0, 0
        while i < len(parts):
            name = parts[i]
            if name == ".":
                i += 1
                continue
            if name == "..":
                if cur:
                    cur.pop()
                i += 1
                continue
            f = self._open1("/" + "/".join(cur + [name]))
            if f is None:
                return None
            meta = f.info.meta
            last = i == len(parts) - 1
            if meta is not None and meta.type == pytsk3.TSK_FS_META_TYPE_LNK and (follow_last or not last):
                links += 1
                target = (meta.link or b"").decode("utf-8", "replace")
                if links > LINK_LIMIT or not target:
                    return None
                if target.startswith("/"):
                    cur = []
                parts = [p for p in target.split("/") if p] + parts[i + 1:]
                i = 0
                continue
            cur.append(f.info.name.name.decode("utf-8", "replace") or name)
            i += 1
        return self._open1("/" + "/".join(cur)) if cur else self.fs.open("/")

    def exists(self, path) -> bool:
        return self._walk(path) is not None

    def size(self, path):
        f = self._walk(path)
        m = f.info.meta if f is not None else None
        return m.size if m is not None and m.type == pytsk3.TSK_FS_META_TYPE_REG else None

    def read(self, path, cap=MAX_FILE):
        """A whole file (up to cap bytes), or None when there is no such regular file."""
        f = self._walk(path)
        m = f.info.meta if f is not None else None
        if m is None or m.type != pytsk3.TSK_FS_META_TYPE_REG:
            return None
        out, off, size = bytearray(), 0, min(m.size, cap)
        while off < size:
            chunk = f.read_random(off, min(1 << 20, size - off))
            if not chunk:
                break
            out += chunk
            off += len(chunk)
        return bytes(out)

    def reader(self, path):
        """(read(offset, n), size) for a big file that is read in pieces (a registry file), or None."""
        f = self._walk(path)
        m = f.info.meta if f is not None else None
        if m is None or m.type != pytsk3.TSK_FS_META_TYPE_REG:
            return None
        return (lambda off, n: f.read_random(off, n)), m.size

    def listdir(self, path):
        f = self._walk(path)
        if f is None or f.info.meta is None or f.info.meta.type != pytsk3.TSK_FS_META_TYPE_DIR:
            return None
        try:
            names = [e.info.name.name.decode("utf-8", "replace") for e in f.as_directory() if self._live(e)]
        except (IOError, OSError):
            return None
        return [n for n in names if n not in (".", "..")]


def filesystems(store) -> list[Files]:
    if pytsk3 is None:
        raise Unreadable("The disk reader (pytsk3) is not installed on this server.")
    img = prefetch._Img(store)
    return [Files(img, fs, off) for off, fs in prefetch._filesystems(img)]


# ---------------------------------------------------------------------------------------------------------------------- Linux
def parse_dpkg_status(text: str) -> list[dict]:
    """Every fully installed package (a held package is still installed) from dpkg's status file."""
    items = []
    for block in text.split("\n\n"):
        f = {}
        for ln in block.splitlines():
            if ln[:1] in (" ", "\t"):
                continue
            k, sep, v = ln.partition(":")
            if sep:
                f[k.strip()] = v.strip()
        st = f.get("Status", "").split()
        name, ver = f.get("Package", ""), f.get("Version", "")
        if len(st) != 3 or st[0] not in ("install", "hold") or st[2] != "installed" or not name or not ver:
            continue
        m = re.match(r"^(\S+)(?:\s+\((\S+)\))?$", f.get("Source", ""))
        items.append({"k": "deb", "n": name, "v": ver, "a": f.get("Architecture", ""), "s": m.group(1) if m else name, "sv": (m.group(2) if m and m.group(2) else ver)})
    return items


def newest_kernel(items) -> str:
    """The kernel a restart would boot: the newest installed image of the flavour most of them are. (The one running now is only known to the machine.)"""
    A = agent()
    tails = [A.KERNEL_PKG.match(i["n"]).group(1) for i in items if i["n"].startswith("linux-image-") and A.KERNEL_PKG.match(i["n"])]
    keyed = [(A.kernel_key(t), t) for t in tails if A.kernel_key(t)]
    if not keyed:
        return ""
    flavours = [k[2] for k, _ in keyed]
    top = max(set(flavours), key=flavours.count)
    return max(((k, t) for k, t in keyed if k[2] == top), key=lambda x: x[0][:2])[1]


def linux_report(files: Files) -> dict:
    status = files.read("/var/lib/dpkg/status")
    osr_raw = files.read("/usr/lib/os-release") or files.read("/etc/os-release")
    if status is None or osr_raw is None:
        raise Unreadable("This is a Linux disk, but its package list is not one VMOS can read from outside (only apt-based systems such as Ubuntu and Debian are).")
    A = agent()
    osr = A.parse_os_release(osr_raw.decode("utf-8", "replace"))
    items = parse_dpkg_status(status.decode("utf-8", "replace"))
    if not items:
        raise Unreadable("The package list on this disk is empty.")
    kern = newest_kernel(items)
    A.mark_kernels(items, kern)
    return {"os": {"family": "linux", "id": osr.get("ID", "").lower(), "name": osr.get("PRETTY_NAME") or osr.get("NAME", "Linux"), "version": osr.get("VERSION_ID", ""),
                   "codename": (osr.get("VERSION_CODENAME") or osr.get("UBUNTU_CODENAME") or "").lower(), "arch": "x86_64", "kernel": kern},
            "items": items, "kernel": {"running": kern, "newest": kern}, "reboot_required": False, "reboot_reasons": [], "hotfixes": [], "pending": [], "pending_known": False,
            "agent_v": 0, "source": "disk", "note": ""}


# -------------------------------------------------------------------------------------------------------------------- Windows
HIVE = "/Windows/System32/config/SOFTWARE"


def windows_report(files: Files) -> dict:
    rd = files.reader(HIVE)
    if rd is None:
        raise Unreadable("This disk has no Windows registry in the usual place.")
    read, size = rd
    try:
        hive = Hive(read, size)
        A = agent()

        def listdir(d):
            names = files.listdir("/" + d.replace("\\", "/").split(":", 1)[-1].strip("/"))
            if names is None:
                raise OSError(d)
            return names

        env = {"ProgramFiles": r"C:\Program Files", "ProgramFiles(x86)": r"C:\Program Files (x86)"}
        raw = A.windows_inventory(reg=OfflineReg(hive), ps=lambda script, timeout=0, on_line=None: (1, ""), listdir=listdir, env=env.get)
    except HiveError as e:
        raise Unreadable(str(e))
    if not raw["os"].get("build"):
        raise Unreadable("This disk's registry does not describe a Windows installation.")
    raw.update(agent_v=0, source="disk", note="Windows has changes it has not written to its registry file yet, so this list may be a little behind. Switch it off cleanly for an exact one." if hive.dirty else "")
    return raw


# -------------------------------------------------------------------------------------------------------------------- either
def read_machine(store) -> dict:
    """A raw report (to be checked by inventory.clean_report) for the machine whose disk this is. Raises Unreadable with the reason."""
    fss = filesystems(store)
    if not fss:
        raise Unreadable("Nothing on this disk could be opened from outside. It may be encrypted, or use logical volumes or a file system the reader does not know. The helper inside the machine can still list it.")
    for f in fss:
        if f.exists(HIVE):
            return windows_report(f)
    for f in fss:
        if f.exists("/var/lib/dpkg/status"):
            return linux_report(f)
    for f in fss:
        if f.exists("/etc/os-release") or f.exists("/usr/lib/os-release"):
            raise Unreadable("This is a Linux disk, but not one that keeps its package list in an apt database, so VMOS cannot list it from outside.")
    raise Unreadable("This disk does not look like an installed system yet (no Windows and no Linux was found on it).")
