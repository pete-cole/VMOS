"""Pre-Fetch File Engine: reads files straight out of a *dormant* VM's encrypted disk (no guest boot) by running
The Sleuth Kit over the decrypting block store. Supports ext2/3/4, NTFS, FAT/exFAT, HFS+, ISO9660, UFS."""
import io
import re
import threading
import time
import uuid
import zipfile
from xml.etree import ElementTree

try:
    import pytsk3
except ImportError:  # pragma: no cover
    pytsk3 = None

TEXT_EXT = {".txt", ".md", ".csv", ".json", ".log", ".py", ".js", ".html", ".xml", ".yml", ".yaml", ".ini", ".conf", ".cfg", ".sh", ".c", ".h", ".rs", ".go", ".java", ".sql", ".tex", ".rtf"}
MAX_INDEX_READ, MAX_FILES = 1 << 20, 200_000
MAX_TEXT_FILE, MAX_TEXT_TOTAL = 256 << 10, 128 << 20          # the search index lives in memory: at most this much text per file and per machine
# A Windows system disk's own folders hold hundreds of thousands of files nobody searches for (logs, manifests, ...) and made scan()'s in-memory
# index several GB, so scan() skips them at the top of the volume. find() (cross-backup, file-level-restore search) does NOT use this: someone
# recovering a file may be looking for exactly a file living in one of these folders (a missing notepad.exe, a vendor's own Program Files folder),
# and a plain filename walk carries none of scan()'s per-file text-extraction cost, so there is no index-size reason to leave them out there.
WINDOWS_OWN = {"windows", "program files", "program files (x86)", "programdata", "$recycle.bin", "system volume information", "perflogs", "recovery", "windows.old", "$windows.~bt", "$windows.~ws"}
WINDOWS_OWN_LIKE = ("/Windows/%", "/Program Files/%", "/Program Files (x86)/%", "/ProgramData/%", "/$Recycle.Bin/%", "/System Volume Information/%", "/PerfLogs/%", "/Recovery/%", "/Windows.old/%")
FIND_MAX_WALKED = 3_000_000    # find()'s own, much higher walked-file cap: unlike scan() it now covers a Windows disk's own huge folders too


def available():
    return pytsk3 is not None


if pytsk3:
    class _Img(pytsk3.Img_Info):
        def __init__(self, store):
            self.s = store
            super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

        def close(self):
            pass

        def read(self, off, size):
            size = min(size, self.s.size - off)
            return self.s.read(off, size) if size > 0 and off >= 0 else b""

        def get_size(self):
            return self.s.size


def _filesystems(img):
    out = []
    try:
        for p in pytsk3.Volume_Info(img):
            if p.flags == pytsk3.TSK_VS_PART_FLAG_ALLOC:
                out.append(p.start * 512)
    except IOError:
        out = [0]
    res = []
    for off in out:
        try:
            res.append((off, pytsk3.FS_Info(img, offset=off)))
        except IOError:
            continue
    return res


def _read(f, size, cap):
    data, off, size = bytearray(), 0, min(size, cap)
    while off < size:
        chunk = f.read_random(off, min(1 << 20, size - off))
        if not chunk:
            break
        data += chunk
        off += len(chunk)
    return bytes(data)


def extract_text(path, data):
    ext = "." + path.rsplit(".", 1)[-1].lower() if "." in path else ""
    try:
        if ext in TEXT_EXT:
            return data.decode("utf-8", "replace")
        if ext == ".pdf":
            from pypdf import PdfReader
            return " ".join((pg.extract_text() or "") for pg in PdfReader(io.BytesIO(data)).pages[:30])
        if ext in (".docx", ".xlsx", ".pptx", ".odt"):
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                parts = [n for n in z.namelist() if re.search(r"(word/document|sharedStrings|slides/slide\d+|content)\.xml$", n)]
                return " ".join("".join(ElementTree.fromstring(z.read(n)).itertext()) for n in parts[:50])
    except Exception:
        return ""
    return ""


def _windows_root(fs):
    """Is this volume a Windows system disk (a Windows folder next to Program Files or Users)?"""
    try:
        names = {x.info.name.name.decode("utf-8", "replace").lower() for x in fs.open_dir(path="/")}
    except IOError:
        return False
    return "windows" in names and bool(names & {"program files", "users"})


def scan(store):
    """Yield (path, size, mtime, loc, text, fsid, fs_relative_path) for every regular file on the disk."""
    if not pytsk3:
        return
    img = _Img(store)
    fss = _filesystems(img)
    count = kept = 0
    for idx, (off, fs) in enumerate(fss):
        prefix = f"/p{idx + 1}" if len(fss) > 1 else ""
        fsid = bytes(fs.info.fs_id[:fs.info.fs_id_used]).hex()      # ext*: the UUID; lets the disk writer find the right file system
        seen, stack = set(), [(fs.open_dir(path="/"), prefix)]
        skip = WINDOWS_OWN if _windows_root(fs) else set()
        while stack:
            d, base = stack.pop()
            for e in d:
                name = e.info.name.name.decode("utf-8", "replace")
                m = e.info.meta
                if name in (".", "..") or m is None or m.addr in seen and m.type == pytsk3.TSK_FS_META_TYPE_DIR:
                    continue
                full = f"{base}/{name}"
                if m.type == pytsk3.TSK_FS_META_TYPE_DIR:
                    if base == prefix and name.lower() in skip:
                        continue
                    seen.add(m.addr)
                    try:
                        stack.append((e.as_directory(), full))
                    except IOError:
                        pass
                elif m.type == pytsk3.TSK_FS_META_TYPE_REG and (e.info.name.flags & pytsk3.TSK_FS_NAME_FLAG_ALLOC):
                    text = ""
                    if m.size and m.size <= MAX_INDEX_READ and kept < MAX_TEXT_TOTAL:
                        try:
                            text = extract_text(full, _read(fs.open_meta(inode=m.addr), m.size, MAX_INDEX_READ))[:MAX_TEXT_FILE]
                            kept += len(text)
                        except IOError:
                            pass
                    yield full, m.size, float(m.mtime), f"{off}:{m.addr}", text, fsid, full[len(prefix):]
                    count += 1
                    if count >= MAX_FILES:
                        return


# ---- browsing: folders of a machine's disk, one at a time (File transfer) -----------------------------------------------------------------
FS_NAMES = {n: getattr(pytsk3, "TSK_FS_TYPE_" + n, None) for n in ("NTFS", "FAT12", "FAT16", "FAT32", "EXFAT", "EXT2", "EXT3", "EXT4", "HFS", "ISO9660", "FFS", "SWAP")} if pytsk3 else {}
TYPE_OF = {v: k for k, v in FS_NAMES.items() if v is not None}
SHORT_NAME = re.compile(r"^[^.]{1,6}~\d+(\.[^.]{0,3})?$")             # a Windows 8.3 short name: the same file as its long name
MAX_LIST = 5000


class DiskError(Exception):
    """A reason to show the person."""


def clean_path(path):
    """A folder or file path inside a volume, as '/a/b', or raises DiskError. A '..' anywhere is refused as given, never resolved."""
    parts = str(path or "/").replace("\\", "/").split("/")
    if any(p == ".." or "\0" in p for p in parts):
        raise DiskError("That is not a usable path.")
    return "/" + "/".join(p for p in parts if p and p != ".")


def volumes(store):
    """Every file system on the disk: [{id (where it starts), prefix (as in search results), fsid, type, size, system ('windows', 'linux' or ''), writable}]."""
    if not pytsk3:
        raise DiskError("The disk reader is not installed on this server (pytsk3).")
    out, fss = [], _filesystems(_Img(store))
    for idx, (off, fs) in enumerate(fss):
        info = fs.info
        kind = TYPE_OF.get(info.ftype, "")
        fsid = bytes(info.fs_id[:info.fs_id_used]).hex()
        system = "windows" if _windows_root(fs) else ""
        if not system:
            try:
                fs.open(path="/etc/os-release")
                system = "linux"
            except (IOError, OSError):
                pass
        out.append({"id": str(off), "prefix": f"/p{idx + 1}" if len(fss) > 1 else "", "fsid": fsid, "type": kind.lower(), "size": info.block_size * info.block_count,
                    "system": system, "writable": kind in ("NTFS", "FAT12", "FAT16", "FAT32", "EXT2", "EXT3", "EXT4") and bool(fsid)})
    return out


def _open_volume(store, volume):
    try:
        off = int(volume)
    except (TypeError, ValueError):
        raise DiskError("That is not a volume of this machine.")
    for o, fs in _filesystems(_Img(store)):
        if o == off:
            return fs
    raise DiskError("That volume is not on this machine's disk any more.")


def list_dir(store, volume, path="/", limit=MAX_LIST):
    """The entries of one folder: {path, entries: [{name, type ('dir', 'file', 'link', 'other'), size, mtime}], truncated}. Folders first, then by name."""
    path = clean_path(path)
    fs = _open_volume(store, volume)
    try:
        d = fs.open_dir(path=path)
    except IOError:
        raise DiskError("That folder could not be opened. It may have been removed, or the disk may be in the middle of a change.")
    ntfs = fs.info.ftype == FS_NAMES.get("NTFS")
    found, seen = [], {}
    for e in d:
        try:
            name = e.info.name.name.decode("utf-8", "replace")
            m = e.info.meta
            if name in (".", "..") or m is None or not (e.info.name.flags & pytsk3.TSK_FS_NAME_FLAG_ALLOC):
                continue
            if path == "/" and ntfs and name.startswith("$"):
                continue                                             # NTFS's own bookkeeping files
            kind = {pytsk3.TSK_FS_META_TYPE_DIR: "dir", pytsk3.TSK_FS_META_TYPE_REG: "file", pytsk3.TSK_FS_META_TYPE_LNK: "link"}.get(m.type, "other")
            row = {"name": name, "type": kind, "size": int(m.size) if kind == "file" else 0, "mtime": float(m.mtime)}
        except (IOError, UnicodeError):
            continue
        if ntfs and m.addr in seen:                                  # NTFS lists a file under its long name and its 8.3 short name
            old = found[seen[m.addr]]
            if SHORT_NAME.match(old["name"]) and not SHORT_NAME.match(name):
                found[seen[m.addr]] = row
            continue
        seen[m.addr] = len(found)
        found.append(row)
        if len(found) >= limit:
            break
    found.sort(key=lambda r: (r["type"] != "dir", r["name"].lower()))
    return {"path": path, "entries": found, "truncated": len(found) >= limit}


def open_path(store, volume, path):
    """(size, chunks) for one regular file, read lazily so a big file is never held in memory."""
    path = clean_path(path)
    fs = _open_volume(store, volume)
    try:
        f = fs.open(path=path)
    except IOError:
        raise DiskError("That file could not be opened.")
    if f.info.meta is None or f.info.meta.type != pytsk3.TSK_FS_META_TYPE_REG:
        raise DiskError("That is not a file.")
    size = int(f.info.meta.size)

    def chunks():
        off = 0
        while off < size:
            b = f.read_random(off, min(1 << 20, size - off))
            if not b:
                break
            off += len(b)
            yield b
    return size, chunks()


def find(store, volume, query, limit=200, budget=15.0):
    """Walk every folder of one volume, Windows's own huge Windows/Program Files/ProgramData folders included, looking for files or folders
    whose name holds `query` (case-insensitive, substring, matched anywhere in the name -- "notepad" finds "notepad.exe" just as it finds a
    folder literally called "notepad"). Returns {"matches": [{"path", "type" ("file" or "dir"), "size", "mtime"}], "truncated": bool} -- stopped
    early once `limit` matches are found, or `budget` seconds have passed, or FIND_MAX_WALKED entries have been looked at: a disk can hold
    millions of names, and this is for an interactive search, not a full index (see scan() for that). Unlike scan(), this never leaves out a
    Windows disk's own folders: file-level restore is exactly when someone is looking for a system file, a vendor's own program, or anything
    else that happens to live there."""
    query = (query or "").strip().lower()
    if not query:
        raise DiskError("Type something to search for.")
    fs = _open_volume(store, volume)
    deadline = time.monotonic() + budget
    matches, truncated, walked = [], False, 0
    seen, stack = set(), [(fs.open_dir(path="/"), "")]
    while stack:
        if time.monotonic() > deadline:
            truncated = True
            break
        d, base = stack.pop()
        try:
            entries = list(d)
        except IOError:
            continue
        for e in entries:
            try:
                name = e.info.name.name.decode("utf-8", "replace")
                m = e.info.meta
                if name in (".", "..") or m is None or (m.addr in seen and m.type == pytsk3.TSK_FS_META_TYPE_DIR):
                    continue
            except (IOError, UnicodeError):
                continue
            walked += 1
            full = f"{base}/{name}"
            if m.type == pytsk3.TSK_FS_META_TYPE_DIR:
                seen.add(m.addr)
                try:
                    stack.append((e.as_directory(), full))
                except IOError:
                    pass
                if query in name.lower():
                    matches.append({"path": full, "type": "dir", "size": 0, "mtime": float(m.mtime)})
            elif m.type == pytsk3.TSK_FS_META_TYPE_REG and (e.info.name.flags & pytsk3.TSK_FS_NAME_FLAG_ALLOC) and query in name.lower():
                matches.append({"path": full, "type": "file", "size": int(m.size), "mtime": float(m.mtime)})
            if len(matches) >= limit:
                truncated = True
                break
            if walked >= FIND_MAX_WALKED:
                truncated = True
                break
        if truncated:
            break
    return {"matches": matches, "truncated": truncated}


def walk_files(store, volume, path="/", limit=MAX_FILES):
    """Every regular file's path under `path`, including subfolders, depth first -- for zipping a folder someone picked in the tree view. Capped
    at `limit` files (MAX_FILES by default, the same bound scan() and find() use): a folder on a disk can hold far more files than anyone means
    to select in one go."""
    path = clean_path(path)
    fs = _open_volume(store, volume)
    try:
        root_dir = fs.open_dir(path=path)
    except IOError:
        raise DiskError("That folder could not be opened. It may have been removed, or the disk may be in the middle of a change.")
    seen, stack, count = set(), [(root_dir, path.rstrip("/"))], 0
    while stack:
        d, base = stack.pop()
        try:
            entries = list(d)
        except IOError:
            continue
        for e in entries:
            try:
                name = e.info.name.name.decode("utf-8", "replace")
                m = e.info.meta
                if name in (".", "..") or m is None or (m.addr in seen and m.type == pytsk3.TSK_FS_META_TYPE_DIR):
                    continue
            except (IOError, UnicodeError):
                continue
            full = f"{base}/{name}"
            if m.type == pytsk3.TSK_FS_META_TYPE_DIR:
                seen.add(m.addr)
                try:
                    stack.append((e.as_directory(), full))
                except IOError:
                    pass
            elif m.type == pytsk3.TSK_FS_META_TYPE_REG and (e.info.name.flags & pytsk3.TSK_FS_NAME_FLAG_ALLOC):
                yield full
                count += 1
                if count >= limit:
                    return


def read_file(store, loc, cap=64 << 20):
    off, inode = (int(x) for x in loc.split(":"))
    fs = pytsk3.FS_Info(_Img(store), offset=off)
    f = fs.open_meta(inode=inode)
    return _read(f, f.info.meta.size, cap)


class Buffers:
    """Volatile preview/edit buffers (RAM only). Closing or expiry discards them, including staged edits."""
    TTL = 600

    def __init__(self):
        self.b, self.lock = {}, threading.Lock()

    def open(self, vm_id, path, data, version):
        with self.lock:
            self._gc()
            bid = uuid.uuid4().hex[:12]
            self.b[bid] = dict(vm=vm_id, path=path, orig=data, staged=None, version=version, t=time.time())
            return bid

    def get(self, bid):
        with self.lock:
            return self.b[bid]

    def close(self, bid):
        with self.lock:
            self.b.pop(bid, None)

    def _gc(self):
        for k in [k for k, v in self.b.items() if time.time() - v["t"] > self.TTL]:
            del self.b[k]
