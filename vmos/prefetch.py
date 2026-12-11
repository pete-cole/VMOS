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
# A Windows system disk: its own folders hold hundreds of thousands of files nobody searches for (logs, manifests, ...) and made the index several GB. Skipped at the top of the volume.
WINDOWS_OWN = {"windows", "program files", "program files (x86)", "programdata", "$recycle.bin", "system volume information", "perflogs", "recovery", "windows.old", "$windows.~bt", "$windows.~ws"}
WINDOWS_OWN_LIKE = ("/Windows/%", "/Program Files/%", "/Program Files (x86)/%", "/ProgramData/%", "/$Recycle.Bin/%", "/System Volume Information/%", "/PerfLogs/%", "/Recovery/%", "/Windows.old/%")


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
        fsid = bytes(fs.info.fs_id[:fs.info.fs_id_used]).hex()      # ext*: the UUID; lets the guest agent find the mount point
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
