"""A read-only reader for Windows registry hive files (C:\\Windows\\System32\\config\\SOFTWARE and its relatives).

It exists so a Windows machine's installed software can be listed from its disk, without anything running inside the machine. The file is
read through a `read(offset, length)` function, in pages, so a 100 MB hive costs only the few megabytes that are actually looked at.

Nothing here writes, and nothing here trusts the file: every offset is bounds-checked, loops are cut off, and a damaged cell raises HiveError.
A hive that was not cleanly written (its two sequence numbers differ: changes still sit in the .LOG files) is read as it is on disk and flagged `dirty`.
"""
from __future__ import annotations

import struct

PAGE = 1 << 16
BASE = 0x1000                                # cell offsets count from the end of the 4 KB header
MAX_CELL = 64 << 20
MAX_DATA = 64 << 20
SEGMENT = 16344                              # most data one segment of a big value holds
REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_MULTI_SZ, REG_QWORD = 1, 2, 3, 4, 7, 11


class HiveError(ValueError):
    pass


def _u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def _u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def _text(raw: bytes, compressed: bool) -> str:
    return raw.decode("cp1252", "replace") if compressed else raw.decode("utf-16-le", "replace")


def decode_value(kind: int, data: bytes):
    """A registry value as a Python value: strings, integers and lists of strings; anything else stays bytes."""
    if kind in (REG_SZ, REG_EXPAND_SZ):
        return data.decode("utf-16-le", "replace").split("\x00")[0]
    if kind == REG_DWORD and len(data) >= 4:
        return _u32(data, 0)
    if kind == REG_QWORD and len(data) >= 8:
        return struct.unpack_from("<Q", data, 0)[0]
    if kind == REG_MULTI_SZ:
        return [s for s in data.decode("utf-16-le", "replace").split("\x00") if s]
    return bytes(data)


class Hive:
    def __init__(self, read, size: int):
        self._read, self.size, self._pages = read, size, {}
        head = self.raw(0, BASE)
        if len(head) < 0x30 or head[:4] != b"regf":
            raise HiveError("This is not a registry file.")
        self.minor = _u32(head, 0x18)
        self.dirty = _u32(head, 4) != _u32(head, 8)
        self.root_off = _u32(head, 0x24)
        self.name = head[0x30:0x70].decode("utf-16-le", "replace").split("\x00")[0]

    # -- bytes
    def raw(self, off: int, n: int) -> bytes:
        if off < 0 or n < 0 or off + n > self.size:
            raise HiveError("The registry file is damaged (a pointer leads outside it).")
        out, pos = [], off
        while pos < off + n:
            pg, o = divmod(pos, PAGE)
            if pg not in self._pages:
                if len(self._pages) > 256:
                    self._pages.clear()
                self._pages[pg] = self._read(pg * PAGE, min(PAGE, self.size - pg * PAGE))
            take = min(PAGE - o, off + n - pos)
            out.append(self._pages[pg][o:o + take])
            pos += take
        return b"".join(out)

    def cell(self, off: int) -> bytes:
        """The contents of an allocated cell (the four size bytes are not included)."""
        if off in (0xFFFFFFFF, 0):
            raise HiveError("The registry file is damaged (an empty pointer was followed).")
        size = struct.unpack("<i", self.raw(BASE + off, 4))[0]
        if size >= 0 or -size < 8 or -size > MAX_CELL:
            raise HiveError("The registry file is damaged (a cell has a bad size).")
        return self.raw(BASE + off + 4, -size - 4)

    def data(self, off: int, size: int) -> bytes:
        if size > MAX_DATA:
            raise HiveError("A registry value is too large to read.")
        d = self.cell(off)
        if d[:2] == b"db" and size > SEGMENT and self.minor >= 4:       # a big value is stored in numbered segments
            lst = self.cell(_u32(d, 4))
            out = bytearray()
            for i in range(min(_u16(d, 2), len(lst) // 4)):
                out += self.cell(_u32(lst, 4 * i))[:SEGMENT]
                if len(out) >= size:
                    break
            return bytes(out[:size])
        return d[:size]

    # -- keys
    def root(self) -> "Key":
        return Key(self, self.root_off)

    def open(self, path: str) -> "Key | None":
        k = self.root()
        for part in [p for p in path.replace("/", "\\").split("\\") if p]:
            k = k.sub(part)
            if k is None:
                return None
        return k


class Key:
    def __init__(self, hive: Hive, off: int):
        d = hive.cell(off)
        if d[:2] != b"nk" or len(d) < 0x4C:
            raise HiveError("The registry file is damaged (a key was expected).")
        self.h, self.off = hive, off
        flags = _u16(d, 2)
        self.nsub, self.sublist, self.nval, self.vallist = _u32(d, 0x14), _u32(d, 0x1C), _u32(d, 0x24), _u32(d, 0x28)
        self.name = _text(d[0x4C:0x4C + _u16(d, 0x48)], bool(flags & 0x20))
        self._subs = None

    def _offsets(self, off: int, depth: int = 0) -> list[int]:
        d = self.h.cell(off)
        sig, n = d[:2], _u16(d, 2)
        if sig in (b"lf", b"lh"):
            return [_u32(d, 4 + 8 * i) for i in range(min(n, (len(d) - 4) // 8))]
        if sig == b"li":
            return [_u32(d, 4 + 4 * i) for i in range(min(n, (len(d) - 4) // 4))]
        if sig == b"ri" and depth < 3:
            return [o for i in range(min(n, (len(d) - 4) // 4)) for o in self._offsets(_u32(d, 4 + 4 * i), depth + 1)]
        raise HiveError("The registry file is damaged (a list of keys was expected).")

    def subkeys(self) -> "list[Key]":
        if self._subs is None:
            self._subs = [Key(self.h, o) for o in self._offsets(self.sublist)][:200000] if self.nsub and self.sublist != 0xFFFFFFFF else []
        return self._subs

    def sub(self, name: str) -> "Key | None":
        want = name.lower()
        return next((k for k in self.subkeys() if k.name.lower() == want), None)

    def values(self) -> dict:
        if not self.nval or self.vallist == 0xFFFFFFFF:
            return {}
        lst = self.h.cell(self.vallist)
        out = {}
        for i in range(min(self.nval, len(lst) // 4)):
            vk = self.h.cell(_u32(lst, 4 * i))
            if vk[:2] != b"vk" or len(vk) < 20:
                continue
            nlen, size, ptr, kind, flags = _u16(vk, 2), _u32(vk, 4), _u32(vk, 8), _u32(vk, 12), _u16(vk, 16)
            name = _text(vk[20:20 + nlen], bool(flags & 1))
            try:
                raw = vk[8:8 + (size & 0x7FFFFFFF)] if size & 0x80000000 else self.h.data(ptr, size) if size else b""
            except HiveError:
                continue                                                # one unreadable value must not hide the rest
            out[name] = decode_value(kind, raw)
        return out


class OfflineReg:
    """The same questions the collector asks a live registry (subkeys(path, view), values(path, view)), answered from a SOFTWARE hive file.
    Paths start with SOFTWARE\\, which is the file itself."""

    def __init__(self, hive: Hive):
        self.hive = hive

    def _key(self, path: str):
        parts = path.split("\\")
        if parts and parts[0].upper() == "SOFTWARE":
            parts = parts[1:]
        return self.hive.open("\\".join(parts))

    def subkeys(self, path, view=64):
        k = self._key(path)
        return None if k is None else [s.name for s in k.subkeys()]

    def values(self, path, view=64):
        k = self._key(path)
        return None if k is None else k.values()
