"""Builds Windows registry hive files, so the hive reader can be tried without a Windows machine.

The layout follows the published format (regf header, one hbin, nk / vk / lf / lh / li / ri / db cells). It is also what the reader was
checked against in a different way: a real Windows 7 SOFTWARE hive (117,000 keys, 194,000 values) read by both this reader and another
independent one gave identical answers. The builder lets the odd shapes be written on purpose: every kind of key list, names stored two
ways, values kept inline, and a value big enough to be split into segments.

A tree is a dict: {"Key": {"@values": {"name": value}, "Child": {...}}}. A value is str (REG_SZ), int (DWORD), bytes (BINARY) or list (MULTI_SZ).
"""
import struct

BASE = 0x1000


class Builder:
    def __init__(self, minor=5):
        self.buf = bytearray(0x20)              # the hbin header occupies the first 32 bytes of the bin
        self.minor = minor
        self.depth_kinds = ("lh", "lf", "li")
        self.sk, self.nkeys, self.kids = 0, 0, []

    def alloc(self, data: bytes) -> int:
        size = (len(data) + 4 + 7) & ~7
        off = len(self.buf)
        self.buf += struct.pack("<i", -size) + data + b"\0" * (size - 4 - len(data))
        return off

    @staticmethod
    def _name(name: str):
        try:
            return name.encode("ascii"), 0x20
        except UnicodeEncodeError:
            return name.encode("utf-16-le"), 0

    def _value(self, name: str, val) -> int:
        if isinstance(val, bool) or isinstance(val, int):
            kind, data = 4, struct.pack("<I", val)
        elif isinstance(val, str):
            kind, data = 1, (val + "\0").encode("utf-16-le")
        elif isinstance(val, list):
            kind, data = 7, ("\0".join(val) + "\0\0").encode("utf-16-le")
        else:
            kind, data = 3, bytes(val)
        raw, nflag = self._name(name)
        flags = 1 if nflag else 0
        if len(data) <= 4 and data:
            size, ptr = 0x80000000 | len(data), int.from_bytes(data.ljust(4, b"\0"), "little")
        elif len(data) > 16344 and self.minor >= 4:
            segs = [self.alloc(data[i:i + 16344]) for i in range(0, len(data), 16344)]
            lst = self.alloc(b"".join(struct.pack("<I", s) for s in segs))
            ptr, size = self.alloc(b"db" + struct.pack("<HI", len(segs), lst)), len(data)
        else:
            size, ptr = len(data), self.alloc(data) if data else 0xFFFFFFFF
        return self.alloc(b"vk" + struct.pack("<HIIIHH", len(raw), size, ptr, kind, flags, 0) + raw)

    def _list(self, offs, names, depth):
        kind = self.depth_kinds[depth % len(self.depth_kinds)]
        if len(offs) > 500:                                                  # many keys: an index of lists
            chunks = [self._list(offs[i:i + 400], names[i:i + 400], depth) for i in range(0, len(offs), 400)]
            return self.alloc(b"ri" + struct.pack("<H", len(chunks)) + b"".join(struct.pack("<I", c) for c in chunks))
        if kind == "li":
            return self.alloc(b"li" + struct.pack("<H", len(offs)) + b"".join(struct.pack("<I", o) for o in offs))
        return self.alloc(kind.encode() + struct.pack("<H", len(offs)) + b"".join(struct.pack("<II", o, 0) for o in offs))

    def key(self, name: str, tree: dict, parent=0, depth=0, root=False) -> int:
        vals = tree.get("@values", {})
        kids = sorted(k for k in tree if k != "@values")
        koffs = [self.key(k, tree[k], depth=depth + 1) for k in kids]
        sub = self._list(koffs, kids, depth) if koffs else 0xFFFFFFFF
        voffs = [self._value(n, v) for n, v in vals.items()]
        vl = self.alloc(b"".join(struct.pack("<I", o) for o in voffs)) if voffs else 0xFFFFFFFF
        raw, nflag = self._name(name)
        flags = nflag | (0x0C if root else 0)
        nk = bytearray(76)
        nk[0:2] = b"nk"
        struct.pack_into("<H", nk, 2, flags)
        struct.pack_into("<I", nk, 16, parent)
        struct.pack_into("<I", nk, 20, len(koffs))
        struct.pack_into("<I", nk, 28, sub)
        struct.pack_into("<I", nk, 32, 0xFFFFFFFF)
        struct.pack_into("<I", nk, 36, len(voffs))
        struct.pack_into("<I", nk, 40, vl)
        struct.pack_into("<I", nk, 44, self.sk or 0xFFFFFFFF)                  # the security record every key shares (hivex wants a real one before it will add a key)
        struct.pack_into("<I", nk, 48, 0xFFFFFFFF)
        struct.pack_into("<H", nk, 72, len(raw))
        nk += raw
        off = self.alloc(nk)
        self.nkeys += 1
        self.kids.append((off, koffs))
        return off

    def build(self, tree: dict, dirty=False) -> bytes:
        here = len(self.buf)
        self.sk = self.alloc(b"sk\0\0" + struct.pack("<III", here, here, 1) + struct.pack("<I", 20) + b"\x01\x00\x04\x80" + b"\0" * 16)
        root = self.key("ROOT", tree, root=True)
        struct.pack_into("<I", self.buf, self.sk + 4 + 12, self.nkeys)           # how many keys use it
        for parent, kids in self.kids:                                         # every key knows its parent (children are built first, so this is filled in afterwards)
            for k in kids:
                struct.pack_into("<I", self.buf, k + 4 + 16, parent)
        body = bytes(self.buf)
        used = len(body)
        size = (used + 0xFFF) & ~0xFFF
        body = body.ljust(size, b"\0")
        if size > used:                                                        # the rest of the last page is one FREE block (a positive length), as in a real hive
            body = body[:used] + struct.pack("<i", size - used) + body[used + 4:]
        body = b"hbin" + struct.pack("<II", 0, size) + body[12:]
        head = bytearray(BASE)
        head[0:4] = b"regf"
        struct.pack_into("<II", head, 4, 7, 6 if dirty else 7)                 # the two sequence numbers differ in a hive with unwritten changes
        struct.pack_into("<IIII", head, 0x14, 1, self.minor, 0, 1)
        struct.pack_into("<II", head, 0x24, root, size)
        head[0x30:0x30 + 16] = "SOFTWARE".encode("utf-16-le")
        sum_ = 0
        for i in range(0, 0x1FC, 4):                                           # the header checksum real tools (hivex, Windows) insist on: XOR of the first 127 words
            sum_ ^= struct.unpack_from("<I", head, i)[0]
        struct.pack_into("<I", head, 0x1FC, sum_)
        return bytes(head) + body


def build(tree: dict, **kw) -> bytes:
    dirty = kw.pop("dirty", False)
    return Builder(**kw).build(tree, dirty=dirty)


def reader(blob: bytes):
    """What Hive wants: read(offset, n) and the size."""
    return (lambda off, n: blob[off:off + n]), len(blob)
