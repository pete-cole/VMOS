#!/usr/bin/env python3
"""Prints what firmware sees on an installer disc: boot records, the UDF volume and its partition kind. Read-only; touches only a few sectors.
Usage:  sudo python3 tools/discinfo.py /var/lib/vmos/images/some.iso"""
import struct
import sys

S = 2048


def main(path):
    f = open(path, "rb")
    size = f.seek(0, 2)
    n = size // S

    def sec(i):
        f.seek(i * S)
        return f.read(S)

    print(f"file: {size} bytes = {n} sectors of 2048 ({'whole sectors' if size % S == 0 else 'NOT a whole number of sectors'})")
    s0 = sec(0)
    print("sector 0: MBR signature 55AA" if s0[510:512] == b"\x55\xaa" else "sector 0: no MBR signature", "| GPT header present" if sec(0)[512:520] == b"EFI PART" else "| no GPT header")
    print("-- volume descriptors")
    for i in range(16, 48):
        d = sec(i)
        ident = d[1:6]
        if ident == b"CD001":
            t = d[0]
            extra = ""
            if t == 0:
                extra = d[7:39].rstrip(b"\0").decode("latin1") + f" catalog@{struct.unpack('<I', d[0x47:0x4B])[0]}"
            if t == 1:
                extra = "volume id: " + d[40:72].decode("latin1").strip()
            print(f"  sector {i}: ISO 9660 type {t} {extra}")
            if t == 255:
                continue
        elif ident in (b"BEA01", b"NSR02", b"NSR03", b"TEA01"):
            print(f"  sector {i}: UDF {ident.decode()}")
        else:
            break
    print("-- UDF anchors")
    anchors = []
    for lba in (256, n - 257, n - 1):
        if 0 <= lba < n:
            d = sec(lba)
            tag = struct.unpack("<H", d[:2])[0]
            ok = tag == 2
            print(f"  sector {lba}: {'anchor volume descriptor pointer' if ok else 'no anchor'}")
            if ok:
                anchors.append(d)
    if not anchors:
        print("  no UDF anchor found: firmware cannot read this as UDF")
        return
    ln, loc = struct.unpack("<II", anchors[0][16:24])
    print(f"-- volume descriptor sequence at sector {loc}, {ln // S} sectors")
    for k in range(ln // S):
        d = sec(loc + k)
        tag = struct.unpack("<H", d[:2])[0]
        if tag == 5:
            num, = struct.unpack("<H", d[22:24])
            start, plen = struct.unpack("<II", d[188:196])
            print(f"  partition {num}: contents '{d[25:31].decode('latin1').strip()}' starts at sector {start}, {plen} sectors")
        elif tag == 6:
            bs, = struct.unpack("<I", d[212:216])
            rev, = struct.unpack("<H", d[240:242])
            nmaps, = struct.unpack("<I", d[268:272])
            print(f"  logical volume: block size {bs}, domain '{d[217:239].decode('latin1').strip(chr(0))}', UDF revision {rev >> 8}.{rev & 0xFF:02x}")
            p = 440
            for _ in range(nmaps):
                typ, ln2 = d[p], d[p + 1]
                if typ == 1:
                    print("    partition map: plain (type 1)")
                else:
                    print(f"    partition map: type {typ}, '{d[p + 5:p + 28].decode('latin1').strip(chr(0))}'")
                p += ln2 or 6
        elif tag == 8:
            break


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
