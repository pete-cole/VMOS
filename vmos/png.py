"""Tiny PPM -> PNG converter (QEMU screendump gives PPM). Pure standard library."""
import struct
import zlib


def parse_ppm(data: bytes):
    if data[:2] != b"P6":
        raise ValueError("not a P6 PPM")
    parts, pos = [], 2
    while len(parts) < 3:                      # width height maxval, possibly with comments
        while data[pos:pos + 1].isspace():
            pos += 1
        if data[pos:pos + 1] == b"#":
            pos = data.index(b"\n", pos)
            continue
        end = pos
        while not data[end:end + 1].isspace():
            end += 1
        parts.append(int(data[pos:end]))
        pos = end
    w, h, _ = parts
    return w, h, data[pos + 1:pos + 1 + w * h * 3]


def stats(ppm: bytes):
    """(approx. non-black pixel count, checksum): enough to tell whether a guest is drawing and whether the picture is changing."""
    _, _, px = parse_ppm(ppm)
    step = 7                                                    # sample every 7th pixel; exactness is not needed
    nonblack = sum(1 for i in range(0, len(px) - 2, 3 * step) if px[i:i + 3] != b"\x00\x00\x00")
    return nonblack * step, zlib.crc32(px)


def ppm_to_png(ppm: bytes) -> bytes:
    w, h, px = parse_ppm(ppm)
    raw = b"".join(b"\x00" + px[y * w * 3:(y + 1) * w * 3] for y in range(h))

    def chunk(t, d):
        c = struct.pack(">I", len(d)) + t + d
        return c + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)

    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw, 1)) + chunk(b"IEND", b"")
