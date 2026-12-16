#!/usr/bin/env python3
"""Generate the norn-trace icon (icons/icon.png, icons/icon.ico) without external assets.

A rounded dark tile with a stylised thread (the «trace») crossing three
vertical lines (the «norns»). Pure stdlib: zlib + struct.
"""
import struct, sys, zlib, math, os

def render(n):
    px = []
    r = n * 0.18
    for y in range(n):
        row = []
        for x in range(n):
            # rounded square mask
            cx = min(max(x + .5, r), n - r); cy = min(max(y + .5, r), n - r)
            d = math.hypot(x + .5 - cx, y + .5 - cy)
            a = max(0.0, min(1.0, r - d + .5))
            col = (24, 32, 48)
            fx, fy = (x + .5) / n, (y + .5) / n
            for lx in (0.3, 0.5, 0.7):
                if abs(fx - lx) < 0.035 and 0.2 < fy < 0.8:
                    col = (150, 170, 200)
            wave = 0.5 + 0.18 * math.sin((fx - 0.15) * math.pi * 2.2)
            if abs(fy - wave) < 0.06 and 0.12 < fx < 0.88:
                col = (240, 170, 40)
            row.append((*col, int(255 * a)))
        px.append(row)
    return px

def png(n):
    raw = b"".join(b"\0" + bytes(c for p in row for c in p) for row in render(n))
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", n, n, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))

def ico(sizes):
    imgs = [png(s) for s in sizes]
    out = struct.pack("<HHH", 0, 1, len(imgs))
    off = 6 + 16 * len(imgs)
    for s, d in zip(sizes, imgs):
        out += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(d), off)
        off += len(d)
    return out + b"".join(imgs)

if __name__ == "__main__":
    d = sys.argv[1]
    open(os.path.join(d, "icon.png"), "wb").write(png(256))
    open(os.path.join(d, "icon.ico"), "wb").write(ico([16, 32, 48, 256]))
