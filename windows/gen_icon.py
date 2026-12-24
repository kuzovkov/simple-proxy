#!/usr/bin/env python3
"""Генератор app.ico для simpleproxy_win (16/32/48 px): тёмно-синий фон, зелёный play-треугольник."""
import struct, zlib, sys

def make_png_like_dib(size):
    # BGRA без сжатия (BITMAPINFOHEADER biHeight = 2*size -> XOR+AND mask)
    px = bytearray()
    mask = bytearray()
    cx = cy = size / 2.0
    r = size * 0.46
    for y in range(size):          # строки сверху вниз для DIB нужно снизу вверх
        row = bytearray()
        for x in range(size):
            # круглая иконка: фон прозрачен за кругом
            inside = (x + 0.5 - cx) ** 2 + (y + 0.5 - cy) ** 2 <= r * r
            if not inside:
                row += b"\x00\x00\x00\x00"
                continue
            # play-треугольник (зелёный) поверх тёмно-синего фона
            tx0, tx1 = size * 0.34, size * 0.74
            ty = size * 0.28
            th = size * 0.44
            # правый скос треугольника
            t_in = (x >= tx0 and x <= tx1 and
                    abs(y - (ty + th / 2)) <= (th / 2) * max(0.0, 1.0 - (x - tx0) / (tx1 - tx0)))
            if t_in:
                row += bytes((0x3c, 0x8b, 0x2e, 0xff))   # green BGRA
            else:
                row += bytes((0x5c, 0x3a, 0x24, 0xff))   # dark blue #243a5c
        px = row + px  # снизу вверх
    for y in range(size):
        row = bytearray()
        for x in range(size):
            row += b"\x00" * ((size + 31) // 32 * 4)
        # AND-маска все 0 => использовать альфа-канал
        mask = b"\x00" * ((size + 7) // 8 * 4 if False else 0)
    # маска: все нули, выровненная по 4 байта
    stride = ((size + 31) // 32) * 4
    mask = b"\x00" * (stride * size)
    dib = struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0, 0, 0, 0, 0, 0) + bytes(px) + mask
    return dib

def main(out):
    sizes = [16, 32, 48]
    dibs = [make_png_like_dib(s) for s in sizes]
    nd = len(sizes)
    size_of_dir = 6 + 16 * nd
    offset = size_of_dir
    out_bytes = struct.pack("<HHH", 0, 1, nd)
    img_data = b""
    for s, dib in zip(sizes, dibs):
        w = s if s < 256 else 0
        h = s if s < 256 else 0
        out_bytes += struct.pack("<BBBBHHII", w, h, 0, 0, 1, 32, len(dib), offset)
        img_data += dib
        offset += len(dib)
    with open(out, "wb") as f:
        f.write(out_bytes + img_data)
    print("wrote", out)

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "app.ico")
