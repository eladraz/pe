#!/usr/bin/env python3
# Writes the binary assets used by fixture.rc into the directory given as the
# only argument: icon.ico (16x16, 32 bpp), cursor.cur (16x16, hotspot 3,5, 1 bpp
# AND mask) and bitmap.bmp (4x2, 8 bpp, two palette entries). The files are
# generated here, so the fixture holds no third party content.
import os
import struct
import sys

out = sys.argv[1]


def info_header(width, height, bpp, size_image, clr_used):
    # BITMAPINFOHEADER (40 bytes); the height is written as given
    return struct.pack('<IiiHHIIiiII', 40, width, height, 1, bpp, 0,
                       size_image, 0, 0, clr_used, 0)


def image_dib(width, height, bpp, xor_pixels, and_mask, palette=b''):
    # DIB of an icon or cursor: the stored height is twice the real height
    body = palette + xor_pixels + and_mask
    clr_used = len(palette) // 4
    return info_header(width, height * 2, bpp, len(xor_pixels) + len(and_mask),
                       clr_used) + body


def xor_rows(width, height, bytes_per_row, value):
    return b''.join(bytes([value]) * bytes_per_row for _ in range(height))


# icon.ico: 16x16, 32 bpp; the AND mask is 4 bytes per row
icon = image_dib(16, 16, 32, xor_rows(16, 16, 64, 0xFF), b'\x00' * 64)
with open(os.path.join(out, 'icon.ico'), 'wb') as f:
    f.write(struct.pack('<HHH', 0, 1, 1) +
            struct.pack('<BBBBHHII', 16, 16, 0, 0, 1, 32, len(icon), 22) +
            icon)

# cursor.cur: the hotspot is in the planes and bitCount fields of the entry
cursor = image_dib(16, 16, 1, xor_rows(16, 16, 4, 0x00), b'\x00' * 64,
                   bytes([0, 0, 0, 0, 255, 255, 255, 0]))
with open(os.path.join(out, 'cursor.cur'), 'wb') as f:
    f.write(struct.pack('<HHH', 0, 2, 1) +
            struct.pack('<BBBBHHII', 16, 16, 0, 0, 3, 5, len(cursor), 22) +
            cursor)

# bitmap.bmp: BITMAPFILEHEADER, BITMAPINFOHEADER, 2 palette entries, pixels
pixels = bytes([0, 1, 0, 0, 1, 1, 0, 0])
palette = bytes([0, 0, 0, 0, 255, 255, 255, 0])
info = info_header(4, 2, 8, len(pixels), 2)
offset = 14 + len(info) + len(palette)
size = offset + len(pixels)
with open(os.path.join(out, 'bitmap.bmp'), 'wb') as f:
    f.write(struct.pack('<2sIHHI', b'BM', size, 0, 0, offset) +
            info + palette + pixels)
