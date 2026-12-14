"""The app icons of the browser client (home screen, app list, tab), drawn here.

No image file lives in the repository and nothing is downloaded: build.py calls
write() and gets the same bytes on every machine (plain RGB PNG, fixed filter
and zlib level), so the build stays deterministic.

The drawing is the ▓▒░ of the title: three blocks, magenta to cyan, on the page
background. It sits inside the central 60% of the square, so the same picture
also works as a "maskable" icon (Android crops it to a circle or a squircle and
keeps only the central 80%).
"""

from __future__ import annotations

import os
import struct
import zlib

BG = (0x0B, 0x0B, 0x12)
MAGENTA = (0xFF, 0x2E, 0xBD)
CYAN = (0x55, 0xFF, 0xFF)
# name -> size in pixels; the manifest lists the first three, iOS reads apple-touch-icon
SIZES = {"icon-192.png": 192, "icon-512.png": 512, "icon-maskable-512.png": 512, "apple-touch-icon.png": 180}


def _mix(a: tuple[int, int, int], b: tuple[int, int, int], t: float) -> tuple[int, int, int]:
    return tuple(round(x + (y - x) * t) for x, y in zip(a, b))


def pixels(size: int) -> list[bytes]:
    """The rows of the icon, RGB."""
    # three blocks side by side, each a little dimmer than the last (▓ ▒ ░)
    blocks = [(_mix(BG, MAGENTA, 1.0)), _mix(BG, _mix(MAGENTA, CYAN, 0.5), 0.8), _mix(BG, CYAN, 0.6)]
    inner = size * 0.6
    left = (size - inner) / 2
    gap = inner * 0.06
    width = (inner - 2 * gap) / 3
    top, bottom = left + inner * 0.18, left + inner * 0.82
    spans = [(left + i * (width + gap), left + i * (width + gap) + width) for i in range(3)]
    rows = []
    for y in range(size):
        row = bytearray()
        inside_y = top <= y + 0.5 < bottom
        for x in range(size):
            color = BG
            if inside_y:
                for (x0, x1), block in zip(spans, blocks):
                    if x0 <= x + 0.5 < x1:
                        color = block
                        break
            row += bytes(color)
        rows.append(bytes(row))
    return rows


def png(size: int) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    raw = b"".join(b"\x00" + row for row in pixels(size))     # filter 0 on every row
    header = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)   # 8-bit RGB, no interlace
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(raw, 9))
            + chunk(b"IEND", b""))


def write(directory: str) -> list[str]:
    """Write every icon into ``directory``; returns their names."""
    for name, size in SIZES.items():
        with open(os.path.join(directory, name), "wb") as fh:
            fh.write(png(size))
    return list(SIZES)
