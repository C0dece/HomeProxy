"""Generate HomeProxy application icons (PNG + multi-size ICO) from the Brand.svelte emblem."""

from __future__ import annotations

import math
import os
import struct
import zlib
from pathlib import Path


def dist_segment(px: float, py: float, x1: float, y1: float, x2: float, y2: float) -> float:
    dx, dy = x2 - x1, y2 - y1
    len_sq = dx * dx + dy * dy
    if len_sq == 0:
        return math.hypot(px - x1, py - y1)
    t = max(0.0, min(1.0, ((px - x1) * dx + (py - y1) * dy) / len_sq))
    return math.hypot(px - (x1 + t * dx), py - (y1 + t * dy))


def sdf_round_rect(px: float, py: float, cx: float, cy: float, hx: float, hy: float, r: float) -> float:
    dx = abs(px - cx) - (hx - r)
    dy = abs(py - cy) - (hy - r)
    return math.hypot(max(dx, 0.0), max(dy, 0.0)) + min(max(dx, dy), 0.0) - r


def blend(dst: tuple[float, float, float, float], src: tuple[float, float, float, float]) -> tuple[float, float, float, float]:
    sr, sg, sb, sa = src
    dr, dg, db, da = dst
    out_a = sa + da * (1.0 - sa)
    if out_a <= 1e-6:
        return (0.0, 0.0, 0.0, 0.0)
    r = (sr * sa + dr * da * (1.0 - sa)) / out_a
    g = (sg * sa + dg * da * (1.0 - sa)) / out_a
    b = (sb * sa + db * da * (1.0 - sa)) / out_a
    return (r, g, b, out_a)


def sample_brand(u: float, v: float) -> tuple[float, float, float, float]:
    # Coordinate system 0..32 matching packages/ui/Brand.svelte
    px, py = u * 32.0, v * 32.0
    col = (0.0, 0.0, 0.0, 0.0)

    # Background rounded rect: x=0.75..31.25, y=0.75..31.25, rx=8.25 -> center 16, half 15.25
    d_bg = sdf_round_rect(px, py, 16.0, 16.0, 15.25, 15.25, 8.25)
    bg_alpha = max(0.0, min(1.0, 0.5 - d_bg * 2.0))
    if bg_alpha > 0.0:
        col = blend(col, (0x16 / 255.0, 0x16 / 255.0, 0x1A / 255.0, bg_alpha))

    # Border stroke: width=1.5 around edge
    d_stroke = abs(d_bg) - 0.75
    stroke_alpha = max(0.0, min(1.0, 0.5 - d_stroke * 2.0))
    if stroke_alpha > 0.0:
        col = blend(col, (1.0, 1.0, 1.0, 0.18 * stroke_alpha))

    # Emerald branch: (13.5, 16) -> (17.5, 21.5) -> (24, 21.5), stroke-width=2 -> r=1.0
    d_em = min(
        dist_segment(px, py, 13.5, 16.0, 17.5, 21.5),
        dist_segment(px, py, 17.5, 21.5, 24.0, 21.5),
    ) - 1.05
    d_em = min(d_em, math.hypot(px - 24.0, py - 21.5) - 1.9)
    em_alpha = max(0.0, min(1.0, 0.5 - d_em * 2.0))
    if em_alpha > 0.0:
        col = blend(col, (0x10 / 255.0, 0xB9 / 255.0, 0x81 / 255.0, em_alpha))

    # White branch: (8, 16) -> (13.5, 16) -> (17.5, 10.5) -> (24, 10.5), stroke-width=2 -> r=1.0
    d_wh = min(
        dist_segment(px, py, 8.0, 16.0, 13.5, 16.0),
        dist_segment(px, py, 13.5, 16.0, 17.5, 10.5),
        dist_segment(px, py, 17.5, 10.5, 24.0, 10.5),
    ) - 1.05
    d_wh = min(
        d_wh,
        math.hypot(px - 8.0, py - 16.0) - 2.1,
        math.hypot(px - 24.0, py - 10.5) - 1.9,
    )
    wh_alpha = max(0.0, min(1.0, 0.5 - d_wh * 2.0))
    if wh_alpha > 0.0:
        col = blend(col, (0xF4 / 255.0, 0xF4 / 255.0, 0xF5 / 255.0, wh_alpha))

    return col


def render_rgba_rows(size: int, ss: int = 4) -> list[list[tuple[int, int, int, int]]]:
    grid: list[list[tuple[int, int, int, int]]] = []
    inv = 1.0 / (size * ss)
    samples = ss * ss
    for y in range(size):
        row: list[tuple[int, int, int, int]] = []
        for x in range(size):
            ar = ag = ab = aa = 0.0
            for sy in range(ss):
                v = (y * ss + sy + 0.5) * inv
                for sx in range(ss):
                    u = (x * ss + sx + 0.5) * inv
                    r, g, b, a = sample_brand(u, v)
                    ar += r * a
                    ag += g * a
                    ab += b * a
                    aa += a
            aa /= samples
            if aa > 1e-6:
                r_byte = max(0, min(255, round((ar / samples / aa) * 255.0)))
                g_byte = max(0, min(255, round((ag / samples / aa) * 255.0)))
                b_byte = max(0, min(255, round((ab / samples / aa) * 255.0)))
                a_byte = max(0, min(255, round(aa * 255.0)))
            else:
                r_byte = g_byte = b_byte = a_byte = 0
            row.append((r_byte, g_byte, b_byte, a_byte))
        grid.append(row)
    return grid


def encode_png(size: int, grid: list[list[tuple[int, int, int, int]]]) -> bytes:
    rows = bytearray()
    for row in grid:
        rows.append(0)
        for r, g, b, a in row:
            rows.extend((r, g, b, a))

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(rows), 9)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def encode_ico_dib(size: int, grid: list[list[tuple[int, int, int, int]]]) -> bytes:
    # Classic 32-bit BGRA DIB (BITMAPINFOHEADER + bottom-up BGRA pixels + 1-bpp AND mask)
    header = struct.pack("<IIIHHIIIIII", 40, size, size * 2, 1, 32, 0, size * size * 4, 0, 0, 0, 0)
    pixels = bytearray()
    for row in reversed(grid):
        for r, g, b, a in row:
            pixels.extend((b, g, r, a))
    and_stride = ((size + 31) // 32) * 4
    and_mask = bytes(and_stride * size)
    return header + bytes(pixels) + and_mask


def build_ico(frames: dict[int, bytes]) -> bytes:
    sizes = sorted(frames.keys())
    header = struct.pack("<HHH", 0, 1, len(sizes))
    offset = 6 + 16 * len(sizes)
    entries = bytearray()
    payload = bytearray()
    for size in sizes:
        data = frames[size]
        w_byte = 0 if size >= 256 else size
        h_byte = 0 if size >= 256 else size
        entries.extend(struct.pack("<BBBBHHII", w_byte, h_byte, 0, 0, 1, 32, len(data), offset))
        payload.extend(data)
        offset += len(data)
    return header + bytes(entries) + bytes(payload)


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    grids = {
        16: render_rgba_rows(16, ss=4),
        32: render_rgba_rows(32, ss=4),
        48: render_rgba_rows(48, ss=4),
        256: render_rgba_rows(256, ss=3),
    }
    png_256 = encode_png(256, grids[256])
    ico_bytes = build_ico({
        16: encode_ico_dib(16, grids[16]),
        32: encode_ico_dib(32, grids[32]),
        48: encode_ico_dib(48, grids[48]),
        256: png_256,
    })
    targets = [
        root / "apps" / "client" / "src-tauri" / "icons",
        root / "apps" / "admin" / "src-tauri" / "icons",
    ]
    for folder in targets:
        os.makedirs(folder, exist_ok=True)
        (folder / "icon.png").write_bytes(png_256)
        (folder / "icon.ico").write_bytes(ico_bytes)
        print(f"Wrote icons in {folder} (png={len(png_256)}B, ico={len(ico_bytes)}B)")


if __name__ == "__main__":
    main()
