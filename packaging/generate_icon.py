#!/usr/bin/env python3
"""Deterministic pure-stdlib Windows .ico generator faithful to ``web/ui/favicon.svg``.

Renders the Black-Box hardware toggle switch motif from ``favicon.svg`` into a
multi-resolution Windows ICO (16, 32, 48, 64 as 32-bit BGRA DIBs + 128, 256 as PNG)
with zero third-party imaging dependencies so builds stay reproducible in any CI.
"""

from __future__ import annotations

import argparse
import binascii
import math
import struct
import zlib
from pathlib import Path
from typing import List, Sequence, Tuple

RGBA = Tuple[int, int, int, int]

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SVG_PATH = REPO_ROOT / "src" / "astrbot_deadman" / "web" / "ui" / "favicon.svg"
DEFAULT_ICO_PATH = Path(__file__).resolve().with_name("icon.ico")

ICON_SIZES: Tuple[int, ...] = (16, 32, 48, 64, 128, 256)

# Exact color palette matching src/astrbot_deadman/web/ui/favicon.svg
C_OUTER_FILL: RGBA = (0x0B, 0x0C, 0x10, 0xFF)
C_OUTER_STROKE: RGBA = (0x2E, 0x34, 0x42, 0xFF)
C_INNER_FILL: RGBA = (0x10, 0x12, 0x17, 0xFF)
C_INNER_STROKE: RGBA = (0x22, 0x26, 0x30, 0xFF)
C_TICK_STROKE: RGBA = (0x5A, 0x64, 0x7A, 0xFF)
C_HOUSING_FILL: RGBA = (0x07, 0x08, 0x0B, 0xFF)
C_TOGGLE_FILL: RGBA = (0xE0, 0x45, 0x45, 0xFF)
C_TOGGLE_STROKE: RGBA = (0xFF, 0x82, 0x82, 0xFF)
C_GRIP_LINE: RGBA = (0xFF, 0xD6, 0xD6, int(round(0xFF * 0.78)))
C_LED_FILL: RGBA = (0xE0, 0x45, 0x45, 0xFF)


def _blend_over(dst: RGBA, src: RGBA) -> RGBA:
    sr, sg, sb, sa = src
    if sa <= 0:
        return dst
    if sa >= 255:
        return src
    dr, dg, db, da = dst
    af = sa / 255.0
    inv = 1.0 - af
    out_a = af + (da / 255.0) * inv
    if out_a <= 0.0:
        return (0, 0, 0, 0)
    r = (sr * af + dr * (da / 255.0) * inv) / out_a
    g = (sg * af + dg * (da / 255.0) * inv) / out_a
    b = (sb * af + db * (da / 255.0) * inv) / out_a
    return (
        max(0, min(255, int(round(r)))),
        max(0, min(255, int(round(g)))),
        max(0, min(255, int(round(b)))),
        max(0, min(255, int(round(out_a * 255.0)))),
    )


def _sd_rounded_box(
    x: float, y: float, left: float, top: float, w: float, h: float, r: float
) -> float:
    cx = left + w * 0.5
    cy = top + h * 0.5
    dx = abs(x - cx) - (w * 0.5 - r)
    dy = abs(y - cy) - (h * 0.5 - r)
    outside = math.hypot(max(dx, 0.0), max(dy, 0.0))
    inside = min(max(dx, dy), 0.0)
    return outside + inside - r


def _sample_svg_point(x: float, y: float) -> RGBA:
    """Evaluate the 64x64 favicon.svg vector scene at point (x, y)."""
    px: RGBA = (0, 0, 0, 0)

    # 1. Outer chassis rect (x=2, y=2, w=60, h=60, rx=6, stroke=2)
    d_outer = _sd_rounded_box(x, y, 2.0, 2.0, 60.0, 60.0, 6.0)
    if d_outer <= 0.0:
        px = C_OUTER_FILL
    if abs(d_outer) <= 1.0:
        px = _blend_over(px, C_OUTER_STROKE)

    # 2. Inner plate rect (x=7, y=7, w=50, h=50, rx=3, stroke=1)
    d_inner = _sd_rounded_box(x, y, 7.0, 7.0, 50.0, 50.0, 3.0)
    if d_inner <= 0.0:
        px = _blend_over(px, C_INNER_FILL)
    if abs(d_inner) <= 0.5:
        px = _blend_over(px, C_INNER_STROKE)

    # 3. Four corner precision ticks (stroke-width=1.6)
    hw = 0.8
    on_tick = (
        (abs(x - 7.0) <= hw and 7.0 - hw <= y <= 14.0)
        or (abs(y - 7.0) <= hw and 7.0 - hw <= x <= 14.0)
        or (abs(y - 7.0) <= hw and 50.0 <= x <= 57.0 + hw)
        or (abs(x - 57.0) <= hw and 7.0 - hw <= y <= 14.0)
        or (abs(x - 57.0) <= hw and 50.0 <= y <= 57.0 + hw)
        or (abs(y - 57.0) <= hw and 50.0 <= x <= 57.0 + hw)
        or (abs(y - 57.0) <= hw and 7.0 - hw <= x <= 14.0)
        or (abs(x - 7.0) <= hw and 50.0 <= y <= 57.0 + hw)
    )
    if on_tick:
        px = _blend_over(px, C_TICK_STROKE)

    # 4. Recessed toggle housing (x=23, y=14, w=18, h=36, rx=2, stroke=1.2)
    d_housing = _sd_rounded_box(x, y, 23.0, 14.0, 18.0, 36.0, 2.0)
    if d_housing <= 0.0:
        px = _blend_over(px, C_HOUSING_FILL)
    if abs(d_housing) <= 0.6:
        px = _blend_over(px, C_OUTER_STROKE)

    # 5. Mechanical crimson toggle bat (x=26, y=17, w=12, h=15, rx=1.5, stroke=1)
    d_bat = _sd_rounded_box(x, y, 26.0, 17.0, 12.0, 15.0, 1.5)
    if d_bat <= 0.0:
        px = _blend_over(px, C_TOGGLE_FILL)
    if abs(d_bat) <= 0.5:
        px = _blend_over(px, C_TOGGLE_STROKE)

    # 6. Grip lines across toggle bat (y=21.5, 25.5, 29.5; x=29..35, stroke=1)
    if 28.5 <= x <= 35.5:
        for ly in (21.5, 25.5, 29.5):
            if abs(y - ly) <= 0.5:
                px = _blend_over(px, C_GRIP_LINE)
                break

    # 7. Armed indicator LED (cx=49, cy=15, r=2.8)
    if math.hypot(x - 49.0, y - 15.0) <= 2.8:
        px = _blend_over(px, C_LED_FILL)

    return px


def render_rgba(size: int, *, supersample: int = 2) -> bytes:
    """Render an RGBA pixel buffer (size x size x 4 bytes) of the hardware switch icon."""
    out = bytearray(size * size * 4)
    ss = max(1, supersample)
    inv_ss2 = 1.0 / (ss * ss)
    scale = 64.0 / float(size)
    idx = 0
    for py in range(size):
        for px in range(size):
            if ss == 1:
                r, g, b, a = _sample_svg_point((px + 0.5) * scale, (py + 0.5) * scale)
            else:
                ar = ag = ab = aa = 0.0
                for sy in range(ss):
                    wy = (py + (sy + 0.5) / ss) * scale
                    for sx in range(ss):
                        wx = (px + (sx + 0.5) / ss) * scale
                        sr, sg, sb, sa = _sample_svg_point(wx, wy)
                        ar += sr * sa
                        ag += sg * sa
                        ab += sb * sa
                        aa += sa
                avg_a = aa * inv_ss2
                if avg_a <= 0.0:
                    r = g = b = a = 0
                else:
                    r = max(0, min(255, int(round((ar * inv_ss2) / avg_a))))
                    g = max(0, min(255, int(round((ag * inv_ss2) / avg_a))))
                    b = max(0, min(255, int(round((ab * inv_ss2) / avg_a))))
                    a = max(0, min(255, int(round(avg_a))))
            out[idx] = r
            out[idx + 1] = g
            out[idx + 2] = b
            out[idx + 3] = a
            idx += 4
    return bytes(out)


def _png_chunk(tag: bytes, data: bytes) -> bytes:
    crc = binascii.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)


def encode_png(size: int, rgba: bytes) -> bytes:
    """Encode an RGBA square buffer to a standards-compliant PNG byte string."""
    stride = size * 4
    raw = bytearray()
    for y in range(size):
        raw.append(0)  # filter type 0 (None)
        start = y * stride
        raw.extend(rgba[start : start + stride])
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=9)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


def encode_bmp_dib(size: int, rgba: bytes) -> bytes:
    """Encode an RGBA square buffer as a 32-bit BGRA ICO DIB (XOR + AND masks)."""
    xor_rows = bytearray()
    and_stride = ((size + 31) // 32) * 4
    and_rows = bytearray(and_stride * size)
    stride = size * 4
    for row_idx, y in enumerate(range(size - 1, -1, -1)):
        base = y * stride
        for x in range(size):
            r = rgba[base + x * 4]
            g = rgba[base + x * 4 + 1]
            b = rgba[base + x * 4 + 2]
            a = rgba[base + x * 4 + 3]
            xor_rows.extend((b, g, r, a))
            if a == 0:
                and_rows[row_idx * and_stride + (x // 8)] |= 0x80 >> (x % 8)

    image_bytes = bytes(xor_rows) + bytes(and_rows)
    header = struct.pack(
        "<IiiHHIIiiII",
        40,  # biSize
        size,  # biWidth
        size * 2,  # biHeight (XOR + AND masks)
        1,  # biPlanes
        32,  # biBitCount
        0,  # BI_RGB
        len(image_bytes),  # biSizeImage
        0,
        0,
        0,
        0,
    )
    return header + image_bytes


def build_ico_bytes(sizes: Sequence[int] = ICON_SIZES) -> bytes:
    """Build a multi-resolution Windows .ico file payload."""
    blobs: List[Tuple[int, bytes]] = []
    for sz in sizes:
        ss = 2 if sz <= 64 else 1
        rgba = render_rgba(sz, supersample=ss)
        payload = encode_bmp_dib(sz, rgba) if sz <= 64 else encode_png(sz, rgba)
        blobs.append((sz, payload))

    header = struct.pack("<HHH", 0, 1, len(blobs))
    offset = 6 + 16 * len(blobs)
    entries = bytearray()
    data_chunks = bytearray()
    for sz, payload in blobs:
        w_byte = 0 if sz >= 256 else sz
        h_byte = 0 if sz >= 256 else sz
        entries.extend(
            struct.pack(
                "<BBBBHHII",
                w_byte,
                h_byte,
                0,  # color count
                0,  # reserved
                1,  # planes
                32,  # bit count
                len(payload),
                offset,
            )
        )
        data_chunks.extend(payload)
        offset += len(payload)
    return header + bytes(entries) + bytes(data_chunks)


def generate_icon(
    output_path: Path = DEFAULT_ICO_PATH,
    *,
    svg_source: Path = DEFAULT_SVG_PATH,
) -> Path:
    """Validate ``favicon.svg`` presence and write the multi-resolution ``icon.ico``."""
    if not svg_source.is_file():
        raise FileNotFoundError(f"Expected favicon.svg at {svg_source}")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    ico_bytes = build_ico_bytes()
    output_path.write_bytes(ico_bytes)
    return output_path


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate Windows icon.ico from favicon.svg.")
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=DEFAULT_ICO_PATH,
        help="Destination .ico path (default: packaging/icon.ico).",
    )
    parser.add_argument(
        "--svg",
        type=Path,
        default=DEFAULT_SVG_PATH,
        help="Source favicon.svg path.",
    )
    args = parser.parse_args(argv)
    out = generate_icon(args.output, svg_source=args.svg)
    print(f"Generated {out} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
