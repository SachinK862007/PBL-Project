"""Generate SecureBrowse's shield toolbar icons as PNGs with no dependencies.

Chrome requires raster icons, so this script renders a rounded blue tile with a
white shield glyph directly into a PNG using only the standard library.

    .venv\\Scripts\\python.exe scripts\\make_icons.py
"""

from __future__ import annotations

import itertools
import struct
import zlib
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent.parent / "extension" / "assets" / "icons"
SIZES = (16, 32, 48, 128)

# Brand blues from the design token --primary / --gradient-primary.
TOP_COLOR = (86, 122, 255)
BOTTOM_COLOR = (46, 74, 200)
SHIELD_COLOR = (247, 250, 255)


def _lerp(a: int, b: int, t: float) -> int:
    return round(a + (b - a) * t)


def _rounded_alpha(x: float, y: float, size: int, radius: float) -> float:
    """Supersampled rounded-square coverage in [0, 1]."""
    left, top = radius, radius
    right, bottom = size - radius, size - radius
    cx = min(max(x, left), right)
    cy = min(max(y, top), bottom)
    distance = ((x - cx) ** 2 + (y - cy) ** 2) ** 0.5
    if distance <= radius:
        return 1.0
    if distance >= radius + 1.0:
        return 0.0
    return radius + 1.0 - distance


def _shield_inside(x: float, y: float, size: int) -> bool:
    """Point-in-shield test for a classic shield silhouette."""
    cx = size / 2.0
    width = size * 0.52
    top_y = size * 0.24
    straight_bottom = size * 0.56
    tip_y = size * 0.80

    dx = abs(x - cx)
    if y < top_y or y > tip_y:
        return False

    # Slight inward curve at the shoulders.
    if y <= straight_bottom:
        half = width / 2
        # Round the top corners.
        corner_r = size * 0.10
        if y < top_y + corner_r:
            cy = top_y + corner_r
            if dx <= half - corner_r:
                return True
            return ((dx - (half - corner_r)) ** 2 + (cy - y) ** 2) ** 0.5 <= corner_r
        return dx <= half

    # Taper to the tip.
    t = (y - straight_bottom) / (tip_y - straight_bottom)
    half = (width / 2) * (1.0 - t) ** 0.85
    return dx <= max(half, 0.2)


def _check_inside(x: float, y: float, size: int) -> bool:
    """Checkmark stroke inside the shield."""
    thickness = max(1.3, size * 0.075)
    points = [
        (size * 0.40, size * 0.50),
        (size * 0.47, size * 0.58),
        (size * 0.61, size * 0.42),
    ]
    for (x1, y1), (x2, y2) in itertools.pairwise(points):
        dx, dy = x2 - x1, y2 - y1
        length_sq = dx * dx + dy * dy
        if length_sq == 0:
            continue
        t = max(0.0, min(1.0, ((x - x1) * dx + (y - y1) * dy) / length_sq))
        px, py = x1 + t * dx, y1 + t * dy
        if ((x - px) ** 2 + (y - py) ** 2) ** 0.5 <= thickness:
            return True
    return False


def render(size: int) -> bytes:
    """Return raw RGBA rows for one icon size."""
    supersample = 4 if size <= 48 else 2
    radius = max(2.0, size * 0.22)
    rows = bytearray()

    for py in range(size):
        rows.append(0)  # PNG filter type: none
        for px in range(size):
            coverage = 0.0
            shield_cov = 0.0
            check_cov = 0.0
            for sy in range(supersample):
                for sx in range(supersample):
                    x = px + (sx + 0.5) / supersample
                    y = py + (sy + 0.5) / supersample
                    coverage += _rounded_alpha(x, y, size, radius)
                    if _shield_inside(x, y, size):
                        shield_cov += 1.0
                        if _check_inside(x, y, size):
                            check_cov += 1.0
            total = float(supersample * supersample)
            alpha = coverage / total
            shield = shield_cov / total
            check = check_cov / total

            t = py / max(1, size - 1)
            r = _lerp(TOP_COLOR[0], BOTTOM_COLOR[0], t)
            g = _lerp(TOP_COLOR[1], BOTTOM_COLOR[1], t)
            b = _lerp(TOP_COLOR[2], BOTTOM_COLOR[2], t)

            if check > 0:
                # Checkmark uses the tile colour so it reads as a knockout.
                r, g, b = _lerp(r, BOTTOM_COLOR[0], 0.85), _lerp(g, BOTTOM_COLOR[1], 0.85), _lerp(b, BOTTOM_COLOR[2], 0.85)
            elif shield > 0:
                r = _lerp(r, SHIELD_COLOR[0], shield)
                g = _lerp(g, SHIELD_COLOR[1], shield)
                b = _lerp(b, SHIELD_COLOR[2], shield)

            a = round(alpha * 255)
            rows.extend((r, g, b, a))
    return bytes(rows)


def write_png(path: Path, size: int, raw: bytes) -> None:
    def chunk(tag: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + tag
            + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    header = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    png = b"\x89PNG\r\n\x1a\n"
    png += chunk(b"IHDR", header)
    png += chunk(b"IDAT", zlib.compress(raw, 9))
    png += chunk(b"IEND", b"")
    path.write_bytes(png)


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for size in SIZES:
        target = OUT_DIR / f"icon{size}.png"
        write_png(target, size, render(size))
        print(f"wrote {target.relative_to(OUT_DIR.parent.parent.parent)} ({target.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
