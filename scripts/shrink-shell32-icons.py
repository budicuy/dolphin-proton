#!/usr/bin/env python3
"""Replace Wine shell32 desktop .ico assets with valid 198-byte 16x16 1-bit icons."""

from __future__ import annotations

import argparse
from pathlib import Path
import struct


def make_minimal_ico() -> bytes:
    """Return a valid 198-byte 16x16 1-bit monochrome Windows ICO image."""
    # ICONDIR (6 bytes): reserved=0, type=1 (icon), count=1
    icondir = struct.pack("<HHH", 0, 1, 1)
    # BITMAPINFOHEADER (40 bytes): height=32 (16px XOR + 16px AND)
    bmp_header = struct.pack(
        "<IiiHHIIiiII",
        40,  # biSize
        16,  # biWidth
        32,  # biHeight (2 * 16)
        1,   # biPlanes
        1,   # biBitCount
        0,   # biCompression (BI_RGB)
        128, # biSizeImage (64B XOR + 64B AND)
        0,   # biXPelsPerMeter
        0,   # biYPelsPerMeter
        2,   # biClrUsed
        0,   # biClrImportant
    )
    # 2-entry palette (black, white) = 8 bytes
    palette = struct.pack("<II", 0x00000000, 0x00FFFFFF)
    # XOR mask (16 rows * 4 bytes) + AND mask (16 rows * 4 bytes, transparent)
    xor_mask = b"\x00" * 64
    and_mask = b"\xff" * 64
    image_data = bmp_header + palette + xor_mask + and_mask
    # ICONDIRENTRY (16 bytes)
    entry = struct.pack(
        "<BBBBHHII",
        16,  # bWidth
        16,  # bHeight
        2,   # bColorCount
        0,   # bReserved
        1,   # wPlanes
        1,   # wBitCount
        len(image_data),  # dwBytesInRes (176)
        6 + 16,           # dwImageOffset (22)
    )
    return icondir + entry + image_data


def shrink_shell32_icons(resources_dir: Path, dry_run: bool = False) -> dict[str, int]:
    """Replace all top-level *.ico files in resources_dir with minimal 198-byte ICOs."""
    if not resources_dir.is_dir():
        raise FileNotFoundError(f"shell32 resources directory not found: {resources_dir}")

    ico_files = [
        p for p in sorted(resources_dir.iterdir()) if p.is_file() and p.suffix.lower() == ".ico"
    ]
    if not ico_files:
        raise ValueError(f"No .ico files found in {resources_dir}")

    minimal_ico = make_minimal_ico()
    before_bytes = 0
    after_bytes = 0
    for path in ico_files:
        before_bytes += path.stat().st_size
        after_bytes += len(minimal_ico)
        if not dry_run:
            path.write_bytes(minimal_ico)

    return {
        "count": len(ico_files),
        "before_bytes": before_bytes,
        "after_bytes": after_bytes,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Replace Wine shell32/resources/*.ico files with 198-byte minimal icons."
    )
    parser.add_argument(
        "resources_dir",
        type=Path,
        help="Path to wine-cachyos/dlls/shell32/resources",
    )
    parser.add_argument("--dry-run", action="store_true", help="Report savings without modifying")
    args = parser.parse_args(argv)

    stats = shrink_shell32_icons(args.resources_dir, dry_run=args.dry_run)
    action = "would shrink" if args.dry_run else "shrunk"
    print(
        f"[shell32-icons] {action} {stats['count']} icons: "
        f"{stats['before_bytes'] / 1048576:.2f} MiB -> {stats['after_bytes'] / 1024:.1f} KiB"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
