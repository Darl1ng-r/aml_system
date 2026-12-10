#!/usr/bin/env python3
"""
AML Sentinel — Static Image Optimization Pipeline (AVIF + Responsive 640w WebP/AVIF)
====================================================================================
Generates modern AVIF and responsive mobile (640px wide) WebP/AVIF variants for all
editorial raster images under `static/images/` using system `magick` and `avifenc`.
"""

from __future__ import annotations

import pathlib
import shutil
import subprocess  # nosec B404  # fixed local build-time CLI binaries only
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
IMAGES_DIR = ROOT / "static" / "images"
RESPONSIVE_WIDTH = 640


def optimize_all_images() -> list[dict[str, object]]:
    magick_bin = shutil.which("magick")
    avifenc_bin = shutil.which("avifenc")
    if not magick_bin or not avifenc_bin:
        raise RuntimeError("Both 'magick' and 'avifenc' are required to optimize images.")

    results: list[dict[str, object]] = []
    sources = sorted(
        p for p in IMAGES_DIR.glob("*.jpg")
        if not p.stem.endswith(f"-{RESPONSIVE_WIDTH}w")
    )
    for jpg_path in sources:
        stem = jpg_path.stem
        avif_full = IMAGES_DIR / f"{stem}.avif"
        webp_640 = IMAGES_DIR / f"{stem}-{RESPONSIVE_WIDTH}w.webp"
        avif_640 = IMAGES_DIR / f"{stem}-{RESPONSIVE_WIDTH}w.avif"
        tmp_png_640 = IMAGES_DIR / f".{stem}-{RESPONSIVE_WIDTH}w.tmp.png"

        try:
            # 1. Full-resolution AVIF from JPEG source
            subprocess.run(  # nosec B603
                [avifenc_bin, "--min", "24", "--max", "36", "--speed", "6", str(jpg_path), str(avif_full)],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            # 2. Responsive 640w PNG intermediate -> WebP & AVIF
            subprocess.run(  # nosec B603
                [magick_bin, str(jpg_path), "-resize", f"{RESPONSIVE_WIDTH}x>", "-strip", str(tmp_png_640)],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            subprocess.run(  # nosec B603
                [magick_bin, str(tmp_png_640), "-quality", "80", str(webp_640)],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            subprocess.run(  # nosec B603
                [avifenc_bin, "--min", "26", "--max", "38", "--speed", "6", str(tmp_png_640), str(avif_640)],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        finally:
            if tmp_png_640.exists():
                tmp_png_640.unlink()

        webp_full = IMAGES_DIR / f"{stem}.webp"
        results.append(
            {
                "name": stem,
                "jpg_bytes": jpg_path.stat().st_size,
                "webp_bytes": webp_full.stat().st_size if webp_full.exists() else 0,
                "avif_bytes": avif_full.stat().st_size,
                "webp_640w_bytes": webp_640.stat().st_size,
                "avif_640w_bytes": avif_640.stat().st_size,
            }
        )
    return results


if __name__ == "__main__":
    summary = optimize_all_images()
    for row in summary:
        print(
            f"[images] {row['name']}: jpg={row['jpg_bytes']}B "
            f"webp={row['webp_bytes']}B avif={row['avif_bytes']}B "
            f"640w(webp={row['webp_640w_bytes']}B, avif={row['avif_640w_bytes']}B)"
        )
    sys.exit(0)
