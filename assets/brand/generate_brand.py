#!/usr/bin/env python3
"""Render Unlock PDF brand raster assets from the vector geometry.

Draws the open-padlock mark (same geometry as logo-mark.svg) with 4x
supersampling for crisp edges, then emits PNGs, a multi-resolution Windows
.ico, and a wordmark PNG. Re-run after changing colors.json.

Usage:  python assets/brand/generate_brand.py
"""
from __future__ import annotations

import json
import math
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).resolve().parent
TOKENS = json.loads((HERE / "colors.json").read_text(encoding="utf-8"))["tokens"]


def hx(name: str):
    h = TOKENS[name].lstrip("#")
    return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))


INK = hx("ink")
AMBER = hx("amber")
PAPER = hx("paper")
LINE = hx("line")


def draw_mark(px: int, tile: bool) -> Image.Image:
    """Return an RGBA image of the mark at `px` pixels, optionally on a tile."""
    ss = 4
    s = px * ss
    f = s / 256.0  # 256-unit design space -> pixels
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    def P(x, y):
        return (x * f, y * f)

    if tile:
        d.rounded_rectangle([P(8, 8), P(248, 248)], radius=52 * f, fill=INK + (255,))
        d.rounded_rectangle([P(8, 8), P(248, 248)], radius=52 * f,
                            outline=LINE + (255,), width=max(1, int(1 * f)))

    # Open shackle centerline: left leg -> top arch -> short lifted right leg.
    pts = [P(86, 116), P(86, 84)]
    for deg in range(180, -1, -4):
        t = math.radians(deg)
        pts.append(P(128 + 42 * math.cos(t), 84 - 42 * math.sin(t)))
    pts.append(P(170, 70))
    d.line(pts, fill=AMBER + (255,), width=int(22 * f), joint="curve")
    r = 11 * f
    for (cx, cy) in (P(86, 116), P(170, 70)):
        d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=AMBER + (255,))

    # Lock body.
    d.rounded_rectangle([P(58, 114), P(198, 228)], radius=26 * f, fill=AMBER + (255,))
    # Keyhole.
    kc = P(128, 160)
    kr = 17 * f
    d.ellipse([kc[0] - kr, kc[1] - kr, kc[0] + kr, kc[1] + kr], fill=INK + (255,))
    d.polygon([P(121, 170), P(135, 170), P(131, 204), P(125, 204)], fill=INK + (255,))

    return img.resize((px, px), Image.LANCZOS)


def load_font(size: int):
    for name in ("segoeuib.ttf", "seguisb.ttf", "arialbd.ttf"):
        p = Path("C:/Windows/Fonts") / name
        if p.exists():
            return ImageFont.truetype(str(p), size)
    return ImageFont.load_default()


def draw_wordmark(height: int = 180) -> Image.Image:
    scale = height / 180.0
    w = int(720 * scale)
    img = Image.new("RGBA", (w, height), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    # Self-contained dark banner so the wordmark reads on any README theme.
    d.rounded_rectangle([0, 0, w - 1, height - 1], radius=28 * scale, fill=INK + (255,))
    d.rounded_rectangle([0, 0, w - 1, height - 1], radius=28 * scale,
                        outline=LINE + (255,), width=max(1, int(scale)))
    mark = draw_mark(int(128 * scale), tile=False)
    img.alpha_composite(mark, (int(20 * scale), int(26 * scale)))
    font = load_font(int(74 * scale))
    x = int(158 * scale)
    y = int(44 * scale)
    d.text((x, y), "Unlock", font=font, fill=PAPER + (255,))
    ul_w = d.textlength("Unlock", font=font)
    divx = x + ul_w + int(22 * scale)
    d.rounded_rectangle([divx, int(48 * scale), divx + int(4 * scale), int(118 * scale)],
                        radius=2 * scale, fill=LINE + (255,))
    d.text((divx + int(22 * scale), y), "PDF", font=font, fill=AMBER + (255,))
    return img


def main() -> None:
    sizes = [16, 24, 32, 48, 64, 128, 256]
    icons = [draw_mark(n, tile=True) for n in sizes]
    (HERE).mkdir(parents=True, exist_ok=True)
    icons[-1].save(HERE / "app-icon-256.png")
    draw_mark(512, tile=False).save(HERE / "mark-512.png")
    draw_mark(512, tile=True).save(HERE / "app-icon-512.png")
    # Multi-resolution .ico used by the executable and installer.
    ico_path = HERE / "unlock-pdf.ico"
    icons[-1].save(ico_path, format="ICO", sizes=[(n, n) for n in sizes])
    draw_wordmark(180).save(HERE / "wordmark.png")
    print("wrote:", ", ".join(p.name for p in (
        HERE / "app-icon-256.png", HERE / "mark-512.png", HERE / "app-icon-512.png",
        ico_path, HERE / "wordmark.png")))


if __name__ == "__main__":
    main()
