"""Generate the Oxide Archive application icon (PNG + multi-resolution ICO).

Rendered at 4x supersampling for crisp edges, then downscaled with Lanczos.
Run from the repository root:  python assets/generate_icon.py

Copyright (C) 2026 Fulcrum007
SPDX-License-Identifier: Apache-2.0
"""
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

S = 4                     # supersampling factor
BASE = 256                # logical icon size
SIZE = BASE * S
OUT_DIR = Path(__file__).resolve().parent


def pt(x, y):
    return (int(round(x * S)), int(round(y * S)))


def rect(x0, y0, x1, y1):
    return [int(x0 * S), int(y0 * S), int(x1 * S), int(y1 * S)]


def lerp(a, b, t):
    return tuple(int(round(a[i] + (b[i] - a[i]) * t)) for i in range(3))


def vertical_gradient(size, top, bottom):
    img = Image.new("RGBA", (size, size))
    px = img.load()
    for y in range(size):
        c = lerp(top, bottom, y / max(1, size - 1))
        row = (c[0], c[1], c[2], 255)
        for x in range(size):
            px[x, y] = row
    return img


def main():
    # --- Background: dark navy -> deep teal rounded tile -------------------
    bg = vertical_gradient(SIZE, (9, 20, 36), (8, 100, 124))
    mask = Image.new("L", (SIZE, SIZE), 0)
    margin = 10 * S
    ImageDraw.Draw(mask).rounded_rectangle(
        [margin, margin, SIZE - margin, SIZE - margin], radius=56 * S, fill=255
    )
    icon = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    icon.paste(bg, (0, 0), mask)

    # Soft top-left glow
    glow = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    gd.ellipse(rect(-60, -120, 190, 130), fill=(125, 225, 255, 70))
    glow = glow.filter(ImageFilter.GaussianBlur(60 * S))
    icon = Image.alpha_composite(icon, Image.composite(glow, Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0)), mask))

    draw = ImageDraw.Draw(icon)
    # Inner rim highlight
    draw.rounded_rectangle(
        [margin, margin, SIZE - margin, SIZE - margin],
        radius=56 * S,
        outline=(170, 235, 255, 55),
        width=2 * S,
    )

    # --- Isometric archive package ----------------------------------------
    top_v = pt(128, 32)
    right_v = pt(202, 74)
    center_v = pt(128, 116)
    left_v = pt(54, 74)
    bottom_v = pt(128, 216)
    left_bottom = pt(54, 174)
    right_bottom = pt(202, 174)
    outline = (6, 45, 61, 255)
    ow = 7 * S

    # Drop shadow under the package
    shadow = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    sd = ImageDraw.Draw(shadow)
    sd.polygon([pt(54, 82), pt(128, 124), pt(128, 224), pt(54, 182)], fill=(0, 0, 0, 90))
    sd.polygon([pt(202, 82), pt(128, 124), pt(128, 224), pt(202, 182)], fill=(0, 0, 0, 90))
    shadow = shadow.filter(ImageFilter.GaussianBlur(7 * S))
    icon = Image.alpha_composite(icon, Image.composite(shadow, Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0)), mask))
    draw = ImageDraw.Draw(icon)

    draw.polygon([left_v, center_v, bottom_v, left_bottom], fill=(180, 226, 242, 255))
    draw.polygon([right_v, center_v, bottom_v, right_bottom], fill=(116, 199, 226, 255))
    draw.polygon([top_v, right_v, center_v, left_v], fill=(246, 252, 255, 255))

    # Archive layer slats on both side faces
    slat = (7, 86, 108, 95)
    for t in (0.28, 0.5, 0.72):
        draw.line(
            [pt(54, 74 + (174 - 74) * t), pt(128, 116 + (216 - 116) * t)],
            fill=slat,
            width=4 * S,
        )
        draw.line(
            [pt(202, 74 + (174 - 74) * t), pt(128, 116 + (216 - 116) * t)],
            fill=slat,
            width=4 * S,
        )

    # Crisp edges
    draw.line([top_v, right_v, center_v, left_v, top_v], fill=outline, width=ow, joint="curve")
    draw.line([left_v, left_bottom, bottom_v, right_bottom, right_v], fill=outline, width=ow, joint="curve")
    draw.line([center_v, bottom_v], fill=outline, width=ow)

    # Small oxide hexagon mark on the top face
    import math

    cx, cy = 128, 74
    hex_pts = []
    for i in range(6):
        ang = math.radians(60 * i - 90)
        hex_pts.append(pt(cx + 16 * math.cos(ang), cy + 7.5 * math.sin(ang)))
    draw.line(hex_pts + [hex_pts[0]], fill=(10, 116, 140, 255), width=3 * S, joint="curve")

    # --- Verified / self-healing badge ------------------------------------
    bx, by, br = 199, 199, 39
    # White separator ring
    draw.ellipse(rect(bx - br - 5, by - br - 5, bx + br + 5, by + br + 5), fill=(250, 254, 255, 255))
    # Green badge body
    badge_mask = Image.new("L", (SIZE, SIZE), 0)
    ImageDraw.Draw(badge_mask).ellipse(rect(bx - br, by - br, bx + br, by + br), fill=255)
    badge_grad = vertical_gradient(SIZE, (52, 211, 153), (4, 145, 102))
    icon.paste(badge_grad, (0, 0), badge_mask)
    draw = ImageDraw.Draw(icon)

    # Check mark with round caps
    check = [pt(181, 200), pt(195, 214), pt(219, 185)]
    cw = 9 * S
    draw.line(check, fill=(255, 255, 255, 255), width=cw, joint="curve")
    r = cw // 2
    for px, py in check:
        draw.ellipse([px - r, py - r, px + r, py + r], fill=(255, 255, 255, 255))

    # --- Downscale and export --------------------------------------------
    final = icon.resize((BASE, BASE), Image.Resampling.LANCZOS)
    png_path = OUT_DIR / "icon.png"
    ico_path = OUT_DIR / "icon.ico"
    final.save(png_path, "PNG", optimize=True)
    final.save(
        ico_path,
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    print(f"Wrote {png_path} ({png_path.stat().st_size} bytes)")
    print(f"Wrote {ico_path} ({ico_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
