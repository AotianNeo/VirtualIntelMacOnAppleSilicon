#!/usr/bin/env python3
"""Compile Source/VirtualIntelMac/AppIcon.icon (icon.json + layered SVGs) directly into
a genuine Apple AppIcon.icns binary natively on Linux (using rsvg-convert + Pillow)."""
import argparse
import io
import json
from pathlib import Path
import struct
import subprocess
from PIL import Image, ImageDraw, ImageFilter


def parse_srgb(spec: str) -> tuple[int, int, int, int]:
    # Format: "extended-srgb:0.24000,0.28000,0.33000,1.00000"
    vals = [float(x) for x in spec.split(":", 1)[1].split(",")]
    return tuple(max(0, min(255, int(round(v * 255)))) for v in vals[:4])


def render_svg_png(svg_path: Path, size: int) -> Image.Image:
    png_bytes = subprocess.check_output(
        ["rsvg-convert", "-w", str(size), "-h", str(size), str(svg_path)]
    )
    return Image.open(io.BytesIO(png_bytes)).convert("RGBA")


def tint_image(img: Image.Image, rgba: tuple[int, int, int, int], opacity: float) -> Image.Image:
    r, g, b, a = rgba
    alpha = img.getchannel("A")
    if opacity < 1.0:
        alpha = alpha.point(lambda v: int(round(v * opacity * (a / 255.0))))
    out = Image.new("RGBA", img.size, (r, g, b, 255))
    out.putalpha(alpha)
    return out


def render_icon_master(icon_bundle: Path, size: int = 1024) -> Image.Image:
    cfg = json.loads((icon_bundle / "icon.json").read_text(encoding="utf-8"))
    assets_dir = icon_bundle / "Assets"

    # Build macOS squircle-like rounded background plate (80% inset matching Apple icon grid)
    canvas = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    pad = int(round(size * 0.098))
    rad = int(round((size - 2 * pad) * 0.225))
    plate = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    grad = Image.new("RGBA", (size, size), (242, 245, 249, 255))
    px = grad.load()
    for y in range(pad, size - pad):
        t = (y - pad) / max(1, (size - 2 * pad - 1))
        c_r = int(round(248 - t * 22))
        c_g = int(round(250 - t * 20))
        c_b = int(round(253 - t * 16))
        for x in range(pad, size - pad):
            px[x, y] = (c_r, c_g, c_b, 255)
    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).rounded_rectangle([pad, pad, size - pad, size - pad], radius=rad, fill=255)
    plate.paste(grad, (0, 0), mask)

    # Subtle drop shadow under plate
    shadow = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    sh_mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(sh_mask).rounded_rectangle(
        [pad, pad + int(size * 0.015), size - pad, size - pad + int(size * 0.015)],
        radius=rad, fill=65,
    )
    sh_mask = sh_mask.filter(ImageFilter.GaussianBlur(radius=size * 0.02))
    shadow.paste((0, 0, 0, 255), (0, 0), sh_mask)
    canvas = Image.alpha_composite(canvas, shadow)
    canvas = Image.alpha_composite(canvas, plate)

    # Composite each SVG group from icon.json (back-to-front order: last group at back)
    groups = cfg.get("groups", [])
    for grp in reversed(groups):
        grp_opacity = float(grp.get("opacity", 1.0))
        for layer in grp.get("layers", []):
            svg_name = layer.get("image-name")
            if not svg_name:
                continue
            svg_path = assets_dir / svg_name
            if not svg_path.is_file():
                continue
            color = (61, 71, 84, 255)
            for fs in layer.get("fill-specializations", []):
                if "appearance" not in fs and isinstance(fs.get("value"), dict) and "solid" in fs["value"]:
                    color = parse_srgb(fs["value"]["solid"])
                    break
            rendered = render_svg_png(svg_path, size)
            tinted = tint_image(rendered, color, grp_opacity)
            canvas = Image.alpha_composite(canvas, tinted)

    return canvas


def build_icns(master: Image.Image, out_path: Path):
    # Modern macOS .icns chunks: raw PNG payloads for 1x & 2x standard sizes
    specs = [
        (b"ic04", 16),   # 16x16 (using icp4 PNG)
        (b"ic11", 32),   # 16x16@2x
        (b"ic12", 64),   # 32x32@2x
        (b"ic07", 128),  # 128x128
        (b"ic13", 256),  # 128x128@2x
        (b"ic08", 256),  # 256x256
        (b"ic14", 512),  # 256x256@2x
        (b"ic09", 512),  # 512x512
        (b"ic10", 1024), # 512x512@2x
    ]
    chunks = []
    for ostype, dim in specs:
        if ostype == b"ic04":
            ostype = b"icp4"
        im = master.resize((dim, dim), Image.Resampling.LANCZOS)
        buf = io.BytesIO()
        im.save(buf, format="PNG", optimize=True)
        png = buf.getvalue()
        chunks.append(ostype + struct.pack(">I", 8 + len(png)) + png)

    body = b"".join(chunks)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(b"icns" + struct.pack(">I", 8 + len(body)) + body)
    print(f"Generated {out_path} ({out_path.stat().st_size} bytes, {len(chunks)} PNG icon slices)", flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--icon", type=Path, required=True, help="Path to AppIcon.icon directory")
    ap.add_argument("--out", type=Path, required=True, help="Output AppIcon.icns path")
    args = ap.parse_args()
    master = render_icon_master(args.icon, size=1024)
    build_icns(master, args.out)


if __name__ == "__main__":
    main()
