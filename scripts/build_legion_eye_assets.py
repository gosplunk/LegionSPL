#!/usr/bin/env python3
"""Build approved flowing-light assets; historical command name stays compatible.

A deterministic crop of the user-approved reference retains its actual translucent
folds. No lettering from that image enters a product asset. SVG lettering remains
editable text. Requires Pillow only at build time; all runtime assets are local.
"""
from pathlib import Path
import base64
import hashlib
import io
import json
import math
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
DESTINATION = ROOT / "assets" / "legion"
REFERENCE = ROOT / "docs" / "legion_image.png"


def svg(body, width=64, height=64, label="Legion luminous orb"):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
            f'viewBox="0 0 {width} {height}" role="img" aria-label="{label}">'
            f'<title>{label}</title>{body}</svg>\n')


def main():
    if not REFERENCE.is_file():
        raise SystemExit(f"Approved reference missing: {REFERENCE}; refusing to substitute a previous mark")
    image = Image.open(REFERENCE).convert("RGBA")
    if image.size != (1536, 1024):
        raise SystemExit("Reference dimensions changed; inspect and revise crop before rebuilding")
    # Approved orb only, ending before the reference wordmark begins at x=880.
    crop = image.crop((32, 92, 852, 912))
    pixels = crop.load()
    for y in range(820):
        for x in range(820):
            r, g, b, _ = pixels[x, y]
            distance = math.hypot((x-421)/1.01, y-411)
            # Soft atmosphere, no hard circular cutout, retained deep-blue interior.
            t = max(0., min(1., (distance-333)/74))
            alpha = 1 - t*t*(3-2*t)
            pixels[x, y] = (r, g, b, round(alpha*255))
    DESTINATION.mkdir(exist_ok=True)
    texture = crop.resize((512, 512), Image.Resampling.LANCZOS)
    texture.save(DESTINATION / "orb-texture.png", optimize=True)
    small = crop.resize((128, 128), Image.Resampling.LANCZOS)
    small.save(DESTINATION / "orb-small.png", optimize=True)
    embedded = io.BytesIO()
    crop.resize((256,256), Image.Resampling.LANCZOS).save(embedded, format="PNG", optimize=True)
    uri = "data:image/png;base64," + base64.b64encode(embedded.getvalue()).decode("ascii")
    body = f'<image width="64" height="64" href="{uri}"/>'
    for name in ["mark.svg", "mark-light.svg", "mark-small.svg", "mark-small-light.svg", "favicon.svg"]:
        (DESTINATION / name).write_text(svg(body), encoding="utf-8")
    # Monochrome retains flowing folds, never the superseded circular bezel.
    mono = '<defs><filter id="mono"><feColorMatrix type="saturate" values="0"/></filter></defs>' + f'<g filter="url(#mono)">{body}</g>'
    (DESTINATION / "mark-mono.svg").write_text(svg(mono), encoding="utf-8")
    for name, light in (("wordmark.svg",False),("wordmark-light.svg",True)):
        text = (f'<g transform="translate(4 8)">{body}</g>'
                f'<text x="84" y="57" fill="{"#141D27" if light else "#E8F0F7"}" '
                'font-family="DejaVu Sans,Arial,sans-serif" font-size="45" font-weight="700" '
                'letter-spacing="1">Legion</text>')
        (DESTINATION / name).write_text(svg(text,280,80,"Legion"), encoding="utf-8")
    (DESTINATION / "orb-provenance.json").write_text(json.dumps({
        "reference":"docs/legion_image.png", "reference_sha256":hashlib.sha256(REFERENCE.read_bytes()).hexdigest(),
        "crop_xyxy":[32,92,852,912],"texture_size":[512,512],"small_size":[128,128],
        "processing":"orb-only crop; smooth alpha atmosphere; Lanczos downsample; no reference lettering",
    }, indent=2)+"\n")

if __name__ == "__main__":
    main()
