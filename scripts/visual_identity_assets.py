"""Offline, reviewed inference visual assets. No provider calls or network access.

Imports must pass the strict SVG subset before entering the local manifest.
The refresh function revalidates local bytes; it never infers trademark rights.
"""
from __future__ import annotations

import argparse
import binascii
import copy
import hashlib
import json
import math
from pathlib import Path
import re
import struct
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "assets/legion/identities/manifest.json"
MAX_ASSET_BYTES = 256 * 1024
SVG_NS = "http://www.w3.org/2000/svg"
ELEMENTS = {"svg", "g", "path", "rect", "circle", "ellipse", "line", "polyline", "polygon", "defs", "linearGradient", "radialGradient", "stop", "clipPath", "title", "desc"}
ATTRIBUTES = {"id", "version", "viewBox", "width", "height", "x", "y", "x1", "x2", "y1", "y2", "cx", "cy", "r", "rx", "ry", "d", "points", "fill", "fill-rule", "fill-opacity", "stroke", "stroke-width", "stroke-linecap", "stroke-linejoin", "stroke-opacity", "stroke-dasharray", "opacity", "transform", "preserveAspectRatio", "clip-path", "clip-rule", "gradientUnits", "gradientTransform", "offset", "stop-color", "stop-opacity", "color"}


def validate_svg(content: bytes) -> dict:
    """Reject active/external content, unknown markup and unbounded geometry.

    No CSS, href, images, entities, foreignObject or data URLs are accepted.
    Paint/clip references must resolve to a local ID in this same document.
    """
    if not content or len(content) > MAX_ASSET_BYTES:
        raise ValueError("SVG must be nonempty and at most 256 KiB")
    if re.search(br"<\?(?!xml(?:\s|\?>))", content, re.I):
        raise ValueError("SVG processing instructions are forbidden")
    if re.search(br"<!\s*(?:DOCTYPE|ENTITY)", content, re.I):
        raise ValueError("SVG entities and document types are forbidden")
    try:
        root = ET.fromstring(content)
    except ET.ParseError as exc:
        raise ValueError("Invalid SVG XML") from exc
    if root.tag != "{" + SVG_NS + "}svg":
        raise ValueError("Expected an SVG document")
    all_ids = [node.attrib["id"] for node in root.iter() if "id" in node.attrib]
    if len(all_ids) != len(set(all_ids)):
        raise ValueError("SVG IDs must be unique")
    ids = set(all_ids)
    for node in root.iter():
        if node.tag not in {"{" + SVG_NS + "}" + name for name in ELEMENTS}:
            raise ValueError("Unsupported SVG element")
        for attr, value in node.attrib.items():
            if attr not in ATTRIBUTES:
                raise ValueError("Unsupported SVG attribute: " + attr)
            if re.search(r"(?:https?:|data:|javascript:|@import|expression\s*\(|[<>])", value, re.I):
                raise ValueError("External or active SVG content")
            for reference in re.findall(r"url\(([^)]*)\)", value, re.I):
                if not reference.startswith("#") or reference[1:] not in ids:
                    raise ValueError("Only resolved local SVG references are accepted")
            # Reject escaped/mixed-case CSS URL syntax rather than normalizing it.
            if "\\" in value or ("url" in value.lower() and not re.search(r"url\(#[A-Za-z_][\w.-]*\)", value)):
                raise ValueError("Invalid SVG paint reference")
    try:
        box = [float(n) for n in re.split(r"[\s,]+", root.attrib.get("viewBox", "").strip())]
    except ValueError as exc:
        raise ValueError("Invalid SVG viewBox") from exc
    if len(box) != 4 or not all(math.isfinite(n) for n in box) or not all(0 < n <= 8192 for n in box[2:]):
        raise ValueError("SVG needs bounded positive viewBox dimensions")
    return {"format": "svg", "width": box[2], "height": box[3], "bytes": len(content)}


def validate_asset(content: bytes, suffix: str) -> dict:
    if suffix == ".svg":
        return validate_svg(content)
    if suffix == ".webp":
        return _validate_webp(content)
    if suffix != ".png" or len(content) > MAX_ASSET_BYTES or not content.startswith(b"\x89PNG\r\n\x1a\n") or len(content) < 33 or content[12:16] != b"IHDR":
        raise ValueError("Expected a bounded SVG or PNG asset")
    width, height = struct.unpack(">II", content[16:24])
    if not 0 < width <= 4096 or not 0 < height <= 4096:
        raise ValueError("PNG dimensions exceed asset policy")
    # Parse the complete PNG chunk structure: reject malformed/truncated bytes and
    # active metadata carriers. PNG is displayed as an img, never interpreted HTML.
    cursor = 8
    while cursor + 12 <= len(content):
        length = struct.unpack(">I", content[cursor:cursor+4])[0]
        kind = content[cursor+4:cursor+8]
        if cursor + length + 12 > len(content):
            raise ValueError("Truncated PNG chunk")
        supplied_crc = struct.unpack(">I", content[cursor+8+length:cursor+12+length])[0]
        if binascii.crc32(content[cursor+4:cursor+8+length]) & 0xffffffff != supplied_crc:
            raise ValueError("Invalid PNG chunk checksum")
        cursor += length + 12
        if kind == b"IEND":
            if cursor != len(content):
                raise ValueError("Unexpected content after PNG")
            return {"format": "png", "width": width, "height": height, "bytes": len(content)}
    raise ValueError("Incomplete PNG")


def _validate_webp(content: bytes) -> dict:
    """Accept bounded static VP8 WebP, including the extended alpha container."""
    if (not 12 <= len(content) <= MAX_ASSET_BYTES or content[:4] != b"RIFF"
            or content[8:12] != b"WEBP" or int.from_bytes(content[4:8], "little") != len(content) - 8):
        raise ValueError("Invalid bounded WebP container")
    chunks = []
    cursor = 12
    while cursor + 8 <= len(content):
        kind, size = struct.unpack_from("<4sI", content, cursor)
        start = cursor + 8
        cursor = start + size + size % 2
        if cursor > len(content):
            raise ValueError("Truncated WebP chunk")
        chunks.append((kind, content[start:start + size]))
    kinds = [kind for kind, _ in chunks]
    if cursor != len(content) or kinds not in ([b"VP8 "], [b"VP8X", b"ALPH", b"VP8 "]):
        raise ValueError("Unsupported WebP chunk sequence")
    frame = chunks[-1][1]
    if len(frame) < 10 or frame[0] & 1 or frame[3:6] != b"\x9d\x01\x2a":
        raise ValueError("Invalid WebP frame header")
    width, height = (value & 0x3fff for value in struct.unpack_from("<HH", frame, 6))
    if not 0 < width <= 4096 or not 0 < height <= 4096:
        raise ValueError("WebP dimensions exceed asset policy")
    if len(chunks) == 3:
        header, alpha = chunks[0][1], chunks[1][1]
        if (len(header) != 10 or header[:4] != b"\x10\0\0\0" or not alpha
                or int.from_bytes(header[4:7], "little") + 1 != width
                or int.from_bytes(header[7:10], "little") + 1 != height):
            raise ValueError("Invalid extended WebP header")
    return {"format": "webp", "width": width, "height": height, "bytes": len(content)}


def asset_manifest() -> dict:
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def asset_identity(key: str) -> dict:
    manifest = asset_manifest()
    record = manifest["assets"].get(key, manifest["assets"]["model.unknown"])
    return {"asset_key": key if key in manifest["assets"] else "model.unknown", **copy.deepcopy(record), "logo_url": "/" + record["local_path"]}


def provider_identity(runner: str) -> dict:
    key = "provider." + str(runner)
    if key not in asset_manifest()["assets"]:
        key = "provider.openai_compatible"
    return asset_identity(key)


def hardware_identity(kind: str) -> dict:
    # Existing telemetry presentation keys map to a small pictogram vocabulary.
    # Vendor identity and count remain in separate evidence-derived text badges.
    aliases = {"gpu_nvidia": "gpu", "gpu_amd": "gpu", "gpu_intel": "gpu", "discrete_gpu": "gpu",
               "multi_gpu": "gpu", "integrated_gpu": "integrated", "apple_silicon": "unified",
               "shared_memory": "memory", "cpu_only": "cpu", "hybrid_cpu_gpu": "hybrid",
               "remote_host": "host", "multiple_endpoints": "endpoints", "manual": "unknown"}
    key = "hardware." + aliases.get(str(kind), str(kind))
    if key not in asset_manifest()["assets"]:
        key = "hardware.unknown"
    return asset_identity(key)


def refresh_asset_manifest(dry_run: bool = True) -> dict:
    """Audit all local assets and optionally update hashes; preserve curated terms.

    Asset acquisition is deliberately reviewed separately. Dry-run is read-only.
    Missing or unsafe assets fail before any write; assignments are never opened.
    """
    current = asset_manifest()
    updated = copy.deepcopy(current)
    changes = []
    for key, record in updated["assets"].items():
        path = (ROOT / record["local_path"]).resolve()
        if not path.is_relative_to(ROOT / "assets/legion"):
            raise ValueError("Asset path escapes the bundled asset directory")
        content = path.read_bytes()
        metadata = validate_asset(content, path.suffix)
        sha = hashlib.sha256(content).hexdigest()
        if record.get("sha256") != sha or record.get("dimensions") != [metadata["width"], metadata["height"]]:
            changes.append({"asset_key": key, "previous_sha256": record.get("sha256"), "sha256": sha})
        record.update(sha256=sha, dimensions=[metadata["width"], metadata["height"]], byte_size=len(content))
    if not dry_run and updated != current:
        pending = MANIFEST.with_suffix(".json.tmp")
        pending.write_text(json.dumps(updated, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        pending.replace(MANIFEST)
    counts = {}
    for record in updated["assets"].values():
        classification = record["classification"]
        counts[classification] = counts.get(classification, 0) + 1
    return {"dry_run": dry_run, "asset_count": len(updated["assets"]), "classification_counts": counts, "changes": changes, "network_requests": 0}


def audit_assets() -> dict:
    return refresh_asset_manifest(dry_run=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Write reviewed local content hashes; default is read-only")
    parser.add_argument("--dry-run", action="store_true", help="Audit local bytes without changing the manifest")
    args = parser.parse_args()
    print(json.dumps(refresh_asset_manifest(dry_run=not args.write or args.dry_run), indent=2))
