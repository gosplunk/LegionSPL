"""Validate, browse and export the reviewed model identities entirely offline.

Uses LegionSPL's existing model resolver and asset validator. This tool never
reads runtime configuration, contacts endpoints or changes assignments.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import html
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys
import tempfile
import zipfile

# Supports both `python scripts/model_logo_catalog.py` and the exported package.
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from scripts import model_library_metadata as metadata
from scripts.visual_identity_assets import validate_asset

CATALOG = "assets/legion/models/catalog.json"
MANIFEST = "assets/legion/identities/manifest.json"
SOURCES = "assets/legion/models/sources.json"
SNAPSHOT = "assets/legion/models/huggingface-top100.json"
DOCUMENTS = (
    "docs/model-logo-catalog.md", "docs/inference-identity-assets.md",
    "docs/model-library-logo-sources.md", "docs/model-identity-refresh.md",
    "docs/new-model-logo-source-review-20261022.json",
)
EVIDENCE = (
    "assets/legion/models/family-evidence-20261022.json",
    "assets/legion/models/identity-audit-evidence-20261022.json",
    "assets/legion/models/identity-source-links-20261022.json",
)
IMPLEMENTATION = (
    "scripts/model_logo_catalog.py", "scripts/model_library_metadata.py",
    "scripts/visual_identity_assets.py",
)
CUSTOM_ARTWORK = "user-approved-ai-reinterpretation"


def _json(content: object) -> bytes:
    return (json.dumps(content, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")


def _safe_file(root: Path, relative: str) -> Path:
    """Never follow an archive path or symlink outside the supplied bundle."""
    if not isinstance(relative, str) or not relative or "\\" in relative:
        raise ValueError("Invalid local bundle path")
    path = PurePosixPath(relative)
    if path.is_absolute() or any(part in {".", ".."} for part in relative.split("/")):
        raise ValueError("Bundle paths must be safe relative paths: " + relative)
    if not path.parts or any(not part for part in relative.split("/")):
        raise ValueError("Invalid local bundle path: " + relative)
    base = root.resolve()
    logical = base.joinpath(*path.parts)
    for parent in (logical, *logical.parents):
        if parent == base:
            break
        if parent.is_symlink():
            raise ValueError("Bundle paths may not use symlinks: " + relative)
    resolved = logical.resolve()
    if not resolved.is_relative_to(base):
        raise ValueError("Bundle path escapes its root: " + relative)
    if not resolved.is_file():
        raise ValueError("Missing bundled file: " + relative)
    return resolved


def _asset_route(relative: str) -> str:
    """Map the two existing public routes to manifest paths, without aliases."""
    if relative.startswith("assets/legion/models/"):
        return "/brand/models/" + relative.removeprefix("assets/legion/models/")
    if relative.startswith("assets/legion/identities/"):
        return "/" + relative
    raise ValueError("Asset is outside the existing identity routes: " + relative)


def _notice_file(root: Path, relative: str) -> Path:
    """Only reviewed artwork notice locations may enter a portable bundle."""
    if not isinstance(relative, str) or not (
        relative in {"LICENSE", "NOTICE"}
        or relative.startswith(("assets/legion/identities/licenses/", "assets/legion/models/"))
    ):
        raise ValueError("Artwork notice is outside reviewed notice locations: " + str(relative))
    return _safe_file(root, relative)


def _load(root: Path) -> tuple[dict, dict, dict]:
    catalog = json.loads(_safe_file(root, CATALOG).read_text(encoding="utf-8"))
    manifest = json.loads(_safe_file(root, MANIFEST).read_text(encoding="utf-8"))
    sources = json.loads(_safe_file(root, SOURCES).read_text(encoding="utf-8"))
    if not isinstance(catalog.get("families"), dict) or not catalog["families"]:
        raise ValueError("Catalog requires model families")
    if not isinstance(manifest.get("assets"), dict) or not manifest["assets"]:
        raise ValueError("Manifest requires reviewed local assets")
    return catalog, manifest, sources


def _validate_relationships(catalog: dict, assets: dict) -> None:
    publishers = catalog.get("publishers", {})
    if not isinstance(publishers, dict):
        raise ValueError("Publisher registry must be an object")
    for kind, records in (("family", catalog["families"]), ("publisher", publishers)):
        for key, record in records.items():
            if not isinstance(record, dict):
                raise ValueError("Invalid " + kind + " record: " + key)
            for field in ("publisher_id", "parent_company_id"):
                if record.get(field) and record[field] not in publishers:
                    raise ValueError("Unknown " + field + " in " + kind + ": " + key)
            candidates = record.get("artwork_candidates", [])
            if not isinstance(candidates, list) or any(not isinstance(item, str) for item in candidates):
                raise ValueError("Artwork candidates must be an ordered asset-key list: " + key)
            if len(candidates) != len(set(candidates)):
                raise ValueError("Duplicate artwork candidate: " + key)
            for candidate in candidates:
                if candidate not in assets:
                    raise ValueError("Unknown artwork candidate: " + candidate)
                asset = assets[candidate]
                if asset.get("classification") == "original-family" and kind == "family" and asset.get("family_id") == key:
                    continue
                if asset.get("classification") not in metadata.OFFICIAL_ARTWORK:
                    raise ValueError("Artwork candidate lacks a reviewed official classification or original family scope: " + candidate)
            custom = record.get("custom_artwork_candidates", [])
            if not isinstance(custom, list) or any(not isinstance(item, str) for item in custom):
                raise ValueError("Custom artwork candidates must be an ordered asset-key list: " + key)
            if len(custom) != len(set(custom)):
                raise ValueError("Duplicate custom artwork candidate: " + key)
            for candidate in custom:
                if candidate not in assets or assets[candidate].get("classification") != CUSTOM_ARTWORK:
                    raise ValueError("Custom artwork candidate needs user-approved reinterpretation classification: " + candidate)
                asset = assets[candidate]
                if asset.get("identity_scope", "family") != kind or asset.get(kind + "_id") != key:
                    raise ValueError("Custom artwork must match its explicitly approved " + kind + " scope: " + candidate)
            parent_custom = record.get("custom_parent_artwork_candidates", [])
            if not isinstance(parent_custom, list) or any(not isinstance(item, str) for item in parent_custom):
                raise ValueError("Custom parent artwork candidates must be an ordered asset-key list: " + key)
            if len(parent_custom) != len(set(parent_custom)):
                raise ValueError("Duplicate custom parent artwork candidate: " + key)
            for candidate in parent_custom:
                asset = assets.get(candidate, {})
                if (asset.get("classification") != CUSTOM_ARTWORK
                        or asset.get("identity_scope") != "publisher"
                        or not record.get("parent_company_id")
                        or asset.get("publisher_id") != record["parent_company_id"]):
                    raise ValueError("Custom parent artwork must match an explicit registered parent company: " + candidate)
    for key in publishers:
        visited = set()
        current = key
        while current:
            if current in visited:
                raise ValueError("Publisher parent-company cycle: " + key)
            visited.add(current)
            current = publishers[current].get("parent_company_id")
    for key, alias in catalog.get("aliases", {}).items():
        if alias.get("family") not in catalog["families"]:
            raise ValueError("Exact model alias references a missing family: " + key)


def _validate_resolution(catalog: dict, assets: dict, record: dict) -> None:
    """Check the shared resolver's result against the declared priority contract."""
    publishers = catalog.get("publishers", {})
    is_publisher = record["record_kind"] == "publisher"
    subject = catalog["publishers" if is_publisher else "families"][record["catalog_id"]]
    ordered = [(key, "custom_publisher" if is_publisher else "custom_family")
               for key in subject.get("custom_artwork_candidates", [])]
    ordered += [(key, "publisher" if is_publisher else "official_family")
               for key in subject.get("artwork_candidates", [])]
    if not is_publisher:
        ordered += [(key, "custom_publisher") for key in publishers.get(subject.get("publisher_id"), {}).get("custom_artwork_candidates", [])]
        ordered += [(key, "publisher") for key in publishers.get(subject.get("publisher_id"), {}).get("artwork_candidates", [])]
    ordered += [(key, "custom_parent_company") for key in subject.get("custom_parent_artwork_candidates", [])]
    ordered += [(key, "parent_company") for key in publishers.get(subject.get("parent_company_id"), {}).get("artwork_candidates", [])]
    if not ordered and not is_publisher and subject.get("logo_path"):
        # Legacy logo paths are matched to the manifest, never guessed by name.
        match = next(((key, item) for key, item in assets.items()
                      if _asset_route(item["local_path"]) == subject["logo_path"]), None)
        if match and match[1].get("classification") in metadata.OFFICIAL_ARTWORK:
            ordered = [(match[0], "official_family")]
    expected_key, expected_level = ordered[0] if ordered else ("model.unknown", "fallback")
    classification = assets[expected_key].get("classification")
    if classification == "original-family":
        expected_level = "family"
    elif classification == "official-publisher" and expected_level != "parent_company":
        expected_level = "publisher"
    elif classification == "official-parent-company":
        expected_level = "parent_company"
    if record.get("icon_asset_key") != expected_key or record.get("icon_identity_level") != expected_level:
        raise ValueError("Shared resolver violates family/publisher/parent artwork priority or identity level: " + record["catalog_id"])


def _validate_custom_approval(root: Path, key: str, asset: dict) -> None:
    """Check exact approved bytes without treating user approval as brand rights."""
    if asset.get("approved_by") != "user" or asset.get("is_official") is not False:
        raise ValueError("Custom artwork must identify user approval and unofficial status: " + key)
    approved_hash = asset.get("approved_source_sha256")
    if not isinstance(approved_hash, str) or re.fullmatch(r"[a-f0-9]{64}", approved_hash) is None:
        raise ValueError("Custom artwork requires an approved source SHA256: " + key)
    if approved_hash != asset.get("sha256"):
        raise ValueError("Custom artwork bytes differ from approved source SHA256: " + key)
    if not asset.get("notice_file") or not asset.get("approval_manifest_file"):
        raise ValueError("Custom artwork requires its approval manifest and notice: " + key)
    _notice_file(root, asset["notice_file"])
    approval = json.loads(_notice_file(root, asset["approval_manifest_file"]).read_text(encoding="utf-8"))
    if not isinstance(approval, dict) or not isinstance(approval.get("assets"), dict):
        raise ValueError("Custom artwork requires an asset hash approval manifest: " + key)
    name = asset.get("approval_asset_name")
    if not isinstance(name, str) or not name or PurePosixPath(name).name != name or "\\" in name:
        raise ValueError("Custom artwork requires an exact approved asset filename: " + key)
    approved = approval.get("assets", {}).get(name, {})
    if not isinstance(approved, dict) or approved.get("sha256") != approved_hash:
        raise ValueError("Custom artwork does not match its approval manifest: " + key)


def _record(identity_id: str, resolved: dict, routes: dict, *, kind: str) -> dict:
    """Preserve future publisher/parent metadata rather than narrowing its schema."""
    record = dict(resolved)
    path = routes.get(record.get("logo_path"))
    if path is None:
        raise ValueError("Identity does not resolve to a manifest asset: " + identity_id)
    record.update(catalog_id=identity_id, record_kind=kind, local_asset_path=path)
    return record


def catalog_records(root: Path | None = None) -> dict:
    """Return every family, publisher/parent and alias via the shared resolver."""
    root = Path(root or ROOT)
    catalog, manifest, _ = _load(root)
    routes = {_asset_route(item["local_path"]): item["local_path"]
              for item in manifest["assets"].values()}
    families = [_record(key, metadata.model_family_metadata(key), routes, kind="family")
                for key in sorted(catalog["families"])]
    aliases = [_record(key, metadata.model_library_metadata(key, include_imported=False), routes, kind="alias")
               for key in sorted(catalog.get("aliases", {}))]
    publisher_identities = [_record(key, metadata.model_publisher_metadata(key), routes, kind="publisher")
                            for key in sorted(catalog.get("publishers", {}))]
    selected = {record["icon_asset_key"] for record in families + publisher_identities}
    retained_source_artwork = [
        {**asset, "asset_key": key, "local_asset_path": asset["local_path"]}
        for key, asset in sorted(manifest["assets"].items())
        if key.startswith("model.") and key not in selected
        and asset.get("classification") in {"official-family", "official-publisher", "official-parent-company"}
    ]
    return {"schema_version": 1, "catalog_only": True,
            "state_notice": "Catalog identities do not establish installation, assignment, residency or qualification.",
            "publishers": catalog.get("publishers", {}), "publisher_identities": publisher_identities,
            "families": families, "aliases": aliases, "retained_source_artwork": retained_source_artwork}


def validate_catalog(root: Path | None = None) -> dict:
    """Strictly audit actual bytes, paths and all shared-resolver family results."""
    root = Path(root or ROOT)
    catalog, manifest, sources = _load(root)
    _validate_relationships(catalog, manifest["assets"])
    paths = set()
    for key, item in sorted(manifest["assets"].items()):
        relative = item.get("local_path")
        if not isinstance(relative, str) or not relative.startswith("assets/legion/"):
            raise ValueError("Invalid manifest asset path: " + key)
        _asset_route(relative)
        path = _safe_file(root, relative)
        content = path.read_bytes()
        info = validate_asset(content, path.suffix)
        if hashlib.sha256(content).hexdigest() != item.get("sha256"):
            raise ValueError("Asset hash does not match reviewed manifest: " + key)
        if item.get("dimensions") != [info["width"], info["height"]]:
            raise ValueError("Asset dimensions do not match reviewed manifest: " + key)
        if item.get("byte_size") != len(content):
            raise ValueError("Asset size does not match reviewed manifest: " + key)
        if not item.get("classification") or not item.get("license_usage"):
            raise ValueError("Asset is missing reviewed classification/usage terms: " + key)
        # Future explicit notice fields use repository-relative paths. Legacy
        # sources.json uses paths relative to its existing models directory.
        for field in ("license_file", "notice_file", "terms_file", "approval_manifest_file"):
            if item.get(field):
                _notice_file(root, item[field])
        if item.get("classification") == CUSTOM_ARTWORK:
            scope = item.get("identity_scope", "family")
            if scope not in {"family", "publisher"}:
                raise ValueError("Custom artwork requires explicit family or publisher identity scope: " + key)
            if item.get(scope + "_id") not in catalog["families" if scope == "family" else "publishers"]:
                raise ValueError("Custom artwork requires a registered explicit " + scope + ": " + key)
            other = "publisher" if scope == "family" else "family"
            if item.get(other + "_id"):
                raise ValueError("Custom artwork cannot bind both family and publisher scopes: " + key)
            _validate_custom_approval(root, key, item)
        paths.add(relative)
    for item in sources.get("assets", {}).values():
        for field in ("license_file", "notice_file"):
            if item.get(field):
                _notice_file(root, "assets/legion/models/" + item[field])
    registered_routes = {_asset_route(item["local_path"]) for item in manifest["assets"].values()}
    for family_id, family in catalog["families"].items():
        if family.get("logo_path") and family["logo_path"] not in registered_routes:
            raise ValueError("Curated family logo is not registered in the manifest: " + family_id)
    records = catalog_records(root)
    for entry in records["families"] + records["publisher_identities"] + records["aliases"]:
        key = entry.get("icon_asset_key")
        if key not in manifest["assets"]:
            raise ValueError("Resolved icon asset key is absent from manifest: " + entry["catalog_id"])
        if manifest["assets"][key]["local_path"] != entry["local_asset_path"]:
            raise ValueError("Resolved icon key/path disagree: " + entry["catalog_id"])
        if manifest["assets"][key].get("classification") == CUSTOM_ARTWORK:
            asset = manifest["assets"][key]
            scope = asset.get("identity_scope", "family")
            subject_id = entry["catalog_id"] if entry["record_kind"] == scope else entry.get(scope + "_id", entry.get("family") if scope == "family" else None)
            if entry.get("icon_identity_level") == "custom_parent_company":
                if entry["record_kind"] == "alias":
                    subject = catalog["families"][catalog["aliases"][entry["catalog_id"]]["family"]]
                else:
                    subject = catalog["publishers" if entry["record_kind"] == "publisher" else "families"][entry["catalog_id"]]
                valid_scope = (scope == "publisher" and key in subject.get("custom_parent_artwork_candidates", [])
                               and subject.get("parent_company_id") == asset.get("publisher_id")
                               and entry.get("parent_company_id") == asset.get("publisher_id"))
            else:
                valid_scope = (entry.get("icon_identity_level") == "custom_" + scope
                               and (entry["record_kind"] != "publisher" or scope == "publisher")
                               and subject_id == asset.get(scope + "_id"))
            if not valid_scope:
                raise ValueError("Custom artwork cannot become official or cross its approved identity scope: " + entry["catalog_id"])
            if entry.get("icon_is_official") is not False or entry.get("icon_approved_by") != "user":
                raise ValueError("Custom resolver result must retain user-approved unofficial status: " + entry["catalog_id"])
    for record in records["families"] + records["publisher_identities"]:
        kind = record["record_kind"]
        if kind == "publisher" or record["catalog_id"] != "unknown":
            source = record.get("source_url")
            if not isinstance(source, str) or not source.startswith(("https://", "http://")):
                raise ValueError("Recognized " + kind + " needs an authoritative source URL: " + record["catalog_id"])
            if record.get("icon_identity_level") == "fallback":
                reason = record.get("icon_fallback_reason")
                if not isinstance(reason, str) or not reason.strip() or reason == "No verified reusable artwork or established identity.":
                    raise ValueError("Recognized " + kind + " needs a specific fallback reason: " + record["catalog_id"])
        _validate_resolution(catalog, manifest["assets"], record)
    for rule in catalog.get("rules", []):
        if rule.get("family") not in catalog["families"]:
            raise ValueError("Model rule references a missing family")
        re.compile(rule["pattern"])
    return {"ok": True, "family_count": len(records["families"]), "alias_count": len(records["aliases"]),
            "publisher_count": len(records["publisher_identities"]),
            "asset_count": len(manifest["assets"]), "unique_asset_files": len(paths),
            "identity_level_counts": dict(sorted(Counter(record.get("icon_identity_level", "fallback")
                                                          for record in records["families"]).items())),
            "publisher_identity_level_counts": dict(sorted(Counter(record.get("icon_identity_level", "fallback")
                                                          for record in records["publisher_identities"]).items())),
            "network_requests": 0, "runtime_configuration_read": False}


def gallery_html(records: dict, *, asset_prefix: str = "", documentation_path: str = "docs/model-logo-catalog.md") -> bytes:
    """A static self-contained document; every image URL is a local bundle path."""
    escape = lambda value: html.escape(str(value or ""), quote=True)
    cards = []
    prefix = asset_prefix.rstrip("/")
    previous_kind = None
    for record in records["families"] + records["publisher_identities"]:
        kind = record["record_kind"]
        if kind != previous_kind:
            title = "Model families" if kind == "family" else "Publishers & parent companies"
            cards.append(f'<h2 class="section-title">{title}</h2>')
            previous_kind = kind
        level = record.get("icon_identity_level", "fallback")
        surface = record.get("icon_presentation_surface", "dark")
        details = (
            ("Record kind", kind), ("Catalog ID", record["catalog_id"]), ("Publisher", record.get("publisher")),
            ("Publisher ID", record.get("publisher_id")),
            ("Parent company", record.get("parent_company") or record.get("parent_company_id")),
            ("Identity level", level), ("Classification", record.get("icon_classification")),
            ("Asset key", record.get("icon_asset_key")), ("Artwork represents", record.get("icon_represents")),
            ("Artwork source", record.get("icon_source_url")),
            ("Official artwork", "No — user-approved reinterpretation" if level in {"custom_family", "custom_publisher", "custom_parent_company"} else None),
            ("Approved identity scope", "publisher (explicit parent company)" if level == "custom_parent_company"
             else level.removeprefix("custom_") if level.startswith("custom_") else None),
            ("Approved by", record.get("icon_approved_by")),
            ("Artwork origin", record.get("icon_artwork_origin")),
            ("Approved source SHA256", record.get("icon_approved_source_sha256")),
            ("Approval manifest", record.get("icon_approval_manifest_file")),
            ("Approval notice", record.get("icon_notice_file")),
            ("Original official-artwork permission gap", record.get("icon_official_artwork_gap")),
            ("Official-artwork review", record.get("icon_official_artwork_review_url")),
            ("Usage terms", record.get("icon_license")), ("Terms source", record.get("icon_terms_url")),
            ("Fallback reason", record.get("icon_fallback_reason")),
        )
        facts = "".join(f"<dt>{escape(label)}</dt><dd>{escape(value)}</dd>"
                        for label, value in details if value)
        asset_url = (prefix + "/" if prefix else "") + record["local_asset_path"]
        label = (level.replace("_", " ") + " · unofficial AI reinterpretation"
                 if level in {"custom_family", "custom_publisher", "custom_parent_company"} else level.replace("_", " "))
        cards.append(f'<article data-kind="{escape(kind)}" data-catalog-id="{escape(record["catalog_id"])}" class="catalog-card"><div class="identity-head"><span class="logo" data-surface="{escape(surface)}">'
                     f'<img src="{escape(asset_url)}" alt="{escape(level)} identity for '
                     f'{escape(record.get("display_name") or record["catalog_id"])}" width="72" height="72"></span>'
                     f'<div><h2>{escape(record.get("display_name") or record["catalog_id"])}</h2>'
                     f'<p>{escape(record.get("publisher") or "Publisher unspecified")}</p>'
                     f'<span class="level">{escape(kind)} · {escape(label)}</span></div></div>'
                     f'<p>{escape(record.get("description"))}</p><details><summary>Identity and provenance</summary>'
                     f'<dl>{facts}</dl></details></article>')
    retained = []
    for asset in records.get("retained_source_artwork", []):
        fields = (("Asset key", asset["asset_key"]), ("Classification", asset.get("classification")),
                  ("Source", asset.get("source_url")), ("Usage terms", asset.get("license_usage")),
                  ("Terms source", asset.get("terms_url")), ("Notice", asset.get("notice_file")),
                  ("License file", asset.get("license_file")), ("SHA256", asset.get("sha256")))
        facts = "".join(f"<dt>{escape(label)}</dt><dd>{escape(value)}</dd>" for label, value in fields if value)
        asset_url = (prefix + "/" if prefix else "") + asset["local_asset_path"]
        retained.append(f'<div class="retained-artwork-item" data-asset-key="{escape(asset["asset_key"])}">'
                        f'<div class="identity-head"><span class="logo" data-surface="{escape(asset.get("presentation_surface", "dark"))}">'
                        f'<img src="{escape(asset_url)}" alt="Retained reviewed source artwork: {escape(asset.get("association") or asset["asset_key"])}" width="72" height="72"></span>'
                        f'<div><h3>{escape(asset.get("association") or asset["asset_key"])}</h3>'
                        '<p>Retained source artwork · current identity uses another asset</p></div></div>'
                        f'<details><summary>Source and usage provenance</summary><dl>{facts}</dl></details></div>')
    appendix = ('<section class="retained-artwork" aria-labelledby="retained-artwork-heading">'
                '<h2 id="retained-artwork-heading">Retained source artwork</h2>'
                '<p>Reviewed official source assets remain bundled and documented when approved custom artwork is selected. These are alternative assets, not additional catalog identities or active assignments.</p>'
                '<div class="retained-artwork-grid">' + "".join(retained) + '</div></section>') if retained else ""
    return ('''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>LegionSPL model identity catalog</title><style>
:root{color-scheme:dark}*{box-sizing:border-box}body{margin:0;background:#0d0d1b;color:#f3f4ff;font:14px/1.5 system-ui,sans-serif}header,main,footer{max-width:1320px;margin:auto;padding:24px}h1{font-size:28px;line-height:1.2;margin:0 0 10px}header p,footer,p{color:#ccd1eb}main{padding-top:0;display:grid;grid-template-columns:repeat(auto-fit,minmax(min(290px,100%),1fr));gap:16px}article{min-width:0;padding:18px;border:1px solid #4e5077;border-radius:10px;background:linear-gradient(120deg,#17182e,#101222)}.section-title{grid-column:1/-1;margin:8px 0 0;font-size:20px;color:#f3f4ff}.identity-head{display:flex;gap:14px;align-items:center;min-width:0}.identity-head>div{min-width:0;flex:1}h2{font-size:17px;line-height:1.3;margin:0;overflow-wrap:anywhere}.identity-head p{margin:5px 0;font-size:13px}.logo{display:grid;place-items:center;flex:0 0 84px;width:84px;height:84px;border:1px solid #4e5077;border-radius:10px;background:#101222}.logo[data-surface=light]{background:#f7f9fd}.logo img{display:block;width:72px;height:72px;object-fit:contain}.level{font-size:11px;color:#49d9f9}details{border-top:1px solid #353751;padding-top:12px}summary{color:#49d9f9;cursor:pointer}summary:focus-visible{outline:2px solid #49d9f9;outline-offset:3px}dl{font-size:12px;overflow-wrap:anywhere}dt{font-weight:600;color:#f3f4ff;margin-top:10px}dd{color:#ccd1eb;margin:2px 0}a{color:#49d9f9}@media(max-width:500px){header,main,footer{padding:16px}main{padding-top:0}h1{font-size:24px}}
.logo[data-surface=transparent]{background:transparent;border-color:transparent}
.retained-artwork{max-width:1320px;margin:auto;padding:24px;border-top:1px solid #353751}.retained-artwork-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(290px,100%),1fr));gap:16px}.retained-artwork-item{min-width:0;padding:18px;border:1px solid #4e5077;border-radius:10px;background:#101222}.retained-artwork h3{margin:0;font-size:17px;overflow-wrap:anywhere}@media(max-width:500px){.retained-artwork{padding:16px}}
</style><header><h1>Model identity catalog</h1><p>All curated families and every registered publisher/parent, including models that are not installed. Identity is separate from installation, assignment, loaded state and generation qualification. Official family, publisher/parent, user-approved unofficial reinterpretations and intentional fallbacks are labeled separately. User approval does not establish publisher permission or endorsement.</p>
''' + f'<p>{len(records["families"])} families · {len(records["publisher_identities"])} publishers/parents · {len(records["aliases"])} exact aliases · offline bundled assets</p>'
            + '</header><main>' + "".join(cards) + '</main>' + appendix + f'<footer>Artwork keeps its own terms. See <a href="{escape(documentation_path)}">usage documentation</a> and <a href="provenance.json">resolved provenance</a>. No endpoint, configuration or model calls are performed.</footer></html>\n').encode("utf-8")


def bundle_files(root: Path | None = None) -> dict[str, bytes]:
    """Collect an explicit allowlist: no credentials, endpoint state or weights."""
    root = Path(root or ROOT)
    validate_catalog(root)
    _, manifest, sources = _load(root)
    required = {CATALOG, MANIFEST, SOURCES, "LICENSE", *IMPLEMENTATION, *DOCUMENTS, *EVIDENCE}
    if (root / SNAPSHOT).is_file():
        required.add(SNAPSHOT)
    for item in manifest["assets"].values():
        required.add(item["local_path"])
        for field in ("license_file", "notice_file", "terms_file", "approval_manifest_file"):
            if item.get(field):
                _notice_file(root, item[field])
                required.add(item[field])
        # Keep existing license-path references retained in the manifest's
        # human-readable usage text, as well as every reviewed license notice.
    notices = root / "assets/legion/identities/licenses"
    if notices.exists():
        for notice in notices.rglob("*"):
            if notice.is_file():
                _notice_file(root, notice.relative_to(root).as_posix())
                required.add(notice.relative_to(root).as_posix())
    for item in sources.get("assets", {}).values():
        for field in ("license_file", "notice_file"):
            if item.get(field):
                relative = "assets/legion/models/" + item[field]
                _notice_file(root, relative)
                required.add(relative)
    files = {relative: _safe_file(root, relative).read_bytes() for relative in sorted(required)}
    records = catalog_records(root)
    files["provenance.json"] = _json(records)
    files["index.html"] = gallery_html(records)
    files["scripts/__init__.py"] = b'"""Portable offline model identity tools."""\n'
    files["BUNDLE-README.txt"] = (
        "LegionSPL offline model identity catalog\n\n"
        "Open index.html to view all families and publisher/parent identities.\n"
        "No HTTP server is required.\n"
        "Validate with Python 3.10+: python scripts/model_logo_catalog.py validate\n"
        "Shared resolver: scripts/model_library_metadata.py (standard library only).\n"
        "Full asset provenance and conditional/revocable terms remain in the manifest,\n"
        "sources.json, provenance.json, docs and bundled license/notice files.\n"
        "Catalog records are not evidence of installation, assignment, residency,\n"
        "provider compatibility or successful generation. No weights are included.\n"
        "The package is a byte-for-byte reviewed asset collection, not a trademark\n"
        "relicense. Preserve attribution and follow each asset's applicable terms.\n"
    ).encode("utf-8")
    return dict(sorted(files.items()))


def _write_atomic(path: Path, content: bytes) -> None:
    if path.is_file() and path.read_bytes() == content:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix="." + path.name + ".", delete=False) as handle:
        pending = Path(handle.name)
        try:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        except BaseException:
            pending.unlink(missing_ok=True)
            raise
    try:
        pending.replace(path)
    finally:
        pending.unlink(missing_ok=True)


def _check_output(root: Path, out: Path, *, directory: bool) -> None:
    """Allow established output/docs artifact locations, never overwrite inputs."""
    target = out.resolve()
    if target == root.resolve():
        raise ValueError("Output must not replace the project root")
    for prefix in (root / "assets", root / "scripts", root / "config", root / ".git", root / ".venv"):
        if target == prefix.resolve() or target.is_relative_to(prefix.resolve()):
            raise ValueError("Output may not replace catalog, implementation or configuration inputs")
    if not directory and target.suffix.lower() != ".zip":
        raise ValueError("Export output must use a .zip filename")
    if directory and target.exists() and not target.is_dir():
        raise ValueError("Gallery output must be a directory")


def write_gallery(out: Path, *, root: Path | None = None, dry_run: bool = False,
                  link_existing_assets: bool = False) -> dict:
    root = Path(root or ROOT)
    out = Path(out)
    _check_output(root, out, directory=True)
    if link_existing_assets:
        validate_catalog(root)
        records = catalog_records(root)
        prefix = Path(os.path.relpath(root.resolve(), out.resolve())).as_posix()
        documentation = Path(os.path.relpath((root / "docs/model-logo-catalog.md").resolve(), out.resolve())).as_posix()
        files = {
            "index.html": gallery_html(records, asset_prefix=prefix, documentation_path=documentation),
            "provenance.json": _json({**records, "asset_base_relative_to_gallery": prefix}),
        }
    else:
        files = bundle_files(root)
    if not dry_run:
        for relative, content in files.items():
            destination = out / relative
            # Existing output symlinks must not redirect writes outside the bundle.
            if not destination.resolve().is_relative_to(out.resolve()):
                raise ValueError("Gallery output path escapes its root")
        for relative, content in files.items():
            _write_atomic(out / relative, content)
    return {"mode": "gallery", "dry_run": dry_run, "files": len(files), "out": str(out),
            "network_requests": 0, "index": str(out / "index.html"), "linked_assets": link_existing_assets}


def export_catalog(out: Path, *, root: Path | None = None, dry_run: bool = False) -> dict:
    import io
    root = Path(root or ROOT)
    out = Path(out)
    _check_output(root, out, directory=False)
    files = bundle_files(root)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for relative, content in files.items():
            info = zipfile.ZipInfo(relative, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, content, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    content = buffer.getvalue()
    if not dry_run:
        _write_atomic(out, content)
    return {"mode": "export", "dry_run": dry_run, "files": len(files), "bytes": len(content),
            "sha256": hashlib.sha256(content).hexdigest(), "out": str(out), "network_requests": 0}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("validate", "gallery", "export"))
    parser.add_argument("--out", type=Path, help="Gallery directory or deterministic ZIP path")
    parser.add_argument("--dry-run", action="store_true", help="Validate and report without writing files")
    parser.add_argument("--link-existing-assets", action="store_true",
                        help="Gallery only: write index/provenance and link existing local assets")
    args = parser.parse_args(argv)
    if args.link_existing_assets and args.mode != "gallery":
        parser.error("--link-existing-assets is only supported for gallery")
    if args.mode != "validate" and args.out is None:
        parser.error("--out is required for gallery and export")
    try:
        report = validate_catalog() if args.mode == "validate" else (
            write_gallery(args.out, dry_run=args.dry_run, link_existing_assets=args.link_existing_assets) if args.mode == "gallery"
            else export_catalog(args.out, dry_run=args.dry_run))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc), "network_requests": 0}), file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
