"""Offline, conservative model-family presentation metadata.

Recognition is an identifier catalog, not verification of an endpoint's weights
or capabilities. Provider identity, availability and role assignments remain
authoritative elsewhere. Never derive publishers from arbitrary substrings.
"""
from __future__ import annotations

from functools import lru_cache
from copy import deepcopy
import json
from pathlib import Path
import re

SNAPSHOT_PATH = Path(__file__).resolve().parents[1] / "assets" / "legion" / "models" / "huggingface-top100.json"
SOURCES_PATH = Path(__file__).resolve().parents[1] / "assets" / "legion" / "models" / "sources.json"

CATALOG_PATH = Path(__file__).resolve().parents[1] / "assets" / "legion" / "models" / "catalog.json"

OFFICIAL_ARTWORK = {"official-family", "official-publisher", "official-parent-company"}


def local_model_icon_path(logo_path: str) -> Path | None:
    """Resolve only bundled identity routes, never arbitrary URLs or paths."""
    if not isinstance(logo_path, str):
        return None
    roots = {
        "/brand/models/": CATALOG_PATH.parent,
        "/assets/legion/identities/": CATALOG_PATH.parents[2] / "legion" / "identities",
    }
    for prefix, root in roots.items():
        if logo_path.startswith(prefix):
            path = (root / logo_path[len(prefix):]).resolve()
            return path if path.is_relative_to(root.resolve()) else None
    return None


@lru_cache(maxsize=1)
def _catalog() -> dict:
    return json.loads(CATALOG_PATH.read_text(encoding="utf-8"))


def _family_artwork(family: str, record: dict) -> dict:
    """Resolve reviewed family, publisher, then parent artwork locally.

    Relationships never grant artwork rights. Only explicit manifest asset keys
    participate; no publisher-name guessing or network lookup is performed.
    """
    catalog = _catalog()
    try:
        assets = _visual_manifest().get("assets", {})
    except (OSError, ValueError):
        assets = {}
    publisher = catalog.get("publishers", {}).get(record.get("publisher_id"), {})
    parent = catalog.get("publishers", {}).get(record.get("parent_company_id"), {})
    candidates = [(key, "custom_family") for key in record.get("custom_artwork_candidates", [])]
    candidates += [(key, "official_family") for key in record.get("artwork_candidates", [])]
    candidates += [(key, "custom_publisher") for key in publisher.get("custom_artwork_candidates", [])]
    candidates += [(key, "publisher") for key in publisher.get("artwork_candidates", [])]
    # Custom parent artwork is opt-in for each reviewed entity, never inferred
    # merely because a parent has an approved image in the registry.
    candidates += [(key, "custom_parent_company") for key in record.get("custom_parent_artwork_candidates", [])]
    candidates += [(key, "parent_company") for key in parent.get("artwork_candidates", [])]
    # Existing catalog paths remain supported; the manifest owns classification.
    legacy_key = "model." + Path(record.get("logo_path", "unknown.svg")).stem
    if legacy_key != "model.unknown" and not candidates:
        candidates.append((legacy_key, "official_family"))
    unavailable = False
    for key, level in candidates:
        asset = assets.get(key, {})
        classification = asset.get("classification")
        custom = level.startswith("custom_")
        original = classification == "original-family"
        if custom:
            scope = "family" if level == "custom_family" else "publisher"
            identity = family if scope == "family" else record.get("parent_company_id") if level == "custom_parent_company" else record.get("publisher_id")
            approved_hash = asset.get("approved_source_sha256", "")
            valid = (asset.get("classification") == "user-approved-ai-reinterpretation"
                     and asset.get("identity_scope", "family") == scope
                     and asset.get(scope + "_id") == identity and identity not in (None, "", "unknown")
                     and not asset.get("publisher_id" if scope == "family" else "family_id")
                     and (level != "custom_parent_company" or bool(parent))
                     and asset.get("approved_by") == "user" and asset.get("is_official") is False
                     and isinstance(approved_hash, str) and re.fullmatch(r"[0-9a-f]{64}", approved_hash) is not None
                     and asset.get("sha256") == approved_hash)
        elif original:
            valid = level == "official_family" and asset.get("family_id") == family
        else:
            valid = classification in OFFICIAL_ARTWORK
        if not valid:
            unavailable = True
            continue
        path = "/" + asset.get("local_path", "")
        if path.startswith("/assets/legion/models/"):
            path = "/brand/models/" + path.rsplit("/", 1)[-1]
        local = local_model_icon_path(path)
        if local is None or not local.is_file():
            unavailable = True
            continue
        if original:
            level = "family"
        elif classification == "official-publisher" and level != "parent_company":
            level = "publisher"
        elif classification == "official-parent-company":
            level = "parent_company"
        result = {"logo_path": path, "icon_asset_key": key, "icon_identity_level": level,
                "icon_represents": asset.get("association", ""),
                "icon_source_url": asset.get("source_url", ""), "icon_license": asset.get("license_usage", ""),
                "icon_sha256": asset.get("sha256", ""), "icon_retrieved_on": asset.get("retrieved_on", ""),
                "icon_terms_url": asset.get("terms_url", ""),
                "icon_presentation_surface": asset.get("presentation_surface", "dark"),
                "icon_classification": classification,
                "icon_provenance": "Bundled reviewed " + level.replace("_", " ") + " artwork; see local asset manifest.",
                "icon_is_official": classification in OFFICIAL_ARTWORK, "icon_fallback_reason": ""}
        if custom:
            result.update(icon_artwork_scope=asset.get("identity_scope", "family"),
                          icon_artwork_identity_id=asset.get("family_id") or asset.get("publisher_id"),
                          icon_approved_by="user", icon_artwork_origin="user-approved AI-generated reinterpretation",
                          icon_approved_source_sha256=asset["approved_source_sha256"],
                          icon_approval_manifest_file=asset.get("approval_manifest_file", ""),
                          icon_notice_file=asset.get("notice_file", ""),
                          icon_attribution=asset.get("attribution", ""),
                          icon_official_artwork_gap=record.get("icon_fallback_reason", ""),
                          icon_official_artwork_review_url=record.get("artwork_review_url", ""),
                          icon_provenance="Unofficial AI-generated reinterpretation supplied and approved by the user. Not official publisher artwork or evidence of a publisher permission grant.")
        return result
    fallback = assets.get("model.unknown", {})
    return {"logo_path": "/brand/models/unknown.svg", "icon_asset_key": "model.unknown",
            "icon_identity_level": "fallback", "icon_represents": "Neutral model pictogram", "icon_is_official": False,
            "icon_classification": "original-fallback", "icon_presentation_surface": "dark",
            "icon_source_url": "", "icon_terms_url": record.get("artwork_review_url", ""),
            "icon_license": fallback.get("license_usage", "LegionSPL repository license"),
            "icon_sha256": fallback.get("sha256", ""), "icon_retrieved_on": fallback.get("retrieved_on", ""),
            "icon_provenance": "Original neutral model pictogram; no approved reusable family/publisher/parent asset.",
            "icon_fallback_reason": "Bundled asset unavailable." if unavailable else record.get("icon_fallback_reason", "No verified reusable artwork or established identity.")}


def model_family_metadata(family_id: str) -> dict:
    """Offline family reference, independent of endpoints and recommendations."""
    family = family_id if family_id in _catalog()["families"] else "unknown"
    record = _catalog()["families"][family]
    return deepcopy({**record, "family": family, **_family_artwork(family, record)})


def model_publisher_metadata(publisher_id: str) -> dict:
    """Resolve a catalogued publisher/parent without borrowing a family mark."""
    record = _catalog().get("publishers", {}).get(publisher_id)
    if record is None:
        return model_family_metadata("unknown")
    subject = {**record, "publisher_id": publisher_id,
               "publisher": record["display_name"], "logo_path": "/brand/models/unknown.svg"}
    # These candidates belong to the publisher registry, not to a model family.
    family_context = {key: value for key, value in subject.items() if key not in {"artwork_candidates", "custom_artwork_candidates"}}
    return deepcopy({**subject, "family": "unknown", **_family_artwork("unknown", family_context)})


def _model_rule(catalog: dict, native_id: str) -> dict | None:
    for rule in catalog["rules"]:
        matched = re.fullmatch(rule["pattern"], native_id)
        if matched:
            result = {key: value for key, value in rule.items() if key != "pattern"}
            size = matched.groupdict().get("size")
            if size:
                result["display_name"] = f'{rule["display_name"]} {size.upper()}'
            return result
    return None


def model_library_metadata(model_id: str, *, include_imported: bool = True) -> dict:
    """Return fresh public metadata while preserving the exact native ID."""
    catalog = _catalog()
    native_id = model_id if isinstance(model_id, str) else ""
    match = catalog["aliases"].get(native_id)
    if match is None and len(native_id) <= 1024:
        match = _model_rule(catalog, native_id)
    match = match or {"family": "unknown", "provenance": "unknown"}
    family = match["family"]
    result = {
        **model_family_metadata(family),
        **match,
        "model_id": native_id,
        "conversion_note": match.get("conversion_note", ""),
    }
    result.update({
        "is_custom": match.get("is_custom") is True or match.get("provenance") in {"custom", "local_custom"},
        "is_derived": match.get("is_derived") is True or match.get("provenance") == "third_party_conversion",
        "converter": match.get("converter", native_id.removeprefix("hf.co/").split("/", 1)[0]
                               if match.get("provenance") == "third_party_conversion" else ""),
    })
    if result.get("icon_identity_level", "").startswith("custom_"):
        # Alias-level historical official-art gaps must not label custom art missing.
        result["icon_official_artwork_gap"] = match.get("icon_fallback_reason") or result.get("icon_official_artwork_gap", "")
        result["icon_fallback_reason"] = ""
    if include_imported and family == "unknown":
        imported = next((record for record in _snapshot().get("records", [])
                         if record.get("repository_id") == native_id), None)
        if imported:
            for key in ("display_name", "publisher", "publisher_id", "family", "description", "source_url",
                        "pipeline_tag", "model_architecture", "base_models", "lineage_relation", "is_derived", "converter",
                        "derivative_publisher", "derivation_kind", "upstream_publisher_ids",
                        "logo_path", "icon_asset_key", "icon_identity_level", "icon_source_url", "icon_license",
                        "icon_provenance", "icon_fallback_reason", "icon_sha256", "icon_retrieved_on",
                        "icon_terms_url", "icon_classification", "icon_presentation_surface"):
                if key in imported:
                    result[key] = imported[key]
            # HF metadata is discovery evidence only, never installation or compatibility.
            result["metadata_source"] = "hugging_face_top100"
            result["is_custom"] = False
            try:
                imported_identity = _visual_manifest().get("assets", {}).get(result.get("icon_asset_key", ""), {})
            except (OSError, ValueError):
                imported_identity = {}
            if imported_identity:
                result["icon_presentation_surface"] = imported_identity.get("presentation_surface", "dark")
                result["icon_represents"] = imported_identity.get("association", result.get("publisher", ""))
                result["icon_is_official"] = imported_identity.get("classification", "").startswith("official-")
                if result.get("icon_identity_level") != "fallback":
                    result["icon_fallback_reason"] = ""
            imported_asset = local_model_icon_path(result["logo_path"])
            if imported_asset is None or not imported_asset.is_file():
                neutral = model_library_metadata("", include_imported=False)
                result.update({key: value for key, value in neutral.items()
                               if key.startswith("icon_") or key == "logo_path"})
                result["icon_fallback_reason"] = "Bundled asset unavailable."
    return deepcopy(result)


@lru_cache(maxsize=1)
def _visual_manifest() -> dict:
    from scripts.visual_identity_assets import asset_manifest
    return asset_manifest()


@lru_cache(maxsize=1)
def _asset_sources() -> dict:
    try:
        return json.loads(SOURCES_PATH.read_text(encoding="utf-8")).get("assets", {})
    except (OSError, ValueError):
        return {}


@lru_cache(maxsize=1)
def _snapshot() -> dict:
    try:
        return json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"schema_version": 1, "records": [], "retrieval_status": "not_available"}


def imported_model_catalog(query: str = "", task: str = "", page: int = 1, page_size: int = 24) -> dict:
    """Bounded, offline discovery metadata, separate from endpoint inventory.

    This API does not resolve role assignments or claim installation, serving
    compatibility, generation success, or suitability for investigation roles.
    """
    snapshot = _snapshot()
    needle = str(query or "")[:200].casefold()
    task = str(task or "")[:100]
    records = snapshot.get("records", [])
    filtered = [record for record in records
                if (not needle or needle in (record["repository_id"] + " " + record.get("publisher", "")
                                             + " " + record.get("family", "")).casefold())
                and (not task or record.get("pipeline_tag") == task)]
    page_size = max(1, min(48, int(page_size)))
    pages = max(1, (len(filtered) + page_size - 1) // page_size)
    page = max(1, min(pages, int(page)))
    # JSON round-trip guarantees callers cannot mutate the cached snapshot.
    visible = json.loads(json.dumps(filtered[(page - 1) * page_size:page * page_size]))
    return {
        "snapshot": {key: value for key, value in snapshot.items() if key != "records"},
        "records": visible, "total": len(filtered), "catalog_total": len(records),
        "page": page, "page_size": page_size, "pages": pages,
        "tasks": sorted({record["pipeline_tag"] for record in records if record.get("pipeline_tag")}),
        "catalog_only": True,
    }



def model_library_metadata_map(model_ids) -> dict:
    """Deduplicate labels only; callers keep connection/model pairs intact."""
    return {model_id: model_library_metadata(model_id)
            for model_id in sorted({value for value in model_ids if isinstance(value, str) and value})}
