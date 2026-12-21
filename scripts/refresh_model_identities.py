#!/usr/bin/env python3
"""Explicit HF discovery-metadata refresh. Never downloads model weights or assigns roles."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from scripts.model_library_metadata import CATALOG_PATH, SNAPSHOT_PATH, model_library_metadata

QUERY = {"sort": "downloads", "direction": "-1", "limit": "100", "full": "true", "cardData": "true", "config": "true"}
API_URL = "https://huggingface.co/api/models?" + urlencode(QUERY)
CACHE_ROOT = REPO_ROOT / "output" / "model-identities" / "cache"
MAX_RESPONSE_BYTES = 8_000_000


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def fetch_listing(cache_root: Path = CACHE_ROOT, *, offline: bool = False,
                  refresh: bool = False, retries: int = 2) -> tuple[list, dict]:
    """Unauthenticated public listing, at most three HTTP attempts, no model files."""
    cache_file = cache_root / (hashlib.sha256(API_URL.encode()).hexdigest() + ".json")
    if cache_file.exists() and not refresh:
        cached = json.loads(cache_file.read_text(encoding="utf-8"))
        if cached.get("url") == API_URL:
            if not isinstance(cached.get("response"), list) or not all(cached.get(key) for key in ("retrieved_at", "response_sha256")):
                raise ValueError("Cached HF response is incomplete; use --refresh to replace it explicitly.")
            return cached["response"], {key: cached[key] for key in ("url", "retrieved_at", "response_sha256")}
    if offline:
        raise ValueError("No matching cached HF response. Run an explicit online refresh first.")
    failure = None
    for attempt in range(min(2, max(0, retries)) + 1):
        try:
            request = Request(API_URL, headers={"Accept": "application/json", "User-Agent": "LegionSPL-identity-maintenance/1.0"})
            with urlopen(request, timeout=35) as response:
                data = response.read(MAX_RESPONSE_BYTES + 1)
            if len(data) > MAX_RESPONSE_BYTES:
                raise ValueError("HF metadata response exceeded bounded size limit.")
            listing = json.loads(data)
            if not isinstance(listing, list):
                raise ValueError("HF listing returned an unexpected JSON shape.")
            provenance = {"url": API_URL, "retrieved_at": utc_now(), "response_sha256": hashlib.sha256(data).hexdigest()}
            cache_root.mkdir(parents=True, exist_ok=True)
            cache_file.write_text(json.dumps({**provenance, "response": listing}, ensure_ascii=False), encoding="utf-8")
            return listing, provenance
        except HTTPError as exc:
            failure = exc
            if exc.code not in (429, 500, 502, 503, 504) or attempt >= min(2, max(0, retries)):
                raise
            delay = exc.headers.get("Retry-After", "") if exc.headers else ""
            time.sleep(min(30, max(1, int(delay))) if delay.isdigit() else min(8, 2 ** attempt))
        except (TimeoutError, URLError) as exc:
            failure = exc
            if attempt >= min(2, max(0, retries)):
                raise
            time.sleep(min(8, 2 ** attempt))
    raise RuntimeError(str(failure))


def _list_value(value) -> list:
    return [item for item in (value if isinstance(value, list) else [value]) if isinstance(item, str) and item]


def make_snapshot(listing: list, provenance: dict) -> dict:
    if len(listing) != 100:
        raise ValueError(f"Expected exactly 100 public repositories; received {len(listing)}.")
    ids = [item.get("id") for item in listing]
    if len(set(ids)) != 100 or any(not isinstance(value, str) or not value for value in ids):
        raise ValueError("HF listing contains duplicate or malformed repository IDs.")
    if any(item.get("private") is not False for item in listing):
        raise ValueError("Top-100 public snapshot contained a private or unclassified repository.")
    if any(not isinstance(item.get("downloads"), int) for item in listing):
        raise ValueError("HF listing omitted the downloads metric.")
    if any(a["downloads"] < b["downloads"] for a, b in zip(listing, listing[1:])):
        raise ValueError("HF listing was not ordered by downloads descending.")
    records = []
    for rank, item in enumerate(listing, start=1):
        repo_id = item["id"]
        owner = item.get("author") or repo_id.split("/", 1)[0]
        card = item.get("cardData") or {}
        config = item.get("config") or {}
        metadata = model_library_metadata(repo_id, include_imported=False)
        bases = _list_value(card.get("base_model"))
        # Explicit model-card lineage is evidence. A name substring is not.
        base_metadata = [model_library_metadata(base, include_imported=False) for base in bases]
        known_bases = [base for base in base_metadata if base["family"] != "unknown"]
        if metadata["family"] == "unknown" and known_bases and len({base["family"] for base in known_bases}) == 1:
            icon = known_bases[0]
        else:
            icon = metadata
        # These architecture/owner pairs identify official family releases.
        # The config's explicit model_type is used, never a loose name match.
        if metadata["family"] == "unknown" and owner == "google" and config.get("model_type") in {"gemma", "gemma2", "gemma3", "gemma3_text", "gemma4"}:
            icon = model_library_metadata("gemma3:4b")
        if metadata["family"] == "unknown" and owner == "ibm-granite":
            icon = model_library_metadata("granite4:3b")
        if owner == "sentence-transformers":
            from scripts.visual_identity_assets import asset_identity
            publisher_icon = asset_identity("model.sentence_transformers")
            icon = {
                **icon, "logo_path": publisher_icon["logo_url"],
                "icon_asset_key": publisher_icon["asset_key"], "icon_identity_level": "publisher",
                "icon_source_url": publisher_icon["source_url"], "icon_license": publisher_icon["license_usage"],
                "icon_sha256": publisher_icon["sha256"], "icon_retrieved_on": publisher_icon["retrieved_on"],
                "icon_terms_url": publisher_icon.get("terms_url", ""),
                "icon_classification": publisher_icon["classification"],
                "icon_provenance": "Official Sentence Transformers project/publisher artwork; not a MiniLM or Microsoft family logo.",
            }
        derived = bool(bases and any(base.split("/", 1)[0] != owner for base in bases))
        conversion_evidence = (card.get("base_model_relation") == "quantized"
                               or bool({"gguf", "mlx", "quantized"} & set(item.get("tags") or []))
                               or item.get("library_name") == "gguf")
        converted = derived and conversion_evidence
        family = icon["family"] if icon["family"] != "unknown" else (config.get("model_type") or "unknown")
        record = {
            "rank": rank, "repository_id": repo_id, "model_id": repo_id,
            "display_name": repo_id.split("/", 1)[-1], "publisher_id": owner,
            "publisher": metadata["publisher"] or owner,
            "family": family, "model_architecture": config.get("model_type"),
            "architectures": config.get("architectures") or [],
            "pipeline_tag": item.get("pipeline_tag"), "library_name": item.get("library_name"),
            "downloads": item["downloads"], "downloads_metric": "downloads (as supplied by Hugging Face; time window unspecified)",
            "license": card.get("license"), "license_name": card.get("license_name"), "license_link": card.get("license_link"),
            "base_models": bases, "lineage_relation": card.get("base_model_relation") or ("base_model_declared" if bases else "not_declared"),
            "is_derived": derived, "converter": owner if converted else "",
            "derivative_publisher": owner if derived else "",
            "derivation_kind": ("conversion" if converted else "fine_tune" if card.get("base_model_relation") == "finetune"
                                else "declared_lineage" if bases else "not_declared"),
            "upstream_publisher_ids": sorted({base.split("/", 1)[0] for base in bases}),
            "source_url": "https://huggingface.co/" + repo_id,
            "description": f"{item.get('pipeline_tag') or 'Task not declared'} repository published by {owner}. Compatibility has not been qualified by LegionSPL.",
            "logo_path": icon["logo_path"], "icon_asset_key": icon["icon_asset_key"],
            "icon_identity_level": icon["icon_identity_level"], "icon_source_url": icon["icon_source_url"],
            "icon_license": icon["icon_license"], "icon_provenance": icon["icon_provenance"],
            "icon_sha256": icon.get("icon_sha256", ""), "icon_retrieved_on": icon.get("icon_retrieved_on", ""),
            "icon_terms_url": icon.get("icon_terms_url", ""), "icon_classification": icon.get("icon_classification", ""),
            "icon_fallback_reason": "Logo reuse terms were not verified; an original local neutral icon is used." if icon["icon_identity_level"] == "fallback" else "",
            "catalog_only": True, "installation_state": "not_checked", "compatibility_state": "not_qualified",
            "recommendation_eligible": False,
        }
        records.append(record)
    return {
        "schema_version": 1, "retrieval_status": "retrieved", "retrieved_at": provenance["retrieved_at"],
        "source": "Hugging Face public model listing API", "request_url": provenance["url"],
        "query": QUERY, "filters": {"visibility": "public via unauthenticated request", "task": None, "chat_only": False},
        "sorting": "downloads descending, order returned by API (ties preserved)",
        "raw_response_sha256": provenance["response_sha256"],
        "downloads_metric_note": "The downloads value is copied exactly from the API. No time window is inferred.",
        "record_count": len(records), "records": records,
    }


def change_report(previous: dict, current: dict) -> dict:
    before = {item["repository_id"]: item for item in previous.get("records", [])}
    after = {item["repository_id"]: item for item in current["records"]}
    return {
        "retrieved_at": current["retrieved_at"], "request_url": current["request_url"],
        "record_count": len(after), "added": sorted(after.keys() - before.keys()),
        "removed": sorted(before.keys() - after.keys()),
        "changed": sorted(key for key in before.keys() & after.keys() if before[key] != after[key]),
        "identity_counts": dict(Counter(item["icon_identity_level"] for item in after.values())),
        "unique_local_assets": sorted({item["logo_path"] for item in after.values()}),
        "writes_model_weights": False, "writes_assignments": False, "curated_catalog_modified": False,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="Report changes without replacing the bundled snapshot.")
    parser.add_argument("--offline", action="store_true", help="Use the exact cached response only; never access the network.")
    parser.add_argument("--refresh", action="store_true", help="Replace the response cache with an explicit new public listing request.")
    parser.add_argument("--cache-dir", type=Path, default=CACHE_ROOT)
    parser.add_argument("--report", type=Path, help="Write a reviewable JSON change report (including in dry-run mode).")
    args = parser.parse_args(argv)
    if args.offline and args.refresh:
        parser.error("--offline and --refresh are mutually exclusive")
    try:
        listing, provenance = fetch_listing(args.cache_dir, offline=args.offline, refresh=args.refresh)
        from scripts.visual_identity_assets import refresh_asset_manifest
        from scripts.model_library_metadata import _visual_manifest
        # Validate before replacing discovery metadata, and refresh provenance
        # before composing records so new local hashes cannot lag one refresh.
        manifest_report = refresh_asset_manifest(dry_run=args.dry_run)
        _visual_manifest.cache_clear()
        snapshot = make_snapshot(listing, provenance)
        previous = json.loads(SNAPSHOT_PATH.read_text()) if SNAPSHOT_PATH.exists() else {}
        report = change_report(previous, snapshot)
        report["dry_run"] = args.dry_run
        report["snapshot_changed"] = previous != snapshot
        report["asset_manifest"] = manifest_report
        if not args.dry_run and previous != snapshot:
            pending = SNAPSHOT_PATH.with_suffix(".json.tmp")
            pending.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            pending.replace(SNAPSHOT_PATH)
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0
    except (OSError, ValueError) as exc:
        print(f"Identity refresh failed; existing bundled snapshot preserved: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
