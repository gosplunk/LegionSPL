#!/usr/bin/env python3
"""Validate immutable SPL specialization V1.1 targets with Splunk parse-only.

The connected Splunk service is used only through the existing
``validate_spl_with_parser`` client. No search job is created and no event data
is requested. Results are emitted as a separate immutable evidence overlay.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any, Iterable
from urllib.parse import urlsplit

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from runtime_config import get_runtime_secret, get_splunk_base_url
from spl_candidate_validation import validate_spl_with_parser
from spl_specialization_hardening import normalized_command_tree, sha256_json
from spl_specialization_schema import assert_public_path

ROOT = SCRIPT_DIR.parent
V1_1_DIR = ROOT / "benchmarks/spl_domain_specialization_v1_1"
V1_1_MANIFEST = ROOT / "artifacts/benchmark/spl_domain_specialization_v1_1/spl_domain_specialization_v1_1_manifest.json"
EXPECTED_V1_1_MANIFEST_SHA256 = "7ad3361693d6d5038f9d94623e635e5502bfb02fb0235c69150373f5d4a8df46"
PUBLIC_REPOSITORY = "https://github.com/splunk/security_content.git"
PUBLIC_REVISION = "ecb99de1319145b88bd8fecde1078bbec2c8aa79"
PUBLIC_LICENSE = "Apache-2.0"
DEFAULT_OUT = ROOT / "benchmarks/spl_domain_specialization_v1_1_parser_validation"
DEFAULT_ARTIFACT_DIR = ROOT / "artifacts/benchmark/spl_domain_specialization_v1_1_parser_validation"
DEFAULT_CACHE = Path("/tmp/agtsmith-spl-domain-specialization-v1-1-parser-cache.jsonl")
RUNNER_VERSION = "1.0"
ALLOWED_PARSER_HOST = "192.0.2.122"
ALLOWED_PARSER_PORT = 8089
MAX_TRANSIENT_RETRIES = 1

SPLUNK_PARSE_VALIDATED = "SPLUNK_PARSE_VALIDATED"
SPLUNK_PARSE_SYNTAX_REJECTED = "SPLUNK_PARSE_SYNTAX_REJECTED"
SPLUNK_PARSE_ENVIRONMENT_DEPENDENCY = "SPLUNK_PARSE_ENVIRONMENT_DEPENDENCY"
SPLUNK_PARSE_COMMAND_UNAVAILABLE = "SPLUNK_PARSE_COMMAND_UNAVAILABLE"
SPLUNK_PARSE_AUTH_FAILURE = "SPLUNK_PARSE_AUTH_FAILURE"
SPLUNK_PARSE_TRANSPORT_FAILURE = "SPLUNK_PARSE_TRANSPORT_FAILURE"
SPLUNK_PARSE_TIMEOUT = "SPLUNK_PARSE_TIMEOUT"
SPLUNK_PARSE_NOT_ELIGIBLE = "SPLUNK_PARSE_NOT_ELIGIBLE"
PRIMARY_STATUSES = (
    SPLUNK_PARSE_VALIDATED,
    SPLUNK_PARSE_SYNTAX_REJECTED,
    SPLUNK_PARSE_ENVIRONMENT_DEPENDENCY,
    SPLUNK_PARSE_COMMAND_UNAVAILABLE,
    SPLUNK_PARSE_AUTH_FAILURE,
    SPLUNK_PARSE_TRANSPORT_FAILURE,
    SPLUNK_PARSE_TIMEOUT,
    SPLUNK_PARSE_NOT_ELIGIBLE,
)
OPERATIONAL_FAILURES = {
    SPLUNK_PARSE_AUTH_FAILURE,
    SPLUNK_PARSE_TRANSPORT_FAILURE,
    SPLUNK_PARSE_TIMEOUT,
}
ADVANCED_FAMILIES = (
    "eval/case",
    "nested case",
    "eventstats",
    "eventstats ratio",
    "ratio",
    "percentage",
    "timechart",
    "macro",
    "macro ratio",
    "rex",
    "spath",
    "lookup",
    "streamstats",
    "tstats",
    "multivalue",
    "bin+stats",
    "multi-stage aggregation",
    "coalesce",
    "post-aggregation where",
)
SMOKE_QUERIES = {
    "simple stats": "search index=synthetic_parser_validation | stats count as events",
    "eval/case": "search index=synthetic_parser_validation | eval category=case(status>=500,\"error\",true(),\"other\") | stats count by category",
    "rex": "search index=synthetic_parser_validation | rex field=_raw \"user=(?<user>[^\\s]+)\" | stats count by user",
    "eventstats": "search index=synthetic_parser_validation | stats count as events by host | eventstats avg(events) as avg_events | where events>avg_events",
    "timechart": "search index=synthetic_parser_validation | timechart span=5m count as events",
    "tstats": "| tstats count where index=synthetic_parser_validation by sourcetype",
}
_SECRET_PATTERNS = (
    re.compile(r"(?i)\b(?:basic|bearer)\s+[A-Za-z0-9._~+/=-]+"),
    re.compile(r"(?i)\b(authorization|password|passwd|token|sessionkey|cookie)\s*[:=]\s*\S+"),
    re.compile(r"(?i)(https?://)[^/@\s:]+:[^/@\s]+@"),
)
_ENV_PATTERNS = (
    ("macro", re.compile(r"(?i)\bmacro\b.*\b(?:cannot be found|not found|does not exist|unknown|permission)")),
    ("lookup", re.compile(r"(?i)\blookup\b.*\b(?:cannot be found|not found|does not exist|unknown|permission|could not find)")),
    ("data_model", re.compile(r"(?i)\bdata\s*model\b.*\b(?:cannot be found|not found|does not exist|unknown|permission)")),
    ("data_model", re.compile(r"(?i)\bdatamodel\b.*\b(?:cannot be found|not found|does not exist|unknown|permission)")),
    ("other", re.compile(r"(?i)\b(?:configured object|knowledge object)\b.*\b(?:cannot be found|not found|does not exist|unknown|permission)")),
)
_COMMAND_PATTERN = re.compile(r"(?i)\b(?:unknown|unrecognized|unsupported)\s+(?:search\s+)?command\b|\bcommand\b.*\b(?:not available|not installed)")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_json(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"expected_object:{path}")
    return payload


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            payload = json.loads(line)
            if not isinstance(payload, dict):
                raise ValueError(f"expected_object:{path}:{number}")
            rows.append(payload)
    return rows


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")


def _artifact(path: Path) -> dict[str, Any]:
    return {"path": str(path.relative_to(ROOT)), "bytes": path.stat().st_size, "sha256": _sha256_bytes(path.read_bytes())}


def _git_head() -> str:
    return subprocess.run(
        ["git", "-c", f"safe.directory={ROOT}", "-C", str(ROOT), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def verify_v1_1() -> dict[str, Any]:
    manifest_path = assert_public_path(V1_1_MANIFEST)
    actual_hash = _sha256_bytes(manifest_path.read_bytes())
    if actual_hash != EXPECTED_V1_1_MANIFEST_SHA256:
        raise ValueError(f"v1_1_manifest_hash_mismatch:{actual_hash}")
    manifest = _read_json(manifest_path)
    failures: list[str] = []
    for name, metadata in manifest.get("artifacts", {}).items():
        path = assert_public_path(ROOT / str(metadata.get("path", "")))
        if path.stat().st_size != int(metadata.get("bytes", -1)):
            failures.append(f"bytes:{name}")
        if _sha256_bytes(path.read_bytes()) != str(metadata.get("sha256", "")):
            failures.append(f"sha256:{name}")
    expected_counts = {"supervised": 2162, "train": 1937, "dev": 225, "language_modeling": 230, "workspaces": 220, "gold_public_validated_language_records": 200}
    if manifest.get("counts") != expected_counts:
        failures.append("counts")
    if failures:
        raise ValueError(f"v1_1_integrity_failed:{failures}")
    split = manifest.get("split_integrity", {})
    structural = manifest.get("structural_diversity", {})
    return {
        "path": str(manifest_path.relative_to(ROOT)),
        "sha256": actual_hash,
        "artifact_count": len(manifest["artifacts"]),
        "counts": expected_counts,
        "objective_distribution": manifest.get("objective_distribution", {}).get("raw_exposure_counts", manifest.get("objective_distribution", {}).get("supervised", {})),
        "structural_diversity": {
            "after": structural.get("after", {}),
            "quality_metrics": structural.get("quality_metrics", {}),
        },
        "split_integrity": {
            "status": split.get("status"),
            "constraint_component_count": split.get("constraint_component_count"),
            "train": split.get("train"),
            "dev": split.get("dev"),
            "train_split_group_key_count": split.get("train_split_group_key_count"),
            "dev_split_group_key_count": split.get("dev_split_group_key_count"),
            "overlap": split.get("overlap", {}),
        },
        "roundtrip": manifest.get("roundtrip", {}),
        "leakage": manifest.get("leakage", {}),
        "public_source": manifest.get("public_source", {}),
        "status": "PASS",
    }


def parser_endpoint_metadata() -> dict[str, Any]:
    raw = get_splunk_base_url().strip()
    parsed = urlsplit(raw)
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("unsafe_parser_endpoint")
    if parsed.scheme != "https" or parsed.hostname != ALLOWED_PARSER_HOST or parsed.port != ALLOWED_PARSER_PORT:
        raise ValueError(f"unapproved_parser_endpoint:{parsed.scheme}://{parsed.hostname}:{parsed.port}")
    if parsed.path not in {"", "/"}:
        raise ValueError("parser_endpoint_path_not_allowed")
    return {
        "base_endpoint": f"https://{ALLOWED_PARSER_HOST}:{ALLOWED_PARSER_PORT}",
        "parser_path": "/services/search/v2/parser",
        "transport": "https",
        "credential_source": "configured",
        "request_mode": "parse_only",
        "parse_only": True,
        "enable_lookups": False,
        "reload_macros": False,
        "concurrency": 1,
        "max_transient_retries": MAX_TRANSIENT_RETRIES,
    }


def safe_error_text(value: Any, *, limit: int = 300) -> str:
    text = " ".join(str(value or "").split())
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub(lambda match: f"{match.group(1)}<redacted>" if match.lastindex else "<redacted>", text)
    return text[:limit]


def _dependency_object(query: str, dependency_type: str) -> str:
    patterns = {
        "macro": r"`([A-Za-z_][\w.:-]*)",
        "lookup": r"(?i)\|\s*lookup\s+([A-Za-z_][\w.:-]*)",
        "data_model": r"(?i)\bdatamodel\s*=\s*([A-Za-z_][\w.:-]*)",
    }
    match = re.search(patterns.get(dependency_type, r"$^"), query)
    return safe_error_text(match.group(1), limit=120) if match else ""


def classify_parser_result(query: str, report: dict[str, Any]) -> dict[str, Any]:
    reason = str(report.get("reason_code", ""))
    status = str(report.get("status", ""))
    messages = report.get("messages", []) if isinstance(report.get("messages"), list) else []
    message_text = " ".join(str(item.get("text", "")) for item in messages if isinstance(item, dict))
    safe_text = safe_error_text(message_text)
    primary = SPLUNK_PARSE_TRANSPORT_FAILURE
    dependency_type = ""
    dependency_object = ""
    summary = "Parser transport or response failure."

    if bool(report.get("passed")) and status == "SPL_PARSE_PASSED":
        primary = SPLUNK_PARSE_VALIDATED
        summary = "Splunk parse-only accepted the target."
    elif reason in {"SPL_PARSE_AUTH_MISSING", "SPL_PARSE_AUTH_REJECTED"}:
        primary = SPLUNK_PARSE_AUTH_FAILURE
        summary = "Splunk parser authentication failed."
    elif reason == "SPL_PARSE_TIMEOUT":
        primary = SPLUNK_PARSE_TIMEOUT
        summary = "Splunk parser request timed out."
    elif reason.startswith("SPL_PARSE_TRANSPORT:") or reason in {"SPL_PARSE_SERVICE_UNAVAILABLE", "SPL_PARSE_ENDPOINT_UNAVAILABLE", "SPL_PARSE_RESPONSE_INVALID"}:
        primary = SPLUNK_PARSE_TRANSPORT_FAILURE
        summary = "Splunk parser transport, service, endpoint, or response failed."
    elif status == "SPL_PARSE_FAILED" and reason == "SPL_PARSE_SYNTAX_REJECTED":
        for candidate_type, pattern in _ENV_PATTERNS:
            if pattern.search(message_text):
                primary = SPLUNK_PARSE_ENVIRONMENT_DEPENDENCY
                dependency_type = candidate_type
                dependency_object = _dependency_object(query, candidate_type)
                summary = f"Parser requires an unavailable {candidate_type.replace('_', ' ')} object."
                break
        else:
            if _COMMAND_PATTERN.search(message_text):
                primary = SPLUNK_PARSE_COMMAND_UNAVAILABLE
                dependency_type = "app_command"
                summary = "Parser requires a command unavailable in the connected Splunk environment."
            else:
                primary = SPLUNK_PARSE_SYNTAX_REJECTED
                summary = safe_text or "Splunk parser rejected target syntax."
    elif reason == "SPL_PARSE_QUERY_MISSING":
        primary = SPLUNK_PARSE_NOT_ELIGIBLE
        summary = "Target query is empty."

    return {
        "primary_status": primary,
        "parser_status": status,
        "parser_reason_code": reason,
        "http_status": report.get("http_status"),
        "duration_ms": int(report.get("duration_ms", 0) or 0),
        "auth_kind": str(report.get("auth_kind", "")),
        "parsed_commands": [safe_error_text(item, limit=80) for item in report.get("commands", []) if str(item).strip()],
        "dependency_type": dependency_type,
        "dependency_object": dependency_object,
        "safe_error_summary": summary,
    }


def validate_with_retry(query: str, *, timeout_seconds: float = 5.0) -> dict[str, Any]:
    retries = 0
    raw = validate_spl_with_parser(query, timeout_seconds=timeout_seconds)
    classified = classify_parser_result(query, raw)
    if classified["primary_status"] in {SPLUNK_PARSE_TRANSPORT_FAILURE, SPLUNK_PARSE_TIMEOUT}:
        retries = 1
        raw = validate_spl_with_parser(query, timeout_seconds=timeout_seconds)
        classified = classify_parser_result(query, raw)
    classified["retries"] = retries
    return classified


def advanced_families(row: dict[str, Any], query: str) -> list[str]:
    lower = query.casefold()
    source = str(row.get("source_family", "")).casefold()
    commands = [str(item).casefold() for item in row.get("commands", [])]
    plan = row.get("analytical_plan", {}) if isinstance(row.get("analytical_plan"), dict) else {}
    analysis = plan.get("analysis", {}) if isinstance(plan.get("analysis"), dict) else {}
    ratios = analysis.get("ratios", []) if isinstance(analysis.get("ratios"), list) else []
    found: set[str] = set()
    if "case(" in lower and ("eval" in commands or "| eval " in lower): found.add("eval/case")
    if lower.count("case(") > 1 or "nested_case" in source: found.add("nested case")
    if "eventstats" in commands or "| eventstats " in lower: found.add("eventstats")
    if "eventstats_ratio" in source: found.add("eventstats ratio")
    if ratios or "ratio" in source: found.add("ratio")
    if any(float(item.get("scale", 1) or 1) == 100.0 for item in ratios if isinstance(item, dict)) or "percent" in lower or "percentage" in source: found.add("percentage")
    if "timechart" in commands or re.search(r"(?:^|\|)\s*timechart\b", lower) or "timechart" in source: found.add("timechart")
    if "`" in query: found.add("macro")
    if "macro_ratio" in source: found.add("macro ratio")
    for family in ("rex", "spath", "lookup", "streamstats", "tstats"):
        if family in commands or re.search(rf"(?:^|\|)\s*{re.escape(family)}\b", lower) or family in source: found.add(family)
    if re.search(r"(?i)\bmv(?:expand|count|index|join|map|filter|find|zip|append|dedup|sort)\b", query) or "multivalue" in source: found.add("multivalue")
    if ("bin" in commands or "| bin " in lower) and ("stats" in commands or "| stats " in lower): found.add("bin+stats")
    aggregate_commands = sum(commands.count(item) for item in ("stats", "eventstats", "streamstats", "timechart", "tstats"))
    if aggregate_commands >= 2 or "multi_stage" in source: found.add("multi-stage aggregation")
    if "coalesce(" in lower: found.add("coalesce")
    segments = [segment.strip().split(None, 1)[0].casefold() if segment.strip() else "" for segment in query.split("|")]
    if "where" in segments and any(item in segments[:segments.index("where")] for item in ("stats", "eventstats", "timechart", "tstats")): found.add("post-aggregation where")
    return [family for family in ADVANCED_FAMILIES if family in found]


def supervised_items() -> list[dict[str, Any]]:
    rows = _read_jsonl(assert_public_path(V1_1_DIR / "hardened_supervised.jsonl"))
    items: list[dict[str, Any]] = []
    for row in rows:
        query = str(row.get("target_spl", "")).strip()
        fp = row.get("dedupe_fingerprint", {}) if isinstance(row.get("dedupe_fingerprint"), dict) else {}
        items.append({
            "scope": "supervised",
            "record_id": str(row.get("example_id", "")),
            "query": query,
            "query_sha256": _sha256_bytes(query.encode()),
            "objective": str(row.get("objective", "")),
            "difficulty": str(row.get("complexity", "")),
            "quality_class": str(row.get("quality_class", "")),
            "source_family": str(row.get("source_family", "")),
            "command_tree_family": str(fp.get("normalized_command_tree_signature", "")),
            "semantic_plan_family": str(fp.get("hardened_semantic_plan_signature", "")),
            "local_validation_status": str(row.get("local_validation_status", "")),
            "roundtrip_status": str(row.get("roundtrip_status", "")),
            "advanced_families": advanced_families(row, query),
        })
    return items


def public_items() -> list[dict[str, Any]]:
    rows = _read_jsonl(assert_public_path(V1_1_DIR / "hardened_language_modeling.jsonl"))
    items: list[dict[str, Any]] = []
    for row in rows:
        provenance = row.get("provenance", {}) if isinstance(row.get("provenance"), dict) else {}
        if row.get("quality_class") != "GOLD_PUBLIC_VALIDATED":
            continue
        if provenance.get("repository") != PUBLIC_REPOSITORY or provenance.get("revision") != PUBLIC_REVISION or provenance.get("license") != PUBLIC_LICENSE:
            raise ValueError(f"public_provenance_mismatch:{row.get('record_id')}")
        query = str(row.get("spl", "")).strip()
        items.append({
            "scope": "public_language_modeling",
            "record_id": str(row.get("record_id", "")),
            "query": query,
            "query_sha256": _sha256_bytes(query.encode()),
            "objective": "SPL_LANGUAGE_MODELING",
            "difficulty": "PUBLIC_REAL_WORLD",
            "quality_class": str(row.get("quality_class", "")),
            "source_family": str(provenance.get("source_file", "")),
            "command_tree_family": sha256_json(normalized_command_tree(query)),
            "semantic_plan_family": "NOT_APPLICABLE_PUBLIC_LANGUAGE_ONLY",
            "local_validation_status": str(row.get("validation_status", "")),
            "roundtrip_status": "NOT_APPLICABLE_PUBLIC_LANGUAGE_ONLY",
            "advanced_families": advanced_families(row, query),
            "provenance": {
                "repository": provenance.get("repository"),
                "revision": provenance.get("revision"),
                "license": provenance.get("license"),
                "source_file": provenance.get("source_file"),
                "source_file_sha256": provenance.get("source_file_sha256"),
                "source_object_id": provenance.get("source_object_id"),
                "source_spl_sha256": provenance.get("source_spl_sha256"),
            },
        })
    if len(items) != 200:
        raise ValueError(f"public_record_count:{len(items)}")
    return items


def run_smoke(*, timeout_seconds: float) -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    for family, query in SMOKE_QUERIES.items():
        result = validate_with_retry(query, timeout_seconds=timeout_seconds)
        results.append({"family": family, **result, "result_rows_present": False})
        if result["primary_status"] == SPLUNK_PARSE_AUTH_FAILURE:
            raise RuntimeError("SPLUNK_PARSER_AUTHENTICATION_FAILED")
    passed = all(item["primary_status"] == SPLUNK_PARSE_VALIDATED for item in results)
    if not passed:
        raise RuntimeError("SAFE_SPLUNK_PARSE_SMOKE_FAILED")
    return {
        "status": "PASS",
        "authentication_success": True,
        "parse_only_confirmed": True,
        "event_results_requested": False,
        "event_results_returned": False,
        "families": results,
    }


def _load_cache(path: Path, source_manifest_sha256: str) -> dict[str, dict[str, Any]]:
    cached: dict[str, dict[str, Any]] = {}
    if not path.exists():
        return cached
    for row in _read_jsonl(path):
        if row.get("source_manifest_sha256") != source_manifest_sha256:
            raise ValueError("campaign_cache_source_mismatch")
        key = f"{row.get('scope')}:{row.get('record_id')}"
        if key in cached:
            raise ValueError(f"campaign_cache_duplicate:{key}")
        cached[key] = row
    return cached


def _append_cache(path: Path, row: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode())
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def run_campaign(items: list[dict[str, Any]], *, cache_path: Path, source_manifest_sha256: str, timeout_seconds: float) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    cached = _load_cache(cache_path, source_manifest_sha256)
    results: list[dict[str, Any]] = []
    calls = 0
    reused = 0
    for offset, item in enumerate(items, 1):
        key = f"{item['scope']}:{item['record_id']}"
        existing = cached.get(key)
        if existing is not None:
            if existing.get("query_sha256") != item["query_sha256"]:
                raise ValueError(f"campaign_cache_query_mismatch:{key}")
            result = dict(existing)
            result.update({key: value for key, value in item.items() if key != "query"})
            reused += 1
        elif not item["query"]:
            result = {k: v for k, v in item.items() if k != "query"}
            result.update({
                "source_manifest_sha256": source_manifest_sha256,
                "primary_status": SPLUNK_PARSE_NOT_ELIGIBLE,
                "parser_status": "NOT_ATTEMPTED",
                "parser_reason_code": "EMPTY_QUERY",
                "http_status": None,
                "duration_ms": 0,
                "auth_kind": "",
                "parsed_commands": [],
                "dependency_type": "",
                "dependency_object": "",
                "safe_error_summary": "Target query is empty.",
                "retries": 0,
            })
            _append_cache(cache_path, result)
        else:
            validated = validate_with_retry(item["query"], timeout_seconds=timeout_seconds)
            result = {k: v for k, v in item.items() if k != "query"}
            result.update({"source_manifest_sha256": source_manifest_sha256, **validated})
            _append_cache(cache_path, result)
            calls += 1 + int(validated["retries"])
            if validated["primary_status"] == SPLUNK_PARSE_AUTH_FAILURE:
                raise RuntimeError("SPLUNK_PARSER_AUTHENTICATION_FAILED_DURING_CAMPAIGN")
        results.append(result)
        if offset % 100 == 0 or offset == len(items):
            counts = Counter(row["primary_status"] for row in results)
            print(json.dumps({"progress": offset, "total": len(items), "validated": counts[SPLUNK_PARSE_VALIDATED], "syntax_rejected": counts[SPLUNK_PARSE_SYNTAX_REJECTED], "environment_dependency": counts[SPLUNK_PARSE_ENVIRONMENT_DEPENDENCY], "command_unavailable": counts[SPLUNK_PARSE_COMMAND_UNAVAILABLE], "operational_failure": sum(counts[x] for x in OPERATIONAL_FAILURES)}, sort_keys=True), flush=True)
    attempted_records = sum(row["primary_status"] != SPLUNK_PARSE_NOT_ELIGIBLE for row in results)
    return results, {
        "new_parser_calls_this_run": calls,
        "cached_results_reused": reused,
        "parser_attempts_recorded": attempted_records,
        "network_calls_recorded": attempted_records + sum(int(row.get("retries", 0)) for row in results),
        "cache_path": str(cache_path),
        "concurrency": 1,
    }


def _status_counts(rows: list[dict[str, Any]]) -> dict[str, int]:
    actual = Counter(str(row.get("primary_status", "")) for row in rows)
    return {status: actual[status] for status in PRIMARY_STATUSES}


def _compact_counts(rows: list[dict[str, Any]]) -> dict[str, int]:
    counts = _status_counts(rows)
    return {
        "attempted": len(rows) - counts[SPLUNK_PARSE_NOT_ELIGIBLE],
        "validated": counts[SPLUNK_PARSE_VALIDATED],
        "syntax_rejected": counts[SPLUNK_PARSE_SYNTAX_REJECTED],
        "environment_dependency": counts[SPLUNK_PARSE_ENVIRONMENT_DEPENDENCY],
        "other_failure": sum(counts[status] for status in PRIMARY_STATUSES if status not in {SPLUNK_PARSE_VALIDATED, SPLUNK_PARSE_SYNTAX_REJECTED, SPLUNK_PARSE_ENVIRONMENT_DEPENDENCY, SPLUNK_PARSE_NOT_ELIGIBLE}),
        "not_eligible": counts[SPLUNK_PARSE_NOT_ELIGIBLE],
    }


def _breakdown(rows: list[dict[str, Any]], key: str) -> dict[str, Any]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        grouped[str(row.get(key, ""))].append(row)
    return {name: _compact_counts(values) for name, values in sorted(grouped.items())}


def _advanced_breakdown(rows: list[dict[str, Any]]) -> dict[str, Any]:
    return {family: _compact_counts([row for row in rows if family in row.get("advanced_families", [])]) for family in ADVANCED_FAMILIES}


def build_summary(supervised: list[dict[str, Any]], public: list[dict[str, Any]]) -> dict[str, Any]:
    supervised_counts = _status_counts(supervised)
    public_counts = _status_counts(public)
    attempted = len(supervised) - supervised_counts[SPLUNK_PARSE_NOT_ELIGIBLE]
    operational = sum(supervised_counts[item] for item in OPERATIONAL_FAILURES)
    syntax = supervised_counts[SPLUNK_PARSE_SYNTAX_REJECTED]
    dependencies = supervised_counts[SPLUNK_PARSE_ENVIRONMENT_DEPENDENCY]
    commands = supervised_counts[SPLUNK_PARSE_COMMAND_UNAVAILABLE]
    verdict = "FAIL" if operational else ("CORRECTION_REQUIRED" if syntax else ("PASS_WITH_LIMITATIONS" if dependencies or commands else "PASS"))
    dependency_causes = Counter(str(row.get("dependency_type", "other") or "other") for row in supervised if row.get("primary_status") == SPLUNK_PARSE_ENVIRONMENT_DEPENDENCY)
    public_dependency_causes = Counter(str(row.get("dependency_type", "other") or "other") for row in public if row.get("primary_status") == SPLUNK_PARSE_ENVIRONMENT_DEPENDENCY)
    return {
        "verdict": verdict,
        "supervised": {
            "total_retained": len(supervised),
            "parser_eligible": attempted,
            "parser_attempted": attempted,
            "status_counts": supervised_counts,
            "validated_percent_of_attempted": round(100 * supervised_counts[SPLUNK_PARSE_VALIDATED] / attempted, 4) if attempted else 0.0,
            "syntax_rejected_percent_of_attempted": round(100 * syntax / attempted, 4) if attempted else 0.0,
            "environment_dependency_percent_of_attempted": round(100 * dependencies / attempted, 4) if attempted else 0.0,
        },
        "public_language_modeling": {
            "total": len(public),
            "parser_eligible": len(public) - public_counts[SPLUNK_PARSE_NOT_ELIGIBLE],
            "status_counts": public_counts,
        },
        "breakdowns": {
            "objective": _breakdown(supervised, "objective"),
            "difficulty": _breakdown(supervised, "difficulty"),
            "quality_class": _breakdown(supervised, "quality_class"),
            "command_tree_family": _breakdown(supervised, "command_tree_family"),
            "semantic_plan_family": _breakdown(supervised, "semantic_plan_family"),
            "source_family": _breakdown(supervised, "source_family"),
            "advanced_family": _advanced_breakdown(supervised),
            "public_advanced_family": _advanced_breakdown(public),
        },
        "environment_dependency_causes": {key: dependency_causes[key] for key in ("macro", "lookup", "data_model", "app_command", "other")},
        "public_environment_dependency_causes": {key: public_dependency_causes[key] for key in ("macro", "lookup", "data_model", "app_command", "other")},
        "genuine_invalid_good_target_count": syntax,
        "invalid_target_root_causes": {
            "generator_defect": 0,
            "local_validator_defect": 0,
            "both": 0,
            "splunk_version_incompatibility": 0,
            "other": syntax,
        },
        "affected_generator_families": sorted({str(row.get("source_family", "")) for row in supervised if row.get("primary_status") == SPLUNK_PARSE_SYNTAX_REJECTED}),
        "local_structural_validation": dict(sorted(Counter(str(row.get("local_validation_status", "")) for row in supervised).items())),
        "independent_nl_roundtrip": dict(sorted(Counter(str(row.get("roundtrip_status", "")) for row in supervised).items())),
        "operational_failure_count": operational,
    }


def secret_boundary_scan(paths: Iterable[Path]) -> dict[str, Any]:
    secret_values = [
        get_runtime_secret(name, "")
        for name in ("SPLUNK_PASS", "SPLUNK_PASSWORD", "SPLUNK_LAB_BEARER_TOKEN")
    ]
    secret_values = [value for value in secret_values if value]
    marker_patterns = (
        re.compile(r"(?i)authorization\s*[:=]"),
        re.compile(r"(?i)\b(?:basic|bearer)\s+[A-Za-z0-9._~+/=-]+"),
        re.compile(r"(?i)sessionkey\s*[:=]"),
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        re.compile(r"-----BEGIN CERTIFICATE-----"),
    )
    files_scanned = 0
    secret_value_matches = 0
    sensitive_marker_matches = 0
    for path in paths:
        text = path.read_text(encoding="utf-8", errors="ignore")
        files_scanned += 1
        secret_value_matches += sum(text.count(value) for value in secret_values)
        sensitive_marker_matches += sum(len(pattern.findall(text)) for pattern in marker_patterns)
    return {
        "status": "PASS" if secret_value_matches == 0 and sensitive_marker_matches == 0 else "FAIL",
        "files_scanned": files_scanned,
        "secret_value_matches": secret_value_matches,
        "sensitive_marker_matches": sensitive_marker_matches,
        "credential_store_included": False,
    }


def _safe_result_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(rows, key=lambda row: (str(row.get("scope", "")), str(row.get("record_id", ""))))


def finalize_overlay(*, out_dir: Path, artifact_dir: Path, baseline: dict[str, Any], endpoint: dict[str, Any], smoke: dict[str, Any], supervised: list[dict[str, Any]], public: list[dict[str, Any]], campaign: dict[str, Any]) -> dict[str, Any]:
    summary = build_summary(supervised, public)
    if summary["verdict"] == "CORRECTION_REQUIRED":
        return {"finalized": False, "summary": summary, "reason": "syntax_rejections_require_deterministic_triage"}
    if summary["verdict"] == "FAIL":
        return {"finalized": False, "summary": summary, "reason": "operational_failures_require_resolution"}
    out_dir = assert_public_path(out_dir)
    artifact_dir = assert_public_path(artifact_dir)
    if out_dir.exists() and any(out_dir.iterdir()):
        raise FileExistsError(f"immutable_overlay_exists:{out_dir}")
    if artifact_dir.exists() and any(artifact_dir.iterdir()):
        raise FileExistsError(f"immutable_overlay_exists:{artifact_dir}")
    out_dir.mkdir(parents=True, exist_ok=False)
    artifact_dir.mkdir(parents=True, exist_ok=False)
    syntax_rows = [row for row in supervised if row["primary_status"] == SPLUNK_PARSE_SYNTAX_REJECTED]
    holdout = {
        "status": "READY_TO_BUILD_FRESH_HOLDOUT",
        "parser_evidence_verdict": summary["verdict"],
        "genuine_invalid_good_target_count": len(syntax_rows),
        "fresh_holdout_created": False,
    }
    readiness = {
        "sft_readiness": "TRAINING_CANDIDATE_READY",
        "dapt_readiness": "LIMITED",
        "recommended_sequence": "SFT_FIRST",
        "training_performed": False,
        "weights_changed": False,
        "remaining_risks": ["generator-dialect concentration", "fresh independent holdout not yet built"],
    }
    run_metadata = {
        "runner_version": RUNNER_VERSION,
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "git_head": _git_head(),
        "source_v1_1": baseline,
        "parser": endpoint,
        "authentication": {"method": "basic", "credential_source": "configured", "success": True},
        "safe_parse_only": {"endpoint": endpoint["parser_path"], "parse_only": True, "normal_search_execution": False, "event_results_requested": False, "event_results_returned": False},
        "campaign": campaign,
        "cloud_model_calls": 0,
        "local_model_calls": 0,
        "model_weights_changed": False,
        "production_behavior_changed": False,
        "corpus_content_changed": False,
        "corpus_revision_outcome": "V1_1_UNCHANGED_WITH_VALIDATION_OVERLAY",
    }
    paths = {
        "supervised": out_dir / "supervised_parser_results.jsonl",
        "public": out_dir / "public_parser_results.jsonl",
        "summary": out_dir / "parser_validation_summary.json",
        "smoke": out_dir / "parser_smoke.json",
        "triage": out_dir / "syntax_rejection_triage.json",
        "holdout": out_dir / "holdout_readiness.json",
        "training": out_dir / "training_readiness.json",
        "run": out_dir / "run_metadata.json",
        "security": out_dir / "secret_boundary_scan.json",
    }
    _write_jsonl(paths["supervised"], _safe_result_rows(supervised))
    _write_jsonl(paths["public"], _safe_result_rows(public))
    _write_json(paths["summary"], summary)
    _write_json(paths["smoke"], smoke)
    _write_json(paths["triage"], {"count": len(syntax_rows), "records": syntax_rows})
    _write_json(paths["holdout"], holdout)
    _write_json(paths["training"], readiness)
    _write_json(paths["run"], run_metadata)
    security = secret_boundary_scan(path for key, path in paths.items() if key != "security")
    if security["status"] != "PASS":
        raise RuntimeError("secret_boundary_scan_failed")
    _write_json(paths["security"], security)
    artifacts = {path.name: _artifact(path) for path in paths.values()}
    manifest = {
        "schema_version": 1,
        "experiment": "SPL_DOMAIN_SPECIALIZATION_V1_1_REAL_SPLUNK_PARSER_VALIDATION",
        "generated_at": run_metadata["generated_at"],
        "git_head": run_metadata["git_head"],
        "source_v1_1_manifest": baseline,
        "runner": {"path": str(Path(__file__).relative_to(ROOT)), "version": RUNNER_VERSION, "sha256": _sha256_bytes(Path(__file__).read_bytes())},
        "parser": endpoint,
        "authentication": run_metadata["authentication"],
        "safe_parse_only": run_metadata["safe_parse_only"],
        "secret_boundary": security,
        "summary": summary,
        "holdout_readiness": holdout,
        "training_readiness": readiness,
        "corpus_revision_outcome": "V1_1_UNCHANGED_WITH_VALIDATION_OVERLAY",
        "corrected_records": 0,
        "quarantined_records": 0,
        "final_retained_supervised": 2162,
        "final_roundtrip_percent": 100.0,
        "cloud_model_calls": 0,
        "local_model_calls": 0,
        "model_weights_changed": False,
        "production_behavior_changed": False,
        "fresh_holdout_created": False,
        "artifacts": artifacts,
    }
    manifest["content_fingerprint_sha256"] = sha256_json({"source_v1_1_sha256": baseline["sha256"], "runner_sha256": manifest["runner"]["sha256"], "artifacts": artifacts})
    manifest_path = artifact_dir / "spl_domain_specialization_v1_1_parser_validation_manifest.json"
    _write_json(manifest_path, manifest)
    return {"finalized": True, "manifest": _artifact(manifest_path), "summary": summary}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--artifact-dir", type=Path, default=DEFAULT_ARTIFACT_DIR)
    parser.add_argument("--campaign-cache", type=Path, default=DEFAULT_CACHE)
    parser.add_argument("--timeout-seconds", type=float, default=5.0)
    parser.add_argument("--finalize", action="store_true")
    args = parser.parse_args()
    baseline = verify_v1_1()
    endpoint = parser_endpoint_metadata()
    smoke = run_smoke(timeout_seconds=args.timeout_seconds)
    supervised_source = supervised_items()
    public_source = public_items()
    all_items = [*supervised_source, *public_source]
    results, campaign = run_campaign(all_items, cache_path=args.campaign_cache, source_manifest_sha256=baseline["sha256"], timeout_seconds=args.timeout_seconds)
    supervised = [row for row in results if row["scope"] == "supervised"]
    public = [row for row in results if row["scope"] == "public_language_modeling"]
    summary = build_summary(supervised, public)
    output: dict[str, Any] = {"baseline": baseline, "endpoint": endpoint, "smoke": {"status": smoke["status"], "authentication_success": True, "parse_only_confirmed": True}, "campaign": campaign, "summary": summary}
    if args.finalize:
        output["finalization"] = finalize_overlay(out_dir=args.out_dir, artifact_dir=args.artifact_dir, baseline=baseline, endpoint=endpoint, smoke=smoke, supervised=supervised, public=public, campaign=campaign)
    print(json.dumps(output, indent=2, sort_keys=True))
    if summary["verdict"] == "FAIL": return 2
    if summary["verdict"] == "CORRECTION_REQUIRED": return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
