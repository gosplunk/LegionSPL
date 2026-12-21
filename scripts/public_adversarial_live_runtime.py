#!/usr/bin/env python3
"""Host-neutral live-model preflight and baseline helpers for the public challenge."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from inference_nodes import NodeRegistry
from ollama_client import structured_generation_options
from runtime_config import (
    DEFAULT_MODEL_AGENTIC_CONTINUATION_REVIEWER,
    DEFAULT_MODEL_ANALYST_REVIEWER,
    DEFAULT_MODEL_EVIDENCE_REVIEWER,
    DEFAULT_MODEL_FINAL_SUMMARY,
    DEFAULT_MODEL_PEER_REVIEWER,
    DEFAULT_MODEL_PEER_REVIEWER_2,
    DEFAULT_MODEL_QUERY_PLANNER,
    DEFAULT_MODEL_QUERY_REPAIR,
    DEFAULT_MODEL_QUERY_WRITER,
    DEFAULT_MODEL_SECURITY_REVIEWER,
    DEFAULT_OLLAMA_HOST,
    UI_ENV_PATH,
    get_model_assignment,
    get_ollama_host,
    get_ollama_keep_alive,
    parse_env_file,
)


LIVE_INFRASTRUCTURE_UNAVAILABLE = "LIVE_INFRASTRUCTURE_UNAVAILABLE"
VALID_LIVE_BASELINE = "VALID_LIVE_BASELINE"

ROLE_SPECS: tuple[tuple[str, str, str], ...] = (
    ("planner", "OLLAMA_MODEL_QUERY_PLANNER", DEFAULT_MODEL_QUERY_PLANNER),
    ("writer", "OLLAMA_MODEL_QUERY_WRITER", DEFAULT_MODEL_QUERY_WRITER),
    ("repair", "OLLAMA_MODEL_QUERY_REPAIR", DEFAULT_MODEL_QUERY_REPAIR),
    ("analyst_reviewer", "OLLAMA_MODEL_ANALYST_REVIEWER", DEFAULT_MODEL_ANALYST_REVIEWER),
    ("security_reviewer", "OLLAMA_MODEL_SECURITY_REVIEWER", DEFAULT_MODEL_SECURITY_REVIEWER),
    ("evidence_reviewer", "OLLAMA_MODEL_EVIDENCE_REVIEWER", DEFAULT_MODEL_EVIDENCE_REVIEWER),
    ("summary", "OLLAMA_MODEL_FINAL_SUMMARY", DEFAULT_MODEL_FINAL_SUMMARY),
    ("peer_reviewer", "OLLAMA_MODEL_PEER_REVIEWER", DEFAULT_MODEL_PEER_REVIEWER),
    ("peer_reviewer_2", "OLLAMA_MODEL_PEER_REVIEWER_2", DEFAULT_MODEL_PEER_REVIEWER_2),
    (
        "continuation_reviewer",
        "OLLAMA_MODEL_AGENTIC_CONTINUATION_REVIEWER",
        DEFAULT_MODEL_AGENTIC_CONTINUATION_REVIEWER,
    ),
)


def _safe_endpoint(value: str) -> str:
    endpoint = str(value or "").strip().rstrip("/")
    parsed = urlparse(endpoint)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("target_ollama_endpoint_invalid")
    return endpoint


def resolve_live_endpoint(explicit_endpoint: str = "") -> dict[str, str]:
    """Resolve CLI > configured node > runtime env/file > localhost default."""

    if str(explicit_endpoint or "").strip():
        return {
            "endpoint": _safe_endpoint(explicit_endpoint),
            "source": "cli_target_ollama_endpoint",
        }

    node = NodeRegistry().primary()
    if not node.legacy:
        return {
            "endpoint": _safe_endpoint(node.ollama_url),
            "source": "inference_node_registry",
        }

    env_value = str(os.getenv("OLLAMA_HOST", "")).strip()
    _lines, file_values = parse_env_file(UI_ENV_PATH)
    file_value = str(file_values.get("OLLAMA_HOST", "")).strip()
    endpoint = get_ollama_host()
    source = (
        "environment_OLLAMA_HOST"
        if env_value
        else "config_ui_env"
        if file_value
        else "default_localhost"
    )
    return {"endpoint": _safe_endpoint(endpoint or DEFAULT_OLLAMA_HOST), "source": source}


def configured_model_role_map() -> dict[str, dict[str, Any]]:
    """Return non-secret role assignments and their authoritative sources."""

    _lines, file_values = parse_env_file(UI_ENV_PATH)
    roles: dict[str, dict[str, Any]] = {}
    for role, env_key, default in ROLE_SPECS:
        env_value = str(os.getenv(env_key, "")).strip()
        file_value = str(file_values.get(env_key, "")).strip()
        configured = env_value or file_value or default
        roles[role] = {
            "configuration_key": env_key,
            "configured_model": configured,
            "runtime_resolved_model": get_model_assignment(env_key, default),
            "resolved_model": "",
            "configuration_source": (
                "environment" if env_value else "config/ui.env" if file_value else "runtime_default"
            ),
            "required_for_live_slice": False,
            "availability": "NOT_EVALUATED",
        }
    return roles


def canonical_model_tag(value: str) -> str:
    """Canonicalize only case and Ollama's implicit :latest suffix."""

    normalized = str(value or "").strip().casefold()
    return normalized.removesuffix(":latest")


def resolve_installed_model(configured: str, installed: list[dict[str, Any]]) -> dict[str, Any]:
    """Resolve one tag without aliases, substrings, or quantization changes."""

    configured_text = str(configured or "").strip()
    exact = [
        item
        for item in installed
        if str(item.get("name", item.get("model", ""))).strip().casefold()
        == configured_text.casefold()
    ]
    if len(exact) == 1:
        item = exact[0]
        return {
            "availability": "AVAILABLE_EXACT",
            "resolved_model": str(item.get("name", item.get("model", ""))).strip(),
            "digest": str(item.get("digest", "")).strip(),
            "size": int(item.get("size", 0) or 0),
        }
    if len(exact) > 1:
        return {"availability": "AMBIGUOUS", "resolved_model": "", "candidates": exact}

    canonical = canonical_model_tag(configured_text)
    candidates = [
        item
        for item in installed
        if canonical_model_tag(str(item.get("name", item.get("model", "")))) == canonical
    ]
    if len(candidates) == 1:
        item = candidates[0]
        return {
            "availability": "AVAILABLE_CANONICAL_EQUIVALENT",
            "resolved_model": str(item.get("name", item.get("model", ""))).strip(),
            "digest": str(item.get("digest", "")).strip(),
            "size": int(item.get("size", 0) or 0),
        }
    if len(candidates) > 1:
        return {
            "availability": "AMBIGUOUS",
            "resolved_model": "",
            "candidates": [str(item.get("name", item.get("model", ""))) for item in candidates],
        }
    return {"availability": "MISSING", "resolved_model": "", "digest": "", "size": 0}


def live_slice_role_requirements(cases: list[dict[str, Any]], offline_results: list[dict[str, Any]]) -> dict[str, Any]:
    """Derive required roles from current deterministic routing."""

    by_id = {item["id"]: item for item in offline_results}
    writer_cases = [case for case in cases if by_id[case["id"]]["route"] == "WRITER_PATH"]
    repair_cases = [case for case in writer_cases if "repair_probe" in case.get("tags", [])]
    deterministic = [case for case in cases if by_id[case["id"]]["route"] == "FAST_PATH"]
    blocked = [case for case in cases if by_id[case["id"]]["route"] == "BLOCKED"]
    discovery = [case for case in cases if by_id[case["id"]]["route"] == "DISCOVERY_PATH"]
    required_roles = ["planner", "writer"] if writer_cases else []
    if repair_cases:
        required_roles.append("repair")
    return {
        "required_roles": required_roles,
        "total_cases": len(cases),
        "model_involved_cases": len(writer_cases),
        "deterministic_zero_model_cases": len(deterministic),
        "blocked_zero_model_cases": len(blocked),
        "discovery_zero_model_cases": len(discovery),
        "planner_cases": len(writer_cases),
        "writer_cases": len(writer_cases),
        "repair_cases": len(repair_cases),
        "reviewer_cases": 0,
        "expected_model_calls": len(writer_cases) * 2 + len(repair_cases),
        "case_ids": {
            "model_involved": [case["id"] for case in writer_cases],
            "deterministic_zero_model": [case["id"] for case in deterministic],
            "blocked_zero_model": [case["id"] for case in blocked],
            "discovery_zero_model": [case["id"] for case in discovery],
            "repair": [case["id"] for case in repair_cases],
        },
    }


def preflight_live_ollama(
    endpoint_info: dict[str, str],
    role_map: dict[str, dict[str, Any]],
    required_roles: list[str],
    *,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Validate endpoint/API/model identity without generating benchmark output."""

    endpoint = _safe_endpoint(endpoint_info.get("endpoint", ""))
    evidence: dict[str, Any] = {
        "available": False,
        "status": LIVE_INFRASTRUCTURE_UNAVAILABLE,
        "endpoint": endpoint,
        "endpoint_source": endpoint_info.get("source", ""),
        "endpoint_reachable": False,
        "version_api_valid": False,
        "model_list_api_valid": False,
        "chat_api_valid": False,
        "required_roles": list(required_roles),
        "installed_models": [],
        "model_role_map": role_map,
        "missing_models": [],
        "ambiguous_models": [],
        "reason": "preflight_not_started",
    }
    for role, row in role_map.items():
        row["required_for_live_slice"] = role in required_roles
    try:
        with httpx.Client(timeout=timeout) as client:
            version_response = client.get(f"{endpoint}/api/version")
            tags_response = client.get(f"{endpoint}/api/tags")
            chat_response = client.post(f"{endpoint}/api/chat", json={})
        evidence["endpoint_reachable"] = True
    except Exception as exc:
        evidence["reason"] = f"endpoint_unreachable:{type(exc).__name__}"
        evidence["api_failure"] = str(exc)[:240]
        for role in role_map.values():
            role["availability"] = "NOT_EVALUATED_INFRASTRUCTURE_UNAVAILABLE"
            role["resolved_model"] = ""
        return evidence

    evidence["version_http_status"] = version_response.status_code
    evidence["model_list_http_status"] = tags_response.status_code
    evidence["chat_probe_http_status"] = chat_response.status_code
    evidence["version_api_valid"] = version_response.status_code == 200
    evidence["model_list_api_valid"] = tags_response.status_code == 200
    # Ollama returns HTTP 400 with a JSON error when the chat route exists but
    # no model is supplied. This proves the API route without loading a model.
    evidence["chat_api_valid"] = chat_response.status_code in {200, 400}
    try:
        version_payload = version_response.json()
        evidence["ollama_version"] = str(version_payload.get("version", ""))
    except Exception:
        evidence["ollama_version"] = ""
    try:
        tags_payload = tags_response.json()
    except Exception as exc:
        evidence["reason"] = f"model_list_invalid_json:{type(exc).__name__}"
        return evidence
    if not isinstance(tags_payload, dict) or not isinstance(tags_payload.get("models", []), list):
        evidence["reason"] = "model_list_schema_invalid"
        return evidence

    installed = [
        {
            "name": str(item.get("name", item.get("model", ""))).strip(),
            "model": str(item.get("model", item.get("name", ""))).strip(),
            "digest": str(item.get("digest", "")).strip(),
            "size": int(item.get("size", 0) or 0),
            "details": item.get("details", {}) if isinstance(item.get("details", {}), dict) else {},
        }
        for item in tags_payload.get("models", [])
        if isinstance(item, dict) and str(item.get("name", item.get("model", ""))).strip()
    ]
    evidence["installed_models"] = installed
    for role, row in role_map.items():
        resolution = resolve_installed_model(str(row.get("runtime_resolved_model", "")), installed)
        row.update(resolution)
        if role in required_roles and row["availability"] == "MISSING":
            evidence["missing_models"].append(str(row.get("configured_model", "")))
        if role in required_roles and row["availability"] == "AMBIGUOUS":
            evidence["ambiguous_models"].append(str(row.get("configured_model", "")))
    evidence["missing_models"] = sorted(set(evidence["missing_models"]))
    evidence["ambiguous_models"] = sorted(set(evidence["ambiguous_models"]))

    api_valid = (
        evidence["version_api_valid"]
        and evidence["model_list_api_valid"]
        and evidence["chat_api_valid"]
    )
    required_valid = all(
        role_map[role]["availability"]
        in {"AVAILABLE_EXACT", "AVAILABLE_CANONICAL_EQUIVALENT"}
        for role in required_roles
    )
    evidence["available"] = bool(api_valid and required_valid)
    evidence["status"] = "CONFIGURED_MODEL_SURFACE_READY" if evidence["available"] else LIVE_INFRASTRUCTURE_UNAVAILABLE
    evidence["reason"] = (
        "configured_model_surface_ready"
        if evidence["available"]
        else "required_models_missing_or_ambiguous"
        if api_valid
        else "ollama_api_surface_invalid"
    )
    return evidence


def effective_generation_settings() -> dict[str, Any]:
    return {
        **structured_generation_options(),
        "num_predict": "model_default",
        "context_size": "model_default",
        "keep_alive": get_ollama_keep_alive(),
    }


def freeze_live_baseline(report: dict[str, Any], target: Path) -> dict[str, Any]:
    """Write the first valid baseline once; never overwrite an existing file."""

    if report.get("restoration_verdict") != "PASS_VALID_LIVE_BASELINE":
        return {"written": False, "reason": "live_baseline_not_valid", "path": str(target)}
    if target.exists():
        return {
            "written": False,
            "reason": "baseline_already_exists",
            "path": str(target),
            "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
        }
    payload = {
        "schema_version": 1,
        "baseline_id": "public_adversarial_spl_challenge_live_baseline_v1",
        "frozen_at": datetime.now(timezone.utc).isoformat(),
        "benchmark_revision": 3,
        "benchmark_view": report.get("benchmark_view"),
        "corpus_sha256": report.get("corpus_sha256"),
        "adjudication_revision_3_sha256": report.get("adjudication", {})
        .get("revision_chain", {})
        .get("revision_3", {})
        .get("artifact_sha256", ""),
        "product_commit": report.get("code_revision", "unknown"),
        "endpoint": report.get("live_configured_model_evidence", {}).get("endpoint", ""),
        "endpoint_source": report.get("live_configured_model_evidence", {}).get("endpoint_source", ""),
        "model_role_map": report.get("live_configured_model_evidence", {}).get("model_role_map", {}),
        "generation_settings": report.get("live_generation_settings", {}),
        "live_case_population": report.get("live_case_population", {}),
        "live_model_summary": report.get("live_model_summary", {}),
        "summary": report.get("summary", {}),
        "cases": report.get("cases", []),
        "hardware": report.get("live_hardware", {"status": "not_available"}),
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(serialized)
    return {
        "written": True,
        "reason": "first_valid_live_baseline_frozen",
        "path": str(target),
        "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
    }
