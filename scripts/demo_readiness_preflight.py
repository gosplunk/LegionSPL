#!/usr/bin/env python3
"""Bounded, non-destructive preflight for the live Agent Smith presentation."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from environment_profile import PROFILE_PATH_DEFAULT, load_environment_profile, profile_age_minutes
from minimal_question_to_answer import _run_mcp_tool
from runtime_config import (
    MODEL_PROFILE_QUALITY,
    PROJECT_ROOT,
    QUALITY_MODEL_QUERY_WRITER,
    UI_ENV_PATH,
    configured_model_profile,
    get_model_assignment,
    get_ollama_host,
    get_runtime_secret,
)

ARTIFACT_ROOT = PROJECT_ROOT / "artifacts" / "demo_readiness"
DOMAIN_INDEX_PATH = PROJECT_ROOT / "artifacts" / "spl_rag" / "domain_embedding_index.json"
SPL_INDEX_PATH = PROJECT_ROOT / "artifacts" / "spl_rag" / "embedding_index.json"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _check(check_id: str, status: str, detail: str, **evidence: Any) -> dict[str, Any]:
    return {
        "id": check_id,
        "status": status,
        "detail": detail,
        "evidence": evidence,
    }


def _http_json(url: str, timeout: float) -> tuple[int, Any]:
    request = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        raw = response.read(2_000_000)
        return int(response.status), json.loads(raw.decode("utf-8"))


def _service_check(base_url: str, timeout: float) -> dict[str, Any]:
    started = time.monotonic()
    deadline = started + max(1.0, min(15.0, float(timeout)))
    attempts = 0
    last_error = "Unavailable"
    while time.monotonic() < deadline:
        attempts += 1
        try:
            request = urllib.request.Request(f"{base_url.rstrip('/')}/investigation", method="GET")
            remaining = max(0.2, deadline - time.monotonic())
            with urllib.request.urlopen(request, timeout=min(2.0, remaining)) as response:
                response.read(4096)
                status = int(response.status)
            return _check(
                "agent_smith_service",
                "ok" if status == 200 else "fail",
                "Agent Smith responded to the investigation page check.",
                http_status=status,
                attempts=attempts,
                latency_ms=int((time.monotonic() - started) * 1000),
            )
        except Exception as exc:
            last_error = type(exc).__name__
            remaining = deadline - time.monotonic()
            if remaining > 0:
                time.sleep(min(0.5, remaining))
    return _check(
        "agent_smith_service",
        "fail",
        "Agent Smith did not respond to the investigation page check.",
        error_category=last_error,
        attempts=attempts,
        latency_ms=int((time.monotonic() - started) * 1000),
    )


def _model_checks(timeout: float) -> list[dict[str, Any]]:
    profile = configured_model_profile()
    writer = get_model_assignment("OLLAMA_MODEL_QUERY_WRITER")
    profile_status = "ok" if profile == MODEL_PROFILE_QUALITY and writer == QUALITY_MODEL_QUERY_WRITER else "fail"
    checks = [
        _check(
            "quality_profile",
            profile_status,
            "The configured writer profile is suitable for the live presentation."
            if profile_status == "ok"
            else "Set AGTSMITH_MODEL_PROFILE=QUALITY before the live presentation.",
            profile=profile,
            writer_model=writer,
            expected_writer_model=QUALITY_MODEL_QUERY_WRITER,
        )
    ]
    started = time.monotonic()
    try:
        status, payload = _http_json(f"{get_ollama_host().rstrip('/')}/api/tags", timeout)
        models = payload.get("models", []) if isinstance(payload, dict) else []
        names = {
            str(item.get("name") or item.get("model") or "").strip()
            for item in models
            if isinstance(item, dict)
        }
        available = writer in names
        checks.append(
            _check(
                "ollama_writer",
                "ok" if status == 200 and available else "fail",
                "The local inference endpoint is reachable and the configured writer is available."
                if available
                else "The inference endpoint responded, but the configured writer model is unavailable.",
                http_status=status,
                host=get_ollama_host(),
                writer_model=writer,
                writer_available=available,
                installed_model_count=len(names),
                latency_ms=int((time.monotonic() - started) * 1000),
            )
        )
    except Exception as exc:
        checks.append(
            _check(
                "ollama_writer",
                "fail",
                "The local inference endpoint is unavailable.",
                host=get_ollama_host(),
                error_category=type(exc).__name__,
                latency_ms=int((time.monotonic() - started) * 1000),
            )
        )
    return checks


def _splunk_check(timeout: float) -> dict[str, Any]:
    started = time.monotonic()
    if not get_runtime_secret("SPLUNK_LAB_BEARER_TOKEN", ""):
        return _check(
            "splunk_mcp",
            "fail",
            "No Splunk MCP bearer token is configured.",
            token_present=False,
        )
    try:
        _result, structured = _run_mcp_tool(
            "splunk_get_info",
            {},
            max_attempts=1,
            timeout_seconds=timeout,
        )
        return _check(
            "splunk_mcp",
            "ok",
            "Splunk MCP authentication and a bounded metadata call succeeded.",
            token_present=True,
            structured_response=bool(structured),
            latency_ms=int((time.monotonic() - started) * 1000),
        )
    except Exception as exc:
        return _check(
            "splunk_mcp",
            "fail",
            "Splunk validation is currently unavailable.",
            token_present=True,
            error_category=type(exc).__name__,
            latency_ms=int((time.monotonic() - started) * 1000),
        )


def _workspace_checks() -> list[dict[str, Any]]:
    try:
        profile = load_environment_profile(PROFILE_PATH_DEFAULT)
        indexes = profile.get("indexes", []) if isinstance(profile, dict) else []
        age = profile_age_minutes(profile, profile_path=PROFILE_PATH_DEFAULT)
        present = bool(profile) and bool(indexes)
        profile_check = _check(
            "workspace_profile",
            "ok" if present else "fail",
            "Workspace intelligence is available." if present else "Workspace intelligence is missing or empty.",
            path=str(PROFILE_PATH_DEFAULT.relative_to(PROJECT_ROOT)),
            index_count=len(indexes) if isinstance(indexes, list) else 0,
            age_minutes=round(float(age), 1) if age is not None else None,
        )
    except Exception as exc:
        profile_check = _check(
            "workspace_profile",
            "fail",
            "Workspace intelligence could not be loaded.",
            error_category=type(exc).__name__,
        )
    retrieval = {
        "domain_index": DOMAIN_INDEX_PATH.exists() and DOMAIN_INDEX_PATH.stat().st_size > 0,
        "spl_index": SPL_INDEX_PATH.exists() and SPL_INDEX_PATH.stat().st_size > 0,
    }
    retrieval_check = _check(
        "retrieval_artifacts",
        "ok" if all(retrieval.values()) else "warn",
        "Local retrieval indexes are available."
        if all(retrieval.values())
        else "One or more optional local retrieval indexes are unavailable; grounded validation remains authoritative.",
        **retrieval,
    )
    return [profile_check, retrieval_check]


def _local_safety_checks(min_free_gb: float) -> list[dict[str, Any]]:
    disk = shutil.disk_usage(PROJECT_ROOT)
    free_gb = disk.free / (1024**3)
    env_mode = UI_ENV_PATH.stat().st_mode & 0o777 if UI_ENV_PATH.exists() else None
    env_secure = env_mode is None or env_mode & 0o077 == 0
    protected_access = get_runtime_secret("AGTSMITH_PROTECTED_EVAL_ACCESS", "").lower() in {"1", "true", "yes"}
    return [
        _check(
            "disk_space",
            "ok" if free_gb >= min_free_gb else "warn",
            "Disk-space sanity check completed.",
            free_gb=round(free_gb, 2),
            minimum_free_gb=min_free_gb,
        ),
        _check(
            "secret_file_permissions",
            "ok" if env_secure else "warn",
            "Runtime secret file permissions are owner-only or the file is absent."
            if env_secure
            else "Restrict config/ui.env to the owner before presentation.",
            path="config/ui.env",
            mode=oct(env_mode) if env_mode is not None else "absent",
        ),
        _check(
            "protected_evaluation_access",
            "fail" if protected_access else "ok",
            "Protected evaluation access is disabled."
            if not protected_access
            else "Protected evaluation access must be disabled for demo work.",
            enabled=protected_access,
        ),
    ]


def _version_payload() -> dict[str, str]:
    version_path = PROJECT_ROOT / "VERSION"
    version = version_path.read_text(encoding="utf-8").strip() if version_path.exists() else "unknown"
    proc = subprocess.run(
        ["git", "-c", f"safe.directory={PROJECT_ROOT}", "rev-parse", "HEAD"],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    revision = (
        str(os.getenv("AGTSMITH_SOURCE_REVISION", "")).strip()
        or (proc.stdout.strip() if proc.returncode == 0 else "")
        or "unknown"
    )
    build_id = str(os.getenv("AGTSMITH_BUILD_ID", "")).strip() or revision
    return {"version": version, "git_revision": revision, "build_id": build_id}


def _write_artifacts(report: dict[str, Any], checks: list[dict[str, Any]], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "demo_preflight_report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    dependency_ids = {
        "agent_smith_service",
        "quality_profile",
        "ollama_writer",
        "splunk_mcp",
        "workspace_profile",
        "retrieval_artifacts",
    }
    dependency_health = {
        "generated_at": report["generated_at"],
        "dependencies": [item for item in checks if item["id"] in dependency_ids],
    }
    (out_dir / "dependency_health.json").write_text(
        json.dumps(dependency_health, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    manifest_entries: list[dict[str, Any]] = []
    for path in sorted(out_dir.glob("*.json")):
        if path.name == "demo_readiness_manifest.json":
            continue
        content = path.read_bytes()
        manifest_entries.append(
            {
                "path": path.name,
                "bytes": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
            }
        )
    manifest = {
        "generated_at": report["generated_at"],
        **report["build"],
        "files": manifest_entries,
    }
    (out_dir / "demo_readiness_manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ui-url", default="http://127.0.0.1:8787")
    parser.add_argument("--timeout-sec", type=float, default=8.0)
    parser.add_argument("--min-free-gb", type=float, default=5.0)
    parser.add_argument("--out-dir", type=Path, default=ARTIFACT_ROOT)
    args = parser.parse_args()

    try:
        checks = [
            _service_check(args.ui_url, args.timeout_sec),
            *_model_checks(args.timeout_sec),
            _splunk_check(args.timeout_sec),
            *_workspace_checks(),
            *_local_safety_checks(args.min_free_gb),
        ]
    except Exception as exc:
        checks = [
            _check(
                "configuration",
                "fail",
                "Runtime configuration is invalid.",
                error_category=type(exc).__name__,
            )
        ]
    fail_count = sum(item["status"] == "fail" for item in checks)
    warning_count = sum(item["status"] == "warn" for item in checks)
    verdict = "NOT_READY" if fail_count else ("READY_WITH_WARNINGS" if warning_count else "READY")
    report = {
        "schema_version": 1,
        "generated_at": _now(),
        "verdict": verdict,
        "summary": {"failed": fail_count, "warnings": warning_count, "passed": len(checks) - fail_count - warning_count},
        "build": _version_payload(),
        "checks": checks,
    }
    _write_artifacts(report, checks, args.out_dir)
    print(f"DEMO PREFLIGHT: {verdict}")
    for item in checks:
        print(f"[{item['status'].upper():4}] {item['id']}: {item['detail']}")
    print(f"Report: {args.out_dir / 'demo_preflight_report.json'}")
    return 2 if fail_count else 0


if __name__ == "__main__":
    raise SystemExit(main())
