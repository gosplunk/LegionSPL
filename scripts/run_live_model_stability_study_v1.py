#!/usr/bin/env python3
"""Run four write-once public live-core repeatability diagnostics."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from public_adversarial_live_runtime import (
    configured_model_role_map,
    effective_generation_settings,
    preflight_live_ollama,
    resolve_live_endpoint,
)
from run_public_adversarial_spl_challenge import (
    DEFAULT_ERRATA_R3,
    DEFAULT_LIVE_BASELINE,
    PROJECT_ROOT,
    run_benchmark,
)


STUDY_ID = "live_model_stability_study_v1"
STUDY_VERSION = 1
RUN_COUNT = 4
EXPECTED_BASELINE_SHA256 = "d4def530aa203e98a442e26e50c14b8ee886a63cb55603db5768113ceee53efb"
DEFAULT_ENDPOINT = "http://192.0.2.173:11434"
DEFAULT_DIAGNOSTIC = (
    PROJECT_ROOT
    / "artifacts"
    / "benchmark"
    / "public_adversarial_spl_challenge"
    / "live_core_latest.json"
)
DEFAULT_ARTIFACT_DIR = (
    PROJECT_ROOT
    / "artifacts"
    / "benchmark"
    / "public_adversarial_spl_challenge"
)
DEFAULT_MANIFEST = DEFAULT_ARTIFACT_DIR / "stability_v1_manifest.json"

# These files determine live benchmark inputs, authority, routing, and scoring.
# Content hashes make uncommitted relevant state reproducible without storing it.
PRODUCT_STATE_PATHS = (
    "ollama_client.py",
    "scripts/analyst_requirements.py",
    "scripts/public_adversarial_live_runtime.py",
    "scripts/question_intelligence.py",
    "scripts/query_policy.py",
    "scripts/run_live_model_stability_study_v1.py",
    "scripts/run_public_adversarial_spl_challenge.py",
    "scripts/runtime_config.py",
    "scripts/spl_plan_compiler.py",
    "scripts/spl_plan_migration.py",
    "scripts/spl_prompt_packets.py",
    "scripts/spl_query_schema.py",
    "scripts/spl_semantic_coverage.py",
    "scripts/spl_writer_prompt.py",
    "benchmarks/public_adversarial_spl_challenge_v1.json",
    "benchmarks/public_adversarial_spl_challenge_v1_errata_r3.json",
)


class StabilityIntegrityError(RuntimeError):
    pass


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _sha256_json(value: Any) -> str:
    return _sha256_bytes(_canonical(value).encode("utf-8"))


def _git(*args: str) -> str:
    try:
        return subprocess.run(
            ["git", *args],
            cwd=PROJECT_ROOT,
            check=True,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ).stdout.strip()
    except Exception:
        return ""


def product_state_fingerprint() -> dict[str, Any]:
    file_hashes: dict[str, str] = {}
    for relative in PRODUCT_STATE_PATHS:
        path = PROJECT_ROOT / relative
        file_hashes[relative] = _sha256_bytes(path.read_bytes()) if path.is_file() else "MISSING"
    tracked_status = _git("status", "--porcelain", "--untracked-files=no")
    relevant_status = _git(
        "status",
        "--porcelain",
        "--untracked-files=all",
        "--",
        *PRODUCT_STATE_PATHS,
    )
    state = {
        "git_commit": _git("rev-parse", "HEAD") or "unknown",
        "repository_dirty": bool(tracked_status),
        "tracked_change_count": len([line for line in tracked_status.splitlines() if line]),
        "relevant_status": [line for line in relevant_status.splitlines() if line],
        "relevant_file_sha256": file_hashes,
    }
    state["fingerprint_sha256"] = _sha256_json(state)
    return state


def _write_once_json(path: Path, payload: dict[str, Any]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except FileExistsError as exc:
        raise StabilityIntegrityError(f"stability_artifact_already_exists:{path}") from exc
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(serialized)
    return _sha256_bytes(path.read_bytes())


def _load_reference_configuration(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise StabilityIntegrityError(f"post_hardening_diagnostic_missing:{path}")
    payload = json.loads(path.read_text(encoding="utf-8"))
    evidence = payload.get("live_configured_model_evidence", {})
    role_map = evidence.get("model_role_map", {})
    return {
        "source_path": str(path),
        "source_sha256": _sha256_bytes(path.read_bytes()),
        "endpoint": str(evidence.get("endpoint", "")),
        "generation_settings": payload.get("live_generation_settings", {}),
        "required_models": {
            role: {
                "resolved_model": str(role_map.get(role, {}).get("resolved_model", "")),
                "digest": str(role_map.get(role, {}).get("digest", "")),
            }
            for role in ("planner", "writer", "repair")
        },
    }


def _preflight_configuration(endpoint: str) -> dict[str, Any]:
    roles = configured_model_role_map()
    return preflight_live_ollama(
        resolve_live_endpoint(endpoint),
        roles,
        ["planner", "writer", "repair"],
    )


def _assert_configuration(
    *,
    preflight: dict[str, Any],
    reference: dict[str, Any],
    product_state: dict[str, Any],
    expected_product_fingerprint: str,
) -> None:
    if not preflight.get("available"):
        raise StabilityIntegrityError(
            f"live_infrastructure_unavailable:{preflight.get('reason', 'unknown')}"
        )
    if preflight.get("endpoint") != reference.get("endpoint"):
        raise StabilityIntegrityError("stability_configuration_changed:endpoint")
    if effective_generation_settings() != reference.get("generation_settings"):
        raise StabilityIntegrityError("stability_configuration_changed:generation_settings")
    if product_state.get("fingerprint_sha256") != expected_product_fingerprint:
        raise StabilityIntegrityError("stability_product_state_changed")
    role_map = preflight.get("model_role_map", {})
    for role, expected in reference.get("required_models", {}).items():
        actual = role_map.get(role, {})
        if (
            str(actual.get("resolved_model", "")) != expected.get("resolved_model")
            or str(actual.get("digest", "")) != expected.get("digest")
        ):
            raise StabilityIntegrityError(f"stability_configuration_changed:{role}")


def _call_map(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    calls: dict[str, dict[str, Any]] = {}
    for case in report.get("cases", []):
        for record in case.get("model_call_records", []):
            key = f"{case.get('id')}:{record.get('role')}"
            if key in calls:
                raise StabilityIntegrityError(f"duplicate_case_role_call:{key}")
            calls[key] = record
    return calls


def _input_hashes(report: dict[str, Any]) -> dict[str, str]:
    return {
        key: str(record.get("effective_model_input_sha256", ""))
        for key, record in _call_map(report).items()
    }


def _planner_cases(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(case["id"]): case
        for case in report.get("cases", [])
        if any(record.get("role") == "planner" for record in case.get("model_call_records", []))
    }


def _summarize_run(report: dict[str, Any]) -> dict[str, Any]:
    planner_cases = _planner_cases(report)
    writer_cases = [case for case in report.get("cases", []) if case.get("writer_diagnostic")]
    repair_probes = [case for case in report.get("cases", []) if case.get("repair_probe_diagnostic")]
    zero_model = [case for case in report.get("cases", []) if int(case.get("model_calls", 0)) == 0]
    routing_regressions = [
        case["id"]
        for case in report.get("cases", [])
        if case.get("route") != "WRITER_PATH" and int(case.get("model_calls", 0)) != 0
    ]
    return {
        "strict": {
            "passed": int(report.get("summary", {}).get("strict_pass", 0)),
            "cases": int(report.get("case_count", 0)),
        },
        "raw_planner": {
            "passed": sum(not case.get("raw_planner_findings") for case in planner_cases.values()),
            "cases": len(planner_cases),
        },
        "effective_product": {
            "passed": sum(bool(case.get("effective_strict_pass")) for case in report.get("cases", [])),
            "cases": len(report.get("cases", [])),
        },
        "authority_corrections": sum(
            len(case.get("planner_authority_corrections", []))
            for case in planner_cases.values()
        ),
        "ambiguous_authority_mappings": [
            case_id
            for case_id, case in planner_cases.items()
            if case.get("planner_contract_authority_result", {}).get("ambiguous_mapping")
        ],
        "writer": {
            "cases": len(writer_cases),
            "policy_passed": sum(case["writer_diagnostic"]["query_policy"]["passed"] for case in writer_cases),
            "parser_passed": sum(case["writer_diagnostic"]["parser"]["passed"] for case in writer_cases),
            "semantic_passed": sum(case["writer_diagnostic"]["semantic"]["passed"] for case in writer_cases),
            "output_schema_passed": sum(
                not case["writer_diagnostic"]["output_schema"].get("missing")
                for case in writer_cases
            ),
        },
        "repair_probes": {
            "calls": len(repair_probes),
            "transport_passed": sum(case["repair_probe_diagnostic"]["transport_success"] for case in repair_probes),
            "policy_passed": sum(case["repair_probe_diagnostic"]["query_policy"]["passed"] for case in repair_probes),
            "parser_passed": sum(case["repair_probe_diagnostic"]["parser"]["passed"] for case in repair_probes),
            "genuine_repair_accuracy": False,
        },
        "model_calls": int(report.get("summary", {}).get("model_calls", 0)),
        "calls_by_role": report.get("live_model_summary", {}).get("calls_by_role", {}),
        "zero_model_cases": len(zero_model),
        "routing_regressions": routing_regressions,
        "infrastructure_failures": report.get("live_model_summary", {}).get(
            "infrastructure_failure_categories", {}
        ),
        "usage_totals": report.get("live_model_summary", {}).get("usage_totals", {}),
    }


def _study_analysis(reports: list[dict[str, Any]]) -> dict[str, Any]:
    run_summaries = [_summarize_run(report) for report in reports]
    planner_by_case: dict[str, list[dict[str, Any]]] = defaultdict(list)
    writer_by_case: dict[str, list[dict[str, Any]]] = defaultdict(list)
    repair_by_case: dict[str, list[dict[str, Any]]] = defaultdict(list)
    confusion: dict[str, Counter[str]] = defaultdict(Counter)
    for report in reports:
        for case in report.get("cases", []):
            case_id = str(case["id"])
            if case.get("planner_raw_signature"):
                planner_by_case[case_id].append(case)
                expected = next(
                    iter(case.get("planner_effective_signature", {}).get("measures", [])),
                    {},
                ).get("function", "missing")
                observed = next(
                    iter(case.get("planner_raw_signature", {}).get("measures", [])),
                    {},
                ).get("function", "missing")
                confusion[str(expected)][str(observed)] += 1
            if case.get("writer_diagnostic"):
                writer_by_case[case_id].append(case["writer_diagnostic"])
            if case.get("repair_probe_diagnostic"):
                repair_by_case[case_id].append(case["repair_probe_diagnostic"])

    planner_stability: dict[str, Any] = {}
    for case_id, cases in sorted(planner_by_case.items()):
        raw_signatures = [_sha256_json(case.get("planner_raw_signature")) for case in cases]
        effective_signatures = [_sha256_json(case.get("planner_effective_signature")) for case in cases]
        planner_stability[case_id] = {
            "schema_passes": [bool(case.get("planner_schema_result", {}).get("passed")) for case in cases],
            "raw_semantic_correct": [not case.get("raw_planner_findings") for case in cases],
            "effective_semantic_correct": [not case.get("effective_planner_findings") for case in cases],
            "raw_signature_sha256": raw_signatures,
            "raw_signature_stable": len(set(raw_signatures)) == 1,
            "effective_signature_sha256": effective_signatures,
            "effective_signature_stable": len(set(effective_signatures)) == 1,
            "authority_corrections": [len(case.get("planner_authority_corrections", [])) for case in cases],
        }

    writer_stability: dict[str, Any] = {}
    for case_id, diagnostics in sorted(writer_by_case.items()):
        signatures = [_sha256_json(item.get("spl_signature")) for item in diagnostics]
        writer_stability[case_id] = {
            "parser_passes": [bool(item.get("parser", {}).get("passed")) for item in diagnostics],
            "semantic_passes": [bool(item.get("semantic", {}).get("passed")) for item in diagnostics],
            "output_schema_passes": [not item.get("output_schema", {}).get("missing") for item in diagnostics],
            "spl_signature_sha256": signatures,
            "spl_signature_stable": len(set(signatures)) == 1,
        }

    repair_stability: dict[str, Any] = {}
    for case_id, diagnostics in sorted(repair_by_case.items()):
        signatures = [_sha256_json(item.get("spl_signature")) for item in diagnostics]
        repair_stability[case_id] = {
            "kind": "REPAIR_PROBE",
            "genuine_repair_accuracy": False,
            "transport_passes": [bool(item.get("transport_success")) for item in diagnostics],
            "policy_passes": [bool(item.get("query_policy", {}).get("passed")) for item in diagnostics],
            "raw_signature_sha256": signatures,
            "raw_signature_stable": len(set(signatures)) == 1,
        }

    model_variance = any(
        not row["raw_signature_stable"] for row in planner_stability.values()
    ) or any(
        not row["spl_signature_stable"] for row in writer_stability.values()
    ) or any(
        not row["raw_signature_stable"] for row in repair_stability.values()
    )
    infrastructure_variance = any(row["infrastructure_failures"] for row in run_summaries)
    routing_regressions = sorted({item for row in run_summaries for item in row["routing_regressions"]})
    return {
        "run_summaries": run_summaries,
        "planner_stability": planner_stability,
        "writer_stability": writer_stability,
        "repair_probe_stability": repair_stability,
        "aggregate_function_confusion_matrix": {
            expected: dict(sorted(observed.items()))
            for expected, observed in sorted(confusion.items())
        },
        "total_authority_corrections": sum(row["authority_corrections"] for row in run_summaries),
        "model_variance_detected": model_variance,
        "infrastructure_variance_detected": infrastructure_variance,
        "routing_regressions": routing_regressions,
        "total_model_calls": sum(row["model_calls"] for row in run_summaries),
        "usage_totals": dict(sum((Counter(row["usage_totals"]) for row in run_summaries), Counter())),
    }


def run_study(
    *,
    endpoint: str,
    artifact_dir: Path,
    manifest_path: Path,
    diagnostic_path: Path,
    timeout: float,
) -> dict[str, Any]:
    baseline_hash_before = _sha256_bytes(DEFAULT_LIVE_BASELINE.read_bytes())
    if baseline_hash_before != EXPECTED_BASELINE_SHA256:
        raise StabilityIntegrityError("frozen_live_baseline_hash_mismatch")
    for run_number in range(1, RUN_COUNT + 1):
        target = artifact_dir / f"stability_v1_run_{run_number:02d}.json"
        if target.exists():
            raise StabilityIntegrityError(f"stability_artifact_already_exists:{target}")
    if manifest_path.exists():
        raise StabilityIntegrityError(f"stability_manifest_already_exists:{manifest_path}")

    reference = _load_reference_configuration(diagnostic_path)
    if endpoint != reference.get("endpoint"):
        raise StabilityIntegrityError("stability_configuration_changed:endpoint")
    product_state = product_state_fingerprint()
    product_fingerprint = str(product_state["fingerprint_sha256"])
    benchmark_hashes = {
        "revision_3_sha256": _sha256_bytes(DEFAULT_ERRATA_R3.read_bytes()),
    }
    reports: list[dict[str, Any]] = []
    artifacts: list[dict[str, Any]] = []
    expected_input_hashes: dict[str, str] | None = None
    stop_reason = ""

    for run_number in range(1, RUN_COUNT + 1):
        current_state = product_state_fingerprint()
        preflight = _preflight_configuration(endpoint)
        try:
            _assert_configuration(
                preflight=preflight,
                reference=reference,
                product_state=current_state,
                expected_product_fingerprint=product_fingerprint,
            )
        except StabilityIntegrityError as exc:
            stop_reason = str(exc)
            break
        report = run_benchmark(
            mode="live",
            slice_name="live_core",
            timeout=timeout,
            max_model_calls=20,
            adjudication_revision="3",
            target_ollama_endpoint=endpoint,
        )
        report["stability_study"] = {
            "study_id": STUDY_ID,
            "study_version": STUDY_VERSION,
            "classification": "POST_BASELINE_DIAGNOSTIC",
            "run_number": run_number,
            "run_count": RUN_COUNT,
            "product_state": current_state,
            "benchmark_hashes": benchmark_hashes,
            "frozen_baseline_sha256_before": baseline_hash_before,
            "reference_configuration": reference,
        }
        current_input_hashes = _input_hashes(report)
        if expected_input_hashes is None:
            expected_input_hashes = current_input_hashes
        elif current_input_hashes != expected_input_hashes:
            report["stability_study"]["input_variation"] = {
                "detected": True,
                "expected": expected_input_hashes,
                "actual": current_input_hashes,
            }
            stop_reason = "INPUT_VARIATION"
        else:
            report["stability_study"]["input_variation"] = {"detected": False}
        target = artifact_dir / f"stability_v1_run_{run_number:02d}.json"
        artifact_hash = _write_once_json(target, report)
        reports.append(report)
        artifacts.append({"run": run_number, "path": str(target), "sha256": artifact_hash})
        if stop_reason:
            break
        if report.get("restoration_verdict") != "PASS_VALID_LIVE_BASELINE":
            stop_reason = "INFRASTRUCTURE_VARIANCE"
            break

    baseline_hash_after = _sha256_bytes(DEFAULT_LIVE_BASELINE.read_bytes())
    if baseline_hash_after != EXPECTED_BASELINE_SHA256:
        raise StabilityIntegrityError("frozen_live_baseline_changed_during_study")
    analysis = _study_analysis(reports)
    completed = len(reports) == RUN_COUNT and not stop_reason
    verdict = (
        "INPUT_VARIATION_DETECTED"
        if stop_reason == "INPUT_VARIATION"
        else "INFRASTRUCTURE_VARIANCE_DETECTED"
        if stop_reason.startswith("INFRASTRUCTURE")
        or analysis["infrastructure_variance_detected"]
        else "CORRECTION_REQUIRED"
        if not completed or analysis["routing_regressions"]
        else "PASS_WITH_MODEL_VARIANCE"
        if analysis["model_variance_detected"]
        else "PASS_STABLE"
    )
    manifest = {
        "schema_version": 1,
        "study_id": STUDY_ID,
        "study_version": STUDY_VERSION,
        "classification": "POST_BASELINE_DIAGNOSTIC",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "verdict": verdict,
        "completed_runs": len(reports),
        "required_runs": RUN_COUNT,
        "stop_reason": stop_reason,
        "frozen_baseline": {
            "path": str(DEFAULT_LIVE_BASELINE),
            "sha256_before": baseline_hash_before,
            "sha256_after": baseline_hash_after,
        },
        "product_state": product_state,
        "benchmark_hashes": benchmark_hashes,
        "endpoint": endpoint,
        "ollama_version": (
            reports[0].get("live_configured_model_evidence", {}).get("ollama_version", "")
            if reports else ""
        ),
        "reference_configuration": reference,
        "generation_settings": effective_generation_settings(),
        "run_artifacts": artifacts,
        "input_hashes": expected_input_hashes or {},
        "analysis": analysis,
        "limitations": [
            "Four repetitions provide first-order stability evidence, not rare-event confidence.",
            "Repair calls are synthetic REPAIR_PROBE measurements, not repair-accuracy cases.",
            "The bounded local structure check does not contact or replace Splunk's native parser.",
            "RTX 3090 development evidence is not approximately-6-GB deployment qualification.",
        ],
    }
    manifest_hash = _write_once_json(manifest_path, manifest)
    return {**manifest, "manifest_path": str(manifest_path), "manifest_sha256": manifest_hash}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-ollama-endpoint", default=DEFAULT_ENDPOINT)
    parser.add_argument("--artifact-dir", type=Path, default=DEFAULT_ARTIFACT_DIR)
    parser.add_argument("--manifest-out", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--reference-diagnostic", type=Path, default=DEFAULT_DIAGNOSTIC)
    parser.add_argument("--model-timeout", type=float, default=90.0)
    args = parser.parse_args()
    try:
        manifest = run_study(
            endpoint=str(args.target_ollama_endpoint).rstrip("/"),
            artifact_dir=args.artifact_dir,
            manifest_path=args.manifest_out,
            diagnostic_path=args.reference_diagnostic,
            timeout=max(1.0, min(90.0, args.model_timeout)),
        )
    except (StabilityIntegrityError, ValueError, json.JSONDecodeError) as exc:
        print(f"stability_study_integrity_failure:{type(exc).__name__}:{exc}", file=sys.stderr)
        return 2
    print(json.dumps({
        "study_id": manifest["study_id"],
        "verdict": manifest["verdict"],
        "completed_runs": manifest["completed_runs"],
        "total_model_calls": manifest["analysis"]["total_model_calls"],
        "manifest_path": manifest["manifest_path"],
        "manifest_sha256": manifest["manifest_sha256"],
    }, sort_keys=True))
    return 0 if manifest["completed_runs"] == RUN_COUNT else 1


if __name__ == "__main__":
    raise SystemExit(main())
