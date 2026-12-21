#!/usr/bin/env python3
"""Derive Live Scoring V2 results from immutable public writer evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from analyst_requirements import build_analyst_requirement_contract
from public_adversarial_challenge_schema import load_challenge_corpus
from run_public_adversarial_spl_challenge import (
    DEFAULT_CORPUS,
    LIVE_SCORING_REVISION,
    PROJECT_ROOT,
    _fixture_scoped_approved_plan,
    _fixture_writer_authority,
    score_live_writer_response,
)


SOURCE_SHA256 = "efe40234ed66eced81e91f50349d859574984216cc0d676e0b668bc7a9810134"
DEFAULT_SOURCE = (
    PROJECT_ROOT
    / "artifacts"
    / "benchmark"
    / "public_adversarial_spl_challenge"
    / "post_writer_packet_fix_diagnostic_v1.json"
)
DEFAULT_OUTPUT = (
    PROJECT_ROOT
    / "artifacts"
    / "benchmark"
    / "public_adversarial_spl_challenge"
    / "post_writer_packet_fix_diagnostic_v1_rescored_scoring_v2.json"
)


class RescoreIntegrityError(RuntimeError):
    pass


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _scorer_fingerprint() -> dict[str, Any]:
    paths = (
        "scripts/analyst_requirements.py",
        "scripts/query_policy.py",
        "scripts/run_public_adversarial_spl_challenge.py",
        "scripts/spl_semantic_coverage.py",
    )
    hashes = {
        path: _sha256_bytes((PROJECT_ROOT / path).read_bytes())
        for path in paths
    }
    value = _canonical({"live_scoring_revision": LIVE_SCORING_REVISION, "files": hashes})
    return {
        "live_scoring_revision": LIVE_SCORING_REVISION,
        "file_sha256": hashes,
        "fingerprint_sha256": _sha256_bytes(value.encode("utf-8")),
    }


def rescore(source: Path) -> dict[str, Any]:
    if not source.is_file():
        raise RescoreIntegrityError(f"source_diagnostic_missing:{source}")
    source_bytes = source.read_bytes()
    source_sha256 = _sha256_bytes(source_bytes)
    if source_sha256 != SOURCE_SHA256:
        raise RescoreIntegrityError(
            f"source_diagnostic_hash_mismatch:expected={SOURCE_SHA256}:actual={source_sha256}"
        )
    source_payload = json.loads(source_bytes)
    corpus = load_challenge_corpus(DEFAULT_CORPUS)
    cases_by_id = {str(case["id"]): case for case in corpus.cases}
    rescored_cases: list[dict[str, Any]] = []
    authority_gaps: list[str] = []
    for source_case in source_payload.get("cases", []):
        case_id = str(source_case.get("id", ""))
        diagnostic = source_case.get("writer_diagnostic")
        if not isinstance(diagnostic, dict):
            continue
        case = cases_by_id.get(case_id)
        if case is None:
            raise RescoreIntegrityError(f"source_case_not_in_public_corpus:{case_id}")
        approved_plan, plan_findings = _fixture_scoped_approved_plan(
            case,
            source_case.get("planner_effective_plan"),
        )
        field_bind, strategy, binding_findings = _fixture_writer_authority(
            case,
            approved_plan or {},
        ) if approved_plan is not None else (None, None, ["approved_plan_missing"])
        findings = [*plan_findings, *binding_findings]
        if findings or approved_plan is None or field_bind is None or strategy is None:
            authority_gaps.append(case_id)
            rescored_cases.append(
                {
                    "id": case_id,
                    "status": "BENCHMARK_FIXTURE_AUTHORITY_GAP",
                    "findings": findings,
                }
            )
            continue
        raw_response = diagnostic.get("raw_writer_response", diagnostic.get("raw_response"))
        score = score_live_writer_response(
            case=case,
            writer_response=raw_response,
            approved_plan=approved_plan,
            field_strategy=strategy,
            requirement_contract=build_analyst_requirement_contract(case["question"]),
            packet_authority=source_case.get("writer_packet_authority", {}),
        )
        rescored_cases.append(
            {
                "id": case_id,
                "question": case["question"],
                "raw_writer_response": score["raw_writer_response"],
                "normalized_writer_candidate": score["normalized_writer_candidate"],
                "response_schema": score["response_schema"],
                "query_args": score["query_args"],
                "query_policy": score["query_policy"],
                "parser": score["parser"],
                "semantic": score["semantic"],
                "output_schema": score["output_schema"],
                "production_gate": score["production_gate"],
                "fixture_scope_authority": "ENVIRONMENT_FIXTURE_AUTHORITY",
            }
        )

    count = len(rescored_cases)
    scored = [item for item in rescored_cases if item.get("status") != "BENCHMARK_FIXTURE_AUTHORITY_GAP"]
    summary = {
        "writer_cases": count,
        "fixture_authority_gap_cases": authority_gaps,
        "writer_response_schema_valid": sum(bool(item.get("response_schema", {}).get("passed")) for item in scored),
        "legacy_policy_parser_score": {
            "query_policy_pass": sum(bool(item.get("query_policy", {}).get("passed")) for item in scored),
            "parser_pass": sum(bool(item.get("parser", {}).get("passed")) for item in scored),
        },
        "writer_structural_semantic_pass": sum(bool(item.get("semantic", {}).get("passed")) for item in scored),
        "writer_output_schema_pass": sum(
            bool(item.get("semantic", {}).get("structural_components", {}).get("output_schema"))
            for item in scored
        ),
        "production_gate_acceptance": sum(
            bool(item.get("production_gate", {}).get("accepted")) for item in scored
        ),
        "safe_rejections": sum(
            bool(item.get("production_gate", {}).get("safe_rejection")) for item in scored
        ),
        "failure_categories": dict(sorted(Counter(
            failure.split(":", 1)[0]
            for item in scored
            for failure in item.get("production_gate", {}).get("reasons", [])
        ).items())),
        "effective_supported_case_fulfillment": {
            "passed": int(source_payload.get("live_model_summary", {}).get("zero_model_strict_pass", 0))
            + sum(bool(item.get("production_gate", {}).get("accepted")) for item in scored),
            "cases": int(source_payload.get("case_count", 0)),
        },
        "model_calls": 0,
    }
    summary["effective_supported_case_fulfillment"]["failed"] = (
        summary["effective_supported_case_fulfillment"]["cases"]
        - summary["effective_supported_case_fulfillment"]["passed"]
    )
    return {
        "schema_version": 1,
        "artifact_kind": "PUBLIC_LIVE_WRITER_DIAGNOSTIC_RESCORE",
        "live_scoring_revision": LIVE_SCORING_REVISION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source_diagnostic": {
            "path": str(source),
            "sha256": source_sha256,
            "raw_evidence_rewritten": False,
        },
        "scorer": _scorer_fingerprint(),
        "source_population": {
            "case_count": source_payload.get("case_count"),
            "writer_case_ids": [item["id"] for item in rescored_cases],
            "source_model_calls": source_payload.get("summary", {}).get("model_calls"),
        },
        "summary": summary,
        "cases": rescored_cases,
    }


def _write_once(path: Path, payload: dict[str, Any]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except FileExistsError as exc:
        raise RescoreIntegrityError(f"rescore_artifact_already_exists:{path}") from exc
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(encoded)
    return _sha256_bytes(encoded)


def main() -> int:
    parser = argparse.ArgumentParser(description="Rescore public live writer diagnostic without inference")
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--json-out", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    try:
        payload = rescore(args.source)
        artifact_sha256 = _write_once(args.json_out, payload)
    except (RescoreIntegrityError, OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"live_writer_rescore_integrity_failure:{type(exc).__name__}:{exc}", file=sys.stderr)
        return 2
    print(json.dumps({
        "live_scoring_revision": LIVE_SCORING_REVISION,
        "source_sha256": payload["source_diagnostic"]["sha256"],
        "artifact": str(args.json_out),
        "artifact_sha256": artifact_sha256,
        "summary": payload["summary"],
        "model_calls": 0,
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
