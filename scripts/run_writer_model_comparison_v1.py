#!/usr/bin/env python3
"""Writer-only model comparison over frozen public live-writer inputs.

The source diagnostic stores packet hashes rather than complete model inputs.
This runner rebuilds packets through the production prompt and fixture-authority
builders, then requires exact agreement with every recorded Granite hash before
allowing challenger inference. Planner, repair, reviewers, and Splunk are never
invoked.
"""

from __future__ import annotations

import argparse
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import time
from typing import Any

import httpx

from analyst_requirements import build_analyst_requirement_contract, compact_contract
from ollama_client import extract_json_object
from public_adversarial_challenge_schema import load_adjudication_chain, load_challenge_corpus
from public_adversarial_live_runtime import (
    canonical_model_tag,
    effective_generation_settings,
    resolve_installed_model,
)
from run_live_model_stability_study_v1 import product_state_fingerprint
from run_public_adversarial_spl_challenge import (
    DEFAULT_CORPUS,
    DEFAULT_ERRATA_R1,
    DEFAULT_ERRATA_R2,
    DEFAULT_ERRATA_R3,
    LIVE_SCORING_REVISION,
    LiveCallBudget,
    _fixture_scoped_approved_plan,
    _fixture_writer_authority,
    _live_call,
    _model_input_provenance,
    _public_model_response,
    _safe_live_writer_anchor,
    _sha256_json,
    _writer_spl_signature,
    score_live_writer_response,
)
from spl_prompt_packets import make_prompt_packet
from spl_plan_migration import validate_planner_analytical_plan
from spl_writer_prompt import WRITER_OUTPUT_SCHEMA, build_writer_system_prompt, build_writer_user_payload


PROJECT_ROOT = Path(__file__).resolve().parent.parent
ENDPOINT = "http://192.0.2.173:11434"
EXPECTED_PROMPT_SHA256 = "4cace8fdef64e46dcce84b1837b267b5fa501bbec3e88bfdc01d32fc794b20b1"
SOURCE_DIAGNOSTIC = (
    PROJECT_ROOT
    / "artifacts/benchmark/public_adversarial_spl_challenge/post_granite_prompt_clarification_v1.json"
)
SOURCE_DIAGNOSTIC_SHA256 = "e079915b7152ebd93850754ca169211e77e1ee4ba545fa810296c8b5c28835f6"
OUTPUT_DIR = PROJECT_ROOT / "artifacts/benchmark/public_adversarial_spl_challenge"
CASE_IDS = tuple(f"challenge-{number}" for number in range(101, 109))
GRANITE = "granite4:3b"
FOUNDATION = "hf.co/dr-ry/Foundation-Sec-8B-Instruct-GGUF:Q4_K_M"
GEMMA = "gemma3:4b"
MINISTRAL = "TechyShishy/ministral-3:3b-reasoning-2512-q4_K_M"
CANDIDATES = (
    ("foundation_sec", FOUNDATION),
    ("gemma3_4b", GEMMA),
    ("ministral3b", MINISTRAL),
)
IMMUTABLE_ARTIFACTS = {
    "live_baseline": (
        PROJECT_ROOT / "benchmarks/public_adversarial_spl_challenge_live_baseline_v1.json",
        "d4def530aa203e98a442e26e50c14b8ee886a63cb55603db5768113ceee53efb",
    ),
    "stability_manifest": (
        OUTPUT_DIR / "stability_v1_manifest.json",
        "c2fa7aed363506f7a3c12005862391d715e8873a6b24be484d7150e8a2bc00bf",
    ),
    "packet_diagnostic": (
        OUTPUT_DIR / "post_writer_packet_fix_diagnostic_v1.json",
        "efe40234ed66eced81e91f50349d859574984216cc0d676e0b668bc7a9810134",
    ),
    "scoring_v2": (
        OUTPUT_DIR / "post_writer_packet_fix_diagnostic_v1_rescored_scoring_v2.json",
        "efc401523d6d633c66b31cde01a929412338d291128ca84282a811b69bad4a6f",
    ),
    "granite_prompt_diagnostic": (SOURCE_DIAGNOSTIC, SOURCE_DIAGNOSTIC_SHA256),
}


class ComparisonIntegrityError(RuntimeError):
    pass


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _read_json(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ComparisonIntegrityError(f"artifact_not_object:{path}")
    return payload


def _write_once_json(path: Path, payload: dict[str, Any]) -> str:
    serialized = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except FileExistsError as exc:
        raise ComparisonIntegrityError(f"comparison_artifact_already_exists:{path}") from exc
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(serialized)
    return _sha256_bytes(path.read_bytes())


def verify_immutable_artifacts() -> dict[str, dict[str, str]]:
    evidence: dict[str, dict[str, str]] = {}
    for name, (path, expected) in IMMUTABLE_ARTIFACTS.items():
        actual = _sha256_bytes(path.read_bytes()) if path.is_file() else "MISSING"
        if actual != expected:
            raise ComparisonIntegrityError(f"immutable_artifact_changed:{name}:{actual}")
        evidence[name] = {"path": str(path.relative_to(PROJECT_ROOT)), "sha256": actual}
    return evidence


def _installed_models(endpoint: str) -> tuple[str, list[dict[str, Any]]]:
    with httpx.Client(timeout=12.0) as client:
        version_response = client.get(f"{endpoint}/api/version")
        tags_response = client.get(f"{endpoint}/api/tags")
    version_response.raise_for_status()
    tags_response.raise_for_status()
    version = str(version_response.json().get("version", ""))
    installed = []
    for item in tags_response.json().get("models", []):
        if isinstance(item, dict):
            installed.append(
                {
                    "name": str(item.get("name", item.get("model", ""))).strip(),
                    "model": str(item.get("model", item.get("name", ""))).strip(),
                    "digest": str(item.get("digest", "")).strip(),
                    "size": int(item.get("size", 0) or 0),
                    "details": item.get("details", {}) if isinstance(item.get("details"), dict) else {},
                }
            )
    return version, installed


def _pull_exact_model(endpoint: str, model: str) -> dict[str, Any]:
    started = time.monotonic()
    last: dict[str, Any] = {}
    with httpx.stream(
        "POST",
        f"{endpoint}/api/pull",
        json={"model": model, "stream": True},
        timeout=httpx.Timeout(3600.0, connect=8.0, read=3600.0, write=30.0, pool=30.0),
    ) as response:
        response.raise_for_status()
        for line in response.iter_lines():
            if not line.strip():
                continue
            row = json.loads(line)
            if isinstance(row, dict):
                last = row
                if row.get("error"):
                    raise ComparisonIntegrityError(f"model_pull_failed:{model}:{row['error']}")
                status = str(row.get("status", ""))
                if status in {"pulling manifest", "success"}:
                    print(f"[writer-model-comparison] pull {model}: {status}", flush=True)
    if str(last.get("status", "")) != "success":
        raise ComparisonIntegrityError(f"model_pull_incomplete:{model}:{last}")
    return {"model": model, "status": "success", "duration_ms": int((time.monotonic() - started) * 1000)}


def ensure_candidate_inventory(endpoint: str, *, pull_gemma: bool) -> dict[str, Any]:
    version, installed = _installed_models(endpoint)
    provisioning: dict[str, Any] = {"gemma": {"status": "already_installed"}}
    if resolve_installed_model(GEMMA, installed)["availability"] == "MISSING":
        if not pull_gemma:
            raise ComparisonIntegrityError("gemma3_4b_missing")
        provisioning["gemma"] = _pull_exact_model(endpoint, GEMMA)
        version, installed = _installed_models(endpoint)
    resolved: dict[str, dict[str, Any]] = {}
    for tag in (GRANITE, FOUNDATION, GEMMA, MINISTRAL):
        resolution = resolve_installed_model(tag, installed)
        if resolution.get("availability") not in {"AVAILABLE_EXACT", "AVAILABLE_CANONICAL_EQUIVALENT"}:
            raise ComparisonIntegrityError(f"candidate_model_unavailable:{tag}:{resolution}")
        if canonical_model_tag(str(resolution.get("resolved_model", ""))) != canonical_model_tag(tag):
            raise ComparisonIntegrityError(f"candidate_model_identity_mismatch:{tag}")
        resolved[tag] = {"configured_model": tag, **resolution}
    return {"endpoint": endpoint, "ollama_version": version, "models": resolved, "provisioning": provisioning}


def _load_revision_3_cases() -> dict[str, dict[str, Any]]:
    raw = load_challenge_corpus(DEFAULT_CORPUS)
    _r1, _r2, revision_3, _metadata = load_adjudication_chain(
        raw, DEFAULT_ERRATA_R1, DEFAULT_ERRATA_R2, DEFAULT_ERRATA_R3
    )
    return {case["id"]: case for case in revision_3.cases if case["id"] in CASE_IDS}


def _model_independent_input_hash(system: str, payload: dict[str, Any]) -> str:
    generation = effective_generation_settings()
    user_packet = "Return strict JSON only. No prose.\n\nINPUT:\n" + json.dumps(payload, indent=2)
    return _sha256_json(
        {
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user_packet},
            ],
            "format": "json",
            "keep_alive": generation["keep_alive"],
            "options": {"temperature": generation["temperature"], "seed": generation["seed"]},
        }
    )


def build_replay_cases(source: dict[str, Any], *, enforce_recorded_hashes: bool = True) -> list[dict[str, Any]]:
    if source.get("live_scoring_revision") != LIVE_SCORING_REVISION:
        raise ComparisonIntegrityError("source_scoring_revision_mismatch")
    if source.get("live_generation_settings") != effective_generation_settings():
        raise ComparisonIntegrityError("source_generation_settings_mismatch")
    source_cases = {case["id"]: case for case in source.get("cases", []) if case.get("id") in CASE_IDS}
    cases = _load_revision_3_cases()
    if set(source_cases) != set(CASE_IDS) or set(cases) != set(CASE_IDS):
        raise ComparisonIntegrityError("writer_case_population_mismatch")
    replay: list[dict[str, Any]] = []
    for case_id in CASE_IDS:
        case = cases[case_id]
        source_case = source_cases[case_id]
        contract = build_analyst_requirement_contract(case["question"])
        compact_requirement_contract = compact_contract(contract)
        planner_preview = str(source_case.get("planner_raw_response", {}).get("_raw_text_preview", ""))
        if not planner_preview:
            raise ComparisonIntegrityError(f"source_planner_raw_preview_missing:{case_id}")
        # The source artifact is serialized with sorted object keys. Recover
        # the original model JSON order from its bounded public raw preview so
        # the pretty-printed user packet is byte-identical as well as
        # canonically identical.
        source_planner = extract_json_object(planner_preview)
        effective_validation = validate_planner_analytical_plan(
            case["question"],
            source_planner.get("analytical_plan"),
            requirement_contract=contract,
        )
        if not effective_validation.get("valid"):
            raise ComparisonIntegrityError(
                f"source_planner_authority_invalid:{case_id}:{effective_validation.get('errors', [])}"
            )
        if list(effective_validation.get("authority_corrections", [])) != list(
            source_case.get("planner_authority_corrections", [])
        ):
            raise ComparisonIntegrityError(f"source_planner_authority_changed:{case_id}")
        approved_plan, plan_findings = _fixture_scoped_approved_plan(
            case,
            effective_validation.get("plan"),
        )
        if approved_plan is None or plan_findings:
            raise ComparisonIntegrityError(f"fixture_plan_gap:{case_id}:{plan_findings}")
        field_bind, field_strategy, binding_findings = _fixture_writer_authority(case, approved_plan)
        if field_bind is None or field_strategy is None or binding_findings:
            raise ComparisonIntegrityError(f"fixture_binding_gap:{case_id}:{binding_findings}")
        canonical_anchor, anchor_diagnostic = _safe_live_writer_anchor(case["question"], approved_plan)
        approved_planner_output = {
            key: deepcopy(value)
            for key, value in source_planner.items()
            if not str(key).startswith("_") and key != "analytical_plan"
        }
        approved_planner_output["analytical_plan"] = approved_plan
        writer_system = build_writer_system_prompt(
            intent=str(approved_planner_output.get("intent", "")).strip(),
            max_few_shots=1 if canonical_anchor else 0,
            compact=True,
        )
        fixture_domains = [
            {"index": item["index"], "sourcetype": item["sourcetype"], "authority": "ENVIRONMENT_FIXTURE_AUTHORITY"}
            for item in case["environment"]["datasets"]
        ]
        writer_payload = build_writer_user_payload(
            question=case["question"],
            planner_output=approved_planner_output,
            canonical_template_query=canonical_anchor,
            resolved_domain_hints={"authority": "ENVIRONMENT_FIXTURE_AUTHORITY", "datasets": fixture_domains},
            rag_context="",
            field_bind_output=field_bind,
            field_strategy_output=field_strategy,
            domain_knowledge_output=None,
            analyst_requirement_contract=contract,
            compact=True,
            allow_template_fallback=False,
        )
        packet = make_prompt_packet(
            "writer", writer_system, writer_payload, optional_keys=("specialized_context", "domain_knowledge")
        )
        source_record = next(
            (record for record in source_case.get("model_call_records", []) if record.get("role") == "writer"), None
        )
        if not isinstance(source_record, dict):
            raise ComparisonIntegrityError(f"source_writer_record_missing:{case_id}")
        source_provenance = _model_input_provenance(
            case_id=case_id,
            role="writer",
            configured_model=str(source_record.get("configured_model", "")),
            resolved_model=str(source_record.get("resolved_model", "")),
            model_digest=str(source_record.get("model_digest", "")),
            endpoint=ENDPOINT,
            system_prompt=writer_system,
            user_payload=packet.payload,
            analyst_contract=compact_requirement_contract,
            schema_text=WRITER_OUTPUT_SCHEMA,
        )
        for key in (
            "system_packet_sha256",
            "user_payload_sha256",
            "analyst_requirement_contract_sha256",
            "schema_sha256",
            "effective_model_input_sha256",
        ):
            if enforce_recorded_hashes and source_provenance[key] != source_record.get(key):
                raise ComparisonIntegrityError(
                    f"COMPARISON_INPUT_CHANGED:{case_id}:{key}:"
                    f"expected={source_record.get(key)}:actual={source_provenance[key]}:"
                    f"packet_manifest_expected={source_case.get('writer_packet_authority', {}).get('packet_manifest')}:"
                    f"packet_manifest_actual={packet.manifest}"
                )
        if source_provenance["system_packet_sha256"] != EXPECTED_PROMPT_SHA256:
            raise ComparisonIntegrityError(f"COMPARISON_INPUT_CHANGED:{case_id}:writer_prompt")
        if packet.manifest != source_case.get("writer_packet_authority", {}).get("packet_manifest"):
            raise ComparisonIntegrityError(f"COMPARISON_INPUT_CHANGED:{case_id}:packet_manifest")
        replay.append(
            {
                "case": case,
                "source_case": source_case,
                "contract": contract,
                "compact_contract": compact_requirement_contract,
                "approved_plan": approved_plan,
                "field_bind": field_bind,
                "field_strategy": field_strategy,
                "system_prompt": writer_system,
                "payload": packet.payload,
                "packet_manifest": packet.manifest,
                "packet_authority": source_case["writer_packet_authority"],
                "anchor": anchor_diagnostic,
                "model_independent_input_sha256": _model_independent_input_hash(writer_system, packet.payload),
                "source_provenance": source_provenance,
            }
        )
    return replay


def _query_scope(query: str) -> dict[str, list[str]]:
    def values(name: str) -> list[str]:
        return sorted(
            {item.strip('"\'').casefold() for item in re.findall(rf"\b{name}\s*=\s*([^\s|()]+)", query, flags=re.I)}
        )
    return {"indexes": values("index"), "sourcetypes": values("sourcetype")}


def _required_signature(approved_plan: dict[str, Any]) -> dict[str, Any]:
    analysis = approved_plan.get("analysis", {})
    return {
        "measures": [
            {"function": str(item.get("function", "")).casefold(), "field": str(item.get("field", ""))}
            for item in analysis.get("measures", [])
        ],
        "dimensions": list(analysis.get("dimensions", [])),
        "scope": {
            "indexes": sorted(str(item.get("index", "")).casefold() for item in approved_plan.get("datasets", [])),
            "sourcetypes": sorted(str(item.get("sourcetype", "")).casefold() for item in approved_plan.get("datasets", [])),
        },
        "outputs": list(analysis.get("output_fields", [])),
    }


def _earliest_failure(diagnostic: dict[str, Any]) -> str:
    candidate = diagnostic.get("normalized_writer_candidate", {})
    query_args = candidate.get("tool_args", {}) if isinstance(candidate, dict) else {}
    if not str(query_args.get("query", "")).strip():
        return "WRITER_QUERY_MISSING"
    if not diagnostic.get("response_schema", {}).get("passed"):
        return "WRITER_RESPONSE_SCHEMA_FAILURE"
    if not diagnostic.get("query_policy", {}).get("passed"):
        return "WRITER_QUERY_POLICY_FAILURE"
    components = diagnostic.get("semantic", {}).get("structural_components", {})
    if not components.get("dataset_scope"):
        return "WRITER_SCOPE_LOSS"
    if not components.get("measure_function"):
        return "WRITER_MEASURE_FUNCTION_ERROR"
    if not components.get("measure_field"):
        return "WRITER_MEASURE_FIELD_ERROR"
    if not components.get("dimension"):
        return "WRITER_DIMENSION_LOSS"
    if not components.get("output_schema"):
        return "WRITER_OUTPUT_SCHEMA_ERROR"
    if not diagnostic.get("semantic", {}).get("passed"):
        return "WRITER_SEMANTIC_ERROR"
    return "PASS" if diagnostic.get("production_gate", {}).get("accepted") else "WRITER_PRODUCTION_GATE_FAILURE"


def _earliest_failure_from_scored_row(row: dict[str, Any]) -> str:
    """Reclassify a persisted score without changing its captured model evidence."""
    if not row.get("query_present"):
        return "WRITER_QUERY_MISSING"
    if not row.get("response_schema", {}).get("passed"):
        return "WRITER_RESPONSE_SCHEMA_FAILURE"
    if not row.get("query_policy", {}).get("passed"):
        return "WRITER_QUERY_POLICY_FAILURE"
    components = row.get("structural_components", {})
    if not components.get("dataset_scope"):
        return "WRITER_SCOPE_LOSS"
    if not components.get("measure_function"):
        return "WRITER_MEASURE_FUNCTION_ERROR"
    if not components.get("measure_field"):
        return "WRITER_MEASURE_FIELD_ERROR"
    if not components.get("dimension"):
        return "WRITER_DIMENSION_LOSS"
    if not components.get("output_schema"):
        return "WRITER_OUTPUT_SCHEMA_ERROR"
    if not row.get("semantic", {}).get("passed"):
        return "WRITER_SEMANTIC_ERROR"
    return "PASS" if row.get("production_gate", {}).get("accepted") else "WRITER_PRODUCTION_GATE_FAILURE"


def write_taxonomy_correction(output_paths: dict[str, Path]) -> tuple[Path, str]:
    """Write a derived correction for the initial report-only taxonomy defect."""
    manifest_path = output_paths["manifest"]
    if not manifest_path.exists():
        raise ComparisonIntegrityError("comparison_manifest_missing_for_taxonomy_correction")
    source_manifest_sha256 = _sha256_bytes(manifest_path.read_bytes())
    candidates: dict[str, Any] = {}
    for name in ("granite", "foundation_sec", "gemma3_4b", "ministral3b"):
        path = output_paths[name]
        payload = _read_json(path)
        rows = []
        for row in payload.get("results", []):
            corrected = _earliest_failure_from_scored_row(row)
            rows.append({
                "case_id": row.get("case_id"),
                "captured_taxonomy": row.get("failure_taxonomy"),
                "corrected_taxonomy": corrected,
            })
        candidates[name] = {
            "source_artifact": str(path.relative_to(PROJECT_ROOT)),
            "source_sha256": _sha256_bytes(path.read_bytes()),
            "case_taxonomy": rows,
            "aggregate": {
                category: sum(item["corrected_taxonomy"] == category for item in rows)
                for category in sorted({item["corrected_taxonomy"] for item in rows})
            },
        }
    correction = {
        "schema_version": 1,
        "kind": "WRITER_MODEL_COMPARISON_V1_DERIVED_FAILURE_TAXONOMY_CORRECTION",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "model_calls": 0,
        "reason": "Initial comparison taxonomy read normalized_candidate instead of production normalized_writer_candidate; captured raw responses and all scoring layers are unchanged.",
        "source_manifest": str(manifest_path.relative_to(PROJECT_ROOT)),
        "source_manifest_sha256": source_manifest_sha256,
        "candidates": candidates,
    }
    path = OUTPUT_DIR / "writer_model_comparison_v1_failure_taxonomy_correction.json"
    return path, _write_once_json(path, correction)


def score_case(replay_case: dict[str, Any], raw_response: dict[str, Any]) -> dict[str, Any]:
    diagnostic = score_live_writer_response(
        case=replay_case["case"],
        writer_response=raw_response,
        approved_plan=replay_case["approved_plan"],
        field_strategy=replay_case["field_strategy"],
        requirement_contract=replay_case["contract"],
        packet_authority=replay_case["packet_authority"],
    )
    query_args = diagnostic.get("query_args", {})
    query = str(query_args.get("query", ""))
    observed = _writer_spl_signature(query_args)
    observed["scope"] = _query_scope(query)
    observed["outputs"] = list(diagnostic.get("output_schema", {}).get("actual", []))
    return {
        "case_id": replay_case["case"]["id"],
        "raw_response": raw_response,
        "normalized_query": query,
        "query_present": bool(query.strip()),
        "search_prefix": query.lstrip().casefold().startswith("search "),
        "response_schema": diagnostic.get("response_schema", {}),
        "query_policy": diagnostic.get("query_policy", {}),
        "parser": diagnostic.get("parser", {}),
        "structural_components": diagnostic.get("semantic", {}).get("structural_components", {}),
        "semantic": diagnostic.get("semantic", {}),
        "output_schema": diagnostic.get("output_schema", {}),
        "production_gate": diagnostic.get("production_gate", {}),
        "required": _required_signature(replay_case["approved_plan"]),
        "observed": observed,
        "failure_taxonomy": _earliest_failure(diagnostic),
        "secondary_findings": list(diagnostic.get("production_gate", {}).get("reasons", [])),
        "packet_provenance": {
            "system_packet_sha256": replay_case["source_provenance"]["system_packet_sha256"],
            "user_payload_sha256": replay_case["source_provenance"]["user_payload_sha256"],
            "analyst_requirement_contract_sha256": replay_case["source_provenance"]["analyst_requirement_contract_sha256"],
            "schema_sha256": replay_case["source_provenance"]["schema_sha256"],
            "model_independent_input_sha256": replay_case["model_independent_input_sha256"],
            "approved_plan_sha256": _sha256_json(replay_case["approved_plan"]),
            "bindings_sha256": _sha256_json(replay_case["field_bind"]),
            "canonical_anchor": replay_case["anchor"],
            "required_outputs": replay_case["packet_authority"].get("required_outputs", []),
            "packet_manifest": replay_case["packet_manifest"],
        },
    }


def _aggregate_results(rows: list[dict[str, Any]]) -> dict[str, Any]:
    def count(path: tuple[str, ...]) -> int:
        total = 0
        for row in rows:
            value: Any = row
            for key in path:
                value = value.get(key, {}) if isinstance(value, dict) else None
            total += bool(value)
        return total
    return {
        "cases": len(rows),
        "query_present": count(("query_present",)),
        "search_prefix": count(("search_prefix",)),
        "response_schema": count(("response_schema", "passed")),
        "query_policy": count(("query_policy", "passed")),
        "parser": count(("parser", "passed")),
        "measure_function": count(("structural_components", "measure_function")),
        "measure_field": count(("structural_components", "measure_field")),
        "dimensions": count(("structural_components", "dimension")),
        "dataset_scope": count(("structural_components", "dataset_scope")),
        "output_schema": count(("structural_components", "output_schema")),
        "structural_semantic": count(("semantic", "passed")),
        "production_gate": count(("production_gate", "accepted")),
        "failure_taxonomy": {
            name: sum(row["failure_taxonomy"] == name for row in rows)
            for name in sorted({row["failure_taxonomy"] for row in rows})
        },
    }


def granite_reference_payload(source: dict[str, Any], replay_cases: list[dict[str, Any]], inventory: dict[str, Any]) -> dict[str, Any]:
    by_id = {case["id"]: case for case in source["cases"] if case.get("id") in CASE_IDS}
    rows = [
        score_case(item, deepcopy(by_id[item["case"]["id"]]["writer_diagnostic"]["raw_writer_response"]))
        for item in replay_cases
    ]
    model = inventory["models"][GRANITE]
    source_role = source.get("live_configured_model_evidence", {}).get("model_role_map", {}).get("writer", {})
    if str(source_role.get("digest", "")) != str(model.get("digest", "")):
        raise ComparisonIntegrityError("granite_reference_digest_mismatch")
    return {
        "schema_version": 1,
        "comparison_version": "WRITER_MODEL_COMPARISON_V1",
        "kind": "INCUMBENT_REFERENCE_REUSED_NO_INFERENCE",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source_artifact": str(SOURCE_DIAGNOSTIC.relative_to(PROJECT_ROOT)),
        "source_artifact_sha256": SOURCE_DIAGNOSTIC_SHA256,
        "live_scoring_revision": LIVE_SCORING_REVISION,
        "endpoint": ENDPOINT,
        "model": model,
        "generation_settings": effective_generation_settings(),
        "prompt_sha256": EXPECTED_PROMPT_SHA256,
        "model_calls": 0,
        "results": rows,
        "aggregate": _aggregate_results(rows),
    }


def run_candidate(*, candidate_name: str, model_tag: str, model: dict[str, Any], replay_cases: list[dict[str, Any]]) -> dict[str, Any]:
    budget = LiveCallBudget(8)
    rows: list[dict[str, Any]] = []
    call_records: list[dict[str, Any]] = []
    for replay_case in replay_cases:
        case_id = replay_case["case"]["id"]
        provenance = _model_input_provenance(
            case_id=case_id,
            role="writer",
            configured_model=model_tag,
            resolved_model=str(model["resolved_model"]),
            model_digest=str(model["digest"]),
            endpoint=ENDPOINT,
            system_prompt=replay_case["system_prompt"],
            user_payload=replay_case["payload"],
            analyst_contract=replay_case["compact_contract"],
            schema_text=WRITER_OUTPUT_SCHEMA,
        )
        started = time.monotonic()
        try:
            response = _live_call(
                budget=budget,
                model=str(model["resolved_model"]),
                system=replay_case["system_prompt"],
                payload=replay_case["payload"],
                role="writer",
                timeout=90.0,
                endpoint=ENDPOINT,
            )
            raw = _public_model_response(response)
            call_record = {
                **provenance,
                "success": True,
                "latency_ms": int((time.monotonic() - started) * 1000),
                "usage": dict(response.get("_ollama_usage", {})),
                "generation_options": dict(response.get("_ollama_generation_options", {})),
            }
        except Exception as exc:
            raw = {}
            call_record = {
                **provenance,
                "success": False,
                "latency_ms": int((time.monotonic() - started) * 1000),
                "error": f"{type(exc).__name__}:{exc}"[:500],
            }
        rows.append(score_case(replay_case, raw))
        call_records.append(call_record)
        print(f"[writer-model-comparison] {candidate_name} {case_id} gate={rows[-1]['production_gate'].get('accepted', False)}", flush=True)
    if budget.count != 8:
        raise ComparisonIntegrityError(f"candidate_call_count_mismatch:{candidate_name}:{budget.count}")
    usage_totals: dict[str, float] = {}
    for record in call_records:
        for key, value in record.get("usage", {}).items():
            if isinstance(value, (int, float)):
                usage_totals[key] = usage_totals.get(key, 0.0) + float(value)
    eval_count = usage_totals.get("eval_count", 0.0)
    eval_duration_ms = usage_totals.get("eval_duration_ms", 0.0)
    if eval_count and eval_duration_ms:
        usage_totals["generation_tokens_per_second"] = eval_count / (eval_duration_ms / 1000.0)
    return {
        "schema_version": 1,
        "comparison_version": "WRITER_MODEL_COMPARISON_V1",
        "kind": "CHALLENGER_WRITER_ONLY",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "candidate_name": candidate_name,
        "endpoint": ENDPOINT,
        "model": model,
        "generation_settings": effective_generation_settings(),
        "prompt_sha256": EXPECTED_PROMPT_SHA256,
        "live_scoring_revision": LIVE_SCORING_REVISION,
        "planner_calls": 0,
        "writer_calls": budget.count,
        "repair_calls": 0,
        "reviewer_calls": 0,
        "splunk_calls": 0,
        "call_records": call_records,
        "usage_totals": usage_totals,
        "results": rows,
        "aggregate": _aggregate_results(rows),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Writer Model Comparison V1")
    parser.add_argument("--target-ollama-endpoint", default=ENDPOINT)
    parser.add_argument("--pull-missing-gemma", action="store_true")
    parser.add_argument("--derive-taxonomy-correction", action="store_true")
    args = parser.parse_args()
    if str(args.target_ollama_endpoint).strip().rstrip("/") != ENDPOINT:
        raise ComparisonIntegrityError("comparison_endpoint_must_be_explicit_3090")
    output_paths = {
        "granite": OUTPUT_DIR / "writer_model_comparison_v1_granite_reference.json",
        "foundation_sec": OUTPUT_DIR / "writer_model_comparison_v1_foundation_sec.json",
        "gemma3_4b": OUTPUT_DIR / "writer_model_comparison_v1_gemma3_4b.json",
        "ministral3b": OUTPUT_DIR / "writer_model_comparison_v1_ministral3b.json",
        "manifest": OUTPUT_DIR / "writer_model_comparison_v1_manifest.json",
    }
    if args.derive_taxonomy_correction:
        verify_immutable_artifacts()
        path, digest = write_taxonomy_correction(output_paths)
        print(json.dumps({"artifact": str(path.relative_to(PROJECT_ROOT)), "sha256": digest, "model_calls": 0}, indent=2, sort_keys=True))
        return 0
    existing = [str(path) for path in output_paths.values() if path.exists()]
    if existing:
        raise ComparisonIntegrityError(f"comparison_outputs_already_exist:{existing}")
    immutable = verify_immutable_artifacts()
    source = _read_json(SOURCE_DIAGNOSTIC)
    replay_cases = build_replay_cases(source)
    inventory = ensure_candidate_inventory(ENDPOINT, pull_gemma=args.pull_missing_gemma)
    source_granite = source.get("live_configured_model_evidence", {}).get("model_role_map", {}).get("writer", {})
    if source_granite.get("digest") != inventory["models"][GRANITE]["digest"]:
        raise ComparisonIntegrityError("granite_reference_current_digest_changed")

    artifacts: dict[str, dict[str, str]] = {}
    granite_payload = granite_reference_payload(source, replay_cases, inventory)
    artifacts["granite"] = {
        "path": str(output_paths["granite"].relative_to(PROJECT_ROOT)),
        "sha256": _write_once_json(output_paths["granite"], granite_payload),
    }
    candidate_payloads: dict[str, dict[str, Any]] = {}
    for candidate_name, model_tag in CANDIDATES:
        payload = run_candidate(
            candidate_name=candidate_name,
            model_tag=model_tag,
            model=inventory["models"][model_tag],
            replay_cases=replay_cases,
        )
        candidate_payloads[candidate_name] = payload
        artifacts[candidate_name] = {
            "path": str(output_paths[candidate_name].relative_to(PROJECT_ROOT)),
            "sha256": _write_once_json(output_paths[candidate_name], payload),
        }
    total_calls = sum(payload["writer_calls"] for payload in candidate_payloads.values())
    if total_calls != 24:
        raise ComparisonIntegrityError(f"total_new_call_count_mismatch:{total_calls}")
    if verify_immutable_artifacts() != immutable:
        raise ComparisonIntegrityError("immutable_artifact_state_changed_during_comparison")
    current_assignment = os.getenv("OLLAMA_MODEL_QUERY_WRITER", "") or "runtime_default:granite4:3b"
    manifest = {
        "schema_version": 1,
        "comparison_version": "WRITER_MODEL_COMPARISON_V1",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "endpoint": ENDPOINT,
        "ollama_version": inventory["ollama_version"],
        "live_scoring_revision": LIVE_SCORING_REVISION,
        "writer_prompt_sha256": EXPECTED_PROMPT_SHA256,
        "generation_settings": effective_generation_settings(),
        "product_state": product_state_fingerprint(),
        "packet_identity": {
            item["case"]["id"]: {
                "system_packet_sha256": item["source_provenance"]["system_packet_sha256"],
                "user_payload_sha256": item["source_provenance"]["user_payload_sha256"],
                "analyst_requirement_contract_sha256": item["source_provenance"]["analyst_requirement_contract_sha256"],
                "schema_sha256": item["source_provenance"]["schema_sha256"],
                "model_independent_input_sha256": item["model_independent_input_sha256"],
                "source_granite_effective_input_sha256": item["source_provenance"]["effective_model_input_sha256"],
                "packet_manifest": item["packet_manifest"],
            }
            for item in replay_cases
        },
        "inventory": inventory,
        "artifacts": artifacts,
        "granite_reference": {
            "source_artifact": str(SOURCE_DIAGNOSTIC.relative_to(PROJECT_ROOT)),
            "source_sha256": SOURCE_DIAGNOSTIC_SHA256,
            "reused": True,
            "new_calls": 0,
        },
        "new_model_calls": {
            "foundation_sec": 8,
            "gemma3_4b": 8,
            "ministral3b": 8,
            "total": total_calls,
            "planner": 0,
            "repair": 0,
            "reviewers": 0,
        },
        "production_writer_assignment": {"before": current_assignment, "after": current_assignment, "changed": False},
        "immutable_source_artifacts": immutable,
        "aggregates": {
            "granite": granite_payload["aggregate"],
            **{name: payload["aggregate"] for name, payload in candidate_payloads.items()},
        },
    }
    manifest_sha = _write_once_json(output_paths["manifest"], manifest)
    print(json.dumps({"manifest": str(output_paths["manifest"].relative_to(PROJECT_ROOT)), "manifest_sha256": manifest_sha, "new_model_calls": total_calls, "aggregates": manifest["aggregates"]}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ComparisonIntegrityError as exc:
        print(f"writer_model_comparison_integrity_failure:{exc}", flush=True)
        raise SystemExit(2)
