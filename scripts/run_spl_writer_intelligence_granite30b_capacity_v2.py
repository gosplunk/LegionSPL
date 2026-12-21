#!/usr/bin/env python3
"""Recover Granite 4.2 30B serving, then run the frozen capacity control V2."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import statistics
import time
from typing import Any

import httpx

from analyst_requirements import compact_contract
from ollama_client import call_ollama_json
from public_adversarial_live_runtime import resolve_installed_model
from run_live_model_stability_study_v1 import product_state_fingerprint
from run_public_adversarial_spl_challenge import LIVE_SCORING_REVISION, LiveCallBudget
from run_public_adversarial_spl_challenge import normalize_live_writer_response
import run_spl_writer_intelligence_granite30b_capacity_v1 as v1
import run_spl_writer_intelligence_granite8b_capacity_v1 as capacity8
from run_spl_writer_intelligence_v1 import augmented_packet, validator_feedback
from run_writer_bakeoff_v1 import (
    CORPUS_SHA256,
    ENDPOINT,
    PROMPT_SHA256,
    ROOT,
    aggregate_results,
    score_response,
    sha256_bytes,
    sha256_json,
    write_once,
)
from spl_writer_prompt import WRITER_OUTPUT_SCHEMA


MODEL = "granite4.2:30b"
MODEL_DIGEST = "be22829aa92aad40153c3b2cfd628269ac9281967e74c44d96750568a5af8ed4"
EXPERIMENT = "SPL_WRITER_INTELLIGENCE_GRANITE30B_CAPACITY_CEILING_V2"
RUN_LABEL = "granite30b-v2"
CONFIG_NAMES = {
    "a": "GRANITE30B_V2_NATIVE",
    "b": "GRANITE30B_V2_SPL_SKILL_RAG",
    "c": "GRANITE30B_V2_SPL_AND_WORKSPACE_RAG",
    "d": "GRANITE30B_V2_SPL_WORKSPACE_RAG_PLUS_REPAIR",
}
SERVING_PROFILE = {
    "profile": "30B_SERVING_PROFILE_V2",
    "num_ctx": 16_384,
    "num_predict": 4_096,
    "keep_alive": "10m",
    "timeout_seconds": 600,
    "temperature": 0.0,
    "seed": 17,
    "max_concurrency": 1,
    "transport_circuit_breaker": 2,
    "unusable_response_circuit_breaker": 2,
    "thinking_control": "default",
}
OUT_DIR = ROOT / "artifacts/benchmark/spl_writer_intelligence_v1"
OUTPUTS = {
    "serving": OUT_DIR / "spl_writer_intelligence_v1_granite30b_v2_serving_diagnostic.json",
    "smoke": OUT_DIR / "spl_writer_intelligence_v1_granite30b_v2_writer_smoke.json",
    "a": OUT_DIR / "spl_writer_intelligence_v1_granite30b_v2_a_native.json",
    "b": OUT_DIR / "spl_writer_intelligence_v1_granite30b_v2_b_skill_rag.json",
    "c": OUT_DIR / "spl_writer_intelligence_v1_granite30b_v2_c_skill_workspace_rag.json",
    "d": OUT_DIR / "spl_writer_intelligence_v1_granite30b_v2_d_bounded_repair.json",
    "manifest": OUT_DIR / "spl_writer_intelligence_v1_granite30b_v2_capacity_manifest.json",
}
V1_ARTIFACTS = {
    "a": (v1.OUTPUTS["a"], "fe82f45745c7f9e081c35a91f0c50fc1d4f680999cd759dc80055f158033ee2d"),
    "b": (v1.OUTPUTS["b"], "49c2ca599d89b7582b6f3b55516bcefc9e6cb0bea51a244b6da3e7dd01eaa8ec"),
    "c": (v1.OUTPUTS["c"], "3932a862c96a991d9bf5dad7cf821ddf8f8b644eef8958fc4794d7c8be4a1191"),
    "d": (v1.OUTPUTS["d"], "cd75c9abef4cf439a0bc427f199de8cd56579050f541e4c029d2a8198fe43037"),
    "manifest": (v1.OUTPUTS["manifest"], "8cb636282a4a4646c33b4c1d179050ef875267b0617d5f129e486d0a8ca06c5d"),
}
SMOKE_CASE_IDS = ("wb1-001", "wb1-017", "wb1-033", "wb1-048")
SMOKE_SELECTION_RULE = "first_sorted_tier1,first_sorted_tier2,first_and_last_sorted_tier3"


class CapacityV2IntegrityError(RuntimeError):
    pass


class ServingRegression(RuntimeError):
    def __init__(self, stage: str, consecutive_failures: int) -> None:
        super().__init__(f"30B_SERVING_REGRESSION:{stage}:{consecutive_failures}")
        self.stage = stage
        self.consecutive_failures = consecutive_failures


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256_text(value: str) -> str:
    return sha256_bytes(value.encode("utf-8"))


def read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise CapacityV2IntegrityError(f"json_not_object:{path}")
    return value


def verify_v1_immutable() -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, (path, expected) in V1_ARTIFACTS.items():
        actual = sha256_bytes(path.read_bytes())
        if actual != expected:
            raise CapacityV2IntegrityError(f"v1_artifact_changed:{key}:{actual}")
        result[key] = {"path": str(path.relative_to(ROOT)), "sha256": actual}
    return result


def fetch_inventory() -> dict[str, Any]:
    with httpx.Client(timeout=20.0, trust_env=False) as client:
        version = client.get(f"{ENDPOINT}/api/version")
        tags = client.get(f"{ENDPOINT}/api/tags")
        show = client.post(f"{ENDPOINT}/api/show", json={"model": MODEL})
    version.raise_for_status(); tags.raise_for_status(); show.raise_for_status()
    models = tags.json().get("models", [])
    resolved = resolve_installed_model(MODEL, models)
    if resolved.get("availability") != "AVAILABLE_EXACT":
        raise CapacityV2IntegrityError(f"candidate_unavailable:{MODEL}:{resolved.get('availability')}")
    row = next(item for item in models if item.get("name") == resolved.get("resolved_model"))
    if row.get("digest") != MODEL_DIGEST:
        raise CapacityV2IntegrityError(f"model_digest_changed:{row.get('digest')}")
    shown = show.json()
    return {
        "ollama_version": version.json().get("version", ""),
        "writer": {
            "configured_model": MODEL,
            "resolved_model": row.get("name"),
            "availability": resolved.get("availability"),
            "digest": row.get("digest"),
            "size": row.get("size", 0),
            "details": row.get("details", {}),
            "model_info": {
                key: value for key, value in shown.get("model_info", {}).items()
                if any(token in key for token in ("architecture", "context_length", "embedding_length"))
            },
        },
    }


def request_user_text(payload: dict[str, Any]) -> str:
    return "Return strict JSON only. No prose.\n\nINPUT:\n" + json.dumps(payload, indent=2)


def context_budget_proof(packets: list[dict[str, Any]], retrievals: dict[str, Any]) -> dict[str, Any]:
    observed: list[dict[str, Any]] = []
    for packet in packets:
        case_id = packet["case"]["id"]
        modes = {
            "A_NATIVE": packet["payload"],
            "B_SKILL_RAG": augmented_packet(packet, retrievals[case_id], workspace=False)[0],
            "C_WORKSPACE_RAG": augmented_packet(packet, retrievals[case_id], workspace=True)[0],
        }
        for mode, payload in modes.items():
            envelope = packet["system_prompt"] + request_user_text(payload)
            observed.append({
                "case_id": case_id,
                "mode": mode,
                "utf8_bytes": len(envelope.encode("utf-8")),
                "characters": len(envelope),
            })
    largest = max(observed, key=lambda row: row["utf8_bytes"])
    conservative_input_tokens = math.ceil(int(largest["utf8_bytes"]) / 3)
    total = conservative_input_tokens + SERVING_PROFILE["num_predict"]
    repair_total = total + SERVING_PROFILE["num_predict"] + 1_024
    proof = {
        "method": "conservative_utf8_bytes_div_3_plus_explicit_output_allowance",
        "largest_observed": largest,
        "conservative_input_tokens": conservative_input_tokens,
        "output_allowance_tokens": SERVING_PROFILE["num_predict"],
        "input_plus_output_tokens": total,
        "headroom_tokens": SERVING_PROFILE["num_ctx"] - total,
        "repair_worst_case_tokens": repair_total,
        "repair_headroom_tokens": SERVING_PROFILE["num_ctx"] - repair_total,
        "configured_num_ctx": SERVING_PROFILE["num_ctx"],
        "passed": total < SERVING_PROFILE["num_ctx"] and repair_total < SERVING_PROFILE["num_ctx"],
    }
    if not proof["passed"]:
        raise CapacityV2IntegrityError("configured_context_insufficient")
    return proof


def model_input_provenance(
    *, case_id: str, role: str, system: str, payload: dict[str, Any], model: dict[str, Any], contract: dict[str, Any],
) -> dict[str, Any]:
    user_text = request_user_text(payload)
    effective = {
        "model": model["resolved_model"],
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user_text}],
        "format": "json",
        "keep_alive": SERVING_PROFILE["keep_alive"],
        "options": {
            "temperature": SERVING_PROFILE["temperature"],
            "seed": SERVING_PROFILE["seed"],
            "num_ctx": SERVING_PROFILE["num_ctx"],
            "num_predict": SERVING_PROFILE["num_predict"],
        },
    }
    thinking_control = str(SERVING_PROFILE.get("thinking_control", "default"))
    if thinking_control != "default":
        effective["think"] = thinking_control == "enabled"
    return {
        "case_id": case_id,
        "role": role,
        "configured_model": MODEL,
        "resolved_model": model["resolved_model"],
        "model_digest": model["digest"],
        "endpoint": ENDPOINT,
        "serving_profile": dict(SERVING_PROFILE),
        "system_packet_sha256": sha256_text(system),
        "user_payload_sha256": sha256_text(user_text),
        "analyst_requirement_contract_sha256": sha256_text(canonical_json(contract)),
        "schema_sha256": sha256_text(WRITER_OUTPUT_SCHEMA),
        "effective_model_input_sha256": sha256_text(canonical_json(effective)),
    }


def call_30b(
    *, case_id: str, role: str, system: str, payload: dict[str, Any], model: dict[str, Any],
    contract: dict[str, Any], budget: LiveCallBudget,
) -> tuple[dict[str, Any], dict[str, Any]]:
    budget.take()
    provenance = model_input_provenance(
        case_id=case_id, role=role, system=system, payload=payload, model=model, contract=contract,
    )
    generation_options = {
        "temperature": SERVING_PROFILE["temperature"],
        "seed": SERVING_PROFILE["seed"],
        "num_ctx": SERVING_PROFILE["num_ctx"],
        "num_predict": SERVING_PROFILE["num_predict"],
    }
    started = time.monotonic()
    try:
        raw = call_ollama_json(
            model=model["resolved_model"],
            system_prompt=system,
            user_payload=payload,
            timeout=float(SERVING_PROFILE["timeout_seconds"]),
            host=ENDPOINT,
            keep_alive=SERVING_PROFILE["keep_alive"],
            call_role=role,
            raw_text_preview_limit=16_384,
            thinking_control=SERVING_PROFILE.get("thinking_control", "default"),
            generation_options=generation_options,
            trust_env=False,
        )
        usage = dict(raw.get("_ollama_usage", {}))
        response_metadata = dict(raw.get("_ollama_response_metadata", {}))
        call = {
            **provenance,
            "transport_success": True,
            "structured_parse_success": True,
            "structured_parse_error": "",
            "latency_ms": int((time.monotonic() - started) * 1000),
            "usage": usage,
            "done_reason": response_metadata.get("done_reason", ""),
            "content_present": bool(response_metadata.get("content_present")),
            "thinking_present": bool(response_metadata.get("thinking_present")),
            "thinking_character_count": int(response_metadata.get("thinking_character_count", 0) or 0),
            "output_budget_exhausted": bool(
                int(usage.get("eval_count", 0) or 0) >= int(SERVING_PROFILE["num_predict"])
                and response_metadata.get("done_reason") == "length"
            ),
        }
        return raw, call
    except Exception as exc:
        return {}, {
            **provenance,
            "transport_success": False,
            "structured_parse_success": False,
            "latency_ms": int((time.monotonic() - started) * 1000),
            "usage": {},
            "error": f"{type(exc).__name__}:{exc}"[:800],
        }


def process_memory() -> dict[str, Any]:
    try:
        with httpx.Client(timeout=10.0, trust_env=False) as client:
            response = client.get(f"{ENDPOINT}/api/ps")
        response.raise_for_status()
        rows = response.json().get("models", [])
        return next((row for row in rows if row.get("name") == MODEL), {"status": "MODEL_NOT_LISTED"})
    except Exception as exc:
        return {"status": "API_UNAVAILABLE", "error": f"{type(exc).__name__}:{exc}"[:800]}


def performance(calls: list[dict[str, Any]]) -> dict[str, Any]:
    valid = [row for row in calls if row.get("transport_success")]
    latencies = sorted(float(row.get("latency_ms", 0)) for row in valid)
    totals: dict[str, float] = {}
    for call in valid:
        for key, value in call.get("usage", {}).items():
            if isinstance(value, (int, float)):
                totals[key] = totals.get(key, 0.0) + float(value)
    eval_seconds = totals.get("eval_duration_ms", 0.0) / 1000.0
    return {
        "transport_successes": len(valid),
        "latency_median_ms": statistics.median(latencies) if latencies else 0,
        "latency_p95_ms": latencies[max(0, math.ceil(0.95 * len(latencies)) - 1)] if latencies else 0,
        "usage_totals": totals,
        "generation_tokens_per_second": totals.get("eval_count", 0.0) / eval_seconds if eval_seconds else 0.0,
    }


def generic_qualification_payload() -> dict[str, Any]:
    return {
        "diagnostic_classification": "POST_FAILURE_SERVING_DIAGNOSTIC",
        "question": "Count harmless synthetic heartbeat events by node.",
        "approved_plan": {
            "intent": "serving_diagnostic",
            "analytical_plan": {
                "analysis": {
                    "shape": "aggregate",
                    "measures": [{"function": "count", "field": "*", "name": "event_count"}],
                    "dimensions": ["node"],
                    "output_fields": ["node", "event_count"],
                }
            },
        },
        "analyst_requirement_contract": {
            "measures": [{"function": "count", "field": "*"}],
            "dimensions": ["node"],
            "required_outputs": ["node", "event_count"],
        },
        "resolved_domain_hints": {"index": "diagnostic", "sourcetype": "synthetic:heartbeat", "authority": "SERVING_DIAGNOSTIC_ONLY"},
        "verified_field_bindings": {"node": "node"},
        "required_output_schema": ["node", "event_count"],
    }


def score_call(packet: dict[str, Any], raw: dict[str, Any], call: dict[str, Any]) -> dict[str, Any]:
    scored = score_response(packet, raw)
    scored["infrastructure_failure"] = "" if call.get("transport_success") else call.get("error", "")
    if not call.get("transport_success"):
        scored["failure_category"] = "INFRASTRUCTURE"
    return scored


def run_cases(
    *, stage: str, packets: list[dict[str, Any]], retrievals: dict[str, Any], mode: str,
    model: dict[str, Any], budget: LiveCallBudget, enforce_circuit_breaker: bool = True,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    results: list[dict[str, Any]] = []
    calls: list[dict[str, Any]] = []
    contexts: dict[str, Any] = {}
    consecutive_transport_failures = 0
    consecutive_unusable_responses = 0
    for packet in packets:
        case_id = packet["case"]["id"]
        if mode == "native":
            payload = packet["payload"]
            context = {"chars": 0, "approx_tokens": 0, "max_chars": 0}
        else:
            payload, context = augmented_packet(packet, retrievals[case_id], workspace=mode == "workspace")
        raw, call = call_30b(
            case_id=case_id, role="writer", system=packet["system_prompt"], payload=payload,
            model=model, contract=compact_contract(packet["case"]["analyst_requirement_contract"]), budget=budget,
        )
        scored = score_call(packet, raw, call)
        scored["retrieval_ids"] = {
            "skills": [] if mode == "native" else [row["id"] for row in retrievals[case_id]["skills"]],
            "patterns": [] if mode == "native" else [row["id"] for row in retrievals[case_id]["patterns"]],
            "workspace": [row["id"] for row in retrievals[case_id]["workspace"]] if mode == "workspace" else [],
        }
        results.append(scored); calls.append(call); contexts[case_id] = context
        if call.get("transport_success"):
            consecutive_transport_failures = 0
        else:
            consecutive_transport_failures += 1
        usable = bool(call.get("transport_success") and call.get("structured_parse_success") and scored.get("query_present"))
        consecutive_unusable_responses = 0 if usable else consecutive_unusable_responses + 1
        print(f"[{RUN_LABEL}] {stage} {case_id} transport={call.get('transport_success')} usable={usable} accept={scored['production_gate']['accepted']}", flush=True)
        if enforce_circuit_breaker and consecutive_transport_failures >= SERVING_PROFILE["transport_circuit_breaker"]:
            raise ServingRegression(stage, consecutive_transport_failures)
        if enforce_circuit_breaker and consecutive_unusable_responses >= SERVING_PROFILE["unusable_response_circuit_breaker"]:
            raise ServingRegression(f"{stage}:UNUSABLE_RESPONSE", consecutive_unusable_responses)
    return results, calls, contexts


def artifact_payload(
    config: str, results: list[dict[str, Any]], calls: list[dict[str, Any]], *, common: dict[str, Any],
    retrieval: dict[str, Any], contexts: dict[str, Any], repair: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": 2,
        "experiment": EXPERIMENT,
        "configuration": config,
        **common,
        "aggregate": aggregate_results(results),
        "results": results,
        "model_calls": calls,
        "calls": len(calls),
        "planner_calls": 0,
        "reviewer_calls": 0,
        "retrieval": retrieval,
        "retrieval_context_budgets": contexts,
        "repair": repair or {"attempted": 0, "successful": 0},
        "performance": performance(calls),
        "transport": {
            "attempted": len(calls),
            "successful": sum(bool(row.get("transport_success")) for row in calls),
            "failed": sum(not bool(row.get("transport_success")) for row in calls),
        },
        "output_budget_exhaustion_count": sum(bool(row.get("output_budget_exhausted")) for row in calls),
        "composition_failure_despite_contract_retention": v1._composition_failures(results),
    }


def write_manifest(
    *, status: str, common: dict[str, Any], historical: dict[str, Any], artifact_records: dict[str, Any],
    audit: dict[str, int], smoke: dict[str, Any], serving: dict[str, Any], extra: dict[str, Any] | None = None,
) -> str:
    manifest = {
        "schema_version": 2,
        "experiment": EXPERIMENT,
        "status": status,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "common_provenance": common,
        "historical_integrity": historical,
        "artifacts": artifact_records,
        "serving_qualification": serving,
        "smoke_gate": smoke,
        "call_audit": audit,
        "production_assignment_changed": False,
        "no_prompt_changes": True,
        "no_retrieval_changes": True,
        "no_training": True,
        **(extra or {}),
    }
    return write_once(OUTPUTS["manifest"], manifest)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target-ollama-endpoint", default=ENDPOINT)
    args = parser.parse_args()
    if args.target_ollama_endpoint.rstrip("/") != ENDPOINT:
        raise CapacityV2IntegrityError("explicit_3090_endpoint_required")
    if any(path.exists() for path in OUTPUTS.values()):
        raise CapacityV2IntegrityError("capacity_v2_output_already_exists")

    v1_integrity = verify_v1_immutable()
    packets, archived_b, archived_c, replay, frozen = v1.verify_inputs()
    inventory = fetch_inventory()
    retrievals = archived_c["retrieval"]
    proof = context_budget_proof(packets, retrievals)
    common = {
        "corpus_path": "benchmarks/writer_bakeoff_v1_corpus.json",
        "corpus_sha256": CORPUS_SHA256,
        "endpoint": ENDPOINT,
        "ollama_version": inventory["ollama_version"],
        "writer_model": inventory["writer"],
        "serving_profile": dict(SERVING_PROFILE),
        "semantic_generation_settings": {"temperature": 0.0, "seed": 17},
        "prompt_sha256": PROMPT_SHA256,
        "live_scoring_revision": LIVE_SCORING_REVISION,
        "product_state": product_state_fingerprint(),
        "input_identity": replay["identity"] | {
            "status": "SEMANTIC_INPUT_IDENTICAL",
            "serving_profile_status": "SERVING_PROFILE_EXPLICITLY_BOUNDED",
        },
        "base_packet_hashes": archived_c["base_packet_hashes"],
        "knowledge": archived_c["knowledge"],
        "retrieval_quality": archived_c["retrieval_quality"],
        "retrieval_mode": "FROZEN_ARCHIVED_SELECTION_REPLAY",
        "context_budget_proof": proof,
    }
    historical = frozen["historical"] | {
        "granite8b_capacity_manifest": {"path": str(v1.CAPACITY8_MANIFEST.relative_to(ROOT)), "sha256": v1.CAPACITY8_MANIFEST_SHA256},
        "granite30b_v1": v1_integrity,
    }
    budget = LiveCallBudget(197)
    audit = {"serving_diagnostic": 0, "smoke_writer": 0, "a30_writer": 0, "b30_writer": 0, "c30_writer": 0, "d30_repair": 0, "planner": 0, "reviewer": 0, "embedding": 0, "cloud": 0, "localhost": 0}
    artifact_records: dict[str, Any] = {}

    # Exactly one non-benchmark serving qualification call.
    diagnostic_payload = generic_qualification_payload()
    diagnostic_raw, diagnostic_call = call_30b(
        case_id="post_failure_serving_diagnostic", role="writer", system=packets[0]["system_prompt"],
        payload=diagnostic_payload, model=inventory["writer"], contract=diagnostic_payload["analyst_requirement_contract"], budget=budget,
    )
    audit["serving_diagnostic"] = 1
    loaded = process_memory()
    diagnostic_adapter = normalize_live_writer_response(diagnostic_raw)
    diagnostic_candidate = diagnostic_adapter.get("normalized_writer_candidate", {})
    diagnostic_query = str((diagnostic_candidate.get("tool_args", {}) if isinstance(diagnostic_candidate, dict) else {}).get("query", "")).strip()
    qualification_passed = bool(
        diagnostic_call.get("transport_success")
        and diagnostic_call.get("structured_parse_success")
        and diagnostic_call.get("content_present")
        and diagnostic_query
        and not diagnostic_call.get("output_budget_exhausted")
    )
    serving_payload = {
        "schema_version": 2,
        "classification": "POST_FAILURE_SERVING_DIAGNOSTIC",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "passed": qualification_passed,
        "call": diagnostic_call,
        "raw_response": diagnostic_raw,
        "loaded_model": loaded,
        "serving_profile": dict(SERVING_PROFILE),
        "context_budget_proof": proof,
        "model": inventory["writer"],
        "endpoint": ENDPOINT,
        "normalized_writer_candidate_available": bool(diagnostic_query),
    }
    artifact_records["serving"] = {"path": str(OUTPUTS["serving"].relative_to(ROOT)), "sha256": write_once(OUTPUTS["serving"], serving_payload)}
    if not qualification_passed:
        smoke = {"executed": False, "transport_success": 0, "required": 4, "status": "NOT_RUN_QUALIFICATION_FAILED"}
        digest = write_manifest(status="30B_SERVING_NOT_STABLE", common=common, historical=historical, artifact_records=artifact_records, audit=audit | {"total": budget.count}, smoke=smoke, serving=serving_payload)
        print(json.dumps({"status": "30B_SERVING_NOT_STABLE", "manifest_sha256": digest, "calls": budget.count}, sort_keys=True))
        return 2

    by_id = {packet["case"]["id"]: packet for packet in packets}
    smoke_packets = [by_id[case_id] for case_id in SMOKE_CASE_IDS]
    smoke_results, smoke_calls, smoke_contexts = run_cases(
        stage="SERVING_SMOKE", packets=smoke_packets, retrievals=retrievals, mode="workspace",
        model=inventory["writer"], budget=budget, enforce_circuit_breaker=False,
    )
    audit["smoke_writer"] = len(smoke_calls)
    smoke_transport = sum(bool(row.get("transport_success")) for row in smoke_calls)
    smoke_usable = sum(
        bool(call.get("transport_success") and call.get("structured_parse_success") and result.get("query_present"))
        for call, result in zip(smoke_calls, smoke_results)
    )
    smoke_payload = artifact_payload(
        "POST_FAILURE_FOUR_CASE_WRITER_SMOKE", smoke_results, smoke_calls,
        common=common, retrieval={case_id: retrievals[case_id] for case_id in SMOKE_CASE_IDS}, contexts=smoke_contexts,
    ) | {
        "selection_rule": SMOKE_SELECTION_RULE,
        "selected_case_ids": list(SMOKE_CASE_IDS),
        "transport_gate_passed": smoke_transport == 4,
        "usable_response_count": smoke_usable,
        "operational_gate_passed": smoke_transport == 4 and smoke_usable == 4,
    }
    artifact_records["smoke"] = {"path": str(OUTPUTS["smoke"].relative_to(ROOT)), "sha256": write_once(OUTPUTS["smoke"], smoke_payload)}
    if smoke_transport != 4 or smoke_usable != 4:
        digest = write_manifest(status="30B_SERVING_NOT_STABLE", common=common, historical=historical, artifact_records=artifact_records, audit=audit | {"total": budget.count}, smoke=smoke_payload, serving=serving_payload)
        print(json.dumps({"status": "30B_SERVING_NOT_STABLE", "manifest_sha256": digest, "calls": budget.count}, sort_keys=True))
        return 2

    results_by: dict[str, list[dict[str, Any]]] = {}
    calls_by: dict[str, list[dict[str, Any]]] = {}
    try:
        for config, mode, key in (
            (CONFIG_NAMES["a"], "native", "a"),
            (CONFIG_NAMES["b"], "skill", "b"),
            (CONFIG_NAMES["c"], "workspace", "c"),
        ):
            results, calls, contexts = run_cases(
                stage=config, packets=packets, retrievals=retrievals, mode=mode,
                model=inventory["writer"], budget=budget,
            )
            results_by[key] = results; calls_by[key] = calls; audit[f"{key}30_writer"] = len(calls)
            payload = artifact_payload(config, results, calls, common=common, retrieval={} if key == "a" else retrievals, contexts=contexts)
            artifact_records[key] = {"path": str(OUTPUTS[key].relative_to(ROOT)), "sha256": write_once(OUTPUTS[key], payload)}

        c_by_id = {row["case_id"]: row for row in results_by["c"]}
        d_results: list[dict[str, Any]] = []
        d_calls: list[dict[str, Any]] = []
        repair_details: list[dict[str, Any]] = []
        consecutive_transport_failures = 0
        for packet in packets:
            case_id = packet["case"]["id"]
            first = c_by_id[case_id]
            if first["production_gate"]["accepted"]:
                final = dict(first); final["repair"] = {"attempted": False, "successful": False}; d_results.append(final); continue
            payload, _ = augmented_packet(packet, retrievals[case_id], workspace=True)
            payload["bounded_repair_request"] = {
                "classification": "DETERMINISTIC_VALIDATOR_FEEDBACK",
                "instruction": "Return one corrected production-native writer response. Preserve authoritative state; do not explain.",
                "original_writer_response": first["raw_response"],
                "validator_findings": validator_feedback(first),
                "attempt": 1,
                "maximum_attempts": 1,
            }
            raw, call = call_30b(
                case_id=case_id, role="repair", system=packet["system_prompt"], payload=payload,
                model=inventory["writer"], contract=compact_contract(packet["case"]["analyst_requirement_contract"]), budget=budget,
            )
            final = score_call(packet, raw, call)
            success = bool(final["production_gate"]["accepted"])
            final["repair"] = {"attempted": True, "successful": success, "original_failure": first["failure_category"], "findings": validator_feedback(first)}
            d_results.append(final); d_calls.append(call)
            audit["d30_repair"] = len(d_calls)
            repair_details.append({"case_id": case_id, "original_failure": first["failure_category"], "successful": success, "final_failure": final["failure_category"]})
            consecutive_transport_failures = 0 if call.get("transport_success") else consecutive_transport_failures + 1
            print(f"[{RUN_LABEL}] REPAIR {case_id} transport={call.get('transport_success')} accept={success}", flush=True)
            if consecutive_transport_failures >= SERVING_PROFILE["transport_circuit_breaker"]:
                raise ServingRegression("D30_REPAIR", consecutive_transport_failures)
        audit["d30_repair"] = len(d_calls)
        successes = sum(bool(row["successful"]) for row in repair_details)
        repair = {
            "attempted": len(repair_details),
            "successful": successes,
            "success_rate": successes / len(repair_details) if repair_details else 0.0,
            "details": repair_details,
            "first_attempt_c_aggregate": aggregate_results(results_by["c"]),
            "first_attempt_c_artifact_sha256": artifact_records["c"]["sha256"],
        }
        d_payload = artifact_payload(
            CONFIG_NAMES["d"], d_results, d_calls,
            common=common, retrieval=retrievals, contexts={}, repair=repair,
        )
        artifact_records["d"] = {"path": str(OUTPUTS["d"].relative_to(ROOT)), "sha256": write_once(OUTPUTS["d"], d_payload)}
    except ServingRegression as exc:
        digest = write_manifest(
            status="30B_SERVING_REGRESSION", common=common, historical=historical, artifact_records=artifact_records,
            audit=audit | {"total": budget.count}, smoke=smoke_payload, serving=serving_payload,
            extra={"serving_regression": {"stage": exc.stage, "consecutive_transport_failures": exc.consecutive_failures}},
        )
        print(json.dumps({"status": "30B_SERVING_REGRESSION", "stage": exc.stage, "manifest_sha256": digest, "calls": budget.count}, sort_keys=True))
        return 3

    c8 = read_json(ROOT / frozen["capacity8"]["artifacts"]["c"]["path"])
    fully_retrieved = {case_id for case_id, row in retrievals.items() if capacity8.fully_retrieved(row)}
    c8_by_id = {row["case_id"]: row for row in c8["results"]}
    c30_by_id = {row["case_id"]: row for row in results_by["c"]}
    d30_by_id = {row["case_id"]: row for row in d_results}
    recovered = sorted(case_id for case_id in fully_retrieved if not c8_by_id[case_id]["production_gate"]["accepted"] and c30_by_id[case_id]["production_gate"]["accepted"])
    extra = {
        "aggregate": {key: aggregate_results(results_by[key]) for key in ("a", "b", "c")} | {"d": aggregate_results(d_results)},
        "fully_correct_retrieval_subset": {
            "case_count": len(fully_retrieved),
            "c30_passed": sum(bool(c30_by_id[case_id]["production_gate"]["accepted"]) for case_id in fully_retrieved),
            "d30_passed": sum(bool(d30_by_id[case_id]["production_gate"]["accepted"]) for case_id in fully_retrieved),
        },
        "capacity_recovery": {"definition": "fully-retrieved C8 failures accepted by C30", "count": len(recovered), "case_ids": recovered},
        "runtime_memory_after_sequence": process_memory(),
    }
    digest = write_manifest(
        status="PASS_30B_OPERATIONAL", common=common, historical=historical, artifact_records=artifact_records,
        audit=audit | {"total": budget.count}, smoke=smoke_payload, serving=serving_payload, extra=extra,
    )
    print(json.dumps({"status": "PASS_30B_OPERATIONAL", "calls": budget.count, "manifest_sha256": digest, "scores": {key: extra["aggregate"][key]["production_gate"] for key in ("a", "b", "c", "d")}}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
