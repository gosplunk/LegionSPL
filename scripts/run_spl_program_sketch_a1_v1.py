#!/usr/bin/env python3
"""Run the write-once public A1 SPLProgramSketch experiment.

A1 reuses the frozen public Writer Bakeoff packets, frozen workspace retrieval,
frozen Ornith35 writer prompt, cached Ornith35 workspace baseline, and existing
scoring.  The sole Tier-3 semantic variable is one validated composition sketch
inserted before the unchanged writer call.  Eight Tier-1/2 sentinels are replayed
without a sketch to verify routing and guard against regressions.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any

from analyst_requirements import compact_contract
from run_live_model_stability_study_v1 import product_state_fingerprint
from run_public_adversarial_spl_challenge import LiveCallBudget
import run_spl_writer_intelligence_granite30b_capacity_v2 as runner
from run_spl_writer_intelligence_v1 import augmented_packet
from run_writer_bakeoff_v1 import (
    CORPUS_SHA256,
    ENDPOINT,
    PROMPT_SHA256,
    ROOT,
    aggregate_results,
    sha256_bytes,
    write_once,
)
import run_writer_bakeoff_ornith35_v2 as ornith35
import run_writer_bakeoff_ornith_v1 as ornith
from runtime_config import DEFAULT_MODEL_QUERY_WRITER, get_model_assignment
from spl_program_sketch import (
    SPL_PROGRAM_SKETCH_SCHEMA_TEXT,
    SPL_PROGRAM_SKETCH_SYSTEM_PROMPT,
    SPLProgramSketch,
    SPLProgramSketchValidationError,
    validate_spl_program_sketch,
)


EXPERIMENT = "PUBLIC_SPL_PROGRAM_SKETCH_A1_V1"
OUT_DIR = ROOT / "artifacts/benchmark/spl_program_sketch_a1_v1"
OUTPUTS = {
    "results": OUT_DIR / "spl_program_sketch_a1_v1_results.json",
    "manifest": OUT_DIR / "spl_program_sketch_a1_v1_manifest.json",
}
BASELINE = ROOT / "artifacts/benchmark/writer_bakeoff_ornith_v1/writer_bakeoff_ornith35_v2_c_workspace_rag.json"
BASELINE_SHA256 = "bce17222d16eeaaec754974807cafbaddb27ca5e57515335ada7ba8824b0fc56"
BASELINE_MANIFEST = ROOT / "artifacts/benchmark/writer_bakeoff_ornith_v1/writer_bakeoff_ornith35_v2_manifest.json"
BASELINE_MANIFEST_SHA256 = "e554d803970863b7d1ac80bdd459129fcf1ab88f56a14cf9d2059dbe84e3c2ad"
RETRIEVAL_SELECTION_SHA256 = ornith.RETRIEVAL_SELECTION_SHA256
MODEL_DIGEST = ornith35.CANDIDATE.digest
MODEL_TAG = ornith35.CANDIDATE.resolved_tag
TOTAL_MODEL_CALLS = 40

TIER3_CASE_IDS = tuple(f"wb1-{number:03d}" for number in range(33, 49))
SENTINEL_CASE_IDS = (
    "wb1-001",
    "wb1-005",
    "wb1-009",
    "wb1-013",
    "wb1-017",
    "wb1-021",
    "wb1-025",
    "wb1-029",
)
SENTINEL_SELECTION_RULE = (
    "fixed every-fourth cases in each frozen Tier-1 and Tier-2 block: four per tier"
)
RUN_ORDER = (
    "Tier-3 wb1-033..wb1-048 in ascending order, each composition_sketch then writer",
    "sentinels in declared order, one unchanged workspace writer call each",
)

PREREGISTERED_GATE: dict[str, Any] = {
    "gate_id": "public_spl_program_sketch_a1_v1",
    "frozen_before_live_calls": True,
    "tier3": {
        "cached_baseline_production_gate": 11,
        "candidate_production_gate_minimum": 13,
        "production_gate_delta_minimum": 2,
        "contract_retained_minimum": 86,
        "unsupported_invention_count_maximum": 0,
    },
    "sentinels": {
        "case_count": 8,
        "production_gate_minimum": 8,
        "case_level_regressions_maximum": 0,
        "unchanged_effective_input_hashes_required": 8,
    },
    "operational": {
        "total_model_calls_exact": TOTAL_MODEL_CALLS,
        "composition_sketch_calls_exact": 16,
        "writer_calls_exact": 24,
        "valid_sketches_exact": 16,
        "transport_successes_exact": TOTAL_MODEL_CALLS,
        "structured_json_successes_exact": TOTAL_MODEL_CALLS,
        "thinking_control": "top_level_false",
        "production_assignment_changed": False,
    },
}


class A1IntegrityError(RuntimeError):
    pass


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256_json(value: Any) -> str:
    return sha256_bytes(_canonical_bytes(value))


def _sha256_text(value: str) -> str:
    return sha256_bytes(value.encode("utf-8"))


def _read_json_object(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise A1IntegrityError(f"json_not_object:{path}")
    return value


def _public_model_payload(raw: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in raw.items() if not key.startswith("_")}


def _configure_runner() -> None:
    ornith35.configure_runner()
    runner.EXPERIMENT = EXPERIMENT
    runner.RUN_LABEL = "spl-program-sketch-a1-v1"
    runner.SERVING_PROFILE = dict(ornith35.SERVING_PROFILE)
    if runner.ENDPOINT != ENDPOINT:
        raise A1IntegrityError(f"endpoint_changed:{runner.ENDPOINT}")
    if runner.MODEL != MODEL_TAG or runner.MODEL_DIGEST != MODEL_DIGEST:
        raise A1IntegrityError("ornith35_assignment_changed")


def _baseline_by_id(baseline: dict[str, Any], key: str) -> dict[str, dict[str, Any]]:
    rows = baseline.get(key)
    if not isinstance(rows, list):
        raise A1IntegrityError(f"baseline_missing_list:{key}")
    by_id = {str(row.get("case_id")): row for row in rows if isinstance(row, dict)}
    if len(by_id) != 48:
        raise A1IntegrityError(f"baseline_case_count:{key}:{len(by_id)}")
    return by_id


def verify_frozen_inputs(
    *, model: dict[str, Any]
) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any], dict[str, Any]]:
    if sha256_bytes(BASELINE.read_bytes()) != BASELINE_SHA256:
        raise A1IntegrityError("cached_workspace_baseline_changed")
    if sha256_bytes(BASELINE_MANIFEST.read_bytes()) != BASELINE_MANIFEST_SHA256:
        raise A1IntegrityError("cached_workspace_manifest_changed")
    if CORPUS_SHA256 != "f2a0215c6f9db1f9cc01c3d3d5abcd4f9b7a5abd521913913e559931f564efe2":
        raise A1IntegrityError("public_corpus_identity_changed")
    if PROMPT_SHA256 != "4cace8fdef64e46dcce84b1837b267b5fa501bbec3e88bfdc01d32fc794b20b1":
        raise A1IntegrityError("frozen_writer_prompt_changed")

    packets, archived_c, replay, _frozen = ornith.verify_inputs()
    baseline = _read_json_object(BASELINE)
    baseline_results = _baseline_by_id(baseline, "results")
    baseline_calls = _baseline_by_id(baseline, "model_calls")
    retrievals = archived_c.get("retrieval")
    if not isinstance(retrievals, dict) or len(retrievals) != 48:
        raise A1IntegrityError("frozen_retrieval_missing")
    if baseline.get("retrieval") != retrievals:
        raise A1IntegrityError("baseline_retrieval_not_frozen_archive")
    if replay.get("identity", {}).get("retrieval_selection_sha256") != RETRIEVAL_SELECTION_SHA256:
        raise A1IntegrityError("retrieval_selection_identity_changed")
    if replay.get("identity", {}).get("embedding_calls") != 0:
        raise A1IntegrityError("unexpected_embedding_calls")
    if baseline.get("prompt_sha256") != PROMPT_SHA256:
        raise A1IntegrityError("baseline_writer_prompt_changed")
    if baseline.get("writer_model", {}).get("digest") != MODEL_DIGEST:
        raise A1IntegrityError("baseline_model_digest_changed")

    by_id = {packet["case"]["id"]: packet for packet in packets}
    selected = set(TIER3_CASE_IDS) | set(SENTINEL_CASE_IDS)
    if set(TIER3_CASE_IDS) != {case_id for case_id, packet in by_id.items() if packet["case"]["tier"] == 3}:
        raise A1IntegrityError("tier3_selection_changed")
    if any(by_id[case_id]["case"]["tier"] not in (1, 2) for case_id in SENTINEL_CASE_IDS):
        raise A1IntegrityError("sentinel_tier_changed")

    for case_id in selected:
        packet = by_id[case_id]
        payload, _context = augmented_packet(packet, retrievals[case_id], workspace=True)
        provenance = runner.model_input_provenance(
            case_id=case_id,
            role="writer",
            system=packet["system_prompt"],
            payload=payload,
            model=model,
            contract=compact_contract(packet["case"]["analyst_requirement_contract"]),
        )
        archived_call = baseline_calls[case_id]
        if provenance["system_packet_sha256"] != PROMPT_SHA256:
            raise A1IntegrityError(f"writer_system_hash_changed:{case_id}")
        if provenance["user_payload_sha256"] != archived_call.get("user_payload_sha256"):
            raise A1IntegrityError(f"frozen_workspace_payload_changed:{case_id}")
        if provenance["effective_model_input_sha256"] != archived_call.get("effective_model_input_sha256"):
            raise A1IntegrityError(f"frozen_effective_input_changed:{case_id}")
        if baseline_results[case_id].get("tier") != packet["case"]["tier"]:
            raise A1IntegrityError(f"baseline_tier_changed:{case_id}")

    return packets, retrievals, baseline, replay


def build_sketch_payload(base_writer_payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "task": "Produce one composition-only SPLProgramSketch for this frozen writer packet.",
        "frozen_writer_payload": base_writer_payload,
        "output_schema": json.loads(SPL_PROGRAM_SKETCH_SCHEMA_TEXT),
        "authority": {
            "source_scope": "preserve_from_frozen_writer_payload",
            "field_bindings": "preserve_from_frozen_writer_payload",
            "executable_spl": "forbidden_in_sketch",
        },
    }


def _annotate_retrieval(
    scored: dict[str, Any], retrieval: dict[str, Any], *, sketch_sha256: str = ""
) -> dict[str, Any]:
    scored["retrieval_ids"] = {
        "skills": [row["id"] for row in retrieval["skills"]],
        "patterns": [row["id"] for row in retrieval["patterns"]],
        "workspace": [row["id"] for row in retrieval["workspace"]],
    }
    scored["composition_sketch_sha256"] = sketch_sha256
    scored["composition_sketch_applied"] = bool(sketch_sha256)
    return scored


def _call_sketch(
    *, packet: dict[str, Any], base_payload: dict[str, Any], model: dict[str, Any], budget: LiveCallBudget
) -> tuple[SPLProgramSketch | None, dict[str, Any], dict[str, Any]]:
    case_id = packet["case"]["id"]
    raw, call = runner.call_30b(
        case_id=case_id,
        role="composition_sketch",
        system=SPL_PROGRAM_SKETCH_SYSTEM_PROMPT,
        payload=build_sketch_payload(base_payload),
        model=model,
        contract=compact_contract(packet["case"]["analyst_requirement_contract"]),
        budget=budget,
    )
    call["transport_json_schema_sha256"] = call.get("schema_sha256", "")
    call["schema_sha256"] = _sha256_text(SPL_PROGRAM_SKETCH_SCHEMA_TEXT)
    call["phase"] = "tier3_sketch"
    public_raw = _public_model_payload(raw)
    validation_error = ""
    sketch: SPLProgramSketch | None = None
    if call.get("transport_success") and call.get("structured_parse_success"):
        try:
            sketch = validate_spl_program_sketch(public_raw)
        except SPLProgramSketchValidationError as exc:
            validation_error = str(exc)
    else:
        validation_error = str(call.get("error", "model_call_failed"))
    record = {
        "case_id": case_id,
        "valid": sketch is not None,
        "validation_error": validation_error,
        "schema_sha256": _sha256_text(SPL_PROGRAM_SKETCH_SCHEMA_TEXT),
        "raw_response": public_raw,
        "validated_sketch": sketch.to_dict() if sketch else None,
        "validated_sketch_sha256": _sha256_json(sketch.to_dict()) if sketch else "",
    }
    return sketch, record, call


def _call_writer(
    *, packet: dict[str, Any], payload: dict[str, Any], retrieval: dict[str, Any], model: dict[str, Any],
    budget: LiveCallBudget, phase: str, sketch: SPLProgramSketch | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    case_id = packet["case"]["id"]
    writer_payload = dict(payload)
    sketch_sha256 = ""
    if sketch is not None:
        sketch_value = sketch.to_dict()
        writer_payload["composition_sketch"] = sketch_value
        sketch_sha256 = _sha256_json(sketch_value)
    raw, call = runner.call_30b(
        case_id=case_id,
        role="writer",
        system=packet["system_prompt"],
        payload=writer_payload,
        model=model,
        contract=compact_contract(packet["case"]["analyst_requirement_contract"]),
        budget=budget,
    )
    call["phase"] = phase
    call["composition_sketch_sha256"] = sketch_sha256
    scored = _annotate_retrieval(
        runner.score_call(packet, raw, call), retrieval, sketch_sha256=sketch_sha256
    )
    return scored, call


def _delta(candidate: dict[str, Any], baseline: dict[str, Any]) -> dict[str, Any]:
    return {
        "production_gate": candidate["production_gate"] - baseline["production_gate"],
        "structural_semantic": candidate["structural_semantic"] - baseline["structural_semantic"],
        "contract_retained": candidate["contract_retention"]["retained"] - baseline["contract_retention"]["retained"],
        "contract_retention_rate": candidate["contract_retention"]["rate"] - baseline["contract_retention"]["rate"],
        "unsupported_invention_count": candidate["unsupported_invention_count"] - baseline["unsupported_invention_count"],
        "parser": candidate["parser"] - baseline["parser"],
        "query_policy": candidate["query_policy"] - baseline["query_policy"],
        "output_schema": candidate["output_schema"] - baseline["output_schema"],
    }


def evaluate_gate(
    *, tier3: dict[str, Any], tier3_baseline: dict[str, Any], sentinel: dict[str, Any],
    sentinel_regressions: list[str], route_integrity: dict[str, Any], call_audit: dict[str, int],
    valid_sketches: int, assignment_changed: bool,
) -> dict[str, Any]:
    delta = _delta(tier3, tier3_baseline)
    checks = {
        "tier3_production_minimum": tier3["production_gate"] >= 13,
        "tier3_production_delta_minimum": delta["production_gate"] >= 2,
        "tier3_contract_retained_floor": tier3["contract_retention"]["retained"] >= 86,
        "tier3_no_unsupported_inventions": tier3["unsupported_invention_count"] <= 0,
        "sentinel_all_pass": sentinel["production_gate"] == 8,
        "sentinel_no_case_regressions": not sentinel_regressions,
        "sentinel_unchanged_effective_inputs": route_integrity["sentinel_effective_input_matches"] == 8,
        "all_frozen_base_payloads_match": route_integrity["frozen_base_payload_matches"] == 24,
        "all_writer_prompts_match": route_integrity["writer_prompt_matches"] == 24,
        "paired_tier3_sequence": route_integrity["paired_tier3_sequence"],
        "exact_call_budget": call_audit["total"] == TOTAL_MODEL_CALLS,
        "exact_role_budget": call_audit["composition_sketch"] == 16 and call_audit["writer"] == 24,
        "all_transport_success": call_audit["transport_success"] == TOTAL_MODEL_CALLS,
        "all_structured_json_success": call_audit["structured_json_success"] == TOTAL_MODEL_CALLS,
        "all_sketches_valid": valid_sketches == 16,
        "think_false_everywhere": route_integrity["think_false_calls"] == TOTAL_MODEL_CALLS,
        "model_digest_everywhere": route_integrity["model_digest_matches"] == TOTAL_MODEL_CALLS,
        "endpoint_everywhere": route_integrity["endpoint_matches"] == TOTAL_MODEL_CALLS,
        "production_assignment_unchanged": not assignment_changed,
    }
    return {
        "gate_id": PREREGISTERED_GATE["gate_id"],
        "preregistered_gate_sha256": _sha256_json(PREREGISTERED_GATE),
        "decision": "PASS" if all(checks.values()) else "FAIL",
        "checks": checks,
        "failed_checks": [key for key, passed in checks.items() if not passed],
    }


def _route_integrity(
    *, calls: list[dict[str, Any]], tier3_ids: tuple[str, ...], baseline_calls: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    writer_calls = [call for call in calls if call.get("role") == "writer"]
    sketch_calls = [call for call in calls if call.get("role") == "composition_sketch"]
    sentinel_calls = [call for call in writer_calls if call.get("case_id") in SENTINEL_CASE_IDS]
    paired = []
    for case_id in tier3_ids:
        matching = [call for call in calls if call.get("case_id") == case_id]
        paired.append([call.get("role") for call in matching] == ["composition_sketch", "writer"])
    return {
        "frozen_base_payload_matches": sum(bool(call.get("frozen_base_payload_match")) for call in writer_calls),
        "writer_prompt_matches": sum(call.get("system_packet_sha256") == PROMPT_SHA256 for call in writer_calls),
        "sentinel_effective_input_matches": sum(
            call.get("effective_model_input_sha256") == baseline_calls[str(call.get("case_id"))].get("effective_model_input_sha256")
            for call in sentinel_calls
        ),
        "paired_tier3_sequence": all(paired) and len(paired) == 16,
        "think_false_calls": sum(
            call.get("serving_profile", {}).get("top_level_think") is False
            and call.get("serving_profile", {}).get("thinking_control") == "disabled"
            and (not call.get("transport_success") or not call.get("thinking_present"))
            for call in calls
        ),
        "model_digest_matches": sum(call.get("model_digest") == MODEL_DIGEST for call in calls),
        "endpoint_matches": sum(call.get("endpoint") == ENDPOINT for call in calls),
        "writer_calls": len(writer_calls),
        "sketch_calls": len(sketch_calls),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Public A1 SPLProgramSketch benchmark")
    parser.add_argument("--target-ollama-endpoint", default=ENDPOINT)
    args = parser.parse_args()
    if args.target_ollama_endpoint.rstrip("/") != ENDPOINT:
        raise A1IntegrityError("explicit_192_168_169_173_endpoint_required")
    if any(path.exists() for path in OUTPUTS.values()):
        raise A1IntegrityError("a1_write_once_output_already_exists")

    _configure_runner()
    inventory = ornith35.fetch_inventory()
    model = inventory["writer"]
    packets, retrievals, baseline, replay = verify_frozen_inputs(model=model)
    by_id = {packet["case"]["id"]: packet for packet in packets}
    baseline_results = _baseline_by_id(baseline, "results")
    baseline_calls = _baseline_by_id(baseline, "model_calls")
    assignment_before = get_model_assignment("OLLAMA_MODEL_QUERY_WRITER", DEFAULT_MODEL_QUERY_WRITER)
    budget = LiveCallBudget(TOTAL_MODEL_CALLS)
    calls: list[dict[str, Any]] = []
    sketches: list[dict[str, Any]] = []
    tier3_results: list[dict[str, Any]] = []
    sentinel_results: list[dict[str, Any]] = []
    contexts: dict[str, Any] = {}

    for case_id in TIER3_CASE_IDS:
        packet = by_id[case_id]
        base_payload, context = augmented_packet(packet, retrievals[case_id], workspace=True)
        contexts[case_id] = context
        base_provenance = runner.model_input_provenance(
            case_id=case_id,
            role="writer",
            system=packet["system_prompt"],
            payload=base_payload,
            model=model,
            contract=compact_contract(packet["case"]["analyst_requirement_contract"]),
        )
        base_match = base_provenance["effective_model_input_sha256"] == baseline_calls[case_id]["effective_model_input_sha256"]
        sketch, sketch_record, sketch_call = _call_sketch(
            packet=packet, base_payload=base_payload, model=model, budget=budget
        )
        calls.append(sketch_call)
        sketches.append(sketch_record)
        scored, writer_call = _call_writer(
            packet=packet,
            payload=base_payload,
            retrieval=retrievals[case_id],
            model=model,
            budget=budget,
            phase="tier3_writer_with_sketch",
            sketch=sketch,
        )
        writer_call["frozen_base_payload_sha256"] = base_provenance["user_payload_sha256"]
        writer_call["frozen_base_effective_input_sha256"] = base_provenance["effective_model_input_sha256"]
        writer_call["frozen_base_payload_match"] = base_match
        calls.append(writer_call)
        tier3_results.append(scored)
        print(
            f"[a1] {case_id} sketch_valid={sketch_record['valid']} transport={writer_call.get('transport_success')} accept={scored['production_gate']['accepted']}",
            flush=True,
        )

    for case_id in SENTINEL_CASE_IDS:
        packet = by_id[case_id]
        base_payload, context = augmented_packet(packet, retrievals[case_id], workspace=True)
        contexts[case_id] = context
        base_provenance = runner.model_input_provenance(
            case_id=case_id,
            role="writer",
            system=packet["system_prompt"],
            payload=base_payload,
            model=model,
            contract=compact_contract(packet["case"]["analyst_requirement_contract"]),
        )
        scored, writer_call = _call_writer(
            packet=packet,
            payload=base_payload,
            retrieval=retrievals[case_id],
            model=model,
            budget=budget,
            phase="tier1_tier2_unchanged_sentinel",
        )
        writer_call["frozen_base_payload_sha256"] = base_provenance["user_payload_sha256"]
        writer_call["frozen_base_effective_input_sha256"] = base_provenance["effective_model_input_sha256"]
        writer_call["frozen_base_payload_match"] = (
            base_provenance["effective_model_input_sha256"] == baseline_calls[case_id]["effective_model_input_sha256"]
        )
        calls.append(writer_call)
        sentinel_results.append(scored)
        print(
            f"[a1] sentinel {case_id} transport={writer_call.get('transport_success')} accept={scored['production_gate']['accepted']}",
            flush=True,
        )

    if budget.count != TOTAL_MODEL_CALLS:
        raise A1IntegrityError(f"exact_call_budget_not_consumed:{budget.count}")

    assignment_after = get_model_assignment("OLLAMA_MODEL_QUERY_WRITER", DEFAULT_MODEL_QUERY_WRITER)
    tier3_baseline_results = [baseline_results[case_id] for case_id in TIER3_CASE_IDS]
    sentinel_baseline_results = [baseline_results[case_id] for case_id in SENTINEL_CASE_IDS]
    aggregates = {
        "tier3_baseline": aggregate_results(tier3_baseline_results),
        "tier3_candidate": aggregate_results(tier3_results),
        "sentinel_baseline": aggregate_results(sentinel_baseline_results),
        "sentinel_candidate": aggregate_results(sentinel_results),
    }
    score_deltas = {
        "tier3": _delta(aggregates["tier3_candidate"], aggregates["tier3_baseline"]),
        "sentinels": _delta(aggregates["sentinel_candidate"], aggregates["sentinel_baseline"]),
    }
    sentinel_regressions = [
        case_id
        for case_id, result in zip(SENTINEL_CASE_IDS, sentinel_results)
        if baseline_results[case_id]["production_gate"]["accepted"]
        and not result["production_gate"]["accepted"]
    ]
    roles = Counter(str(call.get("role", "")) for call in calls)
    call_audit = {
        "composition_sketch": roles["composition_sketch"],
        "writer": roles["writer"],
        "planner": 0,
        "reviewer": 0,
        "repair": 0,
        "embedding": 0,
        "cloud": 0,
        "localhost": 0,
        "transport_success": sum(bool(call.get("transport_success")) for call in calls),
        "structured_json_success": sum(bool(call.get("structured_parse_success")) for call in calls),
        "total": budget.count,
    }
    route_integrity = _route_integrity(
        calls=calls, tier3_ids=TIER3_CASE_IDS, baseline_calls=baseline_calls
    )
    valid_sketches = sum(bool(record["valid"]) for record in sketches)
    assignment_changed = assignment_before != assignment_after
    gate = evaluate_gate(
        tier3=aggregates["tier3_candidate"],
        tier3_baseline=aggregates["tier3_baseline"],
        sentinel=aggregates["sentinel_candidate"],
        sentinel_regressions=sentinel_regressions,
        route_integrity=route_integrity,
        call_audit=call_audit,
        valid_sketches=valid_sketches,
        assignment_changed=assignment_changed,
    )
    operational_complete = all(
        gate["checks"][key]
        for key in (
            "sentinel_unchanged_effective_inputs",
            "all_frozen_base_payloads_match",
            "all_writer_prompts_match",
            "paired_tier3_sequence",
            "exact_call_budget",
            "exact_role_budget",
            "all_transport_success",
            "all_structured_json_success",
            "all_sketches_valid",
            "think_false_everywhere",
            "model_digest_everywhere",
            "endpoint_everywhere",
            "production_assignment_unchanged",
        )
    )
    created_at = datetime.now(timezone.utc).isoformat()
    provenance = {
        "public_data_only": True,
        "corpus": {
            "path": "benchmarks/writer_bakeoff_v1_corpus.json",
            "sha256": CORPUS_SHA256,
            "tier3_case_ids": list(TIER3_CASE_IDS),
        },
        "cached_workspace_baseline": {"path": str(BASELINE.relative_to(ROOT)), "sha256": BASELINE_SHA256},
        "cached_workspace_manifest": {
            "path": str(BASELINE_MANIFEST.relative_to(ROOT)),
            "sha256": BASELINE_MANIFEST_SHA256,
        },
        "retrieval": {
            "mode": "FROZEN_ARCHIVED_SELECTION_REPLAY",
            "selection_sha256": RETRIEVAL_SELECTION_SHA256,
            "embedding_calls": replay["identity"]["embedding_calls"],
        },
        "writer_prompt": {"sha256": PROMPT_SHA256, "unchanged": True},
        "sketch_schema": {
            "module": "scripts/spl_program_sketch.py",
            "schema_sha256": _sha256_text(SPL_PROGRAM_SKETCH_SCHEMA_TEXT),
            "system_prompt_sha256": _sha256_text(SPL_PROGRAM_SKETCH_SYSTEM_PROMPT),
            "module_sha256": sha256_bytes((ROOT / "scripts/spl_program_sketch.py").read_bytes()),
        },
        "runner": {
            "path": "scripts/run_spl_program_sketch_a1_v1.py",
            "sha256": sha256_bytes(Path(__file__).read_bytes()),
        },
        "endpoint": ENDPOINT,
        "ollama_version": inventory["ollama_version"],
        "model": model,
        "serving_profile": dict(runner.SERVING_PROFILE),
        "product_state": product_state_fingerprint(),
        "semantic_variable": "validated SPLProgramSketch composition outline on Tier-3 only",
        "sentinels": {
            "case_ids": list(SENTINEL_CASE_IDS),
            "selection_rule": SENTINEL_SELECTION_RULE,
            "composition_sketch_applied": False,
        },
        "run_order": list(RUN_ORDER),
        "no_retrieval_changes": True,
        "no_writer_prompt_changes": True,
        "no_scoring_changes": True,
        "no_reviewer_changes": True,
        "no_repair_changes": True,
        "no_training_or_weight_changes": True,
        "no_model_downloads": True,
    }
    results_payload = {
        "schema_version": 1,
        "experiment": EXPERIMENT,
        "status": "COMPLETE" if operational_complete else "OPERATIONAL_FAILURE",
        "created_at": created_at,
        "provenance": provenance,
        "preregistered_gate": PREREGISTERED_GATE,
        "preregistered_gate_sha256": _sha256_json(PREREGISTERED_GATE),
        "call_budget": {"maximum": TOTAL_MODEL_CALLS, "consumed": budget.count},
        "call_audit": call_audit,
        "route_integrity": route_integrity,
        "sketch_validation": {"valid": valid_sketches, "required": 16, "records": sketches},
        "aggregates": aggregates,
        "score_deltas": score_deltas,
        "sentinel_regressions": sentinel_regressions,
        "gate": gate,
        "production_assignment": {
            "before": assignment_before,
            "after": assignment_after,
            "changed": assignment_changed,
        },
        "retrieval_context_budgets": contexts,
        "tier3_results": tier3_results,
        "sentinel_results": sentinel_results,
        "model_calls": calls,
    }
    results_sha256 = write_once(OUTPUTS["results"], results_payload)
    manifest = {
        "schema_version": 1,
        "experiment": EXPERIMENT,
        "status": results_payload["status"],
        "created_at": created_at,
        "write_once": True,
        "artifacts": {
            "results": {
                "path": str(OUTPUTS["results"].relative_to(ROOT)),
                "sha256": results_sha256,
            }
        },
        "provenance": provenance,
        "preregistered_gate": PREREGISTERED_GATE,
        "preregistered_gate_sha256": _sha256_json(PREREGISTERED_GATE),
        "call_budget": results_payload["call_budget"],
        "call_audit": call_audit,
        "route_integrity": route_integrity,
        "aggregates": aggregates,
        "score_deltas": score_deltas,
        "sentinel_regressions": sentinel_regressions,
        "gate": gate,
        "production_assignment": results_payload["production_assignment"],
    }
    manifest_sha256 = write_once(OUTPUTS["manifest"], manifest)
    print(
        json.dumps(
            {
                "status": manifest["status"],
                "gate": gate["decision"],
                "calls": budget.count,
                "manifest": str(OUTPUTS["manifest"].relative_to(ROOT)),
                "manifest_sha256": manifest_sha256,
                "score_deltas": score_deltas,
                "failed_checks": gate["failed_checks"],
            },
            sort_keys=True,
        )
    )
    return 0 if operational_complete else 3


if __name__ == "__main__":
    raise SystemExit(main())
