#!/usr/bin/env python3
"""Run the frozen SPL Writer Intelligence V1 capacity control with Granite 4.2 8B.

This runner deliberately replays the archived retrieval rows and rendered packet
construction from the 3B experiment.  It never rebuilds the index or performs
embedding/retrieval inference.  The writer model is the only quality variable.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import statistics
import time
from typing import Any

import httpx

from analyst_requirements import compact_contract
from public_adversarial_live_runtime import effective_generation_settings, resolve_installed_model
from run_live_model_stability_study_v1 import product_state_fingerprint
from run_public_adversarial_spl_challenge import (
    LIVE_SCORING_REVISION,
    LiveCallBudget,
    _live_call,
    _model_input_provenance,
    _public_model_response,
)
from run_spl_writer_intelligence_v1 import augmented_packet, validator_feedback
from run_writer_bakeoff_v1 import (
    CORPUS_SHA256,
    ENDPOINT,
    PROMPT_SHA256,
    ROOT,
    aggregate_results,
    build_packets,
    load_frozen_corpus,
    percentile,
    score_response,
    sha256_bytes,
    sha256_json,
    write_once,
)
from spl_writer_prompt import WRITER_OUTPUT_SCHEMA


MODEL = "granite4.2:8b"
MODEL_DIGEST = "f586c02fdecdf151b656207c339aa003997345774a41768bac1fd6d2fb85913b"
OUT_DIR = ROOT / "artifacts/benchmark/spl_writer_intelligence_v1"

HISTORICAL = {
    "corpus": (ROOT / "benchmarks/writer_bakeoff_v1_corpus.json", CORPUS_SHA256),
    "skill_pack": (ROOT / "benchmarks/spl_writer_intelligence_v1_skill_pack.jsonl", "fa6bd1f8d2000a2722e1512923ef11b5dfe8d581dd0ca2ea7cf394be1b74487c"),
    "pattern_pack": (ROOT / "benchmarks/spl_writer_intelligence_v1_pattern_pack.jsonl", "2762082318d6680c3e8c624041a09b92bd9e83b7e7e9eaa3bba8a880e57e8b11"),
    "workspace_pack": (ROOT / "benchmarks/spl_writer_intelligence_v1_workspace_pack.jsonl", "156c8b8fc4f8e352f1300f5f7959adddd4de7ab951a7c566206e09dc0bd1c265"),
    "faiss_index": (OUT_DIR / "spl_writer_intelligence_v1_faiss.index", "fe5ecf5032d94f9e589a27feb5f3f3ee5bf2d82685fd3e3d0a816fa6888dee7c"),
    "intelligence_manifest": (OUT_DIR / "spl_writer_intelligence_v1_manifest.json", "52a0d3c2a5e666b2b787dadb7b34b393972b181c67d04ee82df911a6bea0b1ba"),
    "three_b_b": (OUT_DIR / "spl_writer_intelligence_v1_b_skill_rag.json", "09cb30530e8751550a4fe74fb1bc054791b3dca9a754da3e31e49c0ebd14fc1b"),
    "three_b_c": (OUT_DIR / "spl_writer_intelligence_v1_c_skill_workspace_rag.json", "feaa264d03c5dcc7e2f7b5d4c15440a7c9b322965e4155d316144478000af750"),
    "three_b_d": (OUT_DIR / "spl_writer_intelligence_v1_d_bounded_repair.json", "3f65fc8c07dba0c861728aaf0c05a6c824fbffaa957bc0b121802488101141dd"),
    "eight_b_a": (ROOT / "artifacts/benchmark/writer_bakeoff_v1/writer_bakeoff_v1_granite42_8b.json", "33cda2d45b2153c97ea1e25a4ccf1837e2a49e033cc0f32821a59b746ad583b7"),
}

OUTPUTS = {
    "b": OUT_DIR / "spl_writer_intelligence_v1_granite8b_b_skill_rag.json",
    "c": OUT_DIR / "spl_writer_intelligence_v1_granite8b_c_skill_workspace_rag.json",
    "d": OUT_DIR / "spl_writer_intelligence_v1_granite8b_d_bounded_repair.json",
    "manifest": OUT_DIR / "spl_writer_intelligence_v1_granite8b_capacity_manifest.json",
}


class CapacityControlIntegrityError(RuntimeError):
    pass


def read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise CapacityControlIntegrityError(f"json_not_object:{path}")
    return value


def verify_historical() -> dict[str, dict[str, str]]:
    verified: dict[str, dict[str, str]] = {}
    for name, (path, expected) in HISTORICAL.items():
        actual = sha256_bytes(path.read_bytes())
        if actual != expected:
            raise CapacityControlIntegrityError(f"historical_artifact_changed:{name}:{actual}")
        verified[name] = {"path": str(path.relative_to(ROOT)), "sha256": actual}
    return verified


def inventory() -> dict[str, Any]:
    with httpx.Client(timeout=20.0, trust_env=False) as client:
        version_response = client.get(f"{ENDPOINT}/api/version")
        tags_response = client.get(f"{ENDPOINT}/api/tags")
    version_response.raise_for_status()
    tags_response.raise_for_status()
    models = tags_response.json().get("models", [])
    resolved = resolve_installed_model(MODEL, models)
    if resolved.get("availability") not in {"AVAILABLE_EXACT", "AVAILABLE_CANONICAL_EQUIVALENT"}:
        raise CapacityControlIntegrityError(f"model_unavailable:{MODEL}:{resolved.get('availability')}")
    row = next((item for item in models if item.get("name") == resolved.get("resolved_model")), {})
    model = {
        "configured_model": MODEL,
        "resolved_model": resolved.get("resolved_model"),
        "availability": resolved.get("availability"),
        "digest": row.get("digest", ""),
        "size": row.get("size", 0),
        "details": row.get("details", {}),
    }
    if model["digest"] != MODEL_DIGEST:
        raise CapacityControlIntegrityError(f"model_digest_changed:{model['digest']}")
    return {"ollama_version": version_response.json().get("version", ""), "writer": model}


def _calls_by_case(artifact: dict[str, Any]) -> dict[str, dict[str, Any]]:
    rows = artifact.get("model_calls")
    if not isinstance(rows, list):
        rows = artifact.get("calls", [])
    return {str(row["case_id"]): row for row in rows if isinstance(row, dict)}


def replay_inputs() -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any], dict[str, Any]]:
    corpus = load_frozen_corpus()
    packets = build_packets(corpus)
    archived_b = read_json(HISTORICAL["three_b_b"][0])
    archived_c = read_json(HISTORICAL["three_b_c"][0])
    archived_a8 = read_json(HISTORICAL["eight_b_a"][0])
    if archived_b.get("retrieval") != archived_c.get("retrieval"):
        raise CapacityControlIntegrityError("CAPACITY_CONTROL_INPUT_CHANGED:archived_retrieval_sets_differ")
    if archived_b.get("base_packet_hashes") != archived_c.get("base_packet_hashes"):
        raise CapacityControlIntegrityError("CAPACITY_CONTROL_INPUT_CHANGED:archived_base_packets_differ")
    expected_base = {packet["case"]["id"]: packet["packet_hashes"] for packet in packets}
    if expected_base != archived_b.get("base_packet_hashes"):
        raise CapacityControlIntegrityError("CAPACITY_CONTROL_INPUT_CHANGED:current_base_packets_differ")
    if any(packet["packet_hashes"]["system_sha256"] != PROMPT_SHA256 for packet in packets):
        raise CapacityControlIntegrityError("CAPACITY_CONTROL_INPUT_CHANGED:prompt")
    for artifact in (archived_b, archived_c, archived_a8):
        if artifact.get("corpus_sha256") != CORPUS_SHA256:
            raise CapacityControlIntegrityError("CAPACITY_CONTROL_INPUT_CHANGED:corpus")
        if artifact.get("prompt_sha256") != PROMPT_SHA256:
            raise CapacityControlIntegrityError("CAPACITY_CONTROL_INPUT_CHANGED:prompt_provenance")
        if artifact.get("live_scoring_revision") != LIVE_SCORING_REVISION:
            raise CapacityControlIntegrityError("CAPACITY_CONTROL_INPUT_CHANGED:scoring")
        if artifact.get("generation_settings") != effective_generation_settings():
            raise CapacityControlIntegrityError("CAPACITY_CONTROL_INPUT_CHANGED:generation_settings")
    a8_calls = _calls_by_case(archived_a8)
    if len(a8_calls) != 48 or archived_a8.get("candidate", {}).get("digest") != MODEL_DIGEST:
        raise CapacityControlIntegrityError("CAPACITY_CONTROL_INPUT_CHANGED:a8_provenance")
    b_calls = _calls_by_case(archived_b)
    c_calls = _calls_by_case(archived_c)
    identity: dict[str, Any] = {"cases": 48, "b_payload_matches": 0, "c_payload_matches": 0, "a8_base_payload_matches": 0}
    for packet in packets:
        case_id = packet["case"]["id"]
        retrieval = archived_c["retrieval"][case_id]
        b_payload, _ = augmented_packet(packet, retrieval, workspace=False)
        c_payload, _ = augmented_packet(packet, retrieval, workspace=True)
        for label, payload, prior in (("b", b_payload, b_calls[case_id]), ("c", c_payload, c_calls[case_id]), ("a8", packet["payload"], a8_calls[case_id])):
            provenance = _model_input_provenance(
                case_id=case_id,
                role="writer",
                configured_model=MODEL,
                resolved_model=MODEL,
                model_digest=MODEL_DIGEST,
                endpoint=ENDPOINT,
                system_prompt=packet["system_prompt"],
                user_payload=payload,
                analyst_contract=compact_contract(packet["case"]["analyst_requirement_contract"]),
                schema_text=WRITER_OUTPUT_SCHEMA,
            )
            for key in ("system_packet_sha256", "user_payload_sha256", "analyst_requirement_contract_sha256", "schema_sha256"):
                if provenance[key] != prior[key]:
                    raise CapacityControlIntegrityError(f"CAPACITY_CONTROL_INPUT_CHANGED:{label}:{case_id}:{key}")
            identity[f"{label}_payload_matches" if label != "a8" else "a8_base_payload_matches"] += 1
    identity.update({
        "status": "IDENTICAL_MODEL_INDEPENDENT_INPUTS",
        "prompt_sha256": PROMPT_SHA256,
        "retrieval_selection_sha256": sha256_json(archived_c["retrieval"]),
        "base_packet_hashes_sha256": sha256_json(expected_base),
        "retrieval_reexecuted": False,
        "embedding_calls": 0,
    })
    return packets, archived_b, archived_c, {"a8": archived_a8, "identity": identity}


def run_call(packet: dict[str, Any], payload: dict[str, Any], model: dict[str, Any], budget: LiveCallBudget, *, role: str) -> tuple[dict[str, Any], dict[str, Any]]:
    started = time.monotonic()
    provenance = _model_input_provenance(
        case_id=packet["case"]["id"], role=role, configured_model=MODEL,
        resolved_model=model["resolved_model"], model_digest=model["digest"], endpoint=ENDPOINT,
        system_prompt=packet["system_prompt"], user_payload=payload,
        analyst_contract=compact_contract(packet["case"]["analyst_requirement_contract"]), schema_text=WRITER_OUTPUT_SCHEMA,
    )
    try:
        response = _live_call(
            budget=budget, model=model["resolved_model"], system=packet["system_prompt"], payload=payload,
            role=role, timeout=180.0, endpoint=ENDPOINT,
        )
        raw = _public_model_response(response)
        call = {**provenance, "success": True, "latency_ms": int((time.monotonic() - started) * 1000), "usage": response.get("_ollama_usage", {})}
    except Exception as exc:
        raw = {}
        call = {**provenance, "success": False, "latency_ms": int((time.monotonic() - started) * 1000), "usage": {}, "error": f"{type(exc).__name__}:{exc}"[:800]}
    return raw, call


def performance(calls: list[dict[str, Any]]) -> dict[str, Any]:
    latencies = [float(row.get("latency_ms", 0)) for row in calls]
    totals: dict[str, float] = {}
    for call in calls:
        for key, value in call.get("usage", {}).items():
            if isinstance(value, (int, float)):
                totals[key] = totals.get(key, 0.0) + float(value)
    seconds = totals.get("eval_duration_ms", 0.0) / 1000.0
    return {
        "latency_median_ms": statistics.median(latencies) if latencies else 0,
        "latency_p95_ms": percentile(latencies, 0.95),
        "usage_totals": totals,
        "generation_tokens_per_second": totals.get("eval_count", 0.0) / seconds if seconds else 0.0,
    }


def artifact_payload(config: str, results: list[dict[str, Any]], calls: list[dict[str, Any]], *, common: dict[str, Any], retrieval: dict[str, Any], contexts: dict[str, Any], repair: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "experiment": "SPL_WRITER_INTELLIGENCE_V1_GRANITE8B_CAPACITY_CONTROL",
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
    }


def fully_retrieved(retrieval: dict[str, Any]) -> bool:
    for group in ("skills", "patterns", "workspace"):
        required = set(retrieval.get("expectations", {}).get(group, []))
        selected = {row.get("id") for row in retrieval.get(group, [])}
        if not required.issubset(selected):
            return False
    return True


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target-ollama-endpoint", default=ENDPOINT)
    args = parser.parse_args()
    if args.target_ollama_endpoint.rstrip("/") != ENDPOINT:
        raise CapacityControlIntegrityError("explicit_3090_endpoint_required")
    if any(path.exists() for path in OUTPUTS.values()):
        raise CapacityControlIntegrityError("capacity_control_output_already_exists")
    historical = verify_historical()
    packets, archived_b, archived_c, replay = replay_inputs()
    inv = inventory()
    a8 = replay["a8"]
    common = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "corpus_path": "benchmarks/writer_bakeoff_v1_corpus.json",
        "corpus_sha256": CORPUS_SHA256,
        "endpoint": ENDPOINT,
        "ollama_version": inv["ollama_version"],
        "writer_model": inv["writer"],
        "generation_settings": effective_generation_settings(),
        "prompt_sha256": PROMPT_SHA256,
        "live_scoring_revision": LIVE_SCORING_REVISION,
        "product_state": product_state_fingerprint(),
        "input_identity": replay["identity"],
        "base_packet_hashes": archived_c["base_packet_hashes"],
        "knowledge": archived_c["knowledge"],
        "retrieval_quality": archived_c["retrieval_quality"],
        "retrieval_mode": "FROZEN_ARCHIVED_SELECTION_REPLAY",
    }
    budget = LiveCallBudget(144)
    results_by_config: dict[str, list[dict[str, Any]]] = {}
    calls_by_config: dict[str, list[dict[str, Any]]] = {}
    for config, include_workspace, output_key in (
        ("GRANITE8B_SPL_SKILL_RAG", False, "b"),
        ("GRANITE8B_SPL_AND_WORKSPACE_RAG", True, "c"),
    ):
        results: list[dict[str, Any]] = []
        calls: list[dict[str, Any]] = []
        contexts: dict[str, Any] = {}
        for packet in packets:
            case_id = packet["case"]["id"]
            retrieval = archived_c["retrieval"][case_id]
            payload, context = augmented_packet(packet, retrieval, workspace=include_workspace)
            raw, call = run_call(packet, payload, inv["writer"], budget, role="writer")
            scored = score_response(packet, raw)
            scored["infrastructure_failure"] = "" if call["success"] else call.get("error", "")
            if not call["success"]:
                scored["failure_category"] = "INFRASTRUCTURE"
            scored["retrieval_ids"] = {
                "skills": [row["id"] for row in retrieval["skills"]],
                "patterns": [row["id"] for row in retrieval["patterns"]],
                "workspace": [row["id"] for row in retrieval["workspace"]] if include_workspace else [],
            }
            results.append(scored)
            calls.append(call)
            contexts[case_id] = context
            print(f"[granite8b-capacity] {config} {case_id} accept={scored['production_gate']['accepted']}", flush=True)
        results_by_config[config] = results
        calls_by_config[config] = calls
        artifact = artifact_payload(config, results, calls, common=common, retrieval=archived_c["retrieval"], contexts=contexts)
        digest = write_once(OUTPUTS[output_key], artifact)
        print(f"[granite8b-capacity] froze {OUTPUTS[output_key].name} sha256={digest}", flush=True)

    c_results = results_by_config["GRANITE8B_SPL_AND_WORKSPACE_RAG"]
    c_by_id = {row["case_id"]: row for row in c_results}
    d_results: list[dict[str, Any]] = []
    repair_calls: list[dict[str, Any]] = []
    repair_details: list[dict[str, Any]] = []
    for packet in packets:
        case_id = packet["case"]["id"]
        first = c_by_id[case_id]
        if first["production_gate"]["accepted"]:
            final = dict(first)
            final["repair"] = {"attempted": False, "successful": False}
            d_results.append(final)
            continue
        payload, _ = augmented_packet(packet, archived_c["retrieval"][case_id], workspace=True)
        payload["bounded_repair_request"] = {
            "classification": "DETERMINISTIC_VALIDATOR_FEEDBACK",
            "instruction": "Return one corrected production-native writer response. Preserve authoritative state; do not explain.",
            "original_writer_response": first["raw_response"],
            "validator_findings": validator_feedback(first),
            "attempt": 1,
            "maximum_attempts": 1,
        }
        raw, call = run_call(packet, payload, inv["writer"], budget, role="repair")
        final = score_response(packet, raw)
        final["infrastructure_failure"] = "" if call["success"] else call.get("error", "")
        if not call["success"]:
            final["failure_category"] = "INFRASTRUCTURE"
        success = bool(final["production_gate"]["accepted"])
        final["repair"] = {
            "attempted": True,
            "successful": success,
            "original_failure": first["failure_category"],
            "findings": validator_feedback(first),
        }
        d_results.append(final)
        repair_calls.append(call)
        repair_details.append({
            "case_id": case_id,
            "original_failure": first["failure_category"],
            "successful": success,
            "final_failure": final["failure_category"],
        })
        print(f"[granite8b-capacity] REPAIR {case_id} accept={success}", flush=True)

    repair_successes = sum(bool(row["successful"]) for row in repair_details)
    d_payload = artifact_payload(
        "GRANITE8B_SPL_WORKSPACE_RAG_PLUS_REPAIR",
        d_results,
        repair_calls,
        common=common,
        retrieval=archived_c["retrieval"],
        contexts={},
        repair={
            "attempted": len(repair_details),
            "successful": repair_successes,
            "success_rate": repair_successes / len(repair_details) if repair_details else 0.0,
            "details": repair_details,
            "first_attempt_c_aggregate": aggregate_results(c_results),
            "first_attempt_c_artifact_sha256": sha256_bytes(OUTPUTS["c"].read_bytes()),
        },
    )
    write_once(OUTPUTS["d"], d_payload)

    three_b_c = read_json(HISTORICAL["three_b_c"][0])
    three_b_c_by_id = {row["case_id"]: row for row in three_b_c["results"]}
    fully_correct_3b_failures = [
        case_id for case_id, row in three_b_c_by_id.items()
        if not row["production_gate"]["accepted"] and fully_retrieved(archived_c["retrieval"][case_id])
    ]
    recovered = [case_id for case_id in fully_correct_3b_failures if c_by_id[case_id]["production_gate"]["accepted"]]
    artifacts = {
        key: {"path": str(OUTPUTS[key].relative_to(ROOT)), "sha256": sha256_bytes(OUTPUTS[key].read_bytes())}
        for key in ("b", "c", "d")
    }
    manifest = {
        "schema_version": 1,
        "experiment": "SPL_WRITER_INTELLIGENCE_V1_GRANITE8B_CAPACITY_CONTROL",
        "status": "COMPLETE",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "configuration_a8": {
            "status": "REUSED_NOT_RERUN",
            "path": historical["eight_b_a"]["path"],
            "sha256": historical["eight_b_a"]["sha256"],
            "aggregate": a8["aggregate"],
        },
        "artifacts": artifacts,
        "common_provenance": common,
        "historical_integrity": historical,
        "aggregate": {
            "a8": a8["aggregate"],
            "b8": aggregate_results(results_by_config["GRANITE8B_SPL_SKILL_RAG"]),
            "c8": aggregate_results(c_results),
            "d8": aggregate_results(d_results),
        },
        "capacity_recovery": {
            "definition": "3B C failures with every expected retrieval entity present that pass under 8B C",
            "fully_correct_retrieval_3b_failure_count": len(fully_correct_3b_failures),
            "eligible_case_ids": fully_correct_3b_failures,
            "recovered_count": len(recovered),
            "recovered_case_ids": recovered,
        },
        "call_audit": {
            "a8": 0,
            "b8_writer": 48,
            "c8_writer": 48,
            "d8_repair": len(repair_calls),
            "total": budget.count,
            "planner": 0,
            "reviewer": 0,
            "embedding": 0,
            "cloud": 0,
            "localhost": 0,
        },
        "no_retrieval_changes": True,
        "no_prompt_changes": True,
        "no_training": True,
        "production_assignment_changed": False,
    }
    manifest_hash = write_once(OUTPUTS["manifest"], manifest)
    print(json.dumps({
        "a8": manifest["aggregate"]["a8"]["production_gate"],
        "b8": manifest["aggregate"]["b8"]["production_gate"],
        "c8": manifest["aggregate"]["c8"]["production_gate"],
        "d8": manifest["aggregate"]["d8"]["production_gate"],
        "capacity_recovery_count": len(recovered),
        "calls": budget.count,
        "manifest_sha256": manifest_hash,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
