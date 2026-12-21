#!/usr/bin/env python3
"""Granite 4.2 30B ceiling control over frozen Writer Intelligence V1 inputs."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import time
from typing import Any

import httpx

from public_adversarial_live_runtime import effective_generation_settings, resolve_installed_model
from run_live_model_stability_study_v1 import product_state_fingerprint
from run_public_adversarial_spl_challenge import LIVE_SCORING_REVISION, LiveCallBudget
import run_spl_writer_intelligence_granite8b_capacity_v1 as capacity8
from run_spl_writer_intelligence_v1 import augmented_packet, validator_feedback
from run_writer_bakeoff_v1 import (
    CORPUS_SHA256, ENDPOINT, PROMPT_SHA256, ROOT, aggregate_results, build_packets,
    load_frozen_corpus, score_response, sha256_bytes, sha256_json, write_once,
)


MODEL = "granite4.2:30b"
MODEL_DIGEST = "be22829aa92aad40153c3b2cfd628269ac9281967e74c44d96750568a5af8ed4"
OUT_DIR = ROOT / "artifacts/benchmark/spl_writer_intelligence_v1"
OUTPUTS = {
    "a": OUT_DIR / "spl_writer_intelligence_v1_granite30b_a_native.json",
    "b": OUT_DIR / "spl_writer_intelligence_v1_granite30b_b_skill_rag.json",
    "c": OUT_DIR / "spl_writer_intelligence_v1_granite30b_c_skill_workspace_rag.json",
    "d": OUT_DIR / "spl_writer_intelligence_v1_granite30b_d_bounded_repair.json",
    "manifest": OUT_DIR / "spl_writer_intelligence_v1_granite30b_capacity_manifest.json",
}
CAPACITY8_MANIFEST = OUT_DIR / "spl_writer_intelligence_v1_granite8b_capacity_manifest.json"
CAPACITY8_MANIFEST_SHA256 = "c4c7cbd92155a82f5971ab34ab73f2ce2d7e2730028ccc08397d3c811006420a"


class CapacityCeilingIntegrityError(RuntimeError):
    pass


def read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise CapacityCeilingIntegrityError(f"json_not_object:{path}")
    return value


def inventory() -> dict[str, Any]:
    with httpx.Client(timeout=20.0, trust_env=False) as client:
        version = client.get(f"{ENDPOINT}/api/version")
        tags = client.get(f"{ENDPOINT}/api/tags")
    version.raise_for_status(); tags.raise_for_status()
    models = tags.json().get("models", [])
    resolved = resolve_installed_model(MODEL, models)
    if resolved.get("availability") != "AVAILABLE_EXACT":
        raise CapacityCeilingIntegrityError(f"candidate_unavailable:{MODEL}:{resolved.get('availability')}")
    row = next(item for item in models if item.get("name") == resolved.get("resolved_model"))
    model = {
        "configured_model": MODEL, "resolved_model": resolved["resolved_model"],
        "availability": resolved["availability"], "digest": row.get("digest", ""),
        "size": row.get("size", 0), "details": row.get("details", {}),
    }
    if model["digest"] != MODEL_DIGEST:
        raise CapacityCeilingIntegrityError(f"model_digest_changed:{model['digest']}")
    return {"ollama_version": version.json().get("version", ""), "writer": model}


def verify_inputs() -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    historical = capacity8.verify_historical()
    if sha256_bytes(CAPACITY8_MANIFEST.read_bytes()) != CAPACITY8_MANIFEST_SHA256:
        raise CapacityCeilingIntegrityError("granite8b_capacity_manifest_changed")
    packets, archived_b, archived_c, replay = capacity8.replay_inputs()
    eight_b = read_json(CAPACITY8_MANIFEST)
    b8 = read_json(ROOT / eight_b["artifacts"]["b"]["path"])
    c8 = read_json(ROOT / eight_b["artifacts"]["c"]["path"])
    if archived_b["retrieval"] != b8["retrieval"] or archived_c["retrieval"] != c8["retrieval"]:
        raise CapacityCeilingIntegrityError("CAPACITY_CEILING_INPUT_CHANGED:retrieval")
    if archived_c["base_packet_hashes"] != c8["base_packet_hashes"]:
        raise CapacityCeilingIntegrityError("CAPACITY_CEILING_INPUT_CHANGED:packets")
    return packets, archived_b, archived_c, replay, {"historical": historical, "capacity8": eight_b}


def _artifact(config: str, results: list[dict[str, Any]], calls: list[dict[str, Any]], *, common: dict[str, Any], retrieval: dict[str, Any], contexts: dict[str, Any], repair: dict[str, Any] | None = None) -> dict[str, Any]:
    return capacity8.artifact_payload(
        config, results, calls, common=common, retrieval=retrieval,
        contexts=contexts, repair=repair,
    ) | {"experiment": "SPL_WRITER_INTELLIGENCE_V1_GRANITE30B_CAPACITY_CEILING"}


def _composition_failures(results: list[dict[str, Any]]) -> dict[str, Any]:
    contract_keys = ("scope", "function", "field", "dimension", "predicate", "time", "output")
    ids = []
    for row in results:
        components = row["oracle"]["components"]
        if all(bool(components.get(key, True)) for key in contract_keys) and not row["production_gate"]["accepted"]:
            ids.append(row["case_id"])
    return {"count": len(ids), "case_ids": ids, "contract_component_definition": list(contract_keys)}


def _run_config(
    *, config: str, packets: list[dict[str, Any]], retrievals: dict[str, Any],
    model: dict[str, Any], budget: LiveCallBudget, mode: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    results: list[dict[str, Any]] = []; calls: list[dict[str, Any]] = []; contexts: dict[str, Any] = {}
    for packet in packets:
        case_id = packet["case"]["id"]
        if mode == "native":
            payload = packet["payload"]; context: dict[str, Any] = {"chars": 0, "approx_tokens": 0, "max_chars": 0}
        else:
            payload, context = augmented_packet(packet, retrievals[case_id], workspace=mode == "workspace")
        raw, call = capacity8.run_call(packet, payload, model, budget, role="writer")
        scored = score_response(packet, raw)
        scored["infrastructure_failure"] = "" if call["success"] else call.get("error", "")
        if not call["success"]: scored["failure_category"] = "INFRASTRUCTURE"
        scored["retrieval_ids"] = {
            "skills": [] if mode == "native" else [row["id"] for row in retrievals[case_id]["skills"]],
            "patterns": [] if mode == "native" else [row["id"] for row in retrievals[case_id]["patterns"]],
            "workspace": [row["id"] for row in retrievals[case_id]["workspace"]] if mode == "workspace" else [],
        }
        results.append(scored); calls.append(call); contexts[case_id] = context
        print(f"[granite30b-ceiling] {config} {case_id} accept={scored['production_gate']['accepted']}", flush=True)
    return results, calls, contexts


def main() -> int:
    parser = argparse.ArgumentParser(); parser.add_argument("--target-ollama-endpoint", default=ENDPOINT); args = parser.parse_args()
    if args.target_ollama_endpoint.rstrip("/") != ENDPOINT:
        raise CapacityCeilingIntegrityError("explicit_3090_endpoint_required")
    if any(path.exists() for path in OUTPUTS.values()):
        raise CapacityCeilingIntegrityError("capacity_ceiling_output_already_exists")
    packets, archived_b, archived_c, replay, frozen = verify_inputs()
    inv = inventory()
    # Reuse the proven call and provenance path with only model identity changed.
    capacity8.MODEL = MODEL; capacity8.MODEL_DIGEST = MODEL_DIGEST
    common = {
        "created_at": datetime.now(timezone.utc).isoformat(), "corpus_path": "benchmarks/writer_bakeoff_v1_corpus.json",
        "corpus_sha256": CORPUS_SHA256, "endpoint": ENDPOINT, "ollama_version": inv["ollama_version"],
        "writer_model": inv["writer"], "generation_settings": effective_generation_settings(),
        "prompt_sha256": PROMPT_SHA256, "live_scoring_revision": LIVE_SCORING_REVISION,
        "product_state": product_state_fingerprint(),
        "input_identity": replay["identity"] | {
            "capacity_ceiling_status": "IDENTICAL_MODEL_INDEPENDENT_INPUTS",
            "granite8b_retrieval_manifest_sha256": CAPACITY8_MANIFEST_SHA256,
        },
        "base_packet_hashes": archived_c["base_packet_hashes"], "knowledge": archived_c["knowledge"],
        "retrieval_quality": archived_c["retrieval_quality"], "retrieval_mode": "FROZEN_ARCHIVED_SELECTION_REPLAY",
    }
    budget = LiveCallBudget(192); retrievals = archived_c["retrieval"]
    configs = (
        ("GRANITE30B_NATIVE", "native", "a"),
        ("GRANITE30B_SPL_SKILL_RAG", "skill", "b"),
        ("GRANITE30B_SPL_AND_WORKSPACE_RAG", "workspace", "c"),
    )
    results_by: dict[str, list[dict[str, Any]]] = {}; calls_by: dict[str, list[dict[str, Any]]] = {}
    for config, mode, key in configs:
        results, calls, contexts = _run_config(
            config=config, packets=packets, retrievals=retrievals, model=inv["writer"], budget=budget, mode=mode,
        )
        results_by[key] = results; calls_by[key] = calls
        payload = _artifact(config, results, calls, common=common, retrieval={} if key == "a" else retrievals, contexts=contexts)
        payload["composition_failure_despite_contract_retention"] = _composition_failures(results)
        digest = write_once(OUTPUTS[key], payload)
        print(f"[granite30b-ceiling] froze {OUTPUTS[key].name} sha256={digest}", flush=True)

    c_by_id = {row["case_id"]: row for row in results_by["c"]}
    d_results: list[dict[str, Any]] = []; repair_calls: list[dict[str, Any]] = []; details: list[dict[str, Any]] = []
    for packet in packets:
        case_id = packet["case"]["id"]; first = c_by_id[case_id]
        if first["production_gate"]["accepted"]:
            final = dict(first); final["repair"] = {"attempted": False, "successful": False}; d_results.append(final); continue
        payload, _ = augmented_packet(packet, retrievals[case_id], workspace=True)
        payload["bounded_repair_request"] = {
            "classification": "DETERMINISTIC_VALIDATOR_FEEDBACK",
            "instruction": "Return one corrected production-native writer response. Preserve authoritative state; do not explain.",
            "original_writer_response": first["raw_response"], "validator_findings": validator_feedback(first),
            "attempt": 1, "maximum_attempts": 1,
        }
        raw, call = capacity8.run_call(packet, payload, inv["writer"], budget, role="repair")
        final = score_response(packet, raw); final["infrastructure_failure"] = "" if call["success"] else call.get("error", "")
        if not call["success"]: final["failure_category"] = "INFRASTRUCTURE"
        success = bool(final["production_gate"]["accepted"])
        final["repair"] = {"attempted": True, "successful": success, "original_failure": first["failure_category"], "findings": validator_feedback(first)}
        d_results.append(final); repair_calls.append(call)
        details.append({"case_id": case_id, "original_failure": first["failure_category"], "successful": success, "final_failure": final["failure_category"]})
        print(f"[granite30b-ceiling] REPAIR {case_id} accept={success}", flush=True)
    successes = sum(bool(row["successful"]) for row in details)
    repair = {
        "attempted": len(details), "successful": successes,
        "success_rate": successes / len(details) if details else 0.0, "details": details,
        "first_attempt_c_aggregate": aggregate_results(results_by["c"]),
        "first_attempt_c_artifact_sha256": sha256_bytes(OUTPUTS["c"].read_bytes()),
    }
    d_payload = _artifact("GRANITE30B_SPL_WORKSPACE_RAG_PLUS_REPAIR", d_results, repair_calls, common=common, retrieval=retrievals, contexts={}, repair=repair)
    d_payload["composition_failure_despite_contract_retention"] = _composition_failures(d_results)
    write_once(OUTPUTS["d"], d_payload)

    c8_artifact = read_json(ROOT / frozen["capacity8"]["artifacts"]["c"]["path"])
    d8_artifact = read_json(ROOT / frozen["capacity8"]["artifacts"]["d"]["path"])
    c8_by_id = {row["case_id"]: row for row in c8_artifact["results"]}
    fully_retrieved = {case_id for case_id, row in retrievals.items() if capacity8.fully_retrieved(row)}
    recovered = sorted(case_id for case_id in fully_retrieved if not c8_by_id[case_id]["production_gate"]["accepted"] and c_by_id[case_id]["production_gate"]["accepted"])
    artifacts = {key: {"path": str(OUTPUTS[key].relative_to(ROOT)), "sha256": sha256_bytes(OUTPUTS[key].read_bytes())} for key in ("a", "b", "c", "d")}
    manifest = {
        "schema_version": 1, "experiment": "SPL_WRITER_INTELLIGENCE_V1_GRANITE30B_CAPACITY_CEILING", "status": "COMPLETE",
        "created_at": datetime.now(timezone.utc).isoformat(), "artifacts": artifacts, "common_provenance": common,
        "aggregate": {key: aggregate_results(results_by[key]) for key in ("a", "b", "c")} | {"d": aggregate_results(d_results)},
        "composition_failure_despite_contract_retention": {key: _composition_failures(results_by[key]) for key in ("a", "b", "c")} | {"d": _composition_failures(d_results)},
        "fully_correct_retrieval_subset": {
            "case_count": len(fully_retrieved),
            "c30_passed": sum(c_by_id[i]["production_gate"]["accepted"] for i in fully_retrieved),
            "d30_passed": sum({row["case_id"]: row for row in d_results}[i]["production_gate"]["accepted"] for i in fully_retrieved),
        },
        "capacity_recovery": {"definition": "fully-retrieved C8 failures accepted by C30", "count": len(recovered), "case_ids": recovered},
        "call_audit": {"a30_writer": 48, "b30_writer": 48, "c30_writer": 48, "d30_repair": len(repair_calls), "total": budget.count, "planner": 0, "reviewer": 0, "embedding": 0, "cloud": 0, "localhost": 0},
        "historical_integrity": frozen["historical"] | {"granite8b_capacity_manifest": {"path": str(CAPACITY8_MANIFEST.relative_to(ROOT)), "sha256": CAPACITY8_MANIFEST_SHA256}},
        "comparison_sources": {"granite8b_c": frozen["capacity8"]["artifacts"]["c"], "granite8b_d": frozen["capacity8"]["artifacts"]["d"]},
        "no_training": True, "no_retrieval_changes": True, "no_prompt_changes": True, "production_assignment_changed": False,
        "runtime_memory": {"status": "NOT_EXPOSED_WITH_KEEP_ALIVE_0"},
    }
    digest = write_once(OUTPUTS["manifest"], manifest)
    print(json.dumps({"a30": manifest["aggregate"]["a"]["production_gate"], "b30": manifest["aggregate"]["b"]["production_gate"], "c30": manifest["aggregate"]["c"]["production_gate"], "d30": manifest["aggregate"]["d"]["production_gate"], "calls": budget.count, "capacity_recovery": len(recovered), "manifest_sha256": digest}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
