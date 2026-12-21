#!/usr/bin/env python3
"""Run the frozen Granite 8B Writer Intelligence experiment with think=false.

This is a full-only parity control: it reuses the frozen semantic inputs and
retrieval selections, executes A/B/C serially, and repairs C failures once.
It intentionally does not add qualification or smoke calls.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from analyst_requirements import compact_contract
from run_public_adversarial_spl_challenge import LiveCallBudget
import run_spl_writer_intelligence_granite30b_capacity_v2 as runner
from run_spl_writer_intelligence_v1 import augmented_packet, validator_feedback
from run_writer_bakeoff_v1 import (
    CORPUS_SHA256,
    ENDPOINT,
    PROMPT_SHA256,
    ROOT,
    aggregate_results,
    sha256_bytes,
    write_once,
)


MODEL = "granite4.2:8b"
MODEL_DIGEST = "f586c02fdecdf151b656207c339aa003997345774a41768bac1fd6d2fb85913b"
EXPERIMENT = "GRANITE_8B_THINK_FALSE_PARITY_V2"
RUN_LABEL = "granite8b-thinkfalse-v2"
CONFIG_NAMES = {
    "a": "GRANITE8B_THINK_FALSE_V2_NATIVE",
    "b": "GRANITE8B_THINK_FALSE_V2_SPL_SKILL_RAG",
    "c": "GRANITE8B_THINK_FALSE_V2_SPL_AND_WORKSPACE_RAG",
    "d": "GRANITE8B_THINK_FALSE_V2_SPL_WORKSPACE_RAG_PLUS_REPAIR",
}
SERVING_PROFILE = {
    **runner.SERVING_PROFILE,
    "profile": "8B_THINK_FALSE_PARITY_PROFILE_V2",
    "thinking_control": "disabled",
    "top_level_think": False,
}
OUT_DIR = ROOT / "artifacts/benchmark/spl_writer_intelligence_v1"
OUTPUTS = {
    "a": OUT_DIR / "granite8b_thinkfalse_parity_v2_a_native.json",
    "b": OUT_DIR / "granite8b_thinkfalse_parity_v2_b_skill_rag.json",
    "c": OUT_DIR / "granite8b_thinkfalse_parity_v2_c_workspace_rag.json",
    "d": OUT_DIR / "granite8b_thinkfalse_parity_v2_d_repair.json",
    "manifest": OUT_DIR / "granite8b_thinkfalse_parity_v2_manifest.json",
}
PRIOR_ARTIFACTS = {
    "writer_intelligence_v1": (
        OUT_DIR / "spl_writer_intelligence_v1_manifest.json",
        "52a0d3c2a5e666b2b787dadb7b34b393972b181c67d04ee82df911a6bea0b1ba",
    ),
    "granite8b_default": (
        OUT_DIR / "spl_writer_intelligence_v1_granite8b_capacity_manifest.json",
        "c4c7cbd92155a82f5971ab34ab73f2ce2d7e2730028ccc08397d3c811006420a",
    ),
    "granite30b_thinkfalse": (
        OUT_DIR / "granite30b_v3_capacity_manifest.json",
        "dfd9d134fb0f2f74cdc0030fce4f5221a82189ebbecf8e522d79ac7b642bb657",
    ),
}


class ParityIntegrityError(RuntimeError):
    pass


def configure_runner() -> None:
    """Configure the shared serial runner for this isolated process."""
    runner.MODEL = MODEL
    runner.MODEL_DIGEST = MODEL_DIGEST
    runner.EXPERIMENT = EXPERIMENT
    runner.RUN_LABEL = RUN_LABEL
    runner.CONFIG_NAMES = dict(CONFIG_NAMES)
    runner.SERVING_PROFILE = dict(SERVING_PROFILE)
    runner.OUTPUTS = dict(OUTPUTS)


def verify_prior_artifacts() -> dict[str, dict[str, str]]:
    verified: dict[str, dict[str, str]] = {}
    for name, (path, expected) in PRIOR_ARTIFACTS.items():
        actual = sha256_bytes(path.read_bytes())
        if actual != expected:
            raise ParityIntegrityError(f"historical_artifact_changed:{name}:{actual}")
        verified[name] = {"path": str(path.relative_to(ROOT)), "sha256": actual}
    return verified


def _artifact_record(path: Path, payload: dict[str, Any]) -> dict[str, str]:
    return {"path": str(path.relative_to(ROOT)), "sha256": write_once(path, payload)}


def main() -> int:
    configure_runner()
    parser = argparse.ArgumentParser()
    parser.add_argument("--target-ollama-endpoint", default=ENDPOINT)
    args = parser.parse_args()
    if args.target_ollama_endpoint.rstrip("/") != ENDPOINT:
        raise ParityIntegrityError("explicit_3090_endpoint_required")
    if any(path.exists() for path in OUTPUTS.values()):
        raise ParityIntegrityError("thinkfalse_parity_v2_output_already_exists")

    historical = verify_prior_artifacts()
    packets, _archived_b, archived_c, replay, frozen = runner.v1.verify_inputs()
    inventory = runner.fetch_inventory()
    retrievals = archived_c["retrieval"]
    proof = runner.context_budget_proof(packets, retrievals)
    if replay["identity"].get("retrieval_selection_sha256") != "9f764610dcf854186cb7c5930bf7971e8dd2754d1608dfbe8b16688cec28b542":
        raise ParityIntegrityError("CAPACITY_CONTROL_INPUT_CHANGED:retrieval_selection")
    if PROMPT_SHA256 != "4cace8fdef64e46dcce84b1837b267b5fa501bbec3e88bfdc01d32fc794b20b1":
        raise ParityIntegrityError("CAPACITY_CONTROL_INPUT_CHANGED:prompt")
    if CORPUS_SHA256 != "f2a0215c6f9db1f9cc01c3d3d5abcd4f9b7a5abd521913913e559931f564efe2":
        raise ParityIntegrityError("CAPACITY_CONTROL_INPUT_CHANGED:corpus")

    common = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "corpus_path": "benchmarks/writer_bakeoff_v1_corpus.json",
        "corpus_sha256": CORPUS_SHA256,
        "endpoint": ENDPOINT,
        "ollama_version": inventory["ollama_version"],
        "writer_model": inventory["writer"],
        "serving_profile": dict(SERVING_PROFILE),
        "semantic_generation_settings": {"temperature": 0.0, "seed": 17},
        "prompt_sha256": PROMPT_SHA256,
        "live_scoring_revision": runner.LIVE_SCORING_REVISION,
        "product_state": runner.product_state_fingerprint(),
        "input_identity": replay["identity"] | {
            "status": "SEMANTIC_INPUT_IDENTICAL",
            "serving_profile_status": "THINK_FALSE_PROFILE_IDENTICAL_TO_30B_V3",
        },
        "base_packet_hashes": archived_c["base_packet_hashes"],
        "knowledge": archived_c["knowledge"],
        "retrieval_quality": archived_c["retrieval_quality"],
        "retrieval_mode": "FROZEN_ARCHIVED_SELECTION_REPLAY",
        "context_budget_proof": proof,
    }
    budget = LiveCallBudget(192)
    audit = {
        "a8_thinkfalse_writer": 0,
        "b8_thinkfalse_writer": 0,
        "c8_thinkfalse_writer": 0,
        "d8_thinkfalse_repair": 0,
        "planner": 0,
        "reviewer": 0,
        "embedding": 0,
        "cloud": 0,
        "localhost": 0,
    }
    artifact_records: dict[str, Any] = {}
    results_by: dict[str, list[dict[str, Any]]] = {}

    try:
        for config, mode, key in (
            (CONFIG_NAMES["a"], "native", "a"),
            (CONFIG_NAMES["b"], "skill", "b"),
            (CONFIG_NAMES["c"], "workspace", "c"),
        ):
            results, calls, contexts = runner.run_cases(
                stage=config,
                packets=packets,
                retrievals=retrievals,
                mode=mode,
                model=inventory["writer"],
                budget=budget,
            )
            results_by[key] = results
            audit[f"{key}8_thinkfalse_writer"] = len(calls)
            payload = runner.artifact_payload(
                config,
                results,
                calls,
                common=common,
                retrieval={} if key == "a" else retrievals,
                contexts=contexts,
            )
            artifact_records[key] = _artifact_record(OUTPUTS[key], payload)

        c_by_id = {row["case_id"]: row for row in results_by["c"]}
        d_results: list[dict[str, Any]] = []
        d_calls: list[dict[str, Any]] = []
        repair_details: list[dict[str, Any]] = []
        consecutive_transport_failures = 0
        consecutive_unusable_responses = 0
        for packet in packets:
            case_id = packet["case"]["id"]
            first = c_by_id[case_id]
            if first["production_gate"]["accepted"]:
                final = dict(first)
                final["repair"] = {"attempted": False, "successful": False}
                d_results.append(final)
                continue
            payload, _ = augmented_packet(packet, retrievals[case_id], workspace=True)
            payload["bounded_repair_request"] = {
                "classification": "DETERMINISTIC_VALIDATOR_FEEDBACK",
                "instruction": "Return one corrected production-native writer response. Preserve authoritative state; do not explain.",
                "original_writer_response": first["raw_response"],
                "validator_findings": validator_feedback(first),
                "attempt": 1,
                "maximum_attempts": 1,
            }
            raw, call = runner.call_30b(
                case_id=case_id,
                role="repair",
                system=packet["system_prompt"],
                payload=payload,
                model=inventory["writer"],
                contract=compact_contract(packet["case"]["analyst_requirement_contract"]),
                budget=budget,
            )
            final = runner.score_call(packet, raw, call)
            success = bool(final["production_gate"]["accepted"])
            usable = bool(call.get("transport_success") and call.get("structured_parse_success") and final.get("query_present"))
            final["repair"] = {
                "attempted": True,
                "successful": success,
                "original_failure": first["failure_category"],
                "findings": validator_feedback(first),
            }
            d_results.append(final)
            d_calls.append(call)
            repair_details.append({
                "case_id": case_id,
                "original_failure": first["failure_category"],
                "successful": success,
                "final_failure": final["failure_category"],
            })
            consecutive_transport_failures = 0 if call.get("transport_success") else consecutive_transport_failures + 1
            consecutive_unusable_responses = 0 if usable else consecutive_unusable_responses + 1
            print(f"[{RUN_LABEL}] REPAIR {case_id} transport={call.get('transport_success')} usable={usable} accept={success}", flush=True)
            if consecutive_transport_failures >= SERVING_PROFILE["transport_circuit_breaker"]:
                raise runner.ServingRegression("D8_THINK_FALSE_REPAIR", consecutive_transport_failures)
            if consecutive_unusable_responses >= SERVING_PROFILE["unusable_response_circuit_breaker"]:
                raise runner.ServingRegression("D8_THINK_FALSE_REPAIR:UNUSABLE_RESPONSE", consecutive_unusable_responses)

        audit["d8_thinkfalse_repair"] = len(d_calls)
        repair_successes = sum(bool(row["successful"]) for row in repair_details)
        repair = {
            "attempted": len(repair_details),
            "successful": repair_successes,
            "success_rate": repair_successes / len(repair_details) if repair_details else 0.0,
            "details": repair_details,
            "first_attempt_c_aggregate": aggregate_results(results_by["c"]),
            "first_attempt_c_artifact_sha256": artifact_records["c"]["sha256"],
        }
        d_payload = runner.artifact_payload(
            CONFIG_NAMES["d"],
            d_results,
            d_calls,
            common=common,
            retrieval=retrievals,
            contexts={},
            repair=repair,
        )
        artifact_records["d"] = _artifact_record(OUTPUTS["d"], d_payload)
    except runner.ServingRegression as exc:
        manifest = {
            "schema_version": 2,
            "experiment": EXPERIMENT,
            "status": "8B_THINK_FALSE_SERVING_REGRESSION",
            "common_provenance": common,
            "historical_integrity": historical,
            "artifacts": artifact_records,
            "call_audit": audit | {"total": budget.count},
            "serving_regression": {"stage": exc.stage, "consecutive_failures": exc.consecutive_failures},
        }
        digest = write_once(OUTPUTS["manifest"], manifest)
        print(json.dumps({"status": manifest["status"], "calls": budget.count, "manifest_sha256": digest}, sort_keys=True))
        return 3

    fully_retrieved = {case_id for case_id, row in retrievals.items() if runner.capacity8.fully_retrieved(row)}
    c8tf = {row["case_id"]: row for row in results_by["c"]}
    d8tf = {row["case_id"]: row for row in d_results}
    thirty_manifest = runner.read_json(PRIOR_ARTIFACTS["granite30b_thinkfalse"][0])
    c30 = runner.read_json(ROOT / thirty_manifest["artifacts"]["c"]["path"])
    d30 = runner.read_json(ROOT / thirty_manifest["artifacts"]["d"]["path"])
    c30_by_id = {row["case_id"]: row for row in c30["results"]}
    d30_by_id = {row["case_id"]: row for row in d30["results"]}
    recovered_c = sorted(
        case_id for case_id in fully_retrieved
        if not c8tf[case_id]["production_gate"]["accepted"] and c30_by_id[case_id]["production_gate"]["accepted"]
    )
    recovered_d = sorted(
        case_id for case_id in fully_retrieved
        if not d8tf[case_id]["production_gate"]["accepted"] and d30_by_id[case_id]["production_gate"]["accepted"]
    )
    aggregate = {key: aggregate_results(results_by[key]) for key in ("a", "b", "c")} | {"d": aggregate_results(d_results)}
    manifest = {
        "schema_version": 2,
        "experiment": EXPERIMENT,
        "status": "PASS_8B_THINK_FALSE_PARITY",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "common_provenance": common,
        "historical_integrity": historical | frozen["historical"],
        "artifacts": artifact_records,
        "aggregate": aggregate,
        "fully_correct_retrieval_subset": {
            "case_count": len(fully_retrieved),
            "c8_thinkfalse_passed": sum(bool(c8tf[case_id]["production_gate"]["accepted"]) for case_id in fully_retrieved),
            "d8_thinkfalse_passed": sum(bool(d8tf[case_id]["production_gate"]["accepted"]) for case_id in fully_retrieved),
        },
        "parity_30b_capacity_recovery": {
            "definition": "fully-retrieved C8-thinkfalse failures accepted by C30-thinkfalse",
            "count": len(recovered_c),
            "case_ids": recovered_c,
            "after_repair_count": len(recovered_d),
            "after_repair_case_ids": recovered_d,
        },
        "call_audit": audit | {"total": budget.count},
        "runtime_memory_after_sequence": runner.process_memory(),
        "production_assignment_changed": False,
        "no_prompt_changes": True,
        "no_retrieval_changes": True,
        "no_scoring_changes": True,
        "no_training": True,
    }
    digest = write_once(OUTPUTS["manifest"], manifest)
    print(json.dumps({
        "status": manifest["status"],
        "calls": budget.count,
        "manifest_sha256": digest,
        "scores": {key: aggregate[key]["production_gate"] for key in ("a", "b", "c", "d")},
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
