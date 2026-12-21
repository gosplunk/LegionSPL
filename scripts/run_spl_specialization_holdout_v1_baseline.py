#!/usr/bin/env python3
"""Run sealed H0-A and H0-D Ornith baselines without modifying holdout content."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
os.environ["AGTSMITH_PROTECTED_EVAL_ACCESS"] = "1"

import run_spl_writer_intelligence_v1 as intelligence
import run_spl_writer_intelligence_granite30b_capacity_v2 as execution
import run_writer_bakeoff_ornith35_v2 as ornith35
from analyst_requirements import compact_contract
from build_spl_specialization_holdout_v1 import (
    OUT_DIR, PUBLIC_SUMMARY, file_sha256, json_bytes, parser_counts,
    secret_boundary_scan, sha256_bytes, sha256_json, verify_holdout_seal, write_once,
)
from run_public_adversarial_spl_challenge import LiveCallBudget
from run_writer_bakeoff_v1 import aggregate_results, build_packets
from writer_knowledge_retriever import OllamaEmbeddingProvider, WriterKnowledgeRetriever, load_jsonl

EXPERIMENT = "SPL_SPECIALIZATION_HOLDOUT_V1_PRE_SPECIALIZATION_BASELINE"
MODEL = "hf.co/ornith-ai/Ornith-1.5-35B-A3B-GGUF:Q4_K_M"
MODEL_DIGEST = "e418857d056538b10aaffb08e62148e1841fed50ed8c0ba44b6d2de0036e332e"
ENDPOINT = "http://192.0.2.173:11434"
SERVING_PROFILE = {
    "profile": "SPL_SPECIALIZATION_H0_ORNITH35",
    "thinking_control": "disabled",
    "top_level_think": False,
    "num_ctx": 16384,
    "num_predict": 4096,
    "keep_alive": "10m",
    "timeout_seconds": 600,
    "max_concurrency": 1,
    "temperature": 0.0,
    "seed": 17,
    "transport_circuit_breaker": 2,
    "unusable_response_circuit_breaker": 2,
}
KNOWLEDGE = {
    "skill_pack": (ROOT / "benchmarks/spl_writer_intelligence_v1_skill_pack.jsonl", "fa6bd1f8d2000a2722e1512923ef11b5dfe8d581dd0ca2ea7cf394be1b74487c"),
    "pattern_pack": (ROOT / "benchmarks/spl_writer_intelligence_v1_pattern_pack.jsonl", "2762082318d6680c3e8c624041a09b92bd9e83b7e7e9eaa3bba8a880e57e8b11"),
    "workspace_pack": (ROOT / "benchmarks/spl_writer_intelligence_v1_workspace_pack.jsonl", "156c8b8fc4f8e352f1300f5f7959adddd4de7ab951a7c566206e09dc0bd1c265"),
    "faiss": (ROOT / "artifacts/benchmark/spl_writer_intelligence_v1/spl_writer_intelligence_v1_faiss.index", "fe5ecf5032d94f9e589a27feb5f3f3ee5bf2d82685fd3e3d0a816fa6888dee7c"),
}
OUTPUTS = {
    "native": OUT_DIR / "spl_specialization_holdout_v1_h0_native.json",
    "first": OUT_DIR / "spl_specialization_holdout_v1_h0_writer_intelligence_first_attempt.json",
    "repair": OUT_DIR / "spl_specialization_holdout_v1_h0_writer_intelligence_repair.json",
    "summary": OUT_DIR / "spl_specialization_holdout_v1_h0_summary.json",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_cases() -> list[dict[str, Any]]:
    path = OUT_DIR / "spl_specialization_holdout_v1_cases.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def verify_knowledge() -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name, (path, expected) in KNOWLEDGE.items():
        actual = file_sha256(path)
        if actual != expected:
            raise RuntimeError(f"frozen_knowledge_changed:{name}:{actual}")
        result[name] = {"path": str(path.relative_to(ROOT)), "sha256": actual}
    return result


def configure_runtime() -> dict[str, Any]:
    ornith35.configure_runner()
    execution.MODEL = MODEL
    execution.MODEL_DIGEST = MODEL_DIGEST
    execution.EXPERIMENT = EXPERIMENT
    execution.RUN_LABEL = "spl-holdout-h0"
    execution.SERVING_PROFILE = dict(SERVING_PROFILE)
    intelligence.MODEL = MODEL
    intelligence.MODEL_DIGEST = MODEL_DIGEST
    inventory = ornith35.fetch_inventory()
    writer = inventory["writer"]
    if writer["resolved_model"] != MODEL or writer["digest"] != MODEL_DIGEST:
        raise RuntimeError("holdout_model_identity_mismatch")
    if ornith35.ENDPOINT != ENDPOINT or execution.ENDPOINT != ENDPOINT:
        raise RuntimeError("holdout_inference_endpoint_mismatch")
    return inventory


def build_holdout_packets(cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    packets = build_packets({"cases": cases})
    by_id = {case["case_id"]: case for case in cases}
    for packet in packets:
        case = by_id[packet["case"]["case_id"]]
        payload_text = json.dumps(packet["payload"], sort_keys=True)
        for forbidden_key in ("gold_spl", "oracle", "reference_validation_query", "required_commands"):
            if forbidden_key in packet["payload"] or f'"{forbidden_key}"' in payload_text:
                raise RuntimeError(f"gold_label_leaked_to_model_input:{forbidden_key}")
        if case["gold_spl"] in payload_text:
            raise RuntimeError("gold_spl_leaked_to_model_input")
    return packets


def prepare_genuine_retrieval(packets: list[dict[str, Any]], knowledge: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    skill_rows = load_jsonl([KNOWLEDGE["skill_pack"][0]])
    pattern_rows = load_jsonl([KNOWLEDGE["pattern_pack"][0]])
    workspace_rows = load_jsonl([KNOWLEDGE["workspace_pack"][0]])
    entries = skill_rows + pattern_rows + workspace_rows
    intelligence.SKILL_ROWS = skill_rows
    inventory = intelligence.inventory()
    provider = OllamaEmbeddingProvider(ENDPOINT, inventory["embedding"]["resolved_model"])
    retriever = WriterKnowledgeRetriever(entries, provider, index_path=KNOWLEDGE["faiss"][0])
    retrievals, quality = intelligence.prepare_retrievals(retriever, packets, workspace_rows)
    audit_by_case: dict[str, Any] = {}
    selection_fingerprints: list[str] = []
    for packet in packets:
        case_id = packet["case"]["case_id"]
        retrieval = retrievals[case_id]
        payload, context_budget = intelligence.augmented_packet(packet, retrieval, workspace=True)
        selected = {
            "skills": [row["id"] for row in retrieval["skills"]],
            "patterns": [row["id"] for row in retrieval["patterns"]],
            "workspace": [row["id"] for row in retrieval["workspace"]],
        }
        audit = {
            "case_id": case_id,
            "query_sha256": retrieval["query_sha256"],
            "workspace_query_sha256": retrieval["workspace_query_sha256"],
            "selected_knowledge_ids": selected,
            "retrieval_scores": retrieval["metrics"],
            "retrieval_context_sha256": sha256_json(payload.get("retrieved_reference_data", {})),
            "context_budget": context_budget,
        }
        audit_by_case[case_id] = audit
        selection_fingerprints.append(sha256_json(audit))
    return retrievals, {
        "retrieval_calls": len(packets) * 3,
        "embedding_queries": len(packets) * 2,
        "quality": quality,
        "by_case": audit_by_case,
        "selection_fingerprints": selection_fingerprints,
        "selection_fingerprint_aggregate": sha256_json(selection_fingerprints),
        "knowledge_pack_hashes": knowledge,
        "historical_development_selection_reused": False,
    }


def sanitize_result_artifact(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return results


def run_native(packets: list[dict[str, Any]], model: dict[str, Any], budget: LiveCallBudget) -> dict[str, Any]:
    results, calls, contexts = execution.run_cases(
        stage="H0-A", packets=packets, retrievals={}, mode="native",
        model=model, budget=budget, enforce_circuit_breaker=False,
    )
    return {"results": results, "calls": calls, "contexts": contexts}


def run_first_attempt(packets: list[dict[str, Any]], retrievals: dict[str, Any], model: dict[str, Any], budget: LiveCallBudget) -> dict[str, Any]:
    results, calls, contexts = execution.run_cases(
        stage="H0-D-FIRST", packets=packets, retrievals=retrievals, mode="workspace",
        model=model, budget=budget, enforce_circuit_breaker=False,
    )
    return {"results": results, "calls": calls, "contexts": contexts}


def run_repairs(packets: list[dict[str, Any]], retrievals: dict[str, Any], first: dict[str, Any], model: dict[str, Any], budget: LiveCallBudget) -> dict[str, Any]:
    packet_by_id = {packet["case"]["case_id"]: packet for packet in packets}
    first_by_id = {row["case_id"]: row for row in first["results"]}
    final_results: list[dict[str, Any]] = []
    repair_calls: list[dict[str, Any]] = []
    details: list[dict[str, Any]] = []
    for case_id in [packet["case"]["case_id"] for packet in packets]:
        original = first_by_id[case_id]
        if original["production_gate"]["accepted"]:
            final = dict(original)
            final["repair"] = {"attempted": False, "successful": False}
            final_results.append(final)
            continue
        packet = packet_by_id[case_id]
        payload, _ = intelligence.augmented_packet(packet, retrievals[case_id], workspace=True)
        payload["bounded_repair_request"] = {
            "classification": "DETERMINISTIC_VALIDATOR_FEEDBACK",
            "instruction": "Return one corrected production-native writer response. Preserve authoritative state; do not explain.",
            "original_writer_response": original["raw_response"],
            "validator_findings": intelligence.validator_feedback(original),
            "attempt": 1,
            "maximum_attempts": 1,
        }
        if packet["case"]["gold_spl"] in json.dumps(payload, sort_keys=True):
            raise RuntimeError("gold_spl_leaked_to_repair_input")
        raw, call = execution.call_30b(
            case_id=case_id, role="repair", system=packet["system_prompt"], payload=payload,
            model=model, contract=compact_contract(packet["case"]["analyst_requirement_contract"]), budget=budget,
        )
        scored = execution.score_call(packet, raw, call)
        success = bool(scored["production_gate"]["accepted"])
        scored["repair"] = {"attempted": True, "successful": success, "original_failure": original["failure_category"]}
        final_results.append(scored)
        repair_calls.append(call)
        details.append({
            "case_id": case_id, "original_failure": original["failure_category"],
            "successful": success, "final_failure": scored["failure_category"],
        })
        print(f"[spl-holdout-h0] H0-D-REPAIR {case_id} transport={call.get('transport_success')} accept={success}", flush=True)
    return {
        "results": final_results,
        "calls": repair_calls,
        "contexts": {},
        "repair": {
            "attempted": len(details), "successful": sum(item["successful"] for item in details),
            "success_rate": sum(item["successful"] for item in details) / len(details) if details else 0.0,
            "details": details,
        },
    }


def aggregate_subset(results: list[dict[str, Any]], case_ids: set[str]) -> dict[str, Any]:
    return aggregate_results([row for row in results if row["case_id"] in case_ids])


def aggregate_strata(cases: list[dict[str, Any]], results: list[dict[str, Any]]) -> dict[str, Any]:
    by_structure: dict[str, set[str]] = defaultdict(set)
    by_capability: dict[str, set[str]] = defaultdict(set)
    for case in cases:
        by_structure[case["structure_class"]].add(case["case_id"])
        for capability in set(case["capability_tags"]):
            by_capability[capability].add(case["case_id"])
    advanced_names = (
        "eval_case", "nested_case", "eventstats_ratio", "timechart", "macro", "macro_ratio",
        "multi_stage_aggregation", "tstats", "rex", "spath", "lookup", "streamstats",
        "multivalue", "relative_baseline", "coalesce", "post_aggregation_where",
    )
    return {
        "structure": {name: aggregate_subset(results, ids) for name, ids in sorted(by_structure.items())},
        "advanced_families": {name: aggregate_subset(results, by_capability.get(name, set())) for name in advanced_names},
    }


def artifact_payload(configuration: str, run: dict[str, Any], common: dict[str, Any], *, retrieval: dict[str, Any], repair: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "experiment": EXPERIMENT,
        "configuration": configuration,
        **common,
        "aggregate": aggregate_results(run["results"]),
        "results": sanitize_result_artifact(run["results"]),
        "model_calls": run["calls"],
        "calls": len(run["calls"]),
        "planner_calls": 0,
        "reviewer_calls": 0,
        "retrieval": retrieval,
        "repair": repair or {"attempted": 0, "successful": 0},
        "performance": execution.performance(run["calls"]),
    }


def main() -> int:
    for path in [*OUTPUTS.values(), PUBLIC_SUMMARY, OUT_DIR / "spl_specialization_holdout_v1_post_baseline_secret_scan.json"]:
        if path.exists():
            raise RuntimeError(f"baseline_output_already_exists:{path.name}")
    precheck = verify_holdout_seal()
    seal_hash_before = precheck["seal_sha256"]
    cases = load_cases()
    knowledge = verify_knowledge()
    inventory = configure_runtime()
    packets = build_holdout_packets(cases)
    retrievals, retrieval_audit = prepare_genuine_retrieval(packets, knowledge)
    budget = LiveCallBudget(len(cases) * 3)
    native = run_native(packets, inventory["writer"], budget)
    first = run_first_attempt(packets, retrievals, inventory["writer"], budget)
    repaired = run_repairs(packets, retrievals, first, inventory["writer"], budget)
    common = {
        "created_at": utc_now(),
        "holdout_version": "SPL_SPECIALIZATION_HOLDOUT_V1",
        "holdout_seal_sha256": seal_hash_before,
        "holdout_content_hash": precheck["content_hash"],
        "endpoint": ENDPOINT,
        "model": inventory["writer"],
        "serving_profile": SERVING_PROFILE,
        "gold_in_model_input": False,
        "prompt_changes": False,
        "knowledge_changes": False,
        "production_assignment_changed": False,
        "training_performed": False,
    }
    native_payload = artifact_payload("H0-A_NATIVE_WRITER", native, common, retrieval={"calls": 0, "mode": "none"})
    first_payload = artifact_payload("H0-D_WRITER_INTELLIGENCE_FIRST_ATTEMPT", first, common, retrieval=retrieval_audit)
    repair_payload = artifact_payload(
        "H0-D_WRITER_INTELLIGENCE_AFTER_ONE_REPAIR", repaired, common,
        retrieval={
            "retrieval_calls": retrieval_audit["retrieval_calls"],
            "selection_fingerprint_aggregate": retrieval_audit["selection_fingerprint_aggregate"],
            "knowledge_pack_hashes": knowledge,
        },
        repair=repaired["repair"],
    )
    native_aggregate = native_payload["aggregate"]
    first_aggregate = first_payload["aggregate"]
    final_aggregate = repair_payload["aggregate"]
    strata = aggregate_strata(cases, repaired["results"])
    summary = {
        "schema_version": 1,
        "experiment": EXPERIMENT,
        "status": "PRE_SPECIALIZATION_BASELINE_COMPLETE",
        "created_at": utc_now(),
        "holdout": {
            "version": "SPL_SPECIALIZATION_HOLDOUT_V1",
            "case_count": len(cases),
            "seal_sha256": seal_hash_before,
            "content_hash": precheck["content_hash"],
            "tier_distribution": dict(sorted(Counter(str(case["tier"]) for case in cases).items())),
            "capability_distribution": dict(sorted(Counter(tag for case in cases for tag in set(case["capability_tags"])).items())),
            "parser": parser_counts(cases),
        },
        "model": inventory["writer"],
        "serving_profile": SERVING_PROFILE,
        "h0_a_native": native_aggregate,
        "h0_d_first_attempt": first_aggregate,
        "h0_d_after_one_repair": final_aggregate,
        "primary_pre_specialization_baseline": final_aggregate["production_gate"],
        "strata": strata,
        "contract_retention": final_aggregate["contract_retention"],
        "output_correctness": {"passed": final_aggregate["output_schema"], "attempted": len(cases)},
        "unsupported_inventions": final_aggregate["unsupported_invention_count"],
        "repair_effectiveness": repaired["repair"],
        "retrieval_audit": {
            "retrieval_calls": retrieval_audit["retrieval_calls"],
            "embedding_queries": retrieval_audit["embedding_queries"],
            "knowledge_pack_hashes": knowledge,
            "selection_fingerprint_aggregate": retrieval_audit["selection_fingerprint_aggregate"],
            "selection_fingerprint_count": len(retrieval_audit["selection_fingerprints"]),
            "historical_development_selection_reused": False,
        },
        "performance": {
            "h0_a": native_payload["performance"],
            "h0_d_first_attempt": first_payload["performance"],
            "h0_d_repair": repair_payload["performance"],
            "h0_d_all_calls": execution.performance(first["calls"] + repaired["calls"]),
        },
        "model_call_audit": {
            "h0_a_writer": len(native["calls"]),
            "h0_d_writer_first_attempt": len(first["calls"]),
            "h0_d_repair": len(repaired["calls"]),
            "planner": 0, "reviewer": 0, "cloud_runtime_inference": 0,
            "ornith_authoring": 0,
            "total_ornith": len(native["calls"]) + len(first["calls"]) + len(repaired["calls"]),
        },
        "customer_data_used": False,
        "search_jobs_created": 0,
        "model_weight_changes": False,
        "adapter_training": False,
        "production_changes": False,
    }
    payloads = {
        OUTPUTS["native"].name: json_bytes(native_payload),
        OUTPUTS["first"].name: json_bytes(first_payload),
        OUTPUTS["repair"].name: json_bytes(repair_payload),
        OUTPUTS["summary"].name: json_bytes(summary),
    }
    artifact_hashes = {name: sha256_bytes(data) for name, data in payloads.items()}
    public_summary = {
        "schema_version": 1,
        "holdout_version": "SPL_SPECIALIZATION_HOLDOUT_V1",
        "case_count": len(cases),
        "tier_distribution": summary["holdout"]["tier_distribution"],
        "capability_distribution": summary["holdout"]["capability_distribution"],
        "novel_structure_percentage": round(100 * sum(case["structure_class"] == "NOVEL_STRUCTURE" for case in cases) / len(cases), 6),
        "parser_validation_coverage": summary["holdout"]["parser"],
        "baseline_aggregates": {
            "h0_a_native": native_aggregate,
            "h0_d_first_attempt": first_aggregate,
            "h0_d_after_one_repair": final_aggregate,
            "familiar_structure": strata["structure"].get("FAMILIAR_STRUCTURE", {}),
            "novel_structure": strata["structure"].get("NOVEL_STRUCTURE", {}),
            "advanced_families": strata["advanced_families"],
        },
        "model": {"identity": MODEL, "digest": MODEL_DIGEST},
        "artifact_hashes": artifact_hashes,
        "seal_hash": seal_hash_before,
        "selection_fingerprint_aggregate": retrieval_audit["selection_fingerprint_aggregate"],
        "contains_case_content": False,
        "contains_gold_spl": False,
        "contains_individual_failure_details": False,
    }
    scan_inputs = dict(payloads)
    for path in OUT_DIR.iterdir():
        if path.is_file():
            scan_inputs[path.name] = path.read_bytes()
    source_paths = [
        ROOT / "scripts/spl_specialization_holdout_v1_schema.py",
        ROOT / "scripts/build_spl_specialization_holdout_v1.py",
        ROOT / "scripts/run_spl_specialization_holdout_v1_baseline.py",
        ROOT / "scripts/tests/test_spl_specialization_holdout_v1.py",
        ROOT / "scripts/holdout_firewall.py",
    ]
    scan = secret_boundary_scan(scan_inputs, source_paths)
    if scan["status"] != "PASS":
        raise RuntimeError("POST_BASELINE_SECRET_BOUNDARY_FAILURE")
    scan_data = json_bytes(scan)
    for name, data in payloads.items():
        write_once(OUT_DIR / name, data)
    write_once(OUT_DIR / "spl_specialization_holdout_v1_post_baseline_secret_scan.json", scan_data)
    public_hash = write_once(PUBLIC_SUMMARY, json_bytes(public_summary), mode=0o644)
    postcheck = verify_holdout_seal()
    if postcheck["seal_sha256"] != seal_hash_before or postcheck["content_hash"] != precheck["content_hash"]:
        raise RuntimeError("holdout_modified_during_baseline")
    print(json.dumps({
        "status": summary["status"],
        "case_count": len(cases),
        "seal_unchanged": True,
        "h0_a_production_gate": native_aggregate["production_gate"],
        "h0_d_first_production_gate": first_aggregate["production_gate"],
        "h0_d_final_production_gate": final_aggregate["production_gate"],
        "repairs": {key: repaired["repair"][key] for key in ("attempted", "successful", "success_rate")},
        "model_call_audit": summary["model_call_audit"],
        "public_summary_sha256": public_hash,
        "artifact_hashes": artifact_hashes,
        "secret_scan": scan["status"],
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
