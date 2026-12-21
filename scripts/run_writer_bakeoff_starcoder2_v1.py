#!/usr/bin/env python3
"""Replay the frozen Broad SPL Writer Bakeoff V1 for StarCoder2 only."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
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
from run_writer_bakeoff_v1 import (
    BakeoffIntegrityError,
    CORPUS,
    CORPUS_SHA256,
    ENDPOINT,
    PROMPT_SHA256,
    ROOT,
    aggregate_results,
    build_packets,
    current_process_memory,
    load_frozen_corpus,
    percentile,
    score_response,
    sha256_bytes,
    write_once,
)
from runtime_config import DEFAULT_MODEL_QUERY_WRITER, get_model_assignment
from spl_writer_prompt import WRITER_OUTPUT_SCHEMA


OUT_DIR = ROOT / "artifacts/benchmark/writer_bakeoff_starcoder2_v1"
BROAD_MANIFEST = ROOT / "artifacts/benchmark/writer_bakeoff_v1/writer_bakeoff_v1_manifest.json"
BROAD_MANIFEST_SHA256 = "bba65681802c9960b90215a2e4772ea25fb9bc89977d7330011927024b443b9a"
CANDIDATES = (
    ("3b", "starcoder2:3b", "StarCoder2 3B base"),
    ("7b", "starcoder2:7b-q4_K_M", "StarCoder2 7B base"),
    ("15b_base", "starcoder2:15b-q2_K", "StarCoder2 15B base"),
    ("15b_instruct", "starcoder2:15b-instruct-v0.1-q2_K", "StarCoder2 15B Instruct"),
)
MEANINGFUL_ACCEPTANCE_FLOOR = 24
MEANINGFUL_SEMANTIC_FLOOR = 24


def read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise BakeoffIntegrityError(f"json_not_object:{path}")
    return value


def verify_frozen_inputs() -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    if sha256_bytes(CORPUS.read_bytes()) != CORPUS_SHA256:
        raise BakeoffIntegrityError("frozen_corpus_changed")
    if sha256_bytes(BROAD_MANIFEST.read_bytes()) != BROAD_MANIFEST_SHA256:
        raise BakeoffIntegrityError("broad_bakeoff_manifest_changed")
    broad = read_json(BROAD_MANIFEST)
    corpus = load_frozen_corpus()
    packets = build_packets(corpus)
    expected = broad.get("packet_identity", {})
    actual = {packet["case"]["id"]: packet["packet_hashes"] for packet in packets}
    if actual != expected:
        raise BakeoffIntegrityError("BAKEOFF_INPUT_CHANGED:packet_identity")
    if broad.get("writer_prompt_sha256") != PROMPT_SHA256:
        raise BakeoffIntegrityError("BAKEOFF_INPUT_CHANGED:prompt")
    if int(broad.get("live_scoring_revision", 0)) != LIVE_SCORING_REVISION:
        raise BakeoffIntegrityError("BAKEOFF_INPUT_CHANGED:scoring_revision")
    if broad.get("generation_settings") != effective_generation_settings():
        raise BakeoffIntegrityError("BAKEOFF_INPUT_CHANGED:generation_settings")
    return broad, corpus, packets


def _list_models(client: httpx.Client) -> list[dict[str, Any]]:
    response = client.get(f"{ENDPOINT}/api/tags")
    response.raise_for_status()
    models = response.json().get("models", [])
    return models if isinstance(models, list) else []


def ensure_inventory() -> dict[str, Any]:
    provisioning: dict[str, Any] = {}
    with httpx.Client(timeout=15.0, trust_env=False) as client:
        version_response = client.get(f"{ENDPOINT}/api/version")
        version_response.raise_for_status()
        models = _list_models(client)
    for key, requested, _label in CANDIDATES:
        resolution = resolve_installed_model(requested, models)
        if resolution.get("availability") in {"AVAILABLE_EXACT", "AVAILABLE_CANONICAL_EQUIVALENT"}:
            provisioning[key] = {"status": "ALREADY_INSTALLED", "pull_duration_ms": 0}
            continue
        started = time.monotonic()
        try:
            with httpx.Client(timeout=3600.0, trust_env=False) as client:
                response = client.post(f"{ENDPOINT}/api/pull", json={"model": requested, "stream": False})
                response.raise_for_status()
                pull_result = response.json()
        except Exception as exc:
            raise BakeoffIntegrityError(f"CANDIDATE_UNAVAILABLE:{requested}:{type(exc).__name__}:{exc}") from exc
        provisioning[key] = {
            "status": str(pull_result.get("status", "PULLED")),
            "pull_duration_ms": int((time.monotonic() - started) * 1000),
        }
        with httpx.Client(timeout=15.0, trust_env=False) as client:
            models = _list_models(client)
    inventory: dict[str, Any] = {}
    for key, requested, label in CANDIDATES:
        resolution = resolve_installed_model(requested, models)
        if resolution.get("availability") not in {"AVAILABLE_EXACT", "AVAILABLE_CANONICAL_EQUIVALENT"}:
            raise BakeoffIntegrityError(f"CANDIDATE_UNAVAILABLE:{requested}")
        match = next((item for item in models if item.get("name") == resolution.get("resolved_model")), {})
        inventory[key] = {
            "label": label,
            "requested_model": requested,
            "resolved_model": resolution.get("resolved_model"),
            "availability": resolution.get("availability"),
            "digest": resolution.get("digest"),
            "size": resolution.get("size"),
            "details": match.get("details", {}),
            "provisioning": provisioning[key],
        }
    return {"ollama_version": version_response.json().get("version", ""), "models": inventory}


def rotated_order(case_index: int) -> list[tuple[str, str, str]]:
    start = case_index % len(CANDIDATES)
    return list(CANDIDATES[start:]) + list(CANDIDATES[:start])


def is_infrastructure_exception(exc: Exception) -> bool:
    return isinstance(exc, (httpx.TimeoutException, httpx.NetworkError, httpx.HTTPStatusError))


def call_candidate(
    *,
    packet: dict[str, Any],
    key: str,
    requested_model: str,
    model: dict[str, Any],
    budget: LiveCallBudget,
) -> tuple[dict[str, Any], dict[str, Any]]:
    started = time.monotonic()
    try:
        response = _live_call(
            budget=budget,
            model=str(model["resolved_model"]),
            system=packet["system_prompt"],
            payload=packet["payload"],
            role="writer",
            timeout=120.0,
            endpoint=ENDPOINT,
        )
        raw = _public_model_response(response)
        call = {
            **_model_input_provenance(
                case_id=packet["case"]["id"],
                role="writer",
                configured_model=requested_model,
                resolved_model=str(model["resolved_model"]),
                model_digest=str(model["digest"]),
                endpoint=ENDPOINT,
                system_prompt=packet["system_prompt"],
                user_payload=packet["payload"],
                analyst_contract=compact_contract(packet["case"]["analyst_requirement_contract"]),
                schema_text=WRITER_OUTPUT_SCHEMA,
            ),
            "success": True,
            "latency_ms": int((time.monotonic() - started) * 1000),
            "usage": dict(response.get("_ollama_usage", {})),
        }
        scored = score_response(packet, raw)
        scored["infrastructure_failure"] = ""
        scored["model_response_failure"] = ""
        return scored, call
    except Exception as exc:
        call = {
            "case_id": packet["case"]["id"],
            "role": "writer",
            "configured_model": requested_model,
            "resolved_model": model["resolved_model"],
            "model_digest": model["digest"],
            "endpoint": ENDPOINT,
            "success": False,
            "latency_ms": int((time.monotonic() - started) * 1000),
            "error": f"{type(exc).__name__}:{exc}"[:1000],
        }
        scored = score_response(packet, {})
        if is_infrastructure_exception(exc):
            scored["infrastructure_failure"] = call["error"]
            scored["model_response_failure"] = ""
            scored["failure_category"] = "INFRASTRUCTURE"
        else:
            scored["infrastructure_failure"] = ""
            scored["model_response_failure"] = call["error"]
            scored["failure_category"] = "RESPONSE_SCHEMA"
        return scored, call


def summarize_performance(calls: list[dict[str, Any]]) -> dict[str, Any]:
    latencies = [float(call["latency_ms"]) for call in calls]
    usage: Counter[str] = Counter()
    for call in calls:
        for name, value in call.get("usage", {}).items():
            if isinstance(value, (int, float)):
                usage[name] += value
    generated = float(usage.get("eval_count", 0))
    generated_seconds = float(usage.get("eval_duration_ms", 0)) / 1000.0
    return {
        "usage_totals": dict(usage),
        "generation_tokens_per_second": generated / generated_seconds if generated_seconds else 0.0,
        "median_latency_ms": statistics.median(latencies) if latencies else 0.0,
        "p95_latency_ms": percentile(latencies, 0.95),
    }


def discriminating_cases(
    packets: list[dict[str, Any]],
    broad: dict[str, Any],
    starcoder_results: dict[str, list[dict[str, Any]]],
) -> list[str]:
    broad_artifacts = broad.get("artifacts", {})
    broad_results: dict[str, list[dict[str, Any]]] = {}
    for key, metadata in broad_artifacts.items():
        broad_results[key] = read_json(ROOT / str(metadata["path"])).get("results", [])
    scores: dict[str, int] = {}
    for packet in packets:
        case_id = packet["case"]["id"]
        rows = [*broad_results.values(), *starcoder_results.values()]
        scores[case_id] = sum(
            bool(next(row for row in result_rows if row["case_id"] == case_id)["production_gate"]["accepted"])
            for result_rows in rows
        )
    return sorted(
        scores,
        key=lambda case_id: (-min(scores[case_id], 8 - scores[case_id]), scores[case_id], case_id),
    )[:12]


def main() -> int:
    parser = argparse.ArgumentParser(description="StarCoder2 Writer Bakeoff V1")
    parser.add_argument("--target-ollama-endpoint", default=ENDPOINT)
    args = parser.parse_args()
    if args.target_ollama_endpoint.rstrip("/") != ENDPOINT:
        raise BakeoffIntegrityError("explicit_3090_endpoint_required")
    output_paths = {key: OUT_DIR / f"writer_bakeoff_starcoder2_v1_{key}.json" for key, _, _ in CANDIDATES}
    output_paths["manifest"] = OUT_DIR / "writer_bakeoff_starcoder2_v1_manifest.json"
    if any(path.exists() for path in output_paths.values()):
        raise BakeoffIntegrityError("starcoder2_bakeoff_output_already_exists")

    broad, corpus, packets = verify_frozen_inputs()
    inventory = ensure_inventory()
    product_state = product_state_fingerprint()
    production_assignment_before = get_model_assignment("OLLAMA_MODEL_QUERY_WRITER", DEFAULT_MODEL_QUERY_WRITER)
    runner_sha = sha256_bytes(Path(__file__).read_bytes())
    budget = LiveCallBudget(216)
    results: dict[str, list[dict[str, Any]]] = defaultdict(list)
    calls: dict[str, list[dict[str, Any]]] = defaultdict(list)
    run_order: list[dict[str, Any]] = []

    for case_index, packet in enumerate(packets):
        for key, requested, _label in rotated_order(case_index):
            scored, call = call_candidate(
                packet=packet,
                key=key,
                requested_model=requested,
                model=inventory["models"][key],
                budget=budget,
            )
            results[key].append(scored)
            calls[key].append(call)
            run_order.append({"case_id": packet["case"]["id"], "candidate": key, "ordinal": len(run_order) + 1})
            print(
                f"[starcoder2-bakeoff] {packet['case']['id']} {key} "
                f"accept={scored['production_gate']['accepted']} failure={scored['failure_category']}",
                flush=True,
            )
    if budget.count != 192:
        raise BakeoffIntegrityError(f"primary_call_count_mismatch:{budget.count}")

    aggregates = {key: aggregate_results(results[key]) for key, _, _ in CANDIDATES}
    hard_cases = discriminating_cases(packets, broad, results)
    credible = [
        key
        for key, _, _ in CANDIDATES
        if aggregates[key]["production_gate"] >= MEANINGFUL_ACCEPTANCE_FLOOR
        and aggregates[key]["structural_semantic"] >= MEANINGFUL_SEMANTIC_FLOOR
    ]
    credible = sorted(
        credible,
        key=lambda key: (
            aggregates[key]["production_gate"],
            aggregates[key]["structural_semantic"],
            aggregates[key]["contract_retention"]["rate"],
        ),
        reverse=True,
    )[:2]
    confirmation: dict[str, Any] = {
        "status": "SKIPPED_NO_MATERIAL_STARCODER2_IMPROVEMENT",
        "models": credible,
        "cases": hard_cases,
        "calls": 0,
    }
    if credible:
        packet_by_id = {packet["case"]["id"]: packet for packet in packets}
        confirmation_results: dict[str, list[dict[str, Any]]] = defaultdict(list)
        confirmation_calls: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for index, case_id in enumerate(hard_cases):
            order = credible[index % len(credible):] + credible[:index % len(credible)]
            for key in order:
                requested = inventory["models"][key]["requested_model"]
                scored, call = call_candidate(
                    packet=packet_by_id[case_id],
                    key=key,
                    requested_model=requested,
                    model=inventory["models"][key],
                    budget=budget,
                )
                confirmation_results[key].append(scored)
                confirmation_calls[key].append(call)
        confirmation = {
            "status": "STARCODER2_CONFIRMATION",
            "models": credible,
            "cases": hard_cases,
            "calls": sum(len(rows) for rows in confirmation_results.values()),
            "results": confirmation_results,
            "call_records": confirmation_calls,
            "aggregates": {key: aggregate_results(rows) for key, rows in confirmation_results.items()},
        }

    artifacts: dict[str, Any] = {}
    for key, _requested, _label in CANDIDATES:
        payload = {
            "schema_version": 1,
            "benchmark_id": "writer_bakeoff_starcoder2_v1",
            "source_benchmark_id": corpus["benchmark_id"],
            "candidate": inventory["models"][key],
            "endpoint": ENDPOINT,
            "ollama_version": inventory["ollama_version"],
            "corpus_sha256": CORPUS_SHA256,
            "broad_manifest_sha256": BROAD_MANIFEST_SHA256,
            "prompt_sha256": PROMPT_SHA256,
            "live_scoring_revision": LIVE_SCORING_REVISION,
            "generation_settings": effective_generation_settings(),
            "product_state": product_state,
            "runner_sha256": runner_sha,
            "packet_identity": {packet["case"]["id"]: packet["packet_hashes"] for packet in packets},
            "calls": calls[key],
            "results": results[key],
            "aggregate": aggregates[key],
            "performance": summarize_performance(calls[key]),
            "runtime_memory": current_process_memory(str(inventory["models"][key]["resolved_model"])),
            "model_calls": 48,
            "planner_calls": 0,
            "repair_calls": 0,
            "reviewer_calls": 0,
            "splunk_calls": 0,
        }
        artifact_sha = write_once(output_paths[key], payload)
        artifacts[key] = {"path": str(output_paths[key].relative_to(ROOT)), "sha256": artifact_sha}

    if sha256_bytes(CORPUS.read_bytes()) != CORPUS_SHA256 or sha256_bytes(BROAD_MANIFEST.read_bytes()) != BROAD_MANIFEST_SHA256:
        raise BakeoffIntegrityError("frozen_input_changed_during_run")
    production_assignment_after = get_model_assignment("OLLAMA_MODEL_QUERY_WRITER", DEFAULT_MODEL_QUERY_WRITER)
    manifest = {
        "schema_version": 1,
        "benchmark_id": "writer_bakeoff_starcoder2_v1",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "source_corpus": {"path": str(CORPUS.relative_to(ROOT)), "sha256": CORPUS_SHA256, "case_count": 48},
        "source_broad_manifest": {"path": str(BROAD_MANIFEST.relative_to(ROOT)), "sha256": BROAD_MANIFEST_SHA256},
        "prompt_sha256": PROMPT_SHA256,
        "live_scoring_revision": LIVE_SCORING_REVISION,
        "rag_mode": corpus["rag_mode"],
        "endpoint": ENDPOINT,
        "ollama_version": inventory["ollama_version"],
        "generation_settings": effective_generation_settings(),
        "product_state": product_state,
        "runner_sha256": runner_sha,
        "packet_identity": {packet["case"]["id"]: packet["packet_hashes"] for packet in packets},
        "candidate_inventory": inventory["models"],
        "run_order": run_order,
        "ordering_policy": "case-major rotating candidate order",
        "primary_model_calls": 192,
        "confirmation": confirmation,
        "total_model_calls": budget.count,
        "planner_calls": 0,
        "repair_calls": 0,
        "reviewer_calls": 0,
        "splunk_calls": 0,
        "real_splunk_parser": {"used": False, "status": "REAL_SPLUNK_PARSER_NOT_USED"},
        "meaningful_improvement_threshold": {
            "production_gate_at_least": MEANINGFUL_ACCEPTANCE_FLOOR,
            "structural_semantic_at_least": MEANINGFUL_SEMANTIC_FLOOR,
            "reference_granite42_3b": {"production_gate": 19, "structural_semantic": 19},
        },
        "hardest_discriminating_cases": hard_cases,
        "aggregates": aggregates,
        "broad_reference_aggregates": broad.get("aggregates", {}),
        "artifacts": artifacts,
        "production_assignment": {
            "before": production_assignment_before,
            "after": production_assignment_after,
            "changed": production_assignment_before != production_assignment_after,
        },
    }
    manifest_sha = write_once(output_paths["manifest"], manifest)
    print(json.dumps({
        "manifest": str(output_paths["manifest"].relative_to(ROOT)),
        "sha256": manifest_sha,
        "model_calls": budget.count,
        "aggregates": aggregates,
        "confirmation": confirmation["status"],
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BakeoffIntegrityError as exc:
        print(f"starcoder2_bakeoff_integrity_failure:{exc}", flush=True)
        raise SystemExit(2)
