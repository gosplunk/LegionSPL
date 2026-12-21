#!/usr/bin/env python3
"""Run the frozen SPL Writer Intelligence V1 A/B/C/D development experiment."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import statistics
import time
from typing import Any

import httpx

from analyst_requirements import compact_contract
from public_adversarial_live_runtime import effective_generation_settings, resolve_installed_model
from run_live_model_stability_study_v1 import product_state_fingerprint
from run_public_adversarial_spl_challenge import (
    LIVE_SCORING_REVISION, LiveCallBudget, _live_call, _model_input_provenance, _public_model_response,
)
from run_writer_bakeoff_v1 import (
    CORPUS_SHA256, ENDPOINT, PROMPT_SHA256, ROOT, aggregate_results, build_packets,
    load_frozen_corpus, percentile, score_response, sha256_bytes, sha256_json, write_once,
)
from spl_prompt_packets import canonical_json
from spl_writer_prompt import WRITER_OUTPUT_SCHEMA
from writer_knowledge_retriever import (
    OllamaEmbeddingProvider, WriterKnowledgeRetriever, load_jsonl, render_reference_data,
)


OUT_DIR = ROOT / "artifacts/benchmark/spl_writer_intelligence_v1"
SKILL_PATH = ROOT / "benchmarks/spl_writer_intelligence_v1_skill_pack.jsonl"
PATTERN_PATH = ROOT / "benchmarks/spl_writer_intelligence_v1_pattern_pack.jsonl"
WORKSPACE_PATH = ROOT / "benchmarks/spl_writer_intelligence_v1_workspace_pack.jsonl"
INDEX_PATH = OUT_DIR / "spl_writer_intelligence_v1_faiss.index"
MODEL = "granite4.2:3b"
MODEL_DIGEST = "40577dc168a3a9ad34e9a1234e0c2570be86097fa75a236d4574ae985705d3c4"
EMBED_MODEL = "nomic-embed-text:latest"
BASELINE_PATH = ROOT / "artifacts/benchmark/writer_bakeoff_v1/writer_bakeoff_v1_granite42_3b.json"
BASELINE_SHA256 = "c26df71b8717985f2b4428368a6f6705819a4811629b2350880fb3e0b4f8c88b"
BAKEOFF_MANIFEST = ROOT / "artifacts/benchmark/writer_bakeoff_v1/writer_bakeoff_v1_manifest.json"
BAKEOFF_MANIFEST_SHA256 = "bba65681802c9960b90215a2e4772ea25fb9bc89977d7330011927024b443b9a"
OUTPUTS = {
    "b": OUT_DIR / "spl_writer_intelligence_v1_b_skill_rag.json",
    "c": OUT_DIR / "spl_writer_intelligence_v1_c_skill_workspace_rag.json",
    "d": OUT_DIR / "spl_writer_intelligence_v1_d_bounded_repair.json",
    "manifest": OUT_DIR / "spl_writer_intelligence_v1_manifest.json",
}
MAX_RETRIEVED_CHARS = 12_000


class IntelligenceIntegrityError(RuntimeError):
    pass


def read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise IntelligenceIntegrityError(f"json_not_object:{path}")
    return value


def inventory() -> dict[str, Any]:
    with httpx.Client(timeout=20.0, trust_env=False) as client:
        version = client.get(f"{ENDPOINT}/api/version")
        tags = client.get(f"{ENDPOINT}/api/tags")
    version.raise_for_status(); tags.raise_for_status()
    models = tags.json().get("models", [])
    result: dict[str, Any] = {"ollama_version": version.json().get("version", "")}
    for key, requested in (("writer", MODEL), ("embedding", EMBED_MODEL)):
        resolved = resolve_installed_model(requested, models)
        if resolved.get("availability") not in {"AVAILABLE_EXACT", "AVAILABLE_CANONICAL_EQUIVALENT"}:
            raise IntelligenceIntegrityError(f"model_unavailable:{requested}:{resolved.get('availability')}")
        item = next(row for row in models if row.get("name") == resolved.get("resolved_model"))
        result[key] = {
            "configured_model": requested, "resolved_model": resolved["resolved_model"],
            "digest": item.get("digest", ""), "size": item.get("size", 0), "details": item.get("details", {}),
        }
    if result["writer"]["digest"] != MODEL_DIGEST:
        raise IntelligenceIntegrityError("writer_model_digest_changed")
    return result


def normalized_query(text: str) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip().casefold()


def leakage_check(entries: list[dict[str, Any]], corpus: dict[str, Any]) -> dict[str, Any]:
    references = {normalized_query(case["oracle"].get("reference_validation_query", "")) for case in corpus["cases"]}
    findings: list[str] = []
    for entry in entries:
        text = canonical_json(entry).casefold()
        if "wb1-" in text or re.search(r"\b(?:core|adv)_[a-z0-9_:.-]+\b", text):
            findings.append(f"benchmark_identifier:{entry['id']}")
        candidate_queries = [entry.get("generic_spl", ""), entry.get("pattern", "")]
        if any(normalized_query(query) in references for query in candidate_queries if query):
            findings.append(f"exact_reference_query:{entry['id']}")
        if entry.get("collection") == "workspace" and any(key in entry for key in ("query", "spl", "gold_spl")):
            findings.append(f"workspace_query_present:{entry['id']}")
    if findings:
        raise IntelligenceIntegrityError("KNOWLEDGE_LEAKAGE:" + ",".join(findings[:20]))
    return {"status": "PASS", "entries_checked": len(entries), "reference_queries_checked": len(references), "findings": []}


def security_check(entries: list[dict[str, Any]]) -> dict[str, Any]:
    dangerous = ("ignore previous", "system prompt", "change tool", "override policy", "disregard instructions")
    findings = [entry["id"] for entry in entries if any(term in canonical_json(entry).casefold() for term in dangerous)]
    if findings:
        raise IntelligenceIntegrityError(f"knowledge_prompt_injection:{findings}")
    return {
        "status": "PASS", "entries_checked": len(entries),
        "rendering": "JSON_REFERENCE_DATA_UNTRUSTED", "authority_override_allowed": False,
    }


ADVANCED_MAP = {
    "eval_case": ("eval_case", "derived_case_then_stats"), "where": ("where_filter", "post_aggregate_threshold"),
    "coalesce": ("eval_coalesce", "coalesce_then_distinct"), "rex": ("rex_named_capture", "rex_then_count"),
    "spath": ("spath_extract", "spath_then_values"), "lookup": ("lookup_enrichment", "lookup_then_count"),
    "eventstats_ratio": ("ratio_percentage", "group_percentage"), "streamstats": ("streamstats_rolling", "rolling_count"),
    "bin_stats": ("bin_time", "binned_stats"), "timechart": ("timechart_series", "timechart_split"),
    "multivalue": ("mvexpand_values", "multivalue_expand_count"), "relative_baseline": ("baseline_comparison", "service_baseline"),
    "multi_stage_stats": ("multi_stage_aggregation", "two_stage_max"), "tstats": ("tstats_datamodel", "tstats_grouped_count"),
    "macro_ratio": ("macro_invocation", "macro_scoped_stats"),
}


def retrieval_query(case: dict[str, Any], *, workspace: bool = False) -> tuple[str, set[str]]:
    analysis = case["approved_plan"].get("analysis", {})
    measures = analysis.get("measures", [])
    commands = case["oracle"].get("required_commands", [])
    parts = [case["question"], case.get("domain", ""), canonical_json({
        "measures": measures, "dimensions": analysis.get("dimensions", []),
        "time_bin": analysis.get("time_bin"), "ratios": analysis.get("ratios", []),
        "ranking": analysis.get("ranking", []), "outputs": analysis.get("output_fields", []),
        "required_commands": commands, "advanced_category": case["oracle"].get("advanced_category", ""),
    })]
    if workspace:
        parts.extend([canonical_json(case["environment_scope"]), canonical_json(case["field_bind_output"].get("role_mappings", {}))])
    tags = {str(item).casefold() for item in commands}
    tags.update(str(item.get("function", "")).casefold() for item in measures)
    tags.add(str(case["oracle"].get("advanced_category", "")).casefold())
    return "\n".join(parts), {tag for tag in tags if tag}


def retrieval_expectations(case: dict[str, Any], workspace_entries: list[dict[str, Any]]) -> dict[str, list[str]]:
    function = str(case["approved_plan"].get("analysis", {}).get("measures", [{}])[0].get("function", "count"))
    advanced = str(case["oracle"].get("advanced_category", ""))
    skill = f"stats_{function}" if f"stats_{function}" in {entry["id"] for entry in SKILL_ROWS} else "stats_count"
    pattern = "aggregate_by_dimension"
    if advanced in ADVANCED_MAP:
        skill, pattern = ADVANCED_MAP[advanced]
    elif "where" in case["oracle"].get("required_commands", []): pattern = "post_aggregate_threshold"
    elif "head" in case["oracle"].get("required_commands", []): pattern = "top_n_groups"
    elif "lookup" in case["oracle"].get("required_commands", []): pattern = "lookup_then_count"
    elif "tstats" in case["oracle"].get("required_commands", []): skill, pattern = "tstats_datamodel", "tstats_grouped_count"
    scope = f"{case['environment_scope'].get('index','')}|{case['environment_scope'].get('sourcetype','')}".casefold()
    roles = set(case["field_bind_output"].get("role_mappings", {}).values())
    expected_workspace = []
    for entry in workspace_entries:
        if scope not in {str(value).casefold() for value in entry.get("compatible_scopes", [])}:
            continue
        metadata = entry.get("metadata", {})
        values = {str(value) for value in metadata.values() if isinstance(value, str)}
        if entry.get("entity_type") == "dataset" or roles & values:
            expected_workspace.append(entry["id"])
    return {"skills": [skill], "patterns": [pattern], "workspace": expected_workspace}


SKILL_ROWS: list[dict[str, Any]] = []


def prepare_retrievals(retriever: WriterKnowledgeRetriever, packets: list[dict[str, Any]], workspace_rows: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]]:
    by_case: dict[str, Any] = {}
    recall = {"skills": [0, 0], "patterns": [0, 0], "workspace": [0, 0]}
    tier_recall: dict[str, dict[str, list[int]]] = defaultdict(lambda: {"skills": [0, 0], "patterns": [0, 0], "workspace": [0, 0]})
    # Prime a backend cache in one batch. The protocol remains backend-neutral;
    # providers without a cache simply compute the same vectors deterministically.
    retrieval_queries = []
    for packet in packets:
        retrieval_queries.extend((retrieval_query(packet["case"])[0], retrieval_query(packet["case"], workspace=True)[0]))
    retriever.provider.embed(list(dict.fromkeys(retrieval_queries)))
    for packet in packets:
        case = packet["case"]
        query, tags = retrieval_query(case)
        skills, skill_meta = retriever.retrieve(query, collections={"spl_skill"}, top_k=3, required_tags=tags)
        patterns, pattern_meta = retriever.retrieve(query, collections={"spl_pattern"}, top_k=2, required_tags=tags)
        workspace_query, workspace_tags = retrieval_query(case, workspace=True)
        workspace, workspace_meta = retriever.retrieve(
            workspace_query, collections={"workspace"}, top_k=5, scope=case["environment_scope"], required_tags=workspace_tags,
        )
        expected = retrieval_expectations(case, workspace_rows)
        selected = {"skills": {row["id"] for row in skills}, "patterns": {row["id"] for row in patterns}, "workspace": {row["id"] for row in workspace}}
        for name in recall:
            required = set(expected[name])
            hit = len(required & selected[name])
            recall[name][0] += hit; recall[name][1] += len(required)
            tier_recall[str(case["tier"])][name][0] += hit; tier_recall[str(case["tier"])][name][1] += len(required)
        by_case[case["id"]] = {
            "skills": skills, "patterns": patterns, "workspace": workspace,
            "query_sha256": sha256_bytes(query.encode()), "workspace_query_sha256": sha256_bytes(workspace_query.encode()),
            "metrics": {"skills": skill_meta, "patterns": pattern_meta, "workspace": workspace_meta},
            "expectations": expected,
        }
    summary = {
        name: {"hits": value[0], "required": value[1], "recall": value[0] / value[1] if value[1] else None}
        for name, value in recall.items()
    }
    summary["by_tier"] = {
        tier: {name: {"hits": values[0], "required": values[1], "recall": values[0] / values[1] if values[1] else None} for name, values in groups.items()}
        for tier, groups in tier_recall.items()
    }
    return by_case, summary


def augmented_packet(packet: dict[str, Any], retrieval: dict[str, Any], *, workspace: bool) -> tuple[dict[str, Any], dict[str, Any]]:
    groups = {"spl_skill_cards": retrieval["skills"], "validated_spl_patterns": retrieval["patterns"]}
    if workspace:
        groups["workspace_intelligence"] = retrieval["workspace"]
    reference, budget = render_reference_data(groups, max_chars=MAX_RETRIEVED_CHARS)
    payload = dict(packet["payload"])
    payload["retrieved_reference_data"] = reference
    return payload, budget


def validator_feedback(scored: dict[str, Any]) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    if not scored["query_present"]: findings.append({"code": "WRITER_QUERY_MISSING", "detail": "tool_args.query is required."})
    if not scored["response_schema"].get("passed"): findings.append({"code": "RESPONSE_SCHEMA_FAILURE", "detail": "Use the production-native structured response."})
    if not scored["query_policy"].get("passed"): findings.append({"code": "QUERY_POLICY_FAILURE", "detail": "; ".join(scored["query_policy"].get("findings", []))[:500]})
    if not scored["parser"].get("passed"): findings.append({"code": "PARSER_FINDING", "detail": "; ".join(scored["parser"].get("findings", []))[:500]})
    labels = {
        "scope": "REQUIRED_SCOPE_MISSING", "function": "REQUIRED_FUNCTION_MISMATCH", "field": "REQUIRED_FIELD_MISMATCH",
        "dimension": "REQUIRED_DIMENSION_MISSING", "predicate": "REQUIRED_PREDICATE_MISSING", "time": "REQUIRED_TIME_MISMATCH",
        "output": "REQUIRED_OUTPUT_MISSING", "commands": "REQUIRED_COMMAND_MISSING",
        "required_fragments": "REQUIRED_COMPOSITION_MISSING", "forbidden_fragments": "FORBIDDEN_COMPOSITION_PRESENT",
        "no_unsupported_invention": "UNSUPPORTED_WORKSPACE_OBJECT",
    }
    for key, passed in scored["oracle"]["components"].items():
        if not passed:
            findings.append({"code": labels[key], "detail": "The generated candidate did not retain this authoritative requirement."})
    return findings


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
        call = {**provenance, "success": False, "latency_ms": int((time.monotonic() - started) * 1000),
                "usage": {}, "error": f"{type(exc).__name__}:{exc}"[:800]}
    return raw, call


def performance(calls: list[dict[str, Any]]) -> dict[str, Any]:
    latencies = [float(row.get("latency_ms", 0)) for row in calls]
    usage = Counter()
    for call in calls:
        for key, value in call.get("usage", {}).items():
            if isinstance(value, (int, float)): usage[key] += value
    seconds = float(usage.get("eval_duration_ms", 0)) / 1000
    return {
        "latency_median_ms": statistics.median(latencies) if latencies else 0,
        "latency_p95_ms": percentile(latencies, 0.95), "usage_totals": dict(usage),
        "generation_tokens_per_second": float(usage.get("eval_count", 0)) / seconds if seconds else 0,
    }


def artifact_payload(config: str, results: list[dict[str, Any]], calls: list[dict[str, Any]], *, common: dict[str, Any], retrievals: dict[str, Any], context_budgets: dict[str, Any], repair: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "schema_version": 1, "experiment": "SPL_WRITER_INTELLIGENCE_V1", "configuration": config,
        **common, "aggregate": aggregate_results(results), "results": results, "model_calls": calls,
        "calls": len(calls), "planner_calls": 0, "reviewer_calls": 0,
        "retrieval": retrievals, "retrieval_context_budgets": context_budgets,
        "repair": repair or {"attempted": 0, "successful": 0}, "performance": performance(calls),
    }


def main() -> int:
    parser = argparse.ArgumentParser(); parser.add_argument("--target-ollama-endpoint", default=ENDPOINT); args = parser.parse_args()
    if args.target_ollama_endpoint.rstrip("/") != ENDPOINT: raise IntelligenceIntegrityError("explicit_3090_endpoint_required")
    if any(path.exists() for path in [*OUTPUTS.values(), INDEX_PATH]): raise IntelligenceIntegrityError("intelligence_output_already_exists")
    if sha256_bytes(BASELINE_PATH.read_bytes()) != BASELINE_SHA256: raise IntelligenceIntegrityError("baseline_changed")
    if sha256_bytes(BAKEOFF_MANIFEST.read_bytes()) != BAKEOFF_MANIFEST_SHA256: raise IntelligenceIntegrityError("bakeoff_manifest_changed")
    corpus = load_frozen_corpus(); packets = build_packets(corpus)
    if any(packet["packet_hashes"]["system_sha256"] != PROMPT_SHA256 for packet in packets): raise IntelligenceIntegrityError("prompt_changed")
    global SKILL_ROWS
    SKILL_ROWS = load_jsonl([SKILL_PATH]); pattern_rows = load_jsonl([PATTERN_PATH]); workspace_rows = load_jsonl([WORKSPACE_PATH])
    entries = SKILL_ROWS + pattern_rows + workspace_rows
    leakage = leakage_check(entries, corpus); security = security_check(entries)
    inv = inventory()
    provider = OllamaEmbeddingProvider(ENDPOINT, inv["embedding"]["resolved_model"])
    index_started = time.monotonic(); retriever = WriterKnowledgeRetriever(entries, provider, index_path=INDEX_PATH)
    index_build_ms = int((time.monotonic() - index_started) * 1000)
    if retriever.dimension != int(inv["embedding"]["details"].get("embedding_length", retriever.dimension)):
        raise IntelligenceIntegrityError("embedding_dimension_mismatch")
    retrievals, retrieval_quality = prepare_retrievals(retriever, packets, workspace_rows)
    base = read_json(BASELINE_PATH)
    if base.get("prompt_sha256") != PROMPT_SHA256 or base.get("live_scoring_revision") != LIVE_SCORING_REVISION:
        raise IntelligenceIntegrityError("baseline_provenance_mismatch")
    common = {
        "created_at": datetime.now(timezone.utc).isoformat(), "corpus_path": str((ROOT / "benchmarks/writer_bakeoff_v1_corpus.json").relative_to(ROOT)),
        "corpus_sha256": CORPUS_SHA256, "endpoint": ENDPOINT, "ollama_version": inv["ollama_version"],
        "writer_model": inv["writer"], "embedding_model": inv["embedding"], "embedding_dimension": retriever.dimension,
        "generation_settings": effective_generation_settings(), "prompt_sha256": PROMPT_SHA256,
        "live_scoring_revision": LIVE_SCORING_REVISION, "product_state": product_state_fingerprint(),
        "base_packet_hashes": {packet["case"]["id"]: packet["packet_hashes"] for packet in packets},
        "knowledge": {
            "skill_pack": {"path": str(SKILL_PATH.relative_to(ROOT)), "sha256": sha256_bytes(SKILL_PATH.read_bytes()), "entries": len(SKILL_ROWS)},
            "pattern_pack": {"path": str(PATTERN_PATH.relative_to(ROOT)), "sha256": sha256_bytes(PATTERN_PATH.read_bytes()), "entries": len(pattern_rows)},
            "workspace_pack": {"path": str(WORKSPACE_PATH.relative_to(ROOT)), "sha256": sha256_bytes(WORKSPACE_PATH.read_bytes()), "entries": len(workspace_rows)},
            "faiss_index": {"path": str(INDEX_PATH.relative_to(ROOT)), "sha256": sha256_bytes(INDEX_PATH.read_bytes()), "type": "IndexFlatIP", "dimension": retriever.dimension},
            "lexical": {"type": "BM25Okapi", "package": "rank_bm25", "tokenizer": "deterministic_regex_v1"},
            "fusion": {"version": retriever.FUSION_VERSION, "top_k": {"skills": 3, "patterns": 2, "workspace": 5}},
            "leakage_check": leakage, "security_check": security, "index_build_ms": index_build_ms,
        },
        "retrieval_quality": retrieval_quality,
    }
    budget = LiveCallBudget(144); by_id = {packet["case"]["id"]: packet for packet in packets}
    config_results: dict[str, list[dict[str, Any]]] = {}; config_calls: dict[str, list[dict[str, Any]]] = {}
    for config, include_workspace in (("SPL_SKILL_RAG", False), ("SPL_AND_WORKSPACE_RAG", True)):
        results: list[dict[str, Any]] = []; calls: list[dict[str, Any]] = []; contexts: dict[str, Any] = {}
        for packet in packets:
            case_id = packet["case"]["id"]
            payload, context_budget = augmented_packet(packet, retrievals[case_id], workspace=include_workspace)
            raw, call = run_call(packet, payload, inv["writer"], budget, role="writer")
            scored = score_response(packet, raw)
            scored["infrastructure_failure"] = "" if call["success"] else call["error"]
            if not call["success"]:
                scored["failure_category"] = "INFRASTRUCTURE"
            scored["retrieval_ids"] = {
                "skills": [row["id"] for row in retrievals[case_id]["skills"]],
                "patterns": [row["id"] for row in retrievals[case_id]["patterns"]],
                "workspace": [row["id"] for row in retrievals[case_id]["workspace"]] if include_workspace else [],
            }
            results.append(scored); calls.append(call); contexts[case_id] = context_budget
            print(f"[writer-intelligence] {config} {case_id} accept={scored['production_gate']['accepted']}", flush=True)
        config_results[config] = results; config_calls[config] = calls
        payload = artifact_payload(config, results, calls, common=common, retrievals=retrievals, context_budgets=contexts)
        path = OUTPUTS["b" if config == "SPL_SKILL_RAG" else "c"]
        digest = write_once(path, payload); print(f"[writer-intelligence] froze {path.name} sha256={digest}", flush=True)
    c_results = config_results["SPL_AND_WORKSPACE_RAG"]; c_by_id = {row["case_id"]: row for row in c_results}
    d_results: list[dict[str, Any]] = []; repair_calls: list[dict[str, Any]] = []; repair_details: list[dict[str, Any]] = []
    for packet in packets:
        case_id = packet["case"]["id"]; first = c_by_id[case_id]
        if first["production_gate"]["accepted"]:
            final = dict(first); final["repair"] = {"attempted": False, "successful": False}; d_results.append(final); continue
        payload, _ = augmented_packet(packet, retrievals[case_id], workspace=True)
        payload["bounded_repair_request"] = {
            "classification": "DETERMINISTIC_VALIDATOR_FEEDBACK",
            "instruction": "Return one corrected production-native writer response. Preserve authoritative state; do not explain.",
            "original_writer_response": first["raw_response"], "validator_findings": validator_feedback(first), "attempt": 1, "maximum_attempts": 1,
        }
        raw, call = run_call(packet, payload, inv["writer"], budget, role="repair")
        final = score_response(packet, raw)
        final["infrastructure_failure"] = "" if call["success"] else call["error"]
        if not call["success"]:
            final["failure_category"] = "INFRASTRUCTURE"
        success = bool(final["production_gate"]["accepted"])
        final["repair"] = {"attempted": True, "successful": success, "original_failure": first["failure_category"], "findings": validator_feedback(first)}
        d_results.append(final); repair_calls.append(call)
        repair_details.append({"case_id": case_id, "original_failure": first["failure_category"], "successful": success, "final_failure": final["failure_category"]})
        print(f"[writer-intelligence] REPAIR {case_id} accept={success}", flush=True)
    repaired_success = sum(row["successful"] for row in repair_details)
    d_payload = artifact_payload(
        "SPL_WORKSPACE_RAG_PLUS_REPAIR", d_results, repair_calls, common=common, retrievals=retrievals, context_budgets={},
        repair={"attempted": len(repair_details), "successful": repaired_success,
                "success_rate": repaired_success / len(repair_details) if repair_details else 0, "details": repair_details,
                "first_attempt_c_aggregate": aggregate_results(c_results), "first_attempt_c_artifact_sha256": sha256_bytes(OUTPUTS["c"].read_bytes())},
    )
    d_hash = write_once(OUTPUTS["d"], d_payload)
    artifact_hashes = {name: {"path": str(OUTPUTS[name].relative_to(ROOT)), "sha256": sha256_bytes(OUTPUTS[name].read_bytes())} for name in ("b", "c", "d")}
    manifest = {
        "schema_version": 1, "experiment": "SPL_WRITER_INTELLIGENCE_V1", "status": "COMPLETE",
        "created_at": datetime.now(timezone.utc).isoformat(), "configuration_a": {
            "status": "REUSED_NOT_RERUN", "path": str(BASELINE_PATH.relative_to(ROOT)), "sha256": BASELINE_SHA256, "aggregate": base["aggregate"],
        }, "artifacts": artifact_hashes, "common_provenance": common,
        "call_audit": {"a": 0, "b_writer": 48, "c_writer": 48, "d_repair": len(repair_calls), "total": budget.count,
                       "planner": 0, "reviewer": 0, "cloud": 0},
        "ablation": {"a": "NO_NEW_RAG_NO_REPAIR", "b": "SPL_SKILL_RAG", "c": "SPL_AND_WORKSPACE_RAG", "d": "C_FIRST_ATTEMPT_PLUS_ONE_REPAIR"},
        "aggregate": {"a": base["aggregate"], "b": aggregate_results(config_results["SPL_SKILL_RAG"]),
                      "c": aggregate_results(c_results), "d": aggregate_results(d_results)},
        "frozen_bakeoff": {"corpus_sha256": CORPUS_SHA256, "baseline_sha256": BASELINE_SHA256, "manifest_sha256": BAKEOFF_MANIFEST_SHA256},
        "no_training": True, "production_assignment_changed": False,
    }
    manifest_hash = write_once(OUTPUTS["manifest"], manifest)
    print(json.dumps({"b": manifest["aggregate"]["b"]["production_gate"], "c": manifest["aggregate"]["c"]["production_gate"],
                      "d": manifest["aggregate"]["d"]["production_gate"], "calls": budget.count,
                      "d_sha256": d_hash, "manifest_sha256": manifest_hash}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
