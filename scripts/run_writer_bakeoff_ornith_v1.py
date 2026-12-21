#!/usr/bin/env python3
"""Run the frozen Broad SPL Writer Bakeoff V1 for Ornith 1.5.

Stage 1 measures native capability. Stage 2 replays the frozen Writer
Intelligence selections only for candidates that cross the predeclared gate.
No planner, reviewer, embedding, retrieval-selection, or training work occurs.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

import httpx

from analyst_requirements import compact_contract
from public_adversarial_live_runtime import resolve_installed_model
from run_live_model_stability_study_v1 import product_state_fingerprint
from run_public_adversarial_spl_challenge import LiveCallBudget, normalize_live_writer_response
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
from runtime_config import DEFAULT_MODEL_QUERY_WRITER, get_model_assignment


EXPERIMENT = "WRITER_BAKEOFF_ORNITH_V1"
OUT_DIR = ROOT / "artifacts/benchmark/writer_bakeoff_ornith_v1"
BROAD_MANIFEST = ROOT / "artifacts/benchmark/writer_bakeoff_v1/writer_bakeoff_v1_manifest.json"
BROAD_MANIFEST_SHA256 = "bba65681802c9960b90215a2e4772ea25fb9bc89977d7330011927024b443b9a"
STARCODER_MANIFEST = ROOT / "artifacts/benchmark/writer_bakeoff_starcoder2_v1/writer_bakeoff_starcoder2_v1_manifest.json"
STARCODER_MANIFEST_SHA256 = "03e7cac01dc4b50aafc2b46ae6092b2a58875aa9b56a35536e95c47439654b4f"
INTELLIGENCE_MANIFEST = ROOT / "artifacts/benchmark/spl_writer_intelligence_v1/spl_writer_intelligence_v1_manifest.json"
INTELLIGENCE_MANIFEST_SHA256 = "52a0d3c2a5e666b2b787dadb7b34b393972b181c67d04ee82df911a6bea0b1ba"
GRANITE30B_MANIFEST = ROOT / "artifacts/benchmark/spl_writer_intelligence_v1/granite30b_v3_capacity_manifest.json"
GRANITE30B_MANIFEST_SHA256 = "dfd9d134fb0f2f74cdc0030fce4f5221a82189ebbecf8e522d79ac7b642bb657"
GRANITE8B_PARITY_MANIFEST = ROOT / "artifacts/benchmark/spl_writer_intelligence_v1/granite8b_thinkfalse_parity_v2_manifest.json"
GRANITE8B_PARITY_MANIFEST_SHA256 = "7ac9648a672ed0ef3005ca7a1a7388c0d7c486fa975dcb2fc649e73c1523e09a"
RETRIEVAL_SELECTION_SHA256 = "9f764610dcf854186cb7c5930bf7971e8dd2754d1608dfbe8b16688cec28b542"


@dataclass(frozen=True)
class Candidate:
    key: str
    requested_identity: str
    resolved_tag: str
    digest: str
    label: str


CANDIDATES = (
    Candidate(
        key="9b",
        requested_identity="Ornith-1.5-9B-GGUF:Q8_0",
        resolved_tag="hf.co/ornith-ai/Ornith-1.5-9B-GGUF:Q8_0",
        digest="4c5b5d17a0e9949ad1d3ad4579401e14dfc97a297b5690286d247acd01926579",
        label="Ornith 1.5 9B Q8_0",
    ),
    Candidate(
        key="35b",
        requested_identity="Ornith-1.5-35B-A3B-GGUF:Q4_K_M",
        resolved_tag="hf.co/ornith-ai/Ornith-1.5-35B-A3B-GGUF:Q4_K_M",
        digest="e418857d056538b10aaffb08e62148e1841fed50ed8c0ba44b6d2de0036e332e",
        label="Ornith 1.5 35B-A3B Q4_K_M",
    ),
)

SERVING_PROFILE = {
    **runner.SERVING_PROFILE,
    "profile": "ORNITH_V1_NATIVE_DEFAULT_THINKING",
    "num_ctx": 16_384,
    "num_predict": 4_096,
    "keep_alive": "10m",
    "timeout_seconds": 600,
    "max_concurrency": 1,
    "temperature": 0.0,
    "seed": 17,
    "thinking_control": "default",
}

OUTPUTS = {
    "9b_native": OUT_DIR / "writer_bakeoff_ornith_v1_9b_native.json",
    "9b_b": OUT_DIR / "writer_bakeoff_ornith_v1_9b_skill_rag.json",
    "9b_c": OUT_DIR / "writer_bakeoff_ornith_v1_9b_workspace_rag.json",
    "9b_d": OUT_DIR / "writer_bakeoff_ornith_v1_9b_repair.json",
    "35b_native": OUT_DIR / "writer_bakeoff_ornith_v1_35b_a3b_native.json",
    "35b_b": OUT_DIR / "writer_bakeoff_ornith_v1_35b_skill_rag.json",
    "35b_c": OUT_DIR / "writer_bakeoff_ornith_v1_35b_workspace_rag.json",
    "35b_d": OUT_DIR / "writer_bakeoff_ornith_v1_35b_repair.json",
    "manifest": OUT_DIR / "writer_bakeoff_ornith_v1_manifest.json",
}


class OrnithIntegrityError(RuntimeError):
    pass


def read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise OrnithIntegrityError(f"json_not_object:{path}")
    return value


def verify_historical_artifacts() -> dict[str, dict[str, str]]:
    expected = {
        "broad_writer_bakeoff_v1": (BROAD_MANIFEST, BROAD_MANIFEST_SHA256),
        "starcoder2_bakeoff_v1": (STARCODER_MANIFEST, STARCODER_MANIFEST_SHA256),
        "writer_intelligence_v1": (INTELLIGENCE_MANIFEST, INTELLIGENCE_MANIFEST_SHA256),
        "granite30b_v3": (GRANITE30B_MANIFEST, GRANITE30B_MANIFEST_SHA256),
        "granite8b_thinkfalse_parity_v2": (GRANITE8B_PARITY_MANIFEST, GRANITE8B_PARITY_MANIFEST_SHA256),
    }
    verified: dict[str, dict[str, str]] = {}
    for key, (path, digest) in expected.items():
        actual = sha256_bytes(path.read_bytes())
        if actual != digest:
            raise OrnithIntegrityError(f"historical_artifact_changed:{key}:{actual}")
        verified[key] = {"path": str(path.relative_to(ROOT)), "sha256": actual}
    return verified


def verify_inputs() -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any], dict[str, Any]]:
    packets, archived_b, archived_c, replay, frozen = runner.v1.verify_inputs()
    broad = read_json(BROAD_MANIFEST)
    if CORPUS_SHA256 != "f2a0215c6f9db1f9cc01c3d3d5abcd4f9b7a5abd521913913e559931f564efe2":
        raise OrnithIntegrityError("BAKEOFF_INPUT_CHANGED:corpus")
    if PROMPT_SHA256 != "4cace8fdef64e46dcce84b1837b267b5fa501bbec3e88bfdc01d32fc794b20b1":
        raise OrnithIntegrityError("BAKEOFF_INPUT_CHANGED:prompt")
    packet_hashes = {packet["case"]["id"]: packet["packet_hashes"] for packet in packets}
    if packet_hashes != broad.get("packet_identity"):
        raise OrnithIntegrityError("BAKEOFF_INPUT_CHANGED:packet_identity")
    if replay["identity"].get("retrieval_selection_sha256") != RETRIEVAL_SELECTION_SHA256:
        raise OrnithIntegrityError("BAKEOFF_INPUT_CHANGED:retrieval_selection")
    if replay["identity"].get("embedding_calls") != 0:
        raise OrnithIntegrityError("unexpected_embedding_calls")
    if archived_b["retrieval"] != archived_c["retrieval"]:
        raise OrnithIntegrityError("frozen_retrieval_archives_differ")
    return packets, archived_c, replay, frozen


def fetch_inventory() -> dict[str, Any]:
    with httpx.Client(timeout=60.0, trust_env=False) as client:
        version_response = client.get(f"{ENDPOINT}/api/version")
        tags_response = client.get(f"{ENDPOINT}/api/tags")
        version_response.raise_for_status()
        tags_response.raise_for_status()
        rows = tags_response.json().get("models", [])
        result: dict[str, Any] = {}
        for candidate in CANDIDATES:
            resolution = resolve_installed_model(candidate.resolved_tag, rows)
            if resolution.get("availability") != "AVAILABLE_EXACT":
                result[candidate.key] = {
                    "requested_identity": candidate.requested_identity,
                    "requested_tag": candidate.resolved_tag,
                    "status": "CANDIDATE_UNAVAILABLE",
                    "availability": resolution.get("availability"),
                }
                continue
            row = next(item for item in rows if item.get("name") == resolution.get("resolved_model"))
            if row.get("digest") != candidate.digest:
                raise OrnithIntegrityError(f"candidate_digest_changed:{candidate.key}:{row.get('digest')}")
            show = client.post(f"{ENDPOINT}/api/show", json={"model": candidate.resolved_tag})
            show.raise_for_status()
            shown = show.json()
            model_info = shown.get("model_info", {})
            result[candidate.key] = {
                "requested_identity": candidate.requested_identity,
                "requested_tag": candidate.resolved_tag,
                "resolved_model": row.get("name"),
                "status": "AVAILABLE_EXACT",
                "availability": resolution.get("availability"),
                "digest": row.get("digest"),
                "size": row.get("size", 0),
                "details": shown.get("details", row.get("details", {})),
                "capabilities": shown.get("capabilities", row.get("capabilities", [])),
                "model_info": {
                    key: value for key, value in model_info.items()
                    if key.startswith("general.") or any(token in key for token in ("context_length", "expert_count", "expert_used_count"))
                },
                "publisher": "ornith-ai",
                "license": model_info.get("general.license", ""),
                "license_link": model_info.get("general.license.link", ""),
            }
    return {"ollama_version": version_response.json().get("version", ""), "models": result}


def configure_runner(candidate: Candidate, *, thinking_control: str = "default") -> None:
    runner.MODEL = candidate.resolved_tag
    runner.MODEL_DIGEST = candidate.digest
    runner.EXPERIMENT = EXPERIMENT
    runner.RUN_LABEL = f"ornith-{candidate.key}"
    runner.SERVING_PROFILE = dict(SERVING_PROFILE) | {
        "thinking_control": thinking_control,
        "profile": "ORNITH_V1_DEFAULT" if thinking_control == "default" else "ORNITH_V1_BOUNDED_THINKING_DISABLED_FALLBACK",
    }


def run_config(
    *,
    candidate: Candidate,
    stage: str,
    packets: list[dict[str, Any]],
    retrievals: dict[str, Any],
    mode: str,
    model: dict[str, Any],
    budget: LiveCallBudget,
) -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    calls: list[dict[str, Any]] = []
    contexts: dict[str, Any] = {}
    consecutive_transport = 0
    consecutive_unusable = 0
    unstable_reason = ""
    for packet in packets:
        case_id = packet["case"]["id"]
        if mode == "native":
            payload = packet["payload"]
            context = {"chars": 0, "approx_tokens": 0, "max_chars": 0}
        else:
            payload, context = augmented_packet(packet, retrievals[case_id], workspace=mode == "workspace")
        raw, call = runner.call_30b(
            case_id=case_id,
            role="writer",
            system=packet["system_prompt"],
            payload=payload,
            model=model,
            contract=compact_contract(packet["case"]["analyst_requirement_contract"]),
            budget=budget,
        )
        scored = runner.score_call(packet, raw, call)
        scored["retrieval_ids"] = {
            "skills": [] if mode == "native" else [row["id"] for row in retrievals[case_id]["skills"]],
            "patterns": [] if mode == "native" else [row["id"] for row in retrievals[case_id]["patterns"]],
            "workspace": [row["id"] for row in retrievals[case_id]["workspace"]] if mode == "workspace" else [],
        }
        results.append(scored)
        calls.append(call)
        contexts[case_id] = context
        transport = bool(call.get("transport_success"))
        usable = bool(transport and call.get("structured_parse_success") and scored.get("query_present"))
        consecutive_transport = 0 if transport else consecutive_transport + 1
        consecutive_unusable = 0 if usable else consecutive_unusable + 1
        print(
            f"[ornith-{candidate.key}] {stage} {case_id} transport={transport} usable={usable} accept={scored['production_gate']['accepted']}",
            flush=True,
        )
        if consecutive_transport >= SERVING_PROFILE["transport_circuit_breaker"]:
            unstable_reason = "TWO_CONSECUTIVE_TRANSPORT_FAILURES"
            break
        if consecutive_unusable >= SERVING_PROFILE["unusable_response_circuit_breaker"]:
            unstable_reason = "TWO_CONSECUTIVE_UNUSABLE_RESPONSES"
            break
    return {
        "results": results,
        "calls": calls,
        "contexts": contexts,
        "complete": len(results) == len(packets),
        "unstable_reason": unstable_reason,
    }


def bounded_thinking_qualification(
    *, candidate: Candidate, packets: list[dict[str, Any]], model: dict[str, Any], budget: LiveCallBudget,
) -> dict[str, Any]:
    configure_runner(candidate, thinking_control="disabled")
    payload = runner.generic_qualification_payload()
    raw, call = runner.call_30b(
        case_id=f"ornith_{candidate.key}_thinking_fallback_qualification",
        role="writer",
        system=packets[0]["system_prompt"],
        payload=payload,
        model=model,
        contract=payload["analyst_requirement_contract"],
        budget=budget,
    )
    normalized = normalize_live_writer_response(raw).get("normalized_writer_candidate", {})
    tool_args = normalized.get("tool_args", {}) if isinstance(normalized, dict) else {}
    query = str(tool_args.get("query", "")).strip() if isinstance(tool_args, dict) else ""
    passed = bool(call.get("transport_success") and call.get("structured_parse_success") and query)
    return {
        "classification": "BOUNDED_SERVING_QUALIFICATION_AFTER_DEFAULT_UNUSABLE",
        "passed": passed,
        "call": call,
        "raw_response": raw,
        "normalized_query_present": bool(query),
        "selected_profile_after_qualification": "disabled" if passed else "unavailable",
    }


def stage2_gate(aggregate: dict[str, Any]) -> dict[str, Any]:
    production = int(aggregate.get("production_gate", 0))
    tier3 = int(aggregate.get("tier_production_gate", {}).get("3", 0))
    contract = float(aggregate.get("contract_retention", {}).get("rate", 0.0))
    inventions = int(aggregate.get("unsupported_invention_count", 0))
    tier2 = int(aggregate.get("tier_production_gate", {}).get("2", 0))
    # The third branch is intentionally comparative.  It captures the clear
    # architectural advantages named in the experiment specification rather
    # than imposing stricter, previously unstated thresholds on them.
    other_advantage = production >= 19 and (contract >= 0.98 or inventions <= 2 or tier2 >= 8)
    passed = production >= 24 or tier3 >= 5 or other_advantage
    reasons = []
    if production >= 24:
        reasons.append("NATIVE_PRODUCTION_ACCEPTANCE_AT_LEAST_24")
    if tier3 >= 5:
        reasons.append("NATIVE_TIER3_AT_LEAST_5")
    if other_advantage:
        reasons.append("OTHER_CLEAR_ARCHITECTURAL_ADVANTAGE_WITH_AT_LEAST_19_OVERALL")
    return {
        "passed": passed,
        "reasons": reasons,
        "thresholds": {
            "production_acceptance": 24,
            "tier3": 5,
            "other_advantage_requires_production": 19,
            "other_advantage": "contract>=98% OR inventions<=2 OR tier2>=8",
        },
        "observed": {"production": production, "tier3": tier3, "contract_rate": contract, "inventions": inventions, "tier2": tier2},
    }


def common_provenance(
    *, candidate: Candidate, inventory: dict[str, Any], archived_c: dict[str, Any], replay: dict[str, Any],
) -> dict[str, Any]:
    return {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "corpus_path": "benchmarks/writer_bakeoff_v1_corpus.json",
        "corpus_sha256": CORPUS_SHA256,
        "endpoint": ENDPOINT,
        "ollama_version": inventory["ollama_version"],
        "writer_model": inventory["models"][candidate.key],
        "serving_profile": dict(runner.SERVING_PROFILE),
        "semantic_generation_settings": {"temperature": 0.0, "seed": 17},
        "prompt_sha256": PROMPT_SHA256,
        "live_scoring_revision": runner.LIVE_SCORING_REVISION,
        "product_state": product_state_fingerprint(),
        "input_identity": replay["identity"] | {
            "status": "SEMANTIC_INPUT_IDENTICAL_TO_FROZEN_BAKEOFF",
            "only_semantic_inference_variable": "writer_model_identity",
        },
        "base_packet_hashes": archived_c["base_packet_hashes"],
        "knowledge": archived_c["knowledge"],
        "retrieval_quality": archived_c["retrieval_quality"],
        "retrieval_mode": "FROZEN_ARCHIVED_SELECTION_REPLAY",
    }


def write_artifact(
    *, key: str, configuration: str, run: dict[str, Any], common: dict[str, Any], retrieval: dict[str, Any], repair: dict[str, Any] | None = None,
) -> dict[str, str]:
    payload = runner.artifact_payload(
        configuration,
        run["results"],
        run["calls"],
        common=common,
        retrieval=retrieval,
        contexts=run["contexts"],
        repair=repair,
    ) | {
        "status": "COMPLETE" if run["complete"] else "CANDIDATE_SERVING_UNSTABLE",
        "unstable_reason": run["unstable_reason"],
    }
    return {"path": str(OUTPUTS[key].relative_to(ROOT)), "sha256": write_once(OUTPUTS[key], payload)}


def repair_configuration(
    *, candidate: Candidate, packets: list[dict[str, Any]], retrievals: dict[str, Any], model: dict[str, Any],
    c_run: dict[str, Any], budget: LiveCallBudget,
) -> tuple[dict[str, Any], dict[str, Any]]:
    c_by_id = {row["case_id"]: row for row in c_run["results"]}
    results: list[dict[str, Any]] = []
    calls: list[dict[str, Any]] = []
    details: list[dict[str, Any]] = []
    consecutive_transport = 0
    consecutive_unusable = 0
    unstable_reason = ""
    for packet in packets:
        case_id = packet["case"]["id"]
        first = c_by_id[case_id]
        if first["production_gate"]["accepted"]:
            final = dict(first)
            final["repair"] = {"attempted": False, "successful": False}
            results.append(final)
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
            model=model,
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
        results.append(final)
        calls.append(call)
        details.append({
            "case_id": case_id,
            "original_failure": first["failure_category"],
            "successful": success,
            "final_failure": final["failure_category"],
        })
        consecutive_transport = 0 if call.get("transport_success") else consecutive_transport + 1
        consecutive_unusable = 0 if usable else consecutive_unusable + 1
        print(f"[ornith-{candidate.key}] REPAIR {case_id} transport={call.get('transport_success')} usable={usable} accept={success}", flush=True)
        if consecutive_transport >= SERVING_PROFILE["transport_circuit_breaker"]:
            unstable_reason = "TWO_CONSECUTIVE_TRANSPORT_FAILURES"
            break
        if consecutive_unusable >= SERVING_PROFILE["unusable_response_circuit_breaker"]:
            unstable_reason = "TWO_CONSECUTIVE_UNUSABLE_RESPONSES"
            break
    successes = sum(bool(row["successful"]) for row in details)
    repair = {
        "attempted": len(details),
        "successful": successes,
        "success_rate": successes / len(details) if details else 0.0,
        "details": details,
        "first_attempt_c_aggregate": aggregate_results(c_run["results"]),
    }
    return {
        "results": results,
        "calls": calls,
        "contexts": {},
        "complete": len(results) == len(packets),
        "unstable_reason": unstable_reason,
    }, repair


def main() -> int:
    parser = argparse.ArgumentParser(description="Ornith 1.5 SPL Writer Bakeoff V1")
    parser.add_argument("--target-ollama-endpoint", default=ENDPOINT)
    args = parser.parse_args()
    if args.target_ollama_endpoint.rstrip("/") != ENDPOINT:
        raise OrnithIntegrityError("explicit_3090_endpoint_required")
    if any(path.exists() for path in OUTPUTS.values()):
        raise OrnithIntegrityError("ornith_bakeoff_output_already_exists")

    historical = verify_historical_artifacts()
    packets, archived_c, replay, frozen = verify_inputs()
    inventory = fetch_inventory()
    available = [candidate for candidate in CANDIDATES if inventory["models"][candidate.key]["status"] == "AVAILABLE_EXACT"]
    if not available:
        raise OrnithIntegrityError("CANDIDATE_UNAVAILABLE:all")
    retrievals = archived_c["retrieval"]
    production_assignment_before = get_model_assignment("OLLAMA_MODEL_QUERY_WRITER", DEFAULT_MODEL_QUERY_WRITER)
    budget = LiveCallBudget(400)
    artifacts: dict[str, Any] = {}
    native_runs: dict[str, dict[str, Any]] = {}
    stage2_runs: dict[str, dict[str, Any]] = {}
    gates: dict[str, Any] = {}
    serving_qualifications: dict[str, Any] = {}
    call_audit = {
        "native_writer": 0,
        "skill_rag_writer": 0,
        "workspace_rag_writer": 0,
        "repair": 0,
        "serving_qualification": 0,
        "planner": 0,
        "reviewer": 0,
        "embedding": 0,
        "cloud": 0,
        "localhost": 0,
    }

    # Stage 1: complete and freeze one candidate before starting the other.
    for candidate in available:
        configure_runner(candidate)
        model = inventory["models"][candidate.key]
        common = common_provenance(candidate=candidate, inventory=inventory, archived_c=archived_c, replay=replay)
        run = run_config(
            candidate=candidate,
            stage="NATIVE",
            packets=packets,
            retrievals=retrievals,
            mode="native",
            model=model,
            budget=budget,
        )
        call_audit["native_writer"] += len(run["calls"])
        if not run["complete"] and run["unstable_reason"] == "TWO_CONSECUTIVE_UNUSABLE_RESPONSES" and "thinking" in model.get("capabilities", []):
            qualification = bounded_thinking_qualification(candidate=candidate, packets=packets, model=model, budget=budget)
            serving_qualifications[candidate.key] = qualification
            call_audit["serving_qualification"] += 1
            if qualification["passed"]:
                run = run_config(
                    candidate=candidate,
                    stage="NATIVE_THINKING_DISABLED_FALLBACK",
                    packets=packets,
                    retrievals=retrievals,
                    mode="native",
                    model=model,
                    budget=budget,
                )
                call_audit["native_writer"] += len(run["calls"])
                common = common_provenance(candidate=candidate, inventory=inventory, archived_c=archived_c, replay=replay)
        native_runs[candidate.key] = run
        artifacts[f"{candidate.key}_native"] = write_artifact(
            key=f"{candidate.key}_native",
            configuration=f"ORNITH_{candidate.key.upper()}_NATIVE",
            run=run,
            common=common,
            retrieval={},
        )
        gates[candidate.key] = stage2_gate(aggregate_results(run["results"])) if run["complete"] else {
            "passed": False,
            "reasons": ["CANDIDATE_SERVING_UNSTABLE"],
        }
        print(f"[ornith-{candidate.key}] froze native {artifacts[f'{candidate.key}_native']['sha256']} gate={gates[candidate.key]['passed']}", flush=True)

    # Stage 2: only candidates crossing the predefined native gate.
    for candidate in available:
        if not gates[candidate.key]["passed"]:
            continue
        thinking_control = serving_qualifications.get(candidate.key, {}).get("selected_profile_after_qualification", "default")
        configure_runner(candidate, thinking_control=thinking_control)
        model = inventory["models"][candidate.key]
        common = common_provenance(candidate=candidate, inventory=inventory, archived_c=archived_c, replay=replay)
        candidate_runs: dict[str, Any] = {}
        for suffix, mode, label in (("b", "skill", "SPL_SKILL_RAG"), ("c", "workspace", "SPL_AND_WORKSPACE_RAG")):
            run = run_config(
                candidate=candidate,
                stage=label,
                packets=packets,
                retrievals=retrievals,
                mode=mode,
                model=model,
                budget=budget,
            )
            candidate_runs[suffix] = run
            call_audit["skill_rag_writer" if suffix == "b" else "workspace_rag_writer"] += len(run["calls"])
            artifacts[f"{candidate.key}_{suffix}"] = write_artifact(
                key=f"{candidate.key}_{suffix}",
                configuration=f"ORNITH_{candidate.key.upper()}_{label}",
                run=run,
                common=common,
                retrieval=retrievals,
            )
            if not run["complete"]:
                break
        if candidate_runs.get("c", {}).get("complete"):
            d_run, repair = repair_configuration(
                candidate=candidate,
                packets=packets,
                retrievals=retrievals,
                model=model,
                c_run=candidate_runs["c"],
                budget=budget,
            )
            candidate_runs["d"] = d_run
            call_audit["repair"] += len(d_run["calls"])
            artifacts[f"{candidate.key}_d"] = write_artifact(
                key=f"{candidate.key}_d",
                configuration=f"ORNITH_{candidate.key.upper()}_SPL_WORKSPACE_RAG_PLUS_REPAIR",
                run=d_run,
                common=common,
                retrieval=retrievals,
                repair=repair,
            )
        stage2_runs[candidate.key] = candidate_runs

    aggregates: dict[str, Any] = {}
    for candidate in available:
        aggregates[candidate.key] = {"native": aggregate_results(native_runs[candidate.key]["results"])}
        for suffix, run in stage2_runs.get(candidate.key, {}).items():
            aggregates[candidate.key][suffix] = aggregate_results(run["results"])
    production_assignment_after = get_model_assignment("OLLAMA_MODEL_QUERY_WRITER", DEFAULT_MODEL_QUERY_WRITER)
    manifest = {
        "schema_version": 1,
        "experiment": EXPERIMENT,
        "status": "PASS" if all(native_runs[c.key]["complete"] for c in available) else "CANDIDATE_SERVING_UNSTABLE",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "endpoint": ENDPOINT,
        "ollama_version": inventory["ollama_version"],
        "candidate_inventory": inventory["models"],
        "corpus": {"path": "benchmarks/writer_bakeoff_v1_corpus.json", "sha256": CORPUS_SHA256, "cases": 48, "tier_counts": {"1": 16, "2": 16, "3": 16}},
        "writer_prompt_sha256": PROMPT_SHA256,
        "retrieval_selection_sha256": RETRIEVAL_SELECTION_SHA256,
        "live_scoring_revision": runner.LIVE_SCORING_REVISION,
        "serving_profile": dict(SERVING_PROFILE),
        "serving_qualifications": serving_qualifications,
        "stage2_gates": gates,
        "aggregates": aggregates,
        "artifacts": artifacts,
        "call_audit": call_audit | {"total": budget.count},
        "run_order": ["9b_native", "35b_native", "9b_stage2_if_gated", "35b_stage2_if_gated"],
        "historical_integrity": historical | frozen["historical"],
        "production_assignment": {
            "before": production_assignment_before,
            "after": production_assignment_after,
            "changed": production_assignment_before != production_assignment_after,
        },
        "no_prompt_changes": True,
        "no_scoring_changes": True,
        "no_retrieval_changes": True,
        "no_training": True,
        "planner_calls": 0,
        "reviewer_calls": 0,
        "embedding_calls": 0,
        "cloud_calls": 0,
        "localhost_calls": 0,
        "runtime_memory_after_sequence": runner.process_memory(),
    }
    digest = write_once(OUTPUTS["manifest"], manifest)
    print(json.dumps({
        "status": manifest["status"],
        "manifest_sha256": digest,
        "calls": budget.count,
        "native": {key: value["native"]["production_gate"] for key, value in aggregates.items()},
        "stage2_gates": {key: value["passed"] for key, value in gates.items()},
    }, sort_keys=True))
    return 0 if manifest["status"] == "PASS" else 3


if __name__ == "__main__":
    raise SystemExit(main())
