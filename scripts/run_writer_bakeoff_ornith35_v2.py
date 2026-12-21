#!/usr/bin/env python3
"""Run the frozen Ornith 1.5 35B-A3B Writer Intelligence V2 experiment.

This write-once harness changes only the writer model and explicitly disables
Ollama thinking.  It replays the frozen Broad Writer Bakeoff packets and
Writer Intelligence selections without planner, reviewer, or embedding calls.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

import httpx

import run_writer_bakeoff_ornith_v1 as ornith
import run_spl_writer_intelligence_granite30b_capacity_v2 as runner
from public_adversarial_live_runtime import resolve_installed_model
from run_public_adversarial_spl_challenge import LiveCallBudget
from run_writer_bakeoff_v1 import ENDPOINT, ROOT, aggregate_results, sha256_bytes, write_once
from runtime_config import DEFAULT_MODEL_QUERY_WRITER, get_model_assignment


EXPERIMENT = "WRITER_BAKEOFF_ORNITH35_A3B_V2"
CANDIDATE = next(candidate for candidate in ornith.CANDIDATES if candidate.key == "35b")
SMOKE_CASE_IDS = ("wb1-001", "wb1-017", "wb1-033", "wb1-048")
SMOKE_SELECTION_RULE = "fixed one Tier-1, one Tier-2, and two Tier-3 frozen cases"
SERVING_PROFILE = {
    **ornith.SERVING_PROFILE,
    "profile": "ORNITH35_V2_THINKING_DISABLED",
    "thinking_control": "disabled",
    "top_level_think": False,
    "num_ctx": 16_384,
    "num_predict": 4_096,
    "keep_alive": "10m",
    "timeout_seconds": 600,
    "max_concurrency": 1,
    "temperature": 0.0,
    "seed": 17,
}
OUT_DIR = ornith.OUT_DIR
OUTPUTS = {
    "smoke": OUT_DIR / "writer_bakeoff_ornith35_v2_smoke.json",
    "a": OUT_DIR / "writer_bakeoff_ornith35_v2_a_native.json",
    "b": OUT_DIR / "writer_bakeoff_ornith35_v2_b_skill_rag.json",
    "c": OUT_DIR / "writer_bakeoff_ornith35_v2_c_workspace_rag.json",
    "d": OUT_DIR / "writer_bakeoff_ornith35_v2_d_repair.json",
    "manifest": OUT_DIR / "writer_bakeoff_ornith35_v2_manifest.json",
}

HISTORICAL_ARTIFACTS = {
    "ornith_native_manifest": (
        ornith.OUTPUTS["manifest"],
        "64d9840af73ab75a82893ce54d1968491bf8bf8304cf940b9cf35c77c6a18106",
    ),
    "ornith9_native": (
        ornith.OUTPUTS["9b_native"],
        "e08866f676aee4982975f39affc7de0e81c583ac9e71a4aa30344dfe90af7a78",
    ),
    "ornith9_skill_rag": (
        ornith.OUTPUTS["9b_b"],
        "a2a426aeab32039a6888a9731bf1c9bc777bed5309e058e81f151fd5d9249787",
    ),
    "ornith9_workspace_partial": (
        ornith.OUTPUTS["9b_c"],
        "84191c976605eacc8813ca48505a5dd35ab75d11456923ac761346cb5f622cfc",
    ),
    "ornith9_intelligence_manifest": (
        OUT_DIR / "writer_bakeoff_ornith_v1_9b_writer_intelligence_manifest.json",
        "c8bcefdc6b6e064d64353ae22d11ae50cb7e683980345542626b02ab919cac19",
    ),
    "ornith35_default_partial": (
        ornith.OUTPUTS["35b_native"],
        "d8db75f069df06a0e6aea216d414b6c5c0ce59f2c74ce7e8927b8631ad0eed7d",
    ),
    "granite8_default": (
        ROOT / "artifacts/benchmark/spl_writer_intelligence_v1/spl_writer_intelligence_v1_granite8b_capacity_manifest.json",
        "c4c7cbd92155a82f5971ab34ab73f2ce2d7e2730028ccc08397d3c811006420a",
    ),
}


class Ornith35V2IntegrityError(RuntimeError):
    pass


def verify_historical() -> dict[str, dict[str, str]]:
    verified = ornith.verify_historical_artifacts()
    for key, (path, expected) in HISTORICAL_ARTIFACTS.items():
        actual = sha256_bytes(path.read_bytes())
        if actual != expected:
            raise Ornith35V2IntegrityError(f"historical_artifact_changed:{key}:{actual}")
        verified[key] = {"path": str(path.relative_to(ROOT)), "sha256": actual}
    return verified


def fetch_inventory() -> dict[str, Any]:
    with httpx.Client(timeout=60.0, trust_env=False) as client:
        version = client.get(f"{ENDPOINT}/api/version")
        tags = client.get(f"{ENDPOINT}/api/tags")
        show = client.post(f"{ENDPOINT}/api/show", json={"model": CANDIDATE.resolved_tag})
    version.raise_for_status(); tags.raise_for_status(); show.raise_for_status()
    rows = tags.json().get("models", [])
    resolved = resolve_installed_model(CANDIDATE.resolved_tag, rows)
    if resolved.get("availability") != "AVAILABLE_EXACT":
        raise Ornith35V2IntegrityError("CANDIDATE_UNAVAILABLE")
    row = next(item for item in rows if item.get("name") == resolved.get("resolved_model"))
    if row.get("digest") != CANDIDATE.digest:
        raise Ornith35V2IntegrityError(f"candidate_digest_changed:{row.get('digest')}")
    shown = show.json()
    model_info = shown.get("model_info", {})
    return {
        "ollama_version": version.json().get("version", ""),
        "writer": {
            "requested_identity": CANDIDATE.requested_identity,
            "configured_model": CANDIDATE.resolved_tag,
            "resolved_model": row.get("name"),
            "availability": resolved.get("availability"),
            "digest": row.get("digest"),
            "size": row.get("size", 0),
            "details": shown.get("details", row.get("details", {})),
            "capabilities": shown.get("capabilities", row.get("capabilities", [])),
            "model_info": {
                key: value for key, value in model_info.items()
                if key.startswith("general.")
                or any(token in key for token in ("context_length", "expert_count", "expert_used_count"))
            },
            "publisher": "ornith-ai",
            "license": model_info.get("general.license", ""),
            "license_link": model_info.get("general.license.link", ""),
        },
    }


def configure_runner() -> None:
    ornith.configure_runner(CANDIDATE, thinking_control="disabled")
    runner.EXPERIMENT = EXPERIMENT
    runner.RUN_LABEL = "ornith35-v2"
    runner.SERVING_PROFILE = dict(SERVING_PROFILE)


def write_artifact(
    *, path: Path, configuration: str, run: dict[str, Any], common: dict[str, Any],
    retrieval: dict[str, Any], repair: dict[str, Any] | None = None,
    extra: dict[str, Any] | None = None,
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
        **(extra or {}),
    }
    return {"path": str(path.relative_to(ROOT)), "sha256": write_once(path, payload)}


def thinking_profile_valid(calls: list[dict[str, Any]]) -> bool:
    return all(
        call.get("serving_profile", {}).get("thinking_control") == "disabled"
        and call.get("serving_profile", {}).get("top_level_think") is False
        and not bool(call.get("thinking_present"))
        and int(call.get("thinking_character_count", 0) or 0) == 0
        for call in calls
        if call.get("transport_success")
    )


def manifest_payload(
    *, status: str, common: dict[str, Any], historical: dict[str, Any],
    artifacts: dict[str, Any], audit: dict[str, int], smoke: dict[str, Any],
    runs: dict[str, dict[str, Any]], repair: dict[str, Any] | None = None,
) -> dict[str, Any]:
    retrievals = common["_retrievals"]
    clean_common = {key: value for key, value in common.items() if key != "_retrievals"}
    fully_retrieved = {
        case_id for case_id, row in retrievals.items() if runner.capacity8.fully_retrieved(row)
    }
    aggregates = {key: aggregate_results(run["results"]) for key, run in runs.items()}
    subset: dict[str, Any] = {"case_count": len(fully_retrieved)}
    for key, run in runs.items():
        by_id = {row["case_id"]: row for row in run["results"]}
        observed = fully_retrieved.intersection(by_id)
        subset[key] = {
            "observed": len(observed),
            "passed": sum(bool(by_id[case_id]["production_gate"]["accepted"]) for case_id in observed),
            "complete": len(observed) == len(fully_retrieved),
        }
    return {
        "schema_version": 2,
        "experiment": EXPERIMENT,
        "status": status,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "common_provenance": clean_common,
        "historical_integrity": historical,
        "artifacts": artifacts,
        "smoke_gate": smoke,
        "aggregate": aggregates,
        "fully_correct_retrieval_subset": subset,
        "composition_failure_despite_contract_retention": {
            key: runner.v1._composition_failures(run["results"]) for key, run in runs.items()
        },
        "repair": repair or {"attempted": 0, "successful": 0},
        "call_audit": audit | {"total": sum(audit.values())},
        "runtime_memory_after_sequence": runner.process_memory(),
        "thinking_control": {
            "requested": "disabled",
            "serialized_location": "TOP_LEVEL",
            "serialized_value": False,
            "all_successful_calls_reported_no_thinking": all(
                thinking_profile_valid(run["calls"]) for run in runs.values()
            ),
        },
        "production_assignment_changed": False,
        "no_prompt_changes": True,
        "no_retrieval_changes": True,
        "no_scoring_changes": True,
        "no_training": True,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Ornith 1.5 35B-A3B Writer Intelligence V2")
    parser.add_argument("--target-ollama-endpoint", default=ENDPOINT)
    args = parser.parse_args()
    if args.target_ollama_endpoint.rstrip("/") != ENDPOINT:
        raise Ornith35V2IntegrityError("explicit_3090_endpoint_required")
    if any(path.exists() for path in OUTPUTS.values()):
        raise Ornith35V2IntegrityError("ornith35_v2_output_already_exists")

    historical = verify_historical()
    packets, archived_c, replay, frozen = ornith.verify_inputs()
    retrievals = archived_c["retrieval"]
    if replay["identity"].get("retrieval_selection_sha256") != ornith.RETRIEVAL_SELECTION_SHA256:
        raise Ornith35V2IntegrityError("WRITER_INTELLIGENCE_INPUT_CHANGED")
    inventory = fetch_inventory()
    configure_runner()
    common = ornith.common_provenance(
        candidate=CANDIDATE,
        inventory={"ollama_version": inventory["ollama_version"], "models": {"35b": inventory["writer"]}},
        archived_c=archived_c,
        replay=replay,
    ) | {
        "thinking_profile": "explicit_false",
        "top_level_think": False,
        "stage": "ORNITH_35B_CAPACITY_AND_WRITER_INTELLIGENCE_V2",
        "_retrievals": retrievals,
    }
    assignment_before = get_model_assignment("OLLAMA_MODEL_QUERY_WRITER", DEFAULT_MODEL_QUERY_WRITER)
    budget = LiveCallBudget(196)
    audit = {
        "smoke_writer": 0, "a35_writer": 0, "b35_writer": 0, "c35_writer": 0,
        "d35_repair": 0, "planner": 0, "reviewer": 0, "embedding": 0,
        "cloud": 0, "localhost": 0,
    }
    artifacts: dict[str, Any] = {}
    runs: dict[str, dict[str, Any]] = {}

    by_id = {packet["case"]["id"]: packet for packet in packets}
    smoke_packets = [by_id[case_id] for case_id in SMOKE_CASE_IDS]
    smoke = ornith.run_config(
        candidate=CANDIDATE,
        stage="ORNITH35_V2_FOUR_CASE_SMOKE",
        packets=smoke_packets,
        retrievals=retrievals,
        mode="workspace",
        model=inventory["writer"],
        budget=budget,
    )
    audit["smoke_writer"] = len(smoke["calls"])
    transport = sum(bool(call.get("transport_success")) for call in smoke["calls"])
    usable = sum(
        bool(call.get("transport_success") and call.get("structured_parse_success") and result.get("query_present"))
        for call, result in zip(smoke["calls"], smoke["results"])
    )
    smoke_profile_valid = thinking_profile_valid(smoke["calls"])
    smoke_extra = {
        "selected_case_ids": list(SMOKE_CASE_IDS),
        "selection_rule": SMOKE_SELECTION_RULE,
        "transport_success_count": transport,
        "usable_response_count": usable,
        "thinking_profile_valid": smoke_profile_valid,
        "operational_gate_passed": transport == 4 and usable == 4 and smoke_profile_valid,
    }
    artifacts["smoke"] = write_artifact(
        path=OUTPUTS["smoke"], configuration="ORNITH35_V2_FOUR_CASE_SMOKE",
        run=smoke, common={key: value for key, value in common.items() if key != "_retrievals"},
        retrieval={case_id: retrievals[case_id] for case_id in SMOKE_CASE_IDS}, extra=smoke_extra,
    )
    if not smoke_extra["operational_gate_passed"]:
        payload = manifest_payload(
            status="ORNITH_35B_SERVING_NOT_STABLE", common=common, historical=historical,
            artifacts=artifacts, audit=audit, smoke=smoke_extra, runs={},
        )
        digest = write_once(OUTPUTS["manifest"], payload)
        print(json.dumps({"status": payload["status"], "calls": budget.count, "manifest_sha256": digest}, sort_keys=True))
        return 2

    for key, mode, label in (
        ("a", "native", "ORNITH35_V2_NATIVE"),
        ("b", "skill", "ORNITH35_V2_SPL_SKILL_RAG"),
        ("c", "workspace", "ORNITH35_V2_SPL_AND_WORKSPACE_RAG"),
    ):
        run = ornith.run_config(
            candidate=CANDIDATE, stage=label, packets=packets, retrievals=retrievals,
            mode=mode, model=inventory["writer"], budget=budget,
        )
        runs[key] = run
        audit[f"{key}35_writer"] = len(run["calls"])
        phase_profile_valid = thinking_profile_valid(run["calls"])
        artifacts[key] = write_artifact(
            path=OUTPUTS[key], configuration=label, run=run,
            common={k: v for k, v in common.items() if k != "_retrievals"},
            retrieval={} if key == "a" else retrievals,
            extra={"thinking_profile_valid": phase_profile_valid},
        )
        if not run["complete"] or not phase_profile_valid:
            status = "CANDIDATE_SERVING_UNSTABLE" if not run["complete"] else "THINKING_CONTROL_VIOLATION"
            payload = manifest_payload(
                status=status, common=common, historical=historical, artifacts=artifacts,
                audit=audit, smoke=smoke_extra, runs=runs,
            )
            digest = write_once(OUTPUTS["manifest"], payload)
            print(json.dumps({"status": status, "calls": budget.count, "manifest_sha256": digest}, sort_keys=True))
            return 3

    d_run, repair = ornith.repair_configuration(
        candidate=CANDIDATE, packets=packets, retrievals=retrievals,
        model=inventory["writer"], c_run=runs["c"], budget=budget,
    )
    runs["d"] = d_run
    audit["d35_repair"] = len(d_run["calls"])
    d_profile_valid = thinking_profile_valid(d_run["calls"])
    artifacts["d"] = write_artifact(
        path=OUTPUTS["d"], configuration="ORNITH35_V2_SPL_WORKSPACE_RAG_PLUS_REPAIR",
        run=d_run, common={key: value for key, value in common.items() if key != "_retrievals"},
        retrieval=retrievals, repair=repair,
        extra={"thinking_profile_valid": d_profile_valid, "first_attempt_c_artifact_sha256": artifacts["c"]["sha256"]},
    )
    status = "PASS" if d_run["complete"] and d_profile_valid else "CANDIDATE_SERVING_UNSTABLE"
    assignment_after = get_model_assignment("OLLAMA_MODEL_QUERY_WRITER", DEFAULT_MODEL_QUERY_WRITER)
    payload = manifest_payload(
        status=status, common=common, historical=historical, artifacts=artifacts,
        audit=audit, smoke=smoke_extra, runs=runs, repair=repair,
    )
    payload["production_assignment"] = {
        "before": assignment_before,
        "after": assignment_after,
        "changed": assignment_before != assignment_after,
    }
    digest = write_once(OUTPUTS["manifest"], payload)
    print(json.dumps({
        "status": status,
        "calls": budget.count,
        "manifest_sha256": digest,
        "scores": {key: aggregate_results(run["results"])["production_gate"] for key, run in runs.items()},
    }, sort_keys=True))
    return 0 if status == "PASS" else 3


if __name__ == "__main__":
    raise SystemExit(main())
