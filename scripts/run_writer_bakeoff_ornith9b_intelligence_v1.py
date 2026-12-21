#!/usr/bin/env python3
"""Run the gated Ornith 1.5 9B Writer Intelligence V1 continuation.

The native A9 artifact is immutable and reused.  This continuation executes
only B9, C9, and one bounded D9 repair pass using archived retrieval results.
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


EXPERIMENT = "ORNITH_1_5_9B_WRITER_INTELLIGENCE_V1"
CANDIDATE = next(candidate for candidate in ornith.CANDIDATES if candidate.key == "9b")
NATIVE_ARTIFACT = ornith.OUTPUTS["9b_native"]
NATIVE_ARTIFACT_SHA256 = "e08866f676aee4982975f39affc7de0e81c583ac9e71a4aa30344dfe90af7a78"
NATIVE_MANIFEST = ornith.OUTPUTS["manifest"]
NATIVE_MANIFEST_SHA256 = "64d9840af73ab75a82893ce54d1968491bf8bf8304cf940b9cf35c77c6a18106"
GRANITE8_DEFAULT_MANIFEST = ROOT / "artifacts/benchmark/spl_writer_intelligence_v1/spl_writer_intelligence_v1_granite8b_capacity_manifest.json"
GRANITE8_DEFAULT_MANIFEST_SHA256 = "c4c7cbd92155a82f5971ab34ab73f2ce2d7e2730028ccc08397d3c811006420a"
OUTPUTS = {
    "b": ornith.OUTPUTS["9b_b"],
    "c": ornith.OUTPUTS["9b_c"],
    "d": ornith.OUTPUTS["9b_d"],
    "manifest": ornith.OUT_DIR / "writer_bakeoff_ornith_v1_9b_writer_intelligence_manifest.json",
}


class OrnithIntelligenceIntegrityError(RuntimeError):
    pass


def read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise OrnithIntelligenceIntegrityError(f"json_not_object:{path}")
    return value


def verify_native_and_historical() -> dict[str, Any]:
    checks = {
        "ornith9b_native": (NATIVE_ARTIFACT, NATIVE_ARTIFACT_SHA256),
        "ornith_native_manifest": (NATIVE_MANIFEST, NATIVE_MANIFEST_SHA256),
        "granite8b_default": (GRANITE8_DEFAULT_MANIFEST, GRANITE8_DEFAULT_MANIFEST_SHA256),
    }
    verified = ornith.verify_historical_artifacts()
    for key, (path, expected) in checks.items():
        actual = sha256_bytes(path.read_bytes())
        if actual != expected:
            raise OrnithIntelligenceIntegrityError(f"historical_artifact_changed:{key}:{actual}")
        verified[key] = {"path": str(path.relative_to(ROOT)), "sha256": actual}
    native = read_json(NATIVE_ARTIFACT)
    aggregate = native.get("aggregate", {})
    gate = ornith.stage2_gate(aggregate)
    if not gate["passed"] or "OTHER_CLEAR_ARCHITECTURAL_ADVANTAGE_WITH_AT_LEAST_19_OVERALL" not in gate["reasons"]:
        raise OrnithIntelligenceIntegrityError("corrected_stage2_gate_not_satisfied")
    return {"verified": verified, "native": native, "corrected_gate": gate}


def fetch_9b_inventory() -> dict[str, Any]:
    with httpx.Client(timeout=60.0, trust_env=False) as client:
        version = client.get(f"{ENDPOINT}/api/version")
        tags = client.get(f"{ENDPOINT}/api/tags")
        show = client.post(f"{ENDPOINT}/api/show", json={"model": CANDIDATE.resolved_tag})
    version.raise_for_status(); tags.raise_for_status(); show.raise_for_status()
    rows = tags.json().get("models", [])
    resolved = resolve_installed_model(CANDIDATE.resolved_tag, rows)
    if resolved.get("availability") != "AVAILABLE_EXACT":
        raise OrnithIntelligenceIntegrityError("CANDIDATE_UNAVAILABLE")
    row = next(item for item in rows if item.get("name") == resolved.get("resolved_model"))
    if row.get("digest") != CANDIDATE.digest:
        raise OrnithIntelligenceIntegrityError(f"candidate_digest_changed:{row.get('digest')}")
    shown = show.json()
    return {
        "ollama_version": version.json().get("version", ""),
        "writer": {
            "configured_model": CANDIDATE.resolved_tag,
            "resolved_model": row.get("name"),
            "availability": resolved.get("availability"),
            "digest": row.get("digest"),
            "size": row.get("size", 0),
            "details": shown.get("details", row.get("details", {})),
            "capabilities": shown.get("capabilities", row.get("capabilities", [])),
        },
    }


def artifact_record(path: Path, payload: dict[str, Any]) -> dict[str, str]:
    return {"path": str(path.relative_to(ROOT)), "sha256": write_once(path, payload)}


def main() -> int:
    parser = argparse.ArgumentParser(description="Ornith 1.5 9B Writer Intelligence V1")
    parser.add_argument("--target-ollama-endpoint", default=ENDPOINT)
    args = parser.parse_args()
    if args.target_ollama_endpoint.rstrip("/") != ENDPOINT:
        raise OrnithIntelligenceIntegrityError("explicit_3090_endpoint_required")
    if any(path.exists() for path in OUTPUTS.values()):
        raise OrnithIntelligenceIntegrityError("ornith9b_writer_intelligence_output_already_exists")

    frozen = verify_native_and_historical()
    packets, archived_c, replay, base_frozen = ornith.verify_inputs()
    retrievals = archived_c["retrieval"]
    if replay["identity"].get("retrieval_selection_sha256") != ornith.RETRIEVAL_SELECTION_SHA256:
        raise OrnithIntelligenceIntegrityError("WRITER_INTELLIGENCE_INPUT_CHANGED")
    inventory = fetch_9b_inventory()
    ornith.configure_runner(CANDIDATE, thinking_control="default")
    common = ornith.common_provenance(
        candidate=CANDIDATE,
        inventory={"ollama_version": inventory["ollama_version"], "models": {"9b": inventory["writer"]}},
        archived_c=archived_c,
        replay=replay,
    ) | {
        "source_native_artifact": frozen["verified"]["ornith9b_native"],
        "corrected_stage2_gate": frozen["corrected_gate"],
        "thinking_profile": "default",
        "stage2_continuation_only": True,
    }
    before_assignment = get_model_assignment("OLLAMA_MODEL_QUERY_WRITER", DEFAULT_MODEL_QUERY_WRITER)
    budget = LiveCallBudget(144)
    audit = {"native": 0, "skill_rag_writer": 0, "workspace_rag_writer": 0, "repair": 0, "planner": 0, "reviewer": 0, "embedding": 0, "cloud": 0, "localhost": 0}
    artifacts: dict[str, Any] = {"a_native_reference": frozen["verified"]["ornith9b_native"]}
    runs: dict[str, dict[str, Any]] = {}

    for key, mode, label in (
        ("b", "skill", "ORNITH_9B_SPL_SKILL_RAG"),
        ("c", "workspace", "ORNITH_9B_SPL_AND_WORKSPACE_RAG"),
    ):
        run = ornith.run_config(
            candidate=CANDIDATE,
            stage=label,
            packets=packets,
            retrievals=retrievals,
            mode=mode,
            model=inventory["writer"],
            budget=budget,
        )
        runs[key] = run
        audit["skill_rag_writer" if key == "b" else "workspace_rag_writer"] = len(run["calls"])
        payload = runner.artifact_payload(
            label,
            run["results"],
            run["calls"],
            common=common,
            retrieval=retrievals,
            contexts=run["contexts"],
        ) | {"status": "COMPLETE" if run["complete"] else "CANDIDATE_SERVING_UNSTABLE", "unstable_reason": run["unstable_reason"]}
        artifacts[key] = artifact_record(OUTPUTS[key], payload)
        print(f"[ornith-9b-intelligence] froze {key} {artifacts[key]['sha256']}", flush=True)
        if not run["complete"]:
            break

    if runs.get("c", {}).get("complete"):
        d_run, repair = ornith.repair_configuration(
            candidate=CANDIDATE,
            packets=packets,
            retrievals=retrievals,
            model=inventory["writer"],
            c_run=runs["c"],
            budget=budget,
        )
        runs["d"] = d_run
        audit["repair"] = len(d_run["calls"])
        d_payload = runner.artifact_payload(
            "ORNITH_9B_SPL_WORKSPACE_RAG_PLUS_REPAIR",
            d_run["results"],
            d_run["calls"],
            common=common,
            retrieval=retrievals,
            contexts={},
            repair=repair,
        ) | {"status": "COMPLETE" if d_run["complete"] else "CANDIDATE_SERVING_UNSTABLE", "unstable_reason": d_run["unstable_reason"]}
        artifacts["d"] = artifact_record(OUTPUTS["d"], d_payload)

    native_results = frozen["native"]["results"]
    aggregates = {"a": aggregate_results(native_results)} | {
        key: aggregate_results(run["results"]) for key, run in runs.items()
    }
    fully_retrieved = {case_id for case_id, row in retrievals.items() if runner.capacity8.fully_retrieved(row)}
    subset: dict[str, Any] = {"case_count": len(fully_retrieved)}
    for key in ("c", "d"):
        if key in runs:
            by_id = {row["case_id"]: row for row in runs[key]["results"]}
            subset[f"{key}_passed"] = sum(bool(by_id[case_id]["production_gate"]["accepted"]) for case_id in fully_retrieved if case_id in by_id)
    composition = {
        key: runner.v1._composition_failures(run["results"]) for key, run in runs.items()
    }
    after_assignment = get_model_assignment("OLLAMA_MODEL_QUERY_WRITER", DEFAULT_MODEL_QUERY_WRITER)
    status = "PASS" if all(key in runs and runs[key]["complete"] for key in ("b", "c", "d")) else "CANDIDATE_SERVING_UNSTABLE"
    manifest = {
        "schema_version": 1,
        "experiment": EXPERIMENT,
        "status": status,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "common_provenance": common,
        "model": inventory["writer"],
        "aggregates": aggregates,
        "fully_correct_retrieval_subset": subset,
        "composition_failure_despite_contract_retention": composition,
        "artifacts": artifacts,
        "call_audit": audit | {"total": budget.count},
        "historical_integrity": frozen["verified"] | base_frozen["historical"],
        "production_assignment": {"before": before_assignment, "after": after_assignment, "changed": before_assignment != after_assignment},
        "runtime_memory_after_sequence": runner.process_memory(),
        "no_native_rerun": True,
        "no_retrieval_changes": True,
        "no_prompt_changes": True,
        "no_scoring_changes": True,
        "no_training": True,
    }
    digest = write_once(OUTPUTS["manifest"], manifest)
    print(json.dumps({
        "status": status,
        "manifest_sha256": digest,
        "calls": budget.count,
        "scores": {key: value["production_gate"] for key, value in aggregates.items()},
    }, sort_keys=True))
    return 0 if status == "PASS" else 3


if __name__ == "__main__":
    raise SystemExit(main())
