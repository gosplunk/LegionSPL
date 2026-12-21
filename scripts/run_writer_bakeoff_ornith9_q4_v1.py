#!/usr/bin/env python3
"""Run the frozen Ornith 1.5 9B Q4 quantization/Writer Intelligence study.

The default-thinking profile provides the direct Q8-to-Q4 comparison.  A
separate thinking-disabled profile is run only when the experiment's serving
or competitiveness gate requires it.  Artifacts are write-once and profiles
are never combined.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

import httpx

import run_writer_bakeoff_ornith_v1 as ornith
import run_writer_bakeoff_ornith35_v2 as ornith35
import run_spl_writer_intelligence_granite30b_capacity_v2 as runner
from public_adversarial_live_runtime import resolve_installed_model
from run_public_adversarial_spl_challenge import LiveCallBudget
from run_writer_bakeoff_v1 import ENDPOINT, ROOT, aggregate_results, sha256_bytes, write_once
from runtime_config import DEFAULT_MODEL_QUERY_WRITER, get_model_assignment


EXPERIMENT = "ORNITH_1_5_9B_Q4_QUANTIZATION_WRITER_INTELLIGENCE_V1"
CANDIDATE = ornith.Candidate(
    key="q4",
    requested_identity="Ornith-1.5-9B-GGUF:Q4_K_M",
    resolved_tag="hf.co/ornith-ai/Ornith-1.5-9B-GGUF:Q4_K_M",
    digest="580b55f1a756c5c133c1164373e658676113187de07908c5dd3acaca5cfefdd1",
    label="Ornith 1.5 9B Q4_K_M",
)
SMOKE_CASE_IDS = ("wb1-001", "wb1-017", "wb1-033", "wb1-048")
BASE_PROFILE = {
    **ornith.SERVING_PROFILE,
    "num_ctx": 16_384,
    "num_predict": 4_096,
    "keep_alive": "10m",
    "timeout_seconds": 600,
    "max_concurrency": 1,
    "temperature": 0.0,
    "seed": 17,
}
OUT_DIR = ROOT / "artifacts/benchmark/writer_bakeoff_ornith9_q4_v1"
OUTPUTS = {
    "smoke_default": OUT_DIR / "ornith9_q4_v1_smoke_default.json",
    "a_default": OUT_DIR / "ornith9_q4_v1_a_native_default.json",
    "b_default": OUT_DIR / "ornith9_q4_v1_b_skill_default.json",
    "c_default": OUT_DIR / "ornith9_q4_v1_c_workspace_default.json",
    "d_default": OUT_DIR / "ornith9_q4_v1_d_repair_default.json",
    "a_tf": OUT_DIR / "ornith9_q4_v1_a_native_tf.json",
    "b_tf": OUT_DIR / "ornith9_q4_v1_b_skill_tf.json",
    "c_tf": OUT_DIR / "ornith9_q4_v1_c_workspace_tf.json",
    "d_tf": OUT_DIR / "ornith9_q4_v1_d_repair_tf.json",
    "memory_probe": OUT_DIR / "ornith9_q4_v1_post_benchmark_memory_probe.json",
    "manifest": OUT_DIR / "ornith9_q4_v1_manifest.json",
}
Q8_NATIVE = ornith.OUTPUTS["9b_native"]
Q8_NATIVE_SHA256 = "e08866f676aee4982975f39affc7de0e81c583ac9e71a4aa30344dfe90af7a78"
Q8_SKILL = ornith.OUTPUTS["9b_b"]
Q8_SKILL_SHA256 = "a2a426aeab32039a6888a9731bf1c9bc777bed5309e058e81f151fd5d9249787"
ORNITH35_MANIFEST = ornith35.OUTPUTS["manifest"]
ORNITH35_MANIFEST_SHA256 = "e554d803970863b7d1ac80bdd459129fcf1ab88f56a14cf9d2059dbe84e3c2ad"


class OrnithQ4IntegrityError(RuntimeError):
    pass


def read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise OrnithQ4IntegrityError(f"json_not_object:{path}")
    return value


def verify_historical() -> dict[str, Any]:
    verified = ornith35.verify_historical()
    checks = {
        "ornith9_q8_native": (Q8_NATIVE, Q8_NATIVE_SHA256),
        "ornith9_q8_skill_rag": (Q8_SKILL, Q8_SKILL_SHA256),
        "ornith35_v2": (ORNITH35_MANIFEST, ORNITH35_MANIFEST_SHA256),
    }
    for key, (path, expected) in checks.items():
        actual = sha256_bytes(path.read_bytes())
        if actual != expected:
            raise OrnithQ4IntegrityError(f"historical_artifact_changed:{key}:{actual}")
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
        raise OrnithQ4IntegrityError("CANDIDATE_UNAVAILABLE")
    row = next(item for item in rows if item.get("name") == resolved.get("resolved_model"))
    if row.get("digest") != CANDIDATE.digest:
        raise OrnithQ4IntegrityError(f"candidate_digest_changed:{row.get('digest')}")
    shown = show.json()
    info = shown.get("model_info", {})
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
            "capabilities": shown.get("capabilities", []),
            "model_info": {
                key: value for key, value in info.items()
                if key.startswith("general.") or "context_length" in key
            },
            "publisher": "ornith-ai",
            "license": info.get("general.license", ""),
            "license_link": info.get("general.license.link", ""),
        },
    }


def configure_profile(thinking_control: str, *, num_ctx: int = 16_384) -> None:
    if thinking_control not in {"default", "disabled"}:
        raise OrnithQ4IntegrityError(f"unsupported_thinking_profile:{thinking_control}")
    runner.MODEL = CANDIDATE.resolved_tag
    runner.MODEL_DIGEST = CANDIDATE.digest
    runner.EXPERIMENT = EXPERIMENT
    runner.RUN_LABEL = f"ornith9-q4-{thinking_control}"
    runner.SERVING_PROFILE = dict(BASE_PROFILE) | {
        "profile": "ORNITH9_Q4_DEFAULT" if thinking_control == "default" else "ORNITH9_Q4_THINKING_DISABLED",
        "thinking_control": thinking_control,
        "num_ctx": num_ctx,
    }


def clean_common(common: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in common.items() if key != "_retrievals"}


def write_run(
    *, key: str, configuration: str, run: dict[str, Any], common: dict[str, Any],
    retrieval: dict[str, Any], repair: dict[str, Any] | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, str]:
    payload = runner.artifact_payload(
        configuration, run["results"], run["calls"], common=clean_common(common),
        retrieval=retrieval, contexts=run["contexts"], repair=repair,
    ) | {
        "status": "COMPLETE" if run["complete"] else "SERVING_UNSTABLE_PARTIAL",
        "unstable_reason": run["unstable_reason"],
        **(extra or {}),
    }
    return {"path": str(OUTPUTS[key].relative_to(ROOT)), "sha256": write_once(OUTPUTS[key], payload)}


def usable_contract_retention(results: list[dict[str, Any]]) -> dict[str, Any]:
    usable = [row for row in results if not row.get("infrastructure_failure") and row.get("query_present")]
    retained = sum(row["oracle"]["contract_retention"]["retained"] for row in usable)
    required = sum(row["oracle"]["contract_retention"]["required"] for row in usable)
    return {
        "usable_cases": len(usable), "retained": retained, "required": required,
        "rate": retained / required if required else 0.0,
    }


def quality_gate(aggregate: dict[str, Any]) -> dict[str, Any]:
    production = int(aggregate.get("production_gate", 0))
    tier3 = int(aggregate.get("tier_production_gate", {}).get("3", 0))
    contract = float(aggregate.get("contract_retention", {}).get("rate", 0.0))
    inventions = int(aggregate.get("unsupported_invention_count", 0))
    structural_advantage = contract >= 0.98 and inventions <= 2
    passed = production >= 29 or tier3 >= 9 or structural_advantage
    return {
        "passed": passed,
        "observed": {"production": production, "tier3": tier3, "contract_rate": contract, "inventions": inventions},
        "criteria": {"production_at_least": 29, "tier3_at_least": 9, "structural_advantage": "contract>=98% AND inventions<=2"},
        "reasons": [
            reason for condition, reason in (
                (production >= 29, "PRODUCTION_AT_LEAST_29"),
                (tier3 >= 9, "TIER3_AT_LEAST_9"),
                (structural_advantage, "STRONG_STRUCTURAL_ADVANTAGE"),
            ) if condition
        ],
    }


def quality_classification(aggregate: dict[str, Any]) -> str:
    production = int(aggregate["production_gate"])
    tier3 = int(aggregate["tier_production_gate"]["3"])
    inventions = int(aggregate["unsupported_invention_count"])
    if production >= 32 and tier3 >= 10 and inventions <= 2:
        return "Q4_QUALITY_PRESERVED"
    if production >= 29 and tier3 >= 9:
        return "Q4_QUALITY_ACCEPTABLE"
    return "Q4_QUALITY_DEGRADED"


def run_configuration(
    *, profile: str, key: str, mode: str, label: str, packets: list[dict[str, Any]],
    retrievals: dict[str, Any], model: dict[str, Any], budget: LiveCallBudget,
    common: dict[str, Any], artifacts: dict[str, Any], runs: dict[str, Any], audit: dict[str, int],
) -> dict[str, Any]:
    run = ornith.run_config(
        candidate=CANDIDATE, stage=label, packets=packets, retrievals=retrievals,
        mode=mode, model=model, budget=budget,
    )
    runs[key] = run
    audit[f"{key}_writer"] = len(run["calls"])
    artifacts[key] = write_run(
        key=key, configuration=label, run=run, common=common,
        retrieval={} if mode == "native" else retrievals,
        extra={"thinking_profile": profile, "usable_contract_retention": usable_contract_retention(run["results"])},
    )
    return run


def memory_probe(
    *, inventory: dict[str, Any], packets: list[dict[str, Any]], budget: LiveCallBudget,
    memory_16k: dict[str, Any], audit: dict[str, int],
) -> dict[str, Any] | None:
    six_gib = 6 * 1024**3
    loaded = int(memory_16k.get("size_vram", 0) or 0)
    if not (six_gib < loaded <= 8 * 1024**3):
        return None
    records: list[dict[str, Any]] = []
    diagnostic = runner.generic_qualification_payload()
    for context in (8_192, 4_096):
        configure_profile("disabled", num_ctx=context)
        raw, call = runner.call_30b(
            case_id=f"post_benchmark_6gb_memory_probe_{context}", role="writer",
            system=packets[0]["system_prompt"], payload=diagnostic, model=inventory["writer"],
            contract=diagnostic["analyst_requirement_contract"], budget=budget,
        )
        audit["memory_probe"] += 1
        memory = runner.process_memory()
        records.append({
            "classification": "POST_BENCHMARK_6GB_MEMORY_PROBE", "num_ctx": context,
            "call": call, "response_present": bool(raw), "memory": memory,
        })
        if int(memory.get("size_vram", 0) or 0) <= six_gib:
            break
    return {
        "schema_version": 1, "experiment": EXPERIMENT,
        "quality_scores_affected": False, "baseline_16k_memory": memory_16k,
        "six_gib_bytes": six_gib, "probes": records,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Ornith 1.5 9B Q4 quantization/Writer Intelligence V1")
    parser.add_argument("--target-ollama-endpoint", default=ENDPOINT)
    args = parser.parse_args()
    if args.target_ollama_endpoint.rstrip("/") != ENDPOINT:
        raise OrnithQ4IntegrityError("explicit_3090_endpoint_required")
    if any(path.exists() for path in OUTPUTS.values()):
        raise OrnithQ4IntegrityError("ornith9_q4_v1_output_already_exists")

    historical = verify_historical()
    packets, archived_c, replay, _frozen = ornith.verify_inputs()
    retrievals = archived_c["retrieval"]
    if replay["identity"].get("retrieval_selection_sha256") != ornith.RETRIEVAL_SELECTION_SHA256:
        raise OrnithQ4IntegrityError("WRITER_INTELLIGENCE_INPUT_CHANGED")
    if replay["identity"].get("embedding_calls") != 0:
        raise OrnithQ4IntegrityError("unexpected_embedding_calls")
    inventory = fetch_inventory()
    configure_profile("default")
    common_base = ornith.common_provenance(
        candidate=CANDIDATE,
        inventory={"ollama_version": inventory["ollama_version"], "models": {"q4": inventory["writer"]}},
        archived_c=archived_c, replay=replay,
    ) | {
        "experiment": EXPERIMENT,
        "quantization_variable": {"reference": "Q8_0", "candidate": "Q4_K_M"},
        "_retrievals": retrievals,
    }
    assignment_before = get_model_assignment("OLLAMA_MODEL_QUERY_WRITER", DEFAULT_MODEL_QUERY_WRITER)
    budget = LiveCallBudget(390)
    audit: dict[str, int] = {
        "smoke_default_writer": 0, "a_default_writer": 0, "b_default_writer": 0,
        "c_default_writer": 0, "d_default_repair": 0,
        "a_tf_writer": 0, "b_tf_writer": 0, "c_tf_writer": 0, "d_tf_repair": 0,
        "memory_probe": 0, "planner": 0, "reviewer": 0, "embedding": 0,
        "cloud": 0, "localhost": 0,
    }
    artifacts: dict[str, Any] = {}
    runs: dict[str, dict[str, Any]] = {}
    repairs: dict[str, Any] = {}
    decisions: dict[str, Any] = {}

    # P1: default thinking is the only direct Q8-to-Q4 quantization comparison.
    configure_profile("default")
    common_default = common_base | {
        "serving_profile": dict(runner.SERVING_PROFILE),
        "thinking_profile": "default_omitted",
    }
    by_id = {packet["case"]["id"]: packet for packet in packets}
    smoke = ornith.run_config(
        candidate=CANDIDATE, stage="ORNITH9_Q4_DEFAULT_SMOKE",
        packets=[by_id[case_id] for case_id in SMOKE_CASE_IDS], retrievals=retrievals,
        mode="workspace", model=inventory["writer"], budget=budget,
    )
    audit["smoke_default_writer"] = len(smoke["calls"])
    transport = sum(bool(call.get("transport_success")) for call in smoke["calls"])
    usable = sum(
        bool(call.get("transport_success") and call.get("structured_parse_success") and result.get("query_present"))
        for call, result in zip(smoke["calls"], smoke["results"])
    )
    smoke_passed = transport == 4 and usable == 4
    artifacts["smoke_default"] = write_run(
        key="smoke_default", configuration="ORNITH9_Q4_DEFAULT_SMOKE", run=smoke,
        common=common_default, retrieval={case_id: retrievals[case_id] for case_id in SMOKE_CASE_IDS},
        extra={
            "selected_case_ids": list(SMOKE_CASE_IDS), "transport_success_count": transport,
            "usable_response_count": usable, "operational_gate_passed": smoke_passed,
        },
    )
    decisions["default_smoke"] = {
        "passed": smoke_passed, "transport": transport, "usable": usable,
        "classification": "PASS" if smoke_passed else "Q4_DEFAULT_THINKING_SERVING_UNSTABLE",
    }

    default_unstable = not smoke_passed
    default_competitive = False
    if smoke_passed:
        a = run_configuration(
            profile="default", key="a_default", mode="native", label="A9_Q4_DEFAULT",
            packets=packets, retrievals=retrievals, model=inventory["writer"], budget=budget,
            common=common_default, artifacts=artifacts, runs=runs, audit=audit,
        )
        default_unstable = not a["complete"]
        if not default_unstable:
            b = run_configuration(
                profile="default", key="b_default", mode="skill", label="B9_Q4_DEFAULT",
                packets=packets, retrievals=retrievals, model=inventory["writer"], budget=budget,
                common=common_default, artifacts=artifacts, runs=runs, audit=audit,
            )
            default_unstable = not b["complete"]
            if b["complete"]:
                b_aggregate = aggregate_results(b["results"])
                decisions["default_quality_classification"] = quality_classification(b_aggregate)
                decisions["default_workspace_gate"] = quality_gate(b_aggregate)
                default_competitive = decisions["default_workspace_gate"]["passed"]
                if default_competitive:
                    c = run_configuration(
                        profile="default", key="c_default", mode="workspace", label="C9_Q4_DEFAULT",
                        packets=packets, retrievals=retrievals, model=inventory["writer"], budget=budget,
                        common=common_default, artifacts=artifacts, runs=runs, audit=audit,
                    )
                    default_unstable = not c["complete"]
                    if c["complete"]:
                        d, repair = ornith.repair_configuration(
                            candidate=CANDIDATE, packets=packets, retrievals=retrievals,
                            model=inventory["writer"], c_run=c, budget=budget,
                        )
                        runs["d_default"] = d
                        repairs["default"] = repair
                        audit["d_default_repair"] = len(d["calls"])
                        artifacts["d_default"] = write_run(
                            key="d_default", configuration="D9_Q4_DEFAULT", run=d,
                            common=common_default, retrieval=retrievals, repair=repair,
                            extra={"thinking_profile": "default", "source_c_sha256": artifacts["c_default"]["sha256"]},
                        )
                        default_unstable = not d["complete"]

    # P2: coherent deployment profile.  It is required after instability or a
    # competitive default result; no result from P1 is reused as a P2 score.
    tf_required = default_unstable or default_competitive
    decisions["think_false"] = {
        "required": tf_required,
        "reason": "DEFAULT_SERVING_UNSTABLE" if default_unstable else (
            "DEFAULT_Q4_COMPETITIVE_DEPLOYMENT_PROFILE" if default_competitive else "NOT_REQUIRED"
        ),
    }
    tf_unstable = False
    if tf_required:
        configure_profile("disabled")
        common_tf = common_base | {
            "serving_profile": dict(runner.SERVING_PROFILE),
            "thinking_profile": "explicit_false",
            "top_level_think": False,
        }
        for key, mode, label in (
            ("a_tf", "native", "A9_Q4_THINK_FALSE"),
            ("b_tf", "skill", "B9_Q4_THINK_FALSE"),
            ("c_tf", "workspace", "C9_Q4_THINK_FALSE"),
        ):
            run = run_configuration(
                profile="think_false", key=key, mode=mode, label=label,
                packets=packets, retrievals=retrievals, model=inventory["writer"], budget=budget,
                common=common_tf, artifacts=artifacts, runs=runs, audit=audit,
            )
            if not run["complete"]:
                tf_unstable = True
                break
        if not tf_unstable and "c_tf" in runs:
            d, repair = ornith.repair_configuration(
                candidate=CANDIDATE, packets=packets, retrievals=retrievals,
                model=inventory["writer"], c_run=runs["c_tf"], budget=budget,
            )
            runs["d_tf"] = d
            repairs["think_false"] = repair
            audit["d_tf_repair"] = len(d["calls"])
            artifacts["d_tf"] = write_run(
                key="d_tf", configuration="D9_Q4_THINK_FALSE", run=d,
                common=common_tf, retrieval=retrievals, repair=repair,
                extra={"thinking_profile": "think_false", "top_level_think": False, "source_c_sha256": artifacts["c_tf"]["sha256"]},
            )
            tf_unstable = not d["complete"]

    memory_16k = runner.process_memory()
    probe = memory_probe(
        inventory=inventory, packets=packets, budget=budget,
        memory_16k=memory_16k, audit=audit,
    )
    if probe is not None:
        artifacts["memory_probe"] = {
            "path": str(OUTPUTS["memory_probe"].relative_to(ROOT)),
            "sha256": write_once(OUTPUTS["memory_probe"], probe),
        }

    aggregates = {key: aggregate_results(run["results"]) for key, run in runs.items()}
    q8_native = read_json(Q8_NATIVE)["aggregate"]
    q8_skill = read_json(Q8_SKILL)["aggregate"]
    retention: dict[str, Any] = {}
    if "a_default" in aggregates:
        retention["native"] = {
            "q8": q8_native["production_gate"], "q4": aggregates["a_default"]["production_gate"],
            "absolute_delta": aggregates["a_default"]["production_gate"] - q8_native["production_gate"],
            "ratio": aggregates["a_default"]["production_gate"] / q8_native["production_gate"],
        }
    if "b_default" in aggregates:
        retention["skill_rag"] = {
            "q8": q8_skill["production_gate"], "q4": aggregates["b_default"]["production_gate"],
            "absolute_delta": aggregates["b_default"]["production_gate"] - q8_skill["production_gate"],
            "ratio": aggregates["b_default"]["production_gate"] / q8_skill["production_gate"],
        }
    assignment_after = get_model_assignment("OLLAMA_MODEL_QUERY_WRITER", DEFAULT_MODEL_QUERY_WRITER)
    status = "PASS" if not tf_unstable else "THINK_FALSE_SERVING_UNSTABLE"
    manifest = {
        "schema_version": 1, "experiment": EXPERIMENT, "status": status,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "common_provenance": clean_common(common_base), "historical_integrity": historical,
        "artifacts": artifacts, "aggregate": aggregates, "repair": repairs,
        "decisions": decisions, "quantization_retention": retention,
        "runtime_memory_16k": memory_16k,
        "call_audit": audit | {"total": sum(audit.values())},
        "production_assignment": {"before": assignment_before, "after": assignment_after, "changed": assignment_before != assignment_after},
        "no_prompt_changes": True, "no_retrieval_changes": True,
        "no_scoring_changes": True, "no_training": True,
    }
    digest = write_once(OUTPUTS["manifest"], manifest)
    print(json.dumps({
        "status": status, "calls": budget.count, "manifest_sha256": digest,
        "scores": {key: value["production_gate"] for key, value in aggregates.items()},
        "decisions": decisions,
    }, sort_keys=True))
    return 0 if status == "PASS" else 3


if __name__ == "__main__":
    raise SystemExit(main())
