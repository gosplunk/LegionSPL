#!/usr/bin/env python3
"""Build and verify the frozen SPL architecture/training decision gate V1.

This is an evidence-only builder. It performs no network access, model calls,
weight access, training, optimizer construction, or production mutation.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any, Iterable, Mapping

ROOT = Path(__file__).resolve().parents[1]
ARTIFACT_ROOT = (
    ROOT / "artifacts" / "benchmark" / "spl_architecture_training_gate_v1"
)
FROZEN_AT = "2026-09-05T01:10:00Z"
VERDICT_DEFER = "DEFER_9B_SPECIALIZATION_ARCHITECTURE_NOT_READY"
VERDICT_REVIEW = "READY_FOR_AUTHORIZATION_REVIEW"

SOURCE_HASHES = {
    "artifacts/benchmark/spl_program_sketch_a1_v1/spl_program_sketch_a1_v1_manifest.json": "34d5ad51b7bdf0c96bdbe22022888e92dd9e166417a1cd151b06db93a444fc63",
    "artifacts/benchmark/validated_spl_composition_b1_b2_v1/manifest.json": "7de82672555c3493e8e1d051d8c128db7d14a56255882f5578d8f3986b88f037",
    "artifacts/benchmark/validated_spl_composition_c1_c2_v1/manifest.json": "fda6417efb8fc51c37c2b884cf353abf9db6ea8cb6880c432ddb78702164dc34",
    "artifacts/benchmark/validated_spl_composition_memory_b1_v1/contamination_report.json": "8d79a69402445532087ae6d2ded71e9560616451a5edbb04939fdfbca7015051",
    "artifacts/benchmark/validated_spl_composition_memory_b1_v1/manifest.json": "80dd494811609fd083e373a507458303353932b3ae22cb97ea48129d4ebd7695",
    "artifacts/benchmark/validated_spl_composition_memory_b1_v1/parser_validation.json": "89517c5a1b61e69e2d7c7887e9217f0a43c8a4a6293515827e09b2f8753c52c1",
    "artifacts/benchmark/writer_bakeoff_ornith9_q4_v1/ornith9_q4_v1_manifest.json": "3556608713b94a89bf106cc2d6105c90b3538645107cffcfb2d818cef36e4d22",
    "artifacts/benchmark/writer_bakeoff_ornith_v1/writer_bakeoff_ornith35_v2_manifest.json": "e554d803970863b7d1ac80bdd459129fcf1ab88f56a14cf9d2059dbe84e3c2ad",
    "benchmarks/advanced_composition_v1/contamination_report.json": "87bc4012a54af5ed9d2e561ee3fcd0173d28922f41a2bbeb99ad51a50d2ef7d2",
    "benchmarks/advanced_composition_v1/manifest.json": "c7836a4cc0d209beb17dd3be78ef98c56fc7c0bb9968affb5c99aabe3e322d9f",
    "benchmarks/advanced_composition_v1/parser_validation.json": "e7cbc6b12c165d9ad73f824e6ab2cd3c7f07ab5506740a708a1aff4d5706b06d",
    "benchmarks/advanced_composition_v1/training_exclusion.json": "dcde31b16df80ce717f1537be19a14d36b7e696be605a57bfad72caff58303e0",
}

FORBIDDEN_PATH_MARKERS = ("holdout", "eval21", "protected", "sealed")
REQUIRED_GATE_IDS = (
    "teacher_target_competence_demonstrated",
    "portable_interface_frozen_and_passed",
    "train_only_target_coverage_adequate",
    "no_training_architecture_reasonably_exhausted",
    "evaluation_baseline_and_confirmation_ready",
    "forgetting_general_code_preservation_plan_ready",
    "single_3090_feasibility_demonstrated",
    "adapter_policy_authorized",
)
ALLOWED_GATE_STATUSES = {"PASS", "FAIL", "NOT_TESTED"}
OUTPUT_NAMES = ("decision.json", "rationale.md", "manifest.json", "SHA256SUMS")


class DecisionIntegrityError(RuntimeError):
    """The frozen decision or one of its evidence inputs is inconsistent."""


def canonical_json(value: Any) -> str:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )


def pretty_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n"


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise DecisionIntegrityError(f"expected JSON object: {path}")
    return value


def verify_source_hashes(
    root: Path = ROOT, expected_hashes: Mapping[str, str] = SOURCE_HASHES
) -> dict[str, str]:
    observed: dict[str, str] = {}
    for relative, expected in sorted(expected_hashes.items()):
        path = root / relative
        if not path.is_file():
            raise DecisionIntegrityError(f"required public evidence missing: {relative}")
        actual = sha256_file(path)
        if actual != expected:
            raise DecisionIntegrityError(
                f"public evidence hash drift: {relative}: {actual} != {expected}"
            )
        observed[relative] = actual
    return observed


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise DecisionIntegrityError(message)


def load_and_reconcile_evidence(root: Path = ROOT) -> dict[str, Any]:
    verify_source_hashes(root)
    load = lambda relative: read_json(root / relative)
    nine = load(
        "artifacts/benchmark/writer_bakeoff_ornith9_q4_v1/"
        "ornith9_q4_v1_manifest.json"
    )
    thirty_five = load(
        "artifacts/benchmark/writer_bakeoff_ornith_v1/"
        "writer_bakeoff_ornith35_v2_manifest.json"
    )
    a1 = load(
        "artifacts/benchmark/spl_program_sketch_a1_v1/"
        "spl_program_sketch_a1_v1_manifest.json"
    )
    advanced = load("benchmarks/advanced_composition_v1/manifest.json")
    advanced_parser = load(
        "benchmarks/advanced_composition_v1/parser_validation.json"
    )
    advanced_contamination = load(
        "benchmarks/advanced_composition_v1/contamination_report.json"
    )
    advanced_exclusion = load(
        "benchmarks/advanced_composition_v1/training_exclusion.json"
    )
    b1 = load(
        "artifacts/benchmark/validated_spl_composition_memory_b1_v1/manifest.json"
    )
    b1_parser = load(
        "artifacts/benchmark/validated_spl_composition_memory_b1_v1/"
        "parser_validation.json"
    )
    b1_contamination = load(
        "artifacts/benchmark/validated_spl_composition_memory_b1_v1/"
        "contamination_report.json"
    )
    b2 = load(
        "artifacts/benchmark/validated_spl_composition_b1_b2_v1/manifest.json"
    )
    c2 = load(
        "artifacts/benchmark/validated_spl_composition_c1_c2_v1/manifest.json"
    )

    nine_best = nine["aggregate"]["d_tf"]
    _expect(nine_best["production_gate"] == 38, "9B total mismatch")
    _expect(
        nine_best["tier_production_gate"]["3"] == 10, "9B Tier 3 mismatch"
    )
    _expect(
        nine_best["contract_retention"] == {
            "rate": 0.9924812030075187,
            "required": 266,
            "retained": 264,
        },
        "9B contract mismatch",
    )
    _expect(nine_best["output_schema"] == 47, "9B output mismatch")
    _expect(
        nine_best["unsupported_invention_count"] == 1,
        "9B invention mismatch",
    )
    _expect(
        nine["runtime_memory_16k"]["size_vram"] == 6_113_858_682,
        "9B runtime-memory mismatch",
    )

    thirty_five_best = thirty_five["aggregate"]["d"]
    _expect(thirty_five_best["production_gate"] == 40, "35B total mismatch")
    _expect(
        thirty_five_best["tier_production_gate"]["3"] == 11,
        "35B Tier 3 mismatch",
    )
    _expect(
        thirty_five_best["unsupported_invention_count"] == 0,
        "35B invention mismatch",
    )
    _expect(
        thirty_five["runtime_memory_after_sequence"]["size_vram"]
        == 21_652_947_597,
        "35B runtime-memory mismatch",
    )

    _expect(a1["gate"]["decision"] == "FAIL", "A1 gate changed")
    _expect(a1["call_audit"]["total"] == 40, "A1 call count changed")
    _expect(
        a1["aggregates"]["tier3_baseline"]["production_gate"] == 11
        and a1["aggregates"]["tier3_candidate"]["production_gate"] == 10,
        "A1 Tier 3 result changed",
    )
    _expect(
        a1["aggregates"]["tier3_candidate"]["contract_retention"]["retained"]
        < a1["aggregates"]["tier3_baseline"]["contract_retention"]["retained"],
        "A1 contract regression absent",
    )
    _expect(
        a1["aggregates"]["tier3_candidate"]["unsupported_invention_count"] == 1,
        "A1 invention regression changed",
    )

    _expect(
        advanced["counts"]["split_counts"] == {"confirmation": 24, "dev": 48},
        "advanced split counts changed",
    )
    _expect(
        advanced["evaluation_only"] is True
        and advanced["training_eligible"] is False,
        "advanced evaluation-only policy changed",
    )
    _expect(
        advanced_parser["validation_mode"] == "REAL_SPLUNK_PARSE_ONLY"
        and advanced_parser["passed"] == 72
        and advanced_parser["total"] == 72
        and advanced_parser["failed"] == 0,
        "advanced parser evidence changed",
    )
    _expect(
        advanced_contamination["status"] == "PASS"
        and advanced_contamination["collision_count"] == 0,
        "advanced contamination evidence changed",
    )
    _expect(
        advanced_exclusion["evaluation_only"] is True
        and advanced_exclusion["training_eligible"] is False,
        "advanced training exclusion changed",
    )

    _expect(b1["counts"]["record_count"] == 384, "B1 record count changed")
    _expect(
        b1["counts"]["real_parser_witness_required"] == 309
        and b1_parser["witness_count"] == 309
        and b1_parser["status_counts"] == {"SPL_PARSE_PASSED": 309},
        "B1 parser witnesses changed",
    )
    _expect(
        b1["training_eligibility"]["source_split"] == "train"
        and b1["training_eligibility"]["evaluation_only_material_in_memory"]
        is False,
        "B1 train-only status changed",
    )
    _expect(
        b1_contamination["status"] == "PASS"
        and b1_contamination["collision_count"] == 0
        and b1_contamination["evaluation_used_for_generation_or_retrieval"]
        is False,
        "B1 contamination status changed",
    )

    _expect(b2["gate"]["decision"] == "FAIL", "B2 gate changed")
    _expect(
        b2["aggregates"]["control"]["advanced_production_acceptance"] == 0
        and b2["aggregates"]["treatment"]["advanced_production_acceptance"] == 0,
        "B2 strict acceptance changed",
    )
    _expect(
        b2["aggregates"]["control"]["advanced_local_score"]["mean"] == 79.6875
        and b2["aggregates"]["treatment"]["advanced_local_score"]["mean"]
        == 85.16666666666667,
        "B2 bounded score changed",
    )
    _expect(
        b2["aggregates"]["control"]["unsupported_invention_count"] == 30
        and b2["aggregates"]["treatment"]["unsupported_invention_count"] == 15,
        "B2 invention counts changed",
    )
    _expect(
        b2["aggregates"]["control"]["output"] == 38
        and b2["aggregates"]["treatment"]["output"] == 36,
        "B2 output counts changed",
    )
    _expect(
        b2["retrieval_diagnostics"]
        == {
            "cases": 48,
            "recipe_present": 18,
            "recipe_selected": 3,
            "recipe_used_signature_observed": 3,
        },
        "B2 retrieval diagnostics changed",
    )

    _expect(c2["gate"]["decision"] == "FAIL", "C1/C2 gate changed")
    _expect(c2["call_audit"]["total"] == 38, "C1/C2 call count changed")
    _expect(
        c2["gate"]["raw_repair_conversions"] == 0
        and c2["gate"]["safely_promoted_conversions"] == 0
        and c2["gate"]["full_48_baseline_acceptance"] == 0
        and c2["gate"]["full_48_selected_acceptance"] == 0,
        "C1/C2 conversion or acceptance result changed",
    )
    _expect(
        c2["full_frozen_surface"]["metrics"]["unsupported_invention_count"]
        == b2["aggregates"]["treatment"]["unsupported_invention_count"],
        "C1/C2 invention result no longer matches B2",
    )
    _expect(
        c2["gate"]["checks"]["review_p95_within_15_seconds"] is True
        and c2["gate"]["checks"]["repair_path_p95_within_20_seconds"] is True,
        "C1/C2 latency bound changed",
    )

    return {
        "nine": nine,
        "thirty_five": thirty_five,
        "a1": a1,
        "advanced": advanced,
        "advanced_parser": advanced_parser,
        "advanced_contamination": advanced_contamination,
        "b1": b1,
        "b1_parser": b1_parser,
        "b1_contamination": b1_contamination,
        "b2": b2,
        "c2": c2,
    }


def gate(
    gate_id: str, status: str, reason: str, evidence: Iterable[str]
) -> dict[str, Any]:
    return {
        "id": gate_id,
        "required": True,
        "status": status,
        "reason": reason,
        "source_artifacts": list(evidence),
    }


def build_decision(root: Path = ROOT) -> dict[str, Any]:
    load_and_reconcile_evidence(root)
    advanced_sources = [
        "benchmarks/advanced_composition_v1/manifest.json",
        "benchmarks/advanced_composition_v1/parser_validation.json",
        "benchmarks/advanced_composition_v1/contamination_report.json",
        "benchmarks/advanced_composition_v1/training_exclusion.json",
    ]
    b1_sources = [
        "artifacts/benchmark/validated_spl_composition_memory_b1_v1/manifest.json",
        "artifacts/benchmark/validated_spl_composition_memory_b1_v1/parser_validation.json",
        "artifacts/benchmark/validated_spl_composition_memory_b1_v1/contamination_report.json",
    ]
    b2_source = (
        "artifacts/benchmark/validated_spl_composition_b1_b2_v1/manifest.json"
    )
    gates = [
        gate(
            "teacher_target_competence_demonstrated",
            "FAIL",
            "The 35B quality-reference teacher achieved 0/48 strict acceptance "
            "in both B2 arms on the novel advanced development surface. A "
            "student should not distill an oracle that has not demonstrated "
            "the target behavior.",
            [b2_source],
        ),
        gate(
            "portable_interface_frozen_and_passed",
            "FAIL",
            "A1, B2, and C1/C2 all failed their preregistered promotion gates; "
            "the portable sketch/composition interface is not promoted.",
            [
                "artifacts/benchmark/spl_program_sketch_a1_v1/spl_program_sketch_a1_v1_manifest.json",
                b2_source,
                "artifacts/benchmark/validated_spl_composition_c1_c2_v1/manifest.json",
            ],
        ),
        gate(
            "train_only_target_coverage_adequate",
            "FAIL",
            "The train-only memory is clean and parser-backed, but structurally "
            "relevant recipes exist for only 18/48 advanced development cases; "
            "30/48 lack coverage.",
            b1_sources + [b2_source],
        ),
        gate(
            "no_training_architecture_reasonably_exhausted",
            "FAIL",
            "B2 found recipes for 18/48 cases but selected and observably used "
            "only 3; 15/18 present recipes were not selected. Structural-intent "
            "coverage and reranking remain a material untested architecture path.",
            [b2_source],
        ),
        gate(
            "evaluation_baseline_and_confirmation_ready",
            "PASS",
            "The public evaluation-only surface is frozen at 48 development and "
            "24 confirmation cases, all 72 passed real parse-only validation, "
            "and contamination checks found zero collisions.",
            advanced_sources,
        ),
        gate(
            "forgetting_general_code_preservation_plan_ready",
            "NOT_TESTED",
            "No 9B specialization pilot has a frozen step-zero general-code "
            "baseline, acceptance thresholds, and post-change forgetting result.",
            [],
        ),
        gate(
            "single_3090_feasibility_demonstrated",
            "NOT_TESTED",
            "The 9B Q4 runtime footprint makes a bounded parameter-efficient "
            "probe plausible on a 24 GiB device, but no no-step compatibility "
            "and peak-memory probe has demonstrated it.",
            [
                "artifacts/benchmark/writer_bakeoff_ornith9_q4_v1/ornith9_q4_v1_manifest.json"
            ],
        ),
        gate(
            "adapter_policy_authorized",
            "FAIL",
            "LoRA, QLoRA, PEFT, and other adapter training remain explicitly "
            "unauthorized. This decision is analysis, not authorization.",
            [],
        ),
    ]
    decision = {
        "schema_version": "spl-architecture-training-gate-v1.0",
        "decision_id": "SPL_ARCHITECTURE_TRAINING_GATE_V1",
        "generated_at": FROZEN_AT,
        "immutable": True,
        "write_once": True,
        "verdict": VERDICT_DEFER,
        "scientific_justification_now": False,
        "training_authorized": False,
        "decision_scope": (
            "Whether single-RTX-3090 Ornith 9B parameter-efficient SPL "
            "specialization is scientifically justified now."
        ),
        "gate_policy": {
            "all_required_gates_must_pass_to_reopen_authorization_review": True,
            "allowed_statuses": sorted(ALLOWED_GATE_STATUSES),
        },
        "gates": gates,
        "technical_feasibility": {
            "assessment": "LIKELY_FEASIBLE_NOT_DEMONSTRATED",
            "device": "single RTX 3090, 24 GiB",
            "basis": (
                "Observed Ornith 9B Q4 16k runtime residency is approximately "
                "5.69 GiB, leaving substantial gross capacity for bounded "
                "adapter state and activations; exact training-stack, sequence, "
                "optimizer, and peak-memory compatibility is unmeasured."
            ),
            "scientific_justification": "DEFER",
            "authorization": "NOT_AUTHORIZED",
        },
        "current_references": {
            "quality_reference": {
                "model": "Ornith 35B Q4_K_M",
                "role": "current 24 GB-class quality reference",
                "runtime_residency": "approximately 21.65 GB",
                "public_writer_bakeoff": {
                    "accepted": 40,
                    "cases": 48,
                    "tier_3_accepted": 11,
                    "tier_3_cases": 16,
                    "unsupported_inventions": 0,
                },
                "source_artifacts": [
                    "artifacts/benchmark/writer_bakeoff_ornith_v1/writer_bakeoff_ornith35_v2_manifest.json"
                ],
            },
            "constrained_target": {
                "model": "Ornith 9B Q4_K_M",
                "role": "constrained approximately 6 GB target",
                "runtime_residency": "approximately 5.69 GiB",
                "public_writer_bakeoff": {
                    "accepted": 38,
                    "cases": 48,
                    "tier_3_accepted": 10,
                    "tier_3_cases": 16,
                    "contract_retained": 264,
                    "contract_required": 266,
                    "contract_percent": 99.25,
                    "outputs_correct": 47,
                    "outputs_cases": 48,
                    "unsupported_inventions": 1,
                },
                "source_artifacts": [
                    "artifacts/benchmark/writer_bakeoff_ornith9_q4_v1/ornith9_q4_v1_manifest.json"
                ],
            },
        },
        "public_experiment_evidence": {
            "a1": {
                "gate": "FAIL",
                "single_3090_context": {
                    "value": True,
                    "provenance": "EXTERNALLY_SUPPLIED_EXPERIMENT_CONTEXT_NOT_ASSERTED_BY_LOCAL_MANIFEST",
                },
                "model_calls": 40,
                "tier_3": {"baseline": 11, "candidate": 10, "cases": 16},
                "contract_regressed": True,
                "inventions": {"baseline": 0, "candidate": 1},
                "source_artifacts": [
                    "artifacts/benchmark/spl_program_sketch_a1_v1/spl_program_sketch_a1_v1_manifest.json"
                ],
            },
            "advanced_composition_v1": {
                "public": True,
                "evaluation_only": True,
                "training_eligible": False,
                "dev_cases": 48,
                "confirmation_cases": 24,
                "real_parse_only": {"passed": 72, "total": 72},
                "contamination_collisions": 0,
                "source_artifacts": advanced_sources,
            },
            "b1": {
                "train_only_memory_records": 384,
                "real_parser_witnesses": {"passed": 309, "total": 309},
                "evaluation_contamination": 0,
                "source_artifacts": b1_sources,
            },
            "b2": {
                "gate": "FAIL",
                "strict_acceptance": {
                    "control": 0,
                    "treatment": 0,
                    "cases_per_arm": 48,
                },
                "bounded_advanced_score_mean": {
                    "control": 79.6875,
                    "treatment": 85.1667,
                },
                "unsupported_inventions": {"control": 30, "treatment": 15},
                "outputs": {"control": 38, "treatment": 36},
                "retrieval_recipe": {
                    "present": 18,
                    "selected": 3,
                    "used": 3,
                    "cases": 48,
                    "missing_structurally_relevant_record": 30,
                    "present_but_not_selected": 15,
                },
                "source_artifacts": [b2_source],
            },
            "c1_c2": {
                "gate": "FAIL",
                "model_calls": 38,
                "raw_strict_conversions": 0,
                "safe_strict_conversions": 0,
                "full_48_acceptance": {"before": 0, "after": 0},
                "invention_gain": 0,
                "regression_gain": 0,
                "latency_within_preregistered_bounds": True,
                "emitted_pivot_is_experiment_metadata_only": True,
                "source_artifacts": [
                    "artifacts/benchmark/validated_spl_composition_c1_c2_v1/manifest.json"
                ],
            },
        },
        "externally_supplied_aggregate_evidence": {
            "source_status": "USER_SUPPLIED_AGGREGATE_NO_LOCAL_SOURCE_ACCESSED_OR_CITED",
            "overall": {"accepted": 59, "cases": 112},
            "tier_1": {"accepted": 24, "cases": 24},
            "tier_2": {"accepted": 35, "cases": 36},
            "tier_3": {"accepted": 0, "cases": 52},
            "familiar": {"accepted": 25, "cases": 25},
            "novel": {"accepted": 34, "cases": 87},
            "case_level_content_accessed": False,
            "intermediate_evaluations": 0,
            "local_source_artifacts": [],
        },
        "causal_assessment": [
            "A through C failing does not mechanically imply training.",
            "The 35B teacher has not demonstrated the target strict behavior on "
            "the new novel advanced development surface.",
            "B2 retrieval coverage and selection are both incomplete, so the "
            "no-training architecture search is not reasonably exhausted.",
            "Only 18/48 advanced development cases currently have a structurally "
            "relevant train-only recipe; target coverage is inadequate.",
            "A 9B student should not distill an oracle that has not demonstrated "
            "the target behavior.",
            "The portable sketch/composition interface has not passed a "
            "promotion gate.",
        ],
        "architecture_policy": {
            "agent_smith_remains_model_centric": True,
            "deterministic_grounding_preserved": True,
            "fail_closed_validators_preserved": True,
            "fail_closed_execution_preserved": True,
            "typed_composition_compiler_as_core_architecture": "REJECTED",
            "typed_compiler_experiment_emission_treatment": "METADATA_ONLY",
            "advanced_public_surface": {
                "evaluation_only": True,
                "training_eligible": False,
                "synthetic_derivation_allowed": False,
            },
            "sealed_intermediate_evaluations": 0,
            "native_sft_4xh100": "OPTIONAL_LAST_RESORT_NOT_PRIMARY",
            "lora_qlora_peft": "NOT_AUTHORIZED",
        },
        "reopen_sequence": [
            {
                "step": 1,
                "action": "Complete preregistered B3 structural-intent coverage and reranking work using train-only memory.",
                "stop_condition": "Do not proceed if structural coverage and selection diagnostics remain materially incomplete.",
            },
            {
                "step": 2,
                "action": "Demonstrate a preregistered strict advanced-development uplift with no public-48 regression, then confirm on the frozen 24-case confirmation surface.",
                "stop_condition": "Do not train if the teacher architecture does not pass both uplift and preservation gates.",
            },
            {
                "step": 3,
                "action": "Build train-only teacher labels only after the teacher architecture demonstrates the target behavior.",
                "stop_condition": "Never derive training material from public evaluation cases.",
            },
            {
                "step": 4,
                "action": "Freeze a general-code preservation plan and step-zero baseline with explicit forgetting thresholds.",
                "stop_condition": "Do not start a pilot without preservation gates.",
            },
            {
                "step": 5,
                "action": "After adapter-policy authorization, run a no-step 9B single-3090 compatibility and peak-memory probe.",
                "stop_condition": "No optimizer construction or weight change in the compatibility probe.",
            },
            {
                "step": 6,
                "action": "Only after all prior gates pass, seek separate authorization for a bounded 9B pilot with preregistered stop criteria.",
                "stop_condition": "Training remains unauthorized until a separate explicit approval.",
            },
        ],
        "missing_evidence": [
            "Teacher strict competence on the target advanced behavior.",
            "A promoted portable sketch/composition interface.",
            "Train-only structural recipe coverage beyond 18/48 advanced development cases.",
            "B3 structural-intent coverage and reranking results.",
            "A frozen 9B general-code preservation baseline and forgetting thresholds.",
            "A no-step single-3090 9B training-stack compatibility and peak-memory result.",
            "Adapter-policy authorization.",
        ],
        "action_audit": {
            "model_calls": 0,
            "model_downloads": 0,
            "model_weight_reads": 0,
            "optimizer_instances": 0,
            "optimizer_steps": 0,
            "training_runs": 0,
            "quantization_runs": 0,
            "gpu_provisioning_actions": 0,
            "production_configuration_changes": 0,
            "sealed_case_content_reads": 0,
            "sealed_intermediate_evaluations": 0,
            "plan_file_edits": 0,
        },
    }
    validate_decision(decision)
    return decision


def _contains_forbidden_path_reference(key: str, value: str) -> bool:
    normalized_key = key.casefold()
    normalized_value = value.replace("\\", "/").casefold()
    if "path" in normalized_key or "/" in key:
        return any(marker in normalized_value for marker in FORBIDDEN_PATH_MARKERS)
    path_tokens = re.findall(r"(?:^|\s)((?:/|[\w.-]+/)\S+)", value)
    return any(
        marker in token.replace("\\", "/").casefold()
        for token in path_tokens
        for marker in FORBIDDEN_PATH_MARKERS
    )


def validate_no_forbidden_path_references(value: Any, key: str = "") -> None:
    if isinstance(value, Mapping):
        for child_key, child in value.items():
            child_key_text = str(child_key)
            if "/" in child_key_text:
                lowered = child_key_text.casefold()
                if any(marker in lowered for marker in FORBIDDEN_PATH_MARKERS):
                    raise DecisionIntegrityError(
                        "forbidden evaluation path reference in mapping key"
                    )
            validate_no_forbidden_path_references(child, child_key_text)
        return
    if isinstance(value, list):
        for child in value:
            validate_no_forbidden_path_references(child, key)
        return
    if isinstance(value, str) and _contains_forbidden_path_reference(key, value):
        raise DecisionIntegrityError("forbidden evaluation path reference")


def validate_decision(decision: Mapping[str, Any]) -> None:
    gates = decision.get("gates")
    if not isinstance(gates, list):
        raise DecisionIntegrityError("gates must be a list")
    gate_by_id = {str(item.get("id")): item for item in gates}
    _expect(
        tuple(gate_by_id) == REQUIRED_GATE_IDS,
        "required gate order or identity changed",
    )
    statuses = [str(item.get("status")) for item in gates]
    _expect(
        all(status in ALLOWED_GATE_STATUSES for status in statuses),
        "invalid gate status",
    )
    expected_verdict = (
        VERDICT_REVIEW if all(status == "PASS" for status in statuses) else VERDICT_DEFER
    )
    _expect(decision.get("verdict") == expected_verdict, "verdict/gate inconsistency")
    _expect(
        decision.get("training_authorized") is False,
        "decision artifacts cannot authorize training",
    )
    _expect(
        decision.get("scientific_justification_now")
        is (expected_verdict == VERDICT_REVIEW),
        "scientific justification/verdict inconsistency",
    )
    action_audit = decision.get("action_audit")
    _expect(isinstance(action_audit, Mapping), "action audit missing")
    for key in (
        "model_calls",
        "model_downloads",
        "model_weight_reads",
        "optimizer_instances",
        "optimizer_steps",
        "training_runs",
        "quantization_runs",
        "gpu_provisioning_actions",
        "production_configuration_changes",
        "sealed_case_content_reads",
        "sealed_intermediate_evaluations",
        "plan_file_edits",
    ):
        _expect(action_audit.get(key) == 0, f"prohibited action recorded: {key}")
    policy = decision.get("architecture_policy")
    _expect(isinstance(policy, Mapping), "architecture policy missing")
    _expect(
        policy.get("lora_qlora_peft") == "NOT_AUTHORIZED",
        "adapter policy was authorized",
    )
    _expect(
        policy.get("typed_composition_compiler_as_core_architecture")
        == "REJECTED",
        "typed compiler was promoted to core architecture",
    )
    _expect(
        policy.get("agent_smith_remains_model_centric") is True,
        "model-centric architecture requirement changed",
    )
    advanced = (
        decision.get("public_experiment_evidence", {})
        .get("advanced_composition_v1", {})
    )
    advanced_policy = policy.get("advanced_public_surface", {})
    for surface in (advanced, advanced_policy):
        _expect(
            surface.get("evaluation_only") is True
            and surface.get("training_eligible") is False,
            "public evaluation cases became training-eligible",
        )
    validate_no_forbidden_path_references(decision)


def build_rationale(decision: Mapping[str, Any]) -> str:
    statuses = {item["id"]: item["status"] for item in decision["gates"]}
    lines = [
        "# SPL Architecture Training Gate V1",
        "",
        f"Frozen: {decision['generated_at']}",
        f"Verdict: `{decision['verdict']}`",
        "",
        "## Decision",
        "",
        "Single-RTX-3090 Ornith 9B parameter-efficient specialization is likely "
        "technically feasible, but it is not scientifically justified or "
        "authorized now. The observed 9B Q4 runtime footprint is about 5.69 GiB "
        "on a 24 GiB-class device; a no-step compatibility and peak-memory probe "
        "has not been run.",
        "",
        "## Strongest rationale",
        "",
        "The 35B quality-reference teacher achieved 0/48 strict acceptance in "
        "both B2 arms on the novel advanced development surface. B2 improved the "
        "bounded mean score from 79.69 to 85.17 and reduced inventions from 30 "
        "to 15, but outputs fell from 38 to 36. Only 18/48 cases had a relevant "
        "train-only recipe, only 3 were selected and used, 30 had no relevant "
        "record, and 15/18 available recipes were not selected. Architecture is "
        "therefore not exhausted, and a 9B student should not distill an oracle "
        "that has not demonstrated the target behavior.",
        "",
        "A1, B2, and C1/C2 all failed their promotion gates. This does not imply "
        "that training is the next causal intervention. The emitted typed-compiler "
        "pivot is experiment metadata only; a giant deterministic SPL compiler is "
        "rejected as Agent Smith's core architecture. Agent Smith remains "
        "model-centric with deterministic grounding and fail-closed validation "
        "and execution.",
        "",
        "## Gate matrix",
        "",
    ]
    labels = {
        "teacher_target_competence_demonstrated": "Teacher target competence",
        "portable_interface_frozen_and_passed": "Portable interface frozen/passed",
        "train_only_target_coverage_adequate": "Train-only target coverage",
        "no_training_architecture_reasonably_exhausted": "No-training architecture exhausted",
        "evaluation_baseline_and_confirmation_ready": "Evaluation/confirmation ready",
        "forgetting_general_code_preservation_plan_ready": "Forgetting/general-code plan",
        "single_3090_feasibility_demonstrated": "Single-3090 feasibility demonstrated",
        "adapter_policy_authorized": "Adapter policy authorized",
    }
    lines.extend(
        f"- {labels[gate_id]}: **{statuses[gate_id]}**"
        for gate_id in REQUIRED_GATE_IDS
    )
    lines.extend(
        [
            "",
            "## Evidence boundaries",
            "",
            "The public advanced surface remains evaluation-only and is never "
            "training-eligible. All 72 public cases passed real parse-only "
            "validation and contamination checks reported zero collisions. "
            "Restricted pre-specialization evidence is represented only by the "
            "user-supplied aggregate (59/112 overall; Tier 1 24/24; Tier 2 "
            "35/36; Tier 3 0/52; familiar 25/25; novel 34/87). No case-level "
            "content was accessed, and sealed intermediate evaluations are zero.",
            "",
            "## Reopen sequence",
            "",
            "1. Complete preregistered B3 structural-intent coverage and reranking "
            "using train-only memory.",
            "2. Achieve a preregistered strict advanced-development uplift without "
            "public-48 regression, then pass the 24-case confirmation.",
            "3. Only after teacher success, build train-only teacher labels; never "
            "derive training material from public evaluation cases.",
            "4. Freeze a step-zero general-code preservation baseline and forgetting "
            "thresholds.",
            "5. Only after adapter-policy authorization, run a no-step 9B "
            "single-3090 compatibility and peak-memory probe.",
            "6. If every gate passes, seek separate approval for a bounded pilot "
            "with preregistered stop criteria.",
            "",
            "Ornith 35B Q4 remains the current 24 GB-class quality reference; "
            "Ornith 9B Q4 remains the constrained approximately 6 GB target. "
            "LoRA/QLoRA/PEFT are not authorized. Native 4xH100 SFT is optional "
            "and last-resort, not the primary path.",
            "",
        ]
    )
    rationale = "\n".join(lines)
    validate_no_forbidden_path_references(rationale)
    return rationale


def _write_once(path: Path, content: bytes) -> None:
    if path.exists():
        if path.read_bytes() != content:
            raise DecisionIntegrityError(f"write-once artifact differs: {path}")
    else:
        path.write_bytes(content)
    path.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)


def expected_payloads(root: Path = ROOT) -> dict[str, bytes]:
    decision = build_decision(root)
    rationale = build_rationale(decision)
    decision_bytes = pretty_json(decision).encode("utf-8")
    rationale_bytes = rationale.encode("utf-8")
    artifact_hashes = {
        "decision.json": sha256_bytes(decision_bytes),
        "rationale.md": sha256_bytes(rationale_bytes),
    }
    manifest = {
        "schema_version": "spl-architecture-training-gate-manifest-v1.0",
        "artifact": "SPL_ARCHITECTURE_TRAINING_GATE_V1",
        "generated_at": FROZEN_AT,
        "verdict": decision["verdict"],
        "immutable": True,
        "write_once": True,
        "source_artifacts": dict(sorted(SOURCE_HASHES.items())),
        "generated_artifacts": artifact_hashes,
        "builder_files": {
            "scripts/build_spl_architecture_training_gate_v1.py": sha256_file(
                root / "scripts/build_spl_architecture_training_gate_v1.py"
            ),
            "scripts/tests/test_spl_architecture_training_gate_v1.py": sha256_file(
                root / "scripts/tests/test_spl_architecture_training_gate_v1.py"
            ),
        },
        "action_audit": decision["action_audit"],
    }
    manifest_bytes = pretty_json(manifest).encode("utf-8")
    checksums = {
        **artifact_hashes,
        "manifest.json": sha256_bytes(manifest_bytes),
    }
    checksum_bytes = "".join(
        f"{digest}  {name}\n" for name, digest in sorted(checksums.items())
    ).encode("utf-8")
    return {
        "decision.json": decision_bytes,
        "rationale.md": rationale_bytes,
        "manifest.json": manifest_bytes,
        "SHA256SUMS": checksum_bytes,
    }


def build(root: Path = ROOT) -> dict[str, str]:
    payloads = expected_payloads(root)
    artifact_root = (
        root / "artifacts" / "benchmark" / "spl_architecture_training_gate_v1"
    )
    artifact_root.mkdir(parents=True, exist_ok=True)
    for name in OUTPUT_NAMES:
        _write_once(artifact_root / name, payloads[name])
    return verify_outputs(root)


def verify_outputs(root: Path = ROOT) -> dict[str, str]:
    expected = expected_payloads(root)
    artifact_root = (
        root / "artifacts" / "benchmark" / "spl_architecture_training_gate_v1"
    )
    observed: dict[str, str] = {}
    for name in OUTPUT_NAMES:
        path = artifact_root / name
        if not path.is_file():
            raise DecisionIntegrityError(f"missing frozen artifact: {name}")
        content = path.read_bytes()
        if content != expected[name]:
            raise DecisionIntegrityError(f"frozen artifact drift: {name}")
        if os.stat(path).st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
            raise DecisionIntegrityError(f"frozen artifact is writable: {name}")
        observed[name] = sha256_bytes(content)
    return observed


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify sources and frozen outputs without writing.",
    )
    args = parser.parse_args()
    hashes = verify_outputs() if args.verify else build()
    print(
        pretty_json(
            {
                "artifact_hashes": hashes,
                "model_calls": 0,
                "optimizer_steps": 0,
                "training_runs": 0,
                "verdict": VERDICT_DEFER,
            }
        ),
        end="",
    )


if __name__ == "__main__":
    main()
