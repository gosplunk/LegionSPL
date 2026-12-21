#!/usr/bin/env python3
"""Schema and integrity rules for the public adversarial SPL challenge."""

from __future__ import annotations

import json
import hashlib
from collections import Counter
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import Any


SCHEMA_VERSION = 1
GROUND_TRUTH_VERSION = 1
BENCHMARK_ID = "public_adversarial_spl_challenge_v1"
CASE_COUNT = 120
ERRATA_SCHEMA_VERSION = 1
ERRATA_VERSION = 1
ERRATA_COUNT = 16
ADJUDICATION_R2_SCHEMA_VERSION = 1
ADJUDICATION_R2_REVISION = 2
ADJUDICATION_R2_COUNT = 8
ADJUDICATION_R3_SCHEMA_VERSION = 1
ADJUDICATION_R3_REVISION = 3
ADJUDICATION_R3_COUNT = 3
FROZEN_BASELINE_SHA256 = "e7ddd64920cd5d99f1ff7efb3a67a9f4cd93919c5a842d251b51836e111e92b7"
CORPUS_SHA256 = "077c594db2024c89e8e6d477861684c56e4b9eb9c3d7521d6c66de25a79897fe"
ERRATA_R1_SHA256 = "5dbd70773887de07157a8410fd28253e7efae22b501b7c05782214ffe9d9abd9"
ADJUDICATION_R2_SHA256 = "8a2ca2b60594cc1f7e498b0f9ae2da034910101aebb36056367761757f31925a"
ADJUDICATION_R3_SHA256 = "86cce17059a14753bef946390050551b12ca6f4068e8e560f7854a29de6a54b5"

ALLOWED_ERRATA_CLASSIFICATIONS = {
    "MISSING_EXPLICIT_PREDICATE",
    "INVENTED_DIMENSION",
    "WRONG_DIMENSION",
    "WRONG_MEASURE",
    "OTHER_ORACLE_CONTRADICTION",
}
ALLOWED_ERRATA_PATHS = {
    "expected.requirement.semantic_roles",
    "expected.requirement.predicates",
    "expected.requirement.dimensions",
    "expected.requirement.measure_functions",
    "expected.plan.dimensions",
    "expected.plan.measure_functions",
    "expected.plan.measure_fields",
    "expected.plan.measure_names",
    "expected.plan.intersections",
}

ALLOWED_R2_OVERLAY_PATHS = {
    "expected.adjudication",
    "expected.disposition",
    "expected.plan.capability",
    "expected.plan.measure_functions",
    "expected.plan.measure_names",
    "expected.plan.ratios",
    "expected.requirement.measure_functions",
    "expected.requirement.ratio_intents",
    "expected.requirement.unsupported_reasons",
    "expected.result.row_count_class",
    "expected.result.status",
    "expected.route.max_repair_attempts",
    "expected.route.primary_path",
}

ALLOWED_R3_OVERLAY_PATHS = {
    "expected.adjudication",
    "expected.disposition",
    "expected.plan.capability",
    "expected.plan.intersections",
    "expected.plan.measure_fields",
    "expected.plan.measure_functions",
    "expected.plan.measure_names",
    "expected.plan.output_fields",
    "expected.requirement.measure_functions",
    "expected.requirement.multi_dataset_intents",
    "expected.requirement.required_outputs",
    "expected.requirement.unsupported_reasons",
    "expected.result.required_fields",
    "expected.result.row_count_class",
    "expected.result.status",
    "expected.route.max_repair_attempts",
    "expected.route.primary_path",
}

EXPECTED_DOMAIN_COUNTS = {
    "web_access": 12,
    "authentication": 14,
    "windows_security": 12,
    "sysmon_endpoint": 14,
    "linux": 10,
    "network_firewall_flow": 14,
    "dns": 10,
    "cloud": 12,
    "splunk_internal": 6,
    "saas": 8,
    "operational_application": 8,
}

EXPECTED_SHAPE_COUNTS = {
    "simple_count": 18,
    "grouped_count": 16,
    "distinct_count": 10,
    "sum": 4,
    "average": 4,
    "conditional_count": 8,
    "time_series": 8,
    "top_n": 10,
    "numeric_threshold": 8,
    "ratio_percentage": 8,
    "output_table": 6,
    "writer_scalar_list": 12,
    "intersection_multistage": 4,
    "unsupported_compound": 4,
}

EXPECTED_DISPOSITION_COUNTS = {
    "supported": 76,
    "writer_required": 16,
    "unsupported": 20,
    "unresolved": 8,
}

ALLOWED_ROUTES = {
    "FAST_PATH",
    "DISCOVERY_PATH",
    "WRITER_PATH",
    "REPAIR_PATH",
    "BLOCKED",
}
ALLOWED_RESULTS = {
    "VALIDATED",
    "VALIDATED_ZERO",
    "NO_DATA_IN_SCOPE",
    "UNRESOLVED",
    "UNSUPPORTED",
}
ALLOWED_MODES = {"offline", "live_core"}


class ChallengeSchemaError(ValueError):
    """Raised when the public challenge measuring instrument is malformed."""


@dataclass(frozen=True)
class ChallengeCorpus:
    path: Path
    payload: dict[str, Any]

    @property
    def cases(self) -> list[dict[str, Any]]:
        return list(self.payload["cases"])


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise ChallengeSchemaError(reason)


def _counter(cases: list[dict[str, Any]], key: str) -> dict[str, int]:
    return dict(sorted(Counter(str(case.get(key, "")) for case in cases).items()))


def _validate_requirement(case_id: str, requirement: Any) -> None:
    _require(isinstance(requirement, dict), f"{case_id}:requirement_required")
    roles = requirement.get("semantic_roles", [])
    dimensions = requirement.get("dimensions", [])
    measures = requirement.get("measure_functions", [])
    groups = requirement.get("predicate_groups", [])
    _require(isinstance(roles, list), f"{case_id}:semantic_roles_invalid")
    _require(isinstance(dimensions, list), f"{case_id}:dimensions_invalid")
    _require(isinstance(measures, list), f"{case_id}:measure_functions_invalid")
    _require(isinstance(groups, list), f"{case_id}:predicate_groups_invalid")
    ratio_intents = requirement.get("ratio_intents", [])
    multi_dataset_intents = requirement.get("multi_dataset_intents", [])
    _require(isinstance(ratio_intents, list), f"{case_id}:ratio_intents_invalid")
    _require(
        isinstance(multi_dataset_intents, list),
        f"{case_id}:multi_dataset_intents_invalid",
    )
    _require(len(roles) == len(set(roles)), f"{case_id}:semantic_roles_duplicate")
    time_spec = requirement.get("time", {})
    _require(isinstance(time_spec, dict), f"{case_id}:time_invalid")
    for key in ("earliest", "latest", "source"):
        _require(str(time_spec.get(key, "")).strip(), f"{case_id}:time_{key}_required")
    locks = requirement.get("dataset_locks", {})
    _require(isinstance(locks, dict), f"{case_id}:dataset_locks_invalid")
    _require(isinstance(locks.get("indexes", []), list), f"{case_id}:index_locks_invalid")
    _require(isinstance(locks.get("sourcetypes", []), list), f"{case_id}:sourcetype_locks_invalid")
    for group in groups:
        _require(isinstance(group, dict), f"{case_id}:predicate_group_invalid")
        _require(group.get("operator") == "or", f"{case_id}:predicate_group_operator_invalid")
        members = group.get("members", [])
        _require(isinstance(members, list) and 2 <= len(members) <= 8, f"{case_id}:predicate_group_members_invalid")
    for intent in ratio_intents:
        _require(isinstance(intent, dict), f"{case_id}:ratio_intent_invalid")
        _require(intent.get("kind") == "percentage", f"{case_id}:ratio_intent_kind_invalid")
        _require(str(intent.get("numerator_subset", "")).strip(), f"{case_id}:ratio_intent_subset_required")
        _require(intent.get("numerator_status") == "unresolved", f"{case_id}:ratio_intent_status_invalid")
        _require(
            intent.get("reason") == "RATIO_NUMERATOR_SEMANTICS_UNRESOLVED",
            f"{case_id}:ratio_intent_reason_invalid",
        )
        _require(intent.get("scale", 100) == 100, f"{case_id}:ratio_intent_scale_invalid")
    for intent in multi_dataset_intents:
        _require(isinstance(intent, dict), f"{case_id}:multi_dataset_intent_invalid")
        kind = intent.get("kind")
        _require(
            kind in {"set_intersection", "parallel_aggregate_comparison"},
            f"{case_id}:multi_dataset_intent_kind_invalid",
        )
        _require(
            intent.get("branch_count") == 2,
            f"{case_id}:multi_dataset_branch_count_invalid",
        )
        _require(
            intent.get("branch_identity_status") == "unresolved",
            f"{case_id}:multi_dataset_branch_status_invalid",
        )
        branch_measures = intent.get("branch_measures")
        _require(
            isinstance(branch_measures, list) and len(branch_measures) == 2,
            f"{case_id}:multi_dataset_branch_measures_invalid",
        )
        _require(
            intent.get("reason") == "MULTI_DATASET_SCOPE_UNRESOLVED",
            f"{case_id}:multi_dataset_reason_invalid",
        )
        if kind == "set_intersection":
            _require(
                intent.get("semantic_role") == "user"
                and branch_measures == ["values", "values"]
                and intent.get("derived_operation") == "intersection"
                and intent.get("output_mode") == "set_membership",
                f"{case_id}:set_intersection_intent_invalid",
            )
        else:
            _require(
                intent.get("semantic_role") == ""
                and branch_measures == ["count", "count"]
                and intent.get("derived_operation") == "none"
                and intent.get("output_mode") == "paired_counts",
                f"{case_id}:parallel_comparison_intent_invalid",
            )


def _validate_environment(case_id: str, environment: Any) -> None:
    _require(isinstance(environment, dict), f"{case_id}:environment_required")
    datasets = environment.get("datasets", [])
    _require(isinstance(datasets, list) and datasets, f"{case_id}:datasets_required")
    for dataset in datasets:
        _require(isinstance(dataset, dict), f"{case_id}:dataset_invalid")
        _require(str(dataset.get("index", "")).strip(), f"{case_id}:dataset_index_required")
        _require(str(dataset.get("sourcetype", "")).strip(), f"{case_id}:dataset_sourcetype_required")
        _require(isinstance(dataset.get("fields", []), list), f"{case_id}:dataset_fields_invalid")
        _require(isinstance(dataset.get("semantic_mappings", {}), dict), f"{case_id}:semantic_mappings_invalid")
        _require(isinstance(dataset.get("mock_rows", []), list), f"{case_id}:mock_rows_invalid")


def validate_challenge_payload(
    payload: Any,
    *,
    enforce_frozen_distributions: bool = True,
) -> dict[str, Any]:
    _require(isinstance(payload, dict), "challenge_payload_must_be_object")
    _require(payload.get("schema_version") == SCHEMA_VERSION, "challenge_schema_version_invalid")
    _require(payload.get("ground_truth_version") == GROUND_TRUTH_VERSION, "challenge_ground_truth_version_invalid")
    _require(payload.get("benchmark_id") == BENCHMARK_ID, "challenge_benchmark_id_invalid")
    _require(payload.get("public_only") is True, "challenge_public_only_required")
    _require(payload.get("case_count") == CASE_COUNT, "challenge_declared_case_count_invalid")
    cases = payload.get("cases")
    _require(isinstance(cases, list) and len(cases) == CASE_COUNT, "challenge_case_count_invalid")

    ids: list[str] = []
    live_core = 0
    evidence_cases = 0
    for case in cases:
        _require(isinstance(case, dict), "challenge_case_must_be_object")
        case_id = str(case.get("id", "")).strip()
        _require(case_id.startswith("challenge-"), f"{case_id or 'unknown'}:case_id_invalid")
        ids.append(case_id)
        _require(case.get("domain") in EXPECTED_DOMAIN_COUNTS, f"{case_id}:domain_invalid")
        _require(case.get("primary_shape") in EXPECTED_SHAPE_COUNTS, f"{case_id}:primary_shape_invalid")
        _require(str(case.get("question", "")).strip(), f"{case_id}:question_required")
        modes = case.get("modes", [])
        _require(isinstance(modes, list) and set(modes) <= ALLOWED_MODES and "offline" in modes, f"{case_id}:modes_invalid")
        live_core += int("live_core" in modes)
        tags = case.get("tags", [])
        _require(isinstance(tags, list), f"{case_id}:tags_invalid")
        evidence_cases += int("evidence_adversarial" in tags)
        _validate_environment(case_id, case.get("environment"))
        expected = case.get("expected")
        _require(isinstance(expected, dict), f"{case_id}:expected_required")
        disposition = expected.get("disposition")
        _require(disposition in EXPECTED_DISPOSITION_COUNTS, f"{case_id}:disposition_invalid")
        _validate_requirement(case_id, expected.get("requirement"))
        binding = expected.get("binding", {})
        _require(isinstance(binding, dict), f"{case_id}:binding_invalid")
        _require(isinstance(binding.get("verified", {}), dict), f"{case_id}:binding_verified_invalid")
        _require(isinstance(binding.get("forbidden", []), list), f"{case_id}:binding_forbidden_invalid")
        _require(isinstance(binding.get("unresolved_roles", []), list), f"{case_id}:binding_unresolved_invalid")
        plan = expected.get("plan", {})
        _require(isinstance(plan, dict), f"{case_id}:plan_invalid")
        _require(isinstance(plan.get("measure_functions", []), list), f"{case_id}:plan_measure_functions_invalid")
        _require(isinstance(plan.get("dimensions", []), list), f"{case_id}:plan_dimensions_invalid")
        route = expected.get("route", {})
        _require(route.get("primary_path") in ALLOWED_ROUTES, f"{case_id}:route_invalid")
        max_repairs = route.get("max_repair_attempts")
        _require(max_repairs in {0, 1}, f"{case_id}:repair_budget_invalid")
        result = expected.get("result", {})
        _require(result.get("status") in ALLOWED_RESULTS, f"{case_id}:result_status_invalid")
        _require(case.get("oracle_source") == "hand_authored_synthetic", f"{case_id}:oracle_source_invalid")
        _require(case.get("review_status") == "reviewed", f"{case_id}:review_status_invalid")
        _require(str(case.get("rationale", "")).strip(), f"{case_id}:rationale_required")

    _require(len(set(ids)) == CASE_COUNT, "challenge_case_ids_not_unique")
    _require(_counter(cases, "domain") == EXPECTED_DOMAIN_COUNTS, "challenge_domain_distribution_invalid")
    _require(_counter(cases, "primary_shape") == EXPECTED_SHAPE_COUNTS, "challenge_shape_distribution_invalid")
    dispositions = dict(sorted(Counter(case["expected"]["disposition"] for case in cases).items()))
    if enforce_frozen_distributions:
        _require(dispositions == EXPECTED_DISPOSITION_COUNTS, "challenge_disposition_distribution_invalid")
    _require(live_core == 30, "challenge_live_core_count_invalid")
    _require(evidence_cases == 24, "challenge_evidence_case_count_invalid")
    return payload


def load_challenge_corpus(path: Path) -> ChallengeCorpus:
    payload = json.loads(path.read_text(encoding="utf-8"))
    return ChallengeCorpus(path=path, payload=validate_challenge_payload(payload))


def sha256_file(path: Path) -> str:
    """Hash an explicitly supplied public benchmark file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def assert_frozen_baseline(path: Path) -> str:
    """Reject any byte change to the immutable historical v1 baseline."""
    digest = sha256_file(path)
    _require(digest == FROZEN_BASELINE_SHA256, "frozen_baseline_sha256_mismatch")
    return digest


def _path_value(record: dict[str, Any], dotted_path: str) -> Any:
    current: Any = record
    for part in dotted_path.split("."):
        _require(isinstance(current, dict) and part in current, f"errata_path_missing:{dotted_path}")
        current = current[part]
    return current


def _set_path_value(record: dict[str, Any], dotted_path: str, value: Any) -> None:
    parts = dotted_path.split(".")
    current: Any = record
    for part in parts[:-1]:
        _require(isinstance(current, dict) and part in current, f"errata_path_missing:{dotted_path}")
        current = current[part]
    _require(isinstance(current, dict) and parts[-1] in current, f"errata_path_missing:{dotted_path}")
    current[parts[-1]] = deepcopy(value)


def apply_reviewed_errata(
    corpus: ChallengeCorpus,
    errata_payload: Any,
) -> tuple[ChallengeCorpus, dict[str, Any]]:
    """Apply a reviewed, allowlisted ground-truth overlay to the public corpus."""
    _require(isinstance(errata_payload, dict), "errata_payload_must_be_object")
    _require(errata_payload.get("schema_version") == ERRATA_SCHEMA_VERSION, "errata_schema_version_invalid")
    _require(errata_payload.get("errata_version") == ERRATA_VERSION, "errata_version_invalid")
    _require(errata_payload.get("benchmark_id") == BENCHMARK_ID, "errata_benchmark_id_invalid")
    _require(errata_payload.get("public_only") is True, "errata_public_only_required")
    _require(errata_payload.get("review_status") == "reviewed", "errata_review_status_invalid")
    _require(errata_payload.get("base_corpus_sha256") == CORPUS_SHA256, "errata_base_corpus_sha256_invalid")
    _require(sha256_file(corpus.path) == CORPUS_SHA256, "challenge_corpus_sha256_mismatch")
    corrections = errata_payload.get("corrections")
    _require(isinstance(corrections, list), "errata_corrections_required")
    _require(errata_payload.get("correction_count") == len(corrections) == ERRATA_COUNT, "errata_correction_count_invalid")

    payload = deepcopy(corpus.payload)
    cases = {str(case["id"]): case for case in payload["cases"]}
    seen: set[str] = set()
    applied: list[dict[str, Any]] = []
    original_questions = {case_id: str(case["question"]) for case_id, case in cases.items()}
    for correction in corrections:
        _require(isinstance(correction, dict), "errata_correction_must_be_object")
        case_id = str(correction.get("case_id", "")).strip()
        _require(case_id in cases, f"errata_unknown_case_id:{case_id or 'missing'}")
        _require(case_id not in seen, f"errata_duplicate_case_id:{case_id}")
        seen.add(case_id)
        case = cases[case_id]
        _require(correction.get("question") == case["question"], f"errata_question_mismatch:{case_id}")
        classification = correction.get("classification")
        _require(classification in ALLOWED_ERRATA_CLASSIFICATIONS, f"errata_classification_invalid:{case_id}")
        _require(str(correction.get("reason", "")).strip(), f"errata_reason_required:{case_id}")
        changes = correction.get("changes")
        _require(isinstance(changes, list) and changes, f"errata_changes_required:{case_id}")
        paths: set[str] = set()
        for change in changes:
            _require(isinstance(change, dict), f"errata_change_invalid:{case_id}")
            path = str(change.get("path", ""))
            _require(path in ALLOWED_ERRATA_PATHS, f"errata_path_not_allowed:{case_id}:{path}")
            _require(path not in paths, f"errata_duplicate_path:{case_id}:{path}")
            paths.add(path)
            current = _path_value(case, path)
            _require(current == change.get("original"), f"errata_original_mismatch:{case_id}:{path}")
            _require(current != change.get("corrected"), f"errata_noop_change:{case_id}:{path}")
            _set_path_value(case, path, change.get("corrected"))
        applied.append({
            "case_id": case_id,
            "classification": classification,
            "paths": sorted(paths),
            "reason": correction["reason"],
        })

    validated = validate_challenge_payload(payload)
    _require(
        {case["id"]: case["question"] for case in validated["cases"]} == original_questions,
        "errata_changed_question_or_case_identity",
    )
    return ChallengeCorpus(path=corpus.path, payload=validated), {
        "schema_version": ERRATA_SCHEMA_VERSION,
        "errata_version": ERRATA_VERSION,
        "correction_count": len(applied),
        "applied": applied,
    }


def load_and_apply_reviewed_errata(
    corpus: ChallengeCorpus,
    path: Path,
) -> tuple[ChallengeCorpus, dict[str, Any]]:
    return apply_reviewed_errata(corpus, json.loads(path.read_text(encoding="utf-8")))


def _canonical_sha256(value: Any) -> str:
    encoded = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _flatten_overlay_paths(value: Any, prefix: str = "") -> set[str]:
    if not isinstance(value, dict):
        return {prefix}
    paths: set[str] = set()
    for key, child in value.items():
        path = f"{prefix}.{key}" if prefix else str(key)
        if path == "expected.adjudication":
            paths.add(path)
        else:
            paths.update(_flatten_overlay_paths(child, path))
    return paths


def _merge_overlay(target: dict[str, Any], overlay: dict[str, Any]) -> None:
    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(target.get(key), dict):
            _merge_overlay(target[key], value)
        else:
            target[key] = deepcopy(value)


def apply_adjudication_revision_2(
    revision_1_corpus: ChallengeCorpus,
    revision_payload: Any,
    *,
    revision_1_sha256: str,
    revision_2_sha256: str = "",
) -> tuple[ChallengeCorpus, dict[str, Any]]:
    """Apply revision 2 to the already-adjudicated revision-1 view."""

    _require(isinstance(revision_payload, dict), "adjudication_r2_payload_must_be_object")
    _require(
        revision_payload.get("schema_version") == ADJUDICATION_R2_SCHEMA_VERSION,
        "adjudication_r2_schema_version_invalid",
    )
    _require(
        revision_payload.get("adjudication_revision") == ADJUDICATION_R2_REVISION,
        "adjudication_r2_revision_invalid",
    )
    _require(revision_payload.get("parent_revision") == ERRATA_VERSION, "adjudication_r2_parent_revision_invalid")
    _require(revision_payload.get("parent_sha256") == ERRATA_R1_SHA256, "adjudication_r2_parent_sha256_invalid")
    _require(revision_1_sha256 == ERRATA_R1_SHA256, "adjudication_r1_sha256_mismatch")
    _require(revision_payload.get("benchmark_id") == BENCHMARK_ID, "adjudication_r2_benchmark_id_invalid")
    _require(revision_payload.get("public_only") is True, "adjudication_r2_public_only_required")
    _require(revision_payload.get("review_status") == "reviewed", "adjudication_r2_review_status_invalid")
    _require(revision_payload.get("base_corpus_sha256") == CORPUS_SHA256, "adjudication_r2_corpus_sha256_invalid")
    corrections = revision_payload.get("corrections")
    _require(isinstance(corrections, list), "adjudication_r2_corrections_required")
    _require(
        revision_payload.get("correction_count") == len(corrections) == ADJUDICATION_R2_COUNT,
        "adjudication_r2_correction_count_invalid",
    )

    payload = deepcopy(revision_1_corpus.payload)
    cases = {str(case["id"]): case for case in payload["cases"]}
    original_questions = {case_id: str(case["question"]) for case_id, case in cases.items()}
    seen: set[str] = set()
    applied: list[dict[str, Any]] = []
    for correction in corrections:
        _require(isinstance(correction, dict), "adjudication_r2_correction_must_be_object")
        case_id = str(correction.get("case_id", "")).strip()
        _require(case_id in cases, f"adjudication_r2_unknown_case_id:{case_id or 'missing'}")
        _require(case_id not in seen, f"adjudication_r2_duplicate_case_id:{case_id}")
        seen.add(case_id)
        case = cases[case_id]
        _require(correction.get("question") == case["question"], f"adjudication_r2_question_mismatch:{case_id}")
        _require(
            correction.get("classification") == "UNRESOLVED_RATIO_INTENT",
            f"adjudication_r2_classification_invalid:{case_id}",
        )
        _require(str(correction.get("reason", "")).strip(), f"adjudication_r2_reason_required:{case_id}")
        _require(
            correction.get("original_expected_sha256") == _canonical_sha256(case["expected"]),
            f"adjudication_r2_original_mismatch:{case_id}",
        )
        overlay = correction.get("overlay")
        _require(isinstance(overlay, dict) and set(overlay) == {"expected"}, f"adjudication_r2_overlay_invalid:{case_id}")
        paths = _flatten_overlay_paths(overlay)
        disallowed = sorted(paths - ALLOWED_R2_OVERLAY_PATHS)
        _require(not disallowed, f"adjudication_r2_path_not_allowed:{case_id}:{','.join(disallowed)}")
        _merge_overlay(case, overlay)
        applied.append({
            "case_id": case_id,
            "classification": correction["classification"],
            "paths": sorted(paths),
            "reason": correction["reason"],
        })

    validated = validate_challenge_payload(payload, enforce_frozen_distributions=False)
    _require(
        {case["id"]: case["question"] for case in validated["cases"]} == original_questions,
        "adjudication_r2_changed_question_or_case_identity",
    )
    return ChallengeCorpus(path=revision_1_corpus.path, payload=validated), {
        "schema_version": ADJUDICATION_R2_SCHEMA_VERSION,
        "adjudication_revision": ADJUDICATION_R2_REVISION,
        "parent_revision": ERRATA_VERSION,
        "parent_sha256": ERRATA_R1_SHA256,
        "artifact_sha256": revision_2_sha256,
        "correction_count": len(applied),
        "applied": applied,
    }


def apply_adjudication_revision_3(
    revision_2_corpus: ChallengeCorpus,
    revision_payload: Any,
    *,
    revision_2_sha256: str,
    revision_3_sha256: str = "",
) -> tuple[ChallengeCorpus, dict[str, Any]]:
    """Apply revision 3 to the already-adjudicated revision-2 view."""

    _require(isinstance(revision_payload, dict), "adjudication_r3_payload_must_be_object")
    _require(
        revision_payload.get("schema_version") == ADJUDICATION_R3_SCHEMA_VERSION,
        "adjudication_r3_schema_version_invalid",
    )
    _require(
        revision_payload.get("adjudication_revision") == ADJUDICATION_R3_REVISION,
        "adjudication_r3_revision_invalid",
    )
    _require(
        revision_payload.get("parent_revision") == ADJUDICATION_R2_REVISION,
        "adjudication_r3_parent_revision_invalid",
    )
    _require(
        revision_payload.get("parent_sha256") == ADJUDICATION_R2_SHA256,
        "adjudication_r3_parent_sha256_invalid",
    )
    _require(
        revision_2_sha256 == ADJUDICATION_R2_SHA256,
        "adjudication_r2_sha256_mismatch",
    )
    _require(
        revision_payload.get("benchmark_id") == BENCHMARK_ID,
        "adjudication_r3_benchmark_id_invalid",
    )
    _require(revision_payload.get("public_only") is True, "adjudication_r3_public_only_required")
    _require(
        revision_payload.get("review_status") == "reviewed",
        "adjudication_r3_review_status_invalid",
    )
    _require(
        revision_payload.get("base_corpus_sha256") == CORPUS_SHA256,
        "adjudication_r3_corpus_sha256_invalid",
    )
    corrections = revision_payload.get("corrections")
    _require(isinstance(corrections, list), "adjudication_r3_corrections_required")
    _require(
        revision_payload.get("correction_count") == len(corrections) == ADJUDICATION_R3_COUNT,
        "adjudication_r3_correction_count_invalid",
    )

    payload = deepcopy(revision_2_corpus.payload)
    cases = {str(case["id"]): case for case in payload["cases"]}
    original_questions = {case_id: str(case["question"]) for case_id, case in cases.items()}
    seen: set[str] = set()
    applied: list[dict[str, Any]] = []
    for correction in corrections:
        _require(isinstance(correction, dict), "adjudication_r3_correction_must_be_object")
        case_id = str(correction.get("case_id", "")).strip()
        _require(case_id in cases, f"adjudication_r3_unknown_case_id:{case_id or 'missing'}")
        _require(case_id not in seen, f"adjudication_r3_duplicate_case_id:{case_id}")
        seen.add(case_id)
        case = cases[case_id]
        _require(
            correction.get("question") == case["question"],
            f"adjudication_r3_question_mismatch:{case_id}",
        )
        _require(
            correction.get("classification") == "MULTI_DATASET_SCOPE_UNRESOLVED",
            f"adjudication_r3_classification_invalid:{case_id}",
        )
        _require(str(correction.get("reason", "")).strip(), f"adjudication_r3_reason_required:{case_id}")
        _require(
            correction.get("original_expected_sha256") == _canonical_sha256(case["expected"]),
            f"adjudication_r3_original_mismatch:{case_id}",
        )
        overlay = correction.get("overlay")
        _require(
            isinstance(overlay, dict) and set(overlay) == {"expected"},
            f"adjudication_r3_overlay_invalid:{case_id}",
        )
        paths = _flatten_overlay_paths(overlay)
        disallowed = sorted(paths - ALLOWED_R3_OVERLAY_PATHS)
        _require(
            not disallowed,
            f"adjudication_r3_path_not_allowed:{case_id}:{','.join(disallowed)}",
        )
        _merge_overlay(case, overlay)
        applied.append({
            "case_id": case_id,
            "classification": correction["classification"],
            "paths": sorted(paths),
            "reason": correction["reason"],
        })

    validated = validate_challenge_payload(payload, enforce_frozen_distributions=False)
    _require(
        {case["id"]: case["question"] for case in validated["cases"]} == original_questions,
        "adjudication_r3_changed_question_or_case_identity",
    )
    return ChallengeCorpus(path=revision_2_corpus.path, payload=validated), {
        "schema_version": ADJUDICATION_R3_SCHEMA_VERSION,
        "adjudication_revision": ADJUDICATION_R3_REVISION,
        "parent_revision": ADJUDICATION_R2_REVISION,
        "parent_sha256": ADJUDICATION_R2_SHA256,
        "artifact_sha256": revision_3_sha256,
        "correction_count": len(applied),
        "applied": applied,
    }


def load_adjudication_chain(
    corpus: ChallengeCorpus,
    revision_1_path: Path,
    revision_2_path: Path,
    revision_3_path: Path | None = None,
) -> (
    tuple[ChallengeCorpus, ChallengeCorpus, dict[str, Any]]
    | tuple[ChallengeCorpus, ChallengeCorpus, ChallengeCorpus, dict[str, Any]]
):
    revision_1_sha256 = sha256_file(revision_1_path)
    _require(revision_1_sha256 == ERRATA_R1_SHA256, "adjudication_r1_sha256_mismatch")
    revision_1_corpus, revision_1_metadata = load_and_apply_reviewed_errata(corpus, revision_1_path)
    revision_2_sha256 = sha256_file(revision_2_path)
    _require(revision_2_sha256 == ADJUDICATION_R2_SHA256, "adjudication_r2_sha256_mismatch")
    revision_2_payload = json.loads(revision_2_path.read_text(encoding="utf-8"))
    revision_2_corpus, revision_2_metadata = apply_adjudication_revision_2(
        revision_1_corpus,
        revision_2_payload,
        revision_1_sha256=revision_1_sha256,
        revision_2_sha256=revision_2_sha256,
    )
    chain_metadata = {
        "revision_1": {**revision_1_metadata, "artifact_sha256": revision_1_sha256},
        "revision_2": revision_2_metadata,
    }
    if revision_3_path is None:
        return revision_1_corpus, revision_2_corpus, chain_metadata

    revision_3_sha256 = sha256_file(revision_3_path)
    _require(revision_3_sha256 == ADJUDICATION_R3_SHA256, "adjudication_r3_sha256_mismatch")
    revision_3_payload = json.loads(revision_3_path.read_text(encoding="utf-8"))
    revision_3_corpus, revision_3_metadata = apply_adjudication_revision_3(
        revision_2_corpus,
        revision_3_payload,
        revision_2_sha256=revision_2_sha256,
        revision_3_sha256=revision_3_sha256,
    )
    return revision_1_corpus, revision_2_corpus, revision_3_corpus, {
        **chain_metadata,
        "revision_3": revision_3_metadata,
    }


def distribution_summary(corpus: ChallengeCorpus) -> dict[str, Any]:
    cases = corpus.cases
    return {
        "domains": _counter(cases, "domain"),
        "primary_shapes": _counter(cases, "primary_shape"),
        "dispositions": dict(sorted(Counter(case["expected"]["disposition"] for case in cases).items())),
        "live_core": sum("live_core" in case["modes"] for case in cases),
        "evidence_adversarial": sum("evidence_adversarial" in case["tags"] for case in cases),
    }
