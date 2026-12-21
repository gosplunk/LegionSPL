#!/usr/bin/env python3
"""Typed evaluation-only schema for the fresh SPL specialization holdout V1."""
from __future__ import annotations
from dataclasses import asdict, dataclass
import hashlib
import json
import re
from typing import Any

HOLDOUT_VERSION = "SPL_SPECIALIZATION_HOLDOUT_V1"
SCHEMA_VERSION = "spl-specialization-holdout-case-v1"
CASE_ID_RE = re.compile(r"^shv1-[0-9]{3}$")
WORKSPACE_ID_RE = re.compile(r"^shv1-ws-[0-9]{2}$")
ALLOWED_TIERS = frozenset({1, 2, 3})
ALLOWED_DIFFICULTIES = frozenset({"CORE", "WORKSPACE", "ADVANCED"})
ALLOWED_ROUNDTRIP = frozenset({"ROUNDTRIP_EXACT", "ROUNDTRIP_SEMANTIC_EQUIVALENT"})
ALLOWED_PARSE = frozenset({"SPLUNK_PARSE_VALIDATED", "SPLUNK_PARSE_ENVIRONMENT_DEPENDENCY"})


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_text(value: str) -> str:
    return sha256_bytes(value.encode("utf-8"))


def sha256_json(value: Any) -> str:
    return sha256_text(canonical_json(value))


@dataclass(frozen=True)
class HoldoutWorkspaceV1:
    workspace_id: str
    index: str
    sourcetype: str
    domain: str
    role_mappings: dict[str, str]
    aliases: dict[str, list[str]]
    calculated_fields: dict[str, str]
    macros: list[dict[str, Any]]
    lookups: list[dict[str, Any]]
    data_models: list[dict[str, Any]]
    conventions: list[str]
    distractors: dict[str, list[str]]
    provenance: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class HoldoutCaseV1:
    case_id: str
    tier: int
    difficulty: str
    capability_tags: list[str]
    authoring_source: dict[str, Any]
    natural_language: str
    natural_language_style: str
    authoritative_semantics: dict[str, Any]
    analyst_requirement_contract: dict[str, Any]
    analytical_plan: dict[str, Any]
    environment_scope: dict[str, Any]
    workspace_context: dict[str, Any]
    required_outputs: list[str]
    gold_spl: str
    commands: list[str]
    functions: list[str]
    semantic_roles: list[str]
    composition_depth: int
    parser_validation: dict[str, Any]
    roundtrip_validation: dict[str, Any]
    workspace_validation: dict[str, Any]
    policy_validation: dict[str, Any]
    local_validation: dict[str, Any]
    structural_signature: str
    semantic_plan_signature: str
    training_overlap_status: dict[str, Any]
    structure_class: str
    seal_status: str = "FROZEN_PRE_BASELINE"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def validate_workspace_shape(workspace: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    workspace_id = str(workspace.get("workspace_id", ""))
    if not WORKSPACE_ID_RE.fullmatch(workspace_id):
        errors.append("workspace_id_invalid")
    for key in ("index", "sourcetype", "domain"):
        if not str(workspace.get(key, "")).strip():
            errors.append(f"workspace_{key}_missing")
    mappings = workspace.get("role_mappings")
    if not isinstance(mappings, dict) or len(mappings) < 6:
        errors.append("workspace_role_mappings_insufficient")
    if not isinstance(workspace.get("distractors"), dict):
        errors.append("workspace_distractors_missing")
    if workspace_id and any("spv1" in canonical_json(value).casefold() for value in workspace.values()):
        errors.append("training_namespace_present")
    return errors


def validate_case_shape(case: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    required = {
        "case_id", "tier", "difficulty", "capability_tags", "authoring_source",
        "natural_language", "authoritative_semantics", "analyst_requirement_contract",
        "analytical_plan", "environment_scope", "workspace_context", "required_outputs",
        "gold_spl", "commands", "functions", "semantic_roles", "composition_depth",
        "parser_validation", "roundtrip_validation", "workspace_validation",
        "policy_validation", "local_validation", "structural_signature",
        "semantic_plan_signature", "training_overlap_status", "structure_class", "seal_status",
    }
    missing = sorted(required - set(case))
    if missing:
        errors.append("missing_fields:" + ",".join(missing))
    case_id = str(case.get("case_id", ""))
    if not CASE_ID_RE.fullmatch(case_id):
        errors.append("case_id_invalid")
    if case.get("tier") not in ALLOWED_TIERS:
        errors.append("tier_invalid")
    if str(case.get("difficulty", "")) not in ALLOWED_DIFFICULTIES:
        errors.append("difficulty_invalid")
    if not str(case.get("natural_language", "")).strip():
        errors.append("natural_language_missing")
    if not str(case.get("gold_spl", "")).strip():
        errors.append("gold_spl_missing")
    if not isinstance(case.get("capability_tags"), list) or not case.get("capability_tags"):
        errors.append("capability_tags_missing")
    if not isinstance(case.get("required_outputs"), list) or not case.get("required_outputs"):
        errors.append("required_outputs_missing")
    if str(case.get("roundtrip_validation", {}).get("status", "")) not in ALLOWED_ROUNDTRIP:
        errors.append("roundtrip_not_accepted")
    if str(case.get("parser_validation", {}).get("status", "")) not in ALLOWED_PARSE:
        errors.append("parser_not_accepted")
    for name in ("workspace_validation", "policy_validation", "local_validation"):
        if not bool(case.get(name, {}).get("passed")):
            errors.append(f"{name}_failed")
    overlap = case.get("training_overlap_status", {})
    if not isinstance(overlap, dict) or not bool(overlap.get("exact_overlap_clear")):
        errors.append("training_exact_overlap")
    if str(case.get("structure_class", "")) not in {"FAMILIAR_STRUCTURE", "NOVEL_STRUCTURE"}:
        errors.append("structure_class_invalid")
    if str(case.get("seal_status", "")) != "FROZEN_PRE_BASELINE":
        errors.append("seal_status_invalid")
    lowered = canonical_json(case).casefold()
    for forbidden in ("wb1-", "spv1_", "challenge-", "eval21"):
        if forbidden in lowered:
            errors.append(f"forbidden_namespace:{forbidden}")
    return errors
