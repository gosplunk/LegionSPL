#!/usr/bin/env python3
"""Deterministic Phase 6 routing decisions for the SPL investigation graph.

This module does not interpret analyst intent and does not authorize SPL.  It
only decides whether an already configured model role adds information beyond
the deterministic Phase 1-4 contracts for the current investigation.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

ROUTING_VERSION = "1.0"
ROUTING_MODES = frozenset({"observe", "prefer", "enforce"})

FAST_PATH = "FAST_PATH"
DISCOVERY_PATH = "DISCOVERY_PATH"
WRITER_PATH = "WRITER_PATH"
REPAIR_PATH = "REPAIR_PATH"
ESCALATED_REVIEW_PATH = "ESCALATED_REVIEW_PATH"

DETERMINISTIC_SOURCES = frozenset(
    {
        "analytical_plan_compiler",
        "authentication_sequence_compiler",
        "verified_event_frequency_compiler",
        "verified_scalar_average_compiler",
        "domain_knowledge",
        "saved_query_library",
        "writer_template_bypass",
        "deterministic_template",
        "environment_profile_index_activity",
    }
)
FACTUAL_SUMMARY_FAMILIES = frozenset(
    {
        "simple_count",
        "grouped_count",
        "distinct_count",
        "sum",
        "average",
        "time_series",
        "top_n",
    }
)


def runtime_routing_mode() -> str:
    try:
        from runtime_config import get_runtime_routing_mode

        mode = get_runtime_routing_mode()
    except Exception:
        mode = "observe"
    return mode if mode in ROUTING_MODES else "observe"


def _source(candidate: dict[str, Any] | None) -> str:
    return str((candidate or {}).get("source", "")).strip()


def candidate_hash(candidate: dict[str, Any] | None) -> str:
    payload = candidate if isinstance(candidate, dict) else {}
    bounded = {
        "selected_tool": payload.get("selected_tool"),
        "tool_args": payload.get("tool_args"),
        "intent": payload.get("intent"),
    }
    encoded = json.dumps(bounded, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:16]


def is_deterministic_candidate(candidate: dict[str, Any] | None) -> bool:
    source = _source(candidate)
    return source in DETERMINISTIC_SOURCES or source.startswith(
        ("analytical_plan_compiler", "domain_knowledge", "saved_query_library", "writer_template_bypass")
    )


def is_writer_candidate(candidate: dict[str, Any] | None) -> bool:
    source = _source(candidate).casefold()
    return any(token in source for token in ("writer", "repair")) and not is_deterministic_candidate(candidate)


def _decision(*, recommended: bool, legacy: bool, required_reason: str, skipped_reason: str) -> dict[str, Any]:
    mode = runtime_routing_mode()
    effective = legacy if mode == "observe" else recommended
    return {
        "recommended": bool(recommended),
        "required": bool(effective),
        "mode": mode,
        "reason_code": required_reason if effective else skipped_reason,
    }


def _primary_path(state: dict[str, Any], candidate: dict[str, Any]) -> str:
    discovery = state.get("field_discovery_output", {}) or {}
    if isinstance(discovery, dict) and not bool(discovery.get("skipped", True)):
        return DISCOVERY_PATH
    strategy = state.get("field_strategy_output", {}) or {}
    verifications = strategy.get("domain_verifications", []) if isinstance(strategy, dict) else []
    if any(isinstance(row, dict) and row.get("live_probe") and not row.get("cache_hit") for row in verifications):
        return DISCOVERY_PATH
    if any((strategy.get(operation) or {}).get("verified_sources") for operation in ("authentication_sequence", "event_frequency")):
        return DISCOVERY_PATH
    return WRITER_PATH if is_writer_candidate(candidate) else FAST_PATH


def pre_execution_routing(
    state: dict[str, Any],
    candidate: dict[str, Any],
    *,
    review_profile: str,
) -> dict[str, Any]:
    """Return routing state after the writer/compiler handoff."""
    primary = _primary_path(state, candidate)
    writer_origin = is_writer_candidate(candidate)
    operational_review = writer_origin and review_profile == "operational"
    security_review = writer_origin and review_profile == "security"
    compiler_authoritative = _source(candidate) in {"analytical_plan_compiler", "authentication_sequence_compiler", "verified_event_frequency_compiler", "verified_scalar_average_compiler"}
    spl_decision = _decision(
        recommended=operational_review,
        legacy=review_profile == "operational" and not compiler_authoritative,
        required_reason="ANALYST_SPL_REVIEW_REQUIRED_WRITER_PATH",
        skipped_reason="ANALYST_SPL_REVIEW_SKIPPED_COMPILER_AUTHORITY",
    )
    security_decision = _decision(
        recommended=security_review,
        legacy=review_profile == "security" and not compiler_authoritative,
        required_reason="SECURITY_REVIEW_REQUIRED_SPECIALIZED_WRITER_PATH",
        skipped_reason="SECURITY_REVIEW_SKIPPED_DETERMINISTIC_POLICY",
    )
    overlays = [ESCALATED_REVIEW_PATH] if security_decision["required"] else []
    return {
        "version": ROUTING_VERSION,
        "mode": runtime_routing_mode(),
        "primary_path": primary,
        "overlays": overlays,
        "candidate_source": _source(candidate),
        "candidate_hash": candidate_hash(candidate),
        "decisions": {
            "writer": {
                "required": writer_origin,
                "reason_code": "WRITER_PATH_SELECTED" if writer_origin else "WRITER_SKIPPED_COMPILER_SUPPORTED",
            },
            "spl_validate": spl_decision,
            "security_review": security_decision,
        },
        "reason_codes": [
            f"{primary}_SELECTED",
            *(["SECURITY_REVIEW_ESCALATION_REQUIRED"] if security_decision["required"] else []),
        ],
    }


def peer_routing(
    routing: dict[str, Any] | None,
    *,
    writer_candidate: dict[str, Any],
    reviewer_candidate: dict[str, Any],
    reviewer_issues: list[Any] | None,
) -> dict[str, Any]:
    updated = dict(routing or {})
    decisions = dict(updated.get("decisions", {}) or {})
    distinct = candidate_hash(writer_candidate) != candidate_hash(reviewer_candidate)
    contested = bool(reviewer_issues) and distinct
    peer = _decision(
        recommended=contested,
        legacy=bool(reviewer_issues),
        required_reason="PEER_REVIEW_REQUIRED_DISTINCT_CANDIDATES",
        skipped_reason="PEER_REVIEW_SKIPPED_NO_CANDIDATE_AMBIGUITY",
    )
    decisions["peer_review"] = {**peer, "candidates_distinct": distinct}
    decisions["peer_review_2"] = _decision(
        recommended=False,
        legacy=bool(peer["required"]),
        required_reason="PEER_REVIEW_2_LEGACY_OBSERVE",
        skipped_reason="PEER_REVIEW_2_SKIPPED_CONDITIONAL_SINGLE_PEER",
    )
    updated["decisions"] = decisions
    if peer["required"]:
        overlays = list(updated.get("overlays", []) or [])
        if ESCALATED_REVIEW_PATH not in overlays:
            overlays.append(ESCALATED_REVIEW_PATH)
        updated["overlays"] = overlays
    return updated


def _families(plan: dict[str, Any]) -> set[str]:
    capability = plan.get("deterministic_capability", {}) if isinstance(plan, dict) else {}
    raw = capability.get("families", []) if isinstance(capability, dict) else []
    if not raw and _source(plan) == "verified_scalar_average_compiler":
        return {"average"}
    if not raw:
        coverage = plan.get("semantic_coverage", {}) if isinstance(plan, dict) else {}
        spec = coverage.get("spec", {}) if isinstance(coverage, dict) else {}
        raw = spec.get("analytical_families", []) if isinstance(spec, dict) else []
    return {str(item).strip() for item in raw if str(item).strip()}


def deterministic_factual_eligibility(state: dict[str, Any]) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    plan = state.get("final_plan", {}) or {}
    if not bool(state.get("validation_ok", False)):
        reasons.append("validation_not_approved")
    if not is_deterministic_candidate(plan):
        reasons.append("candidate_not_deterministic")
    repair = state.get("query_repair", {}) or {}
    if isinstance(repair, dict) and (repair.get("attempted") or repair.get("applied") or repair.get("phase4_attempts_used")):
        reasons.append("repair_path_used")
    coverage = state.get("semantic_coverage_output", {}) or {}
    if isinstance(coverage, dict) and coverage and not bool(coverage.get("passed", False)):
        reasons.append("semantic_coverage_not_passed")
    candidates = state.get("semantic_candidate_output", {}) or {}
    selected = candidates.get("selected_candidate", {}) if isinstance(candidates, dict) else {}
    if isinstance(candidates, dict) and str(candidates.get("version", "")) == "2.0":
        if bool(candidates.get("blocked")) or str(selected.get("validation_decision", "")) != "approved":
            reasons.append("phase4_candidate_not_approved")
    live = (state.get("post_execution_output", {}) or {}).get("live_evidence", {})
    if isinstance(live, dict) and live.get("rejected"):
        reasons.append("result_evidence_rejected")
    families = _families(plan)
    if not families:
        reasons.append("analytical_family_unknown")
    elif not families.issubset(FACTUAL_SUMMARY_FAMILIES):
        reasons.append("analytical_family_requires_interpretation")
    return not reasons, reasons


def post_execution_routing(state: dict[str, Any], *, review_profile: str) -> dict[str, Any]:
    updated = dict(state.get("runtime_routing_output", {}) or {})
    updated.setdefault("version", ROUTING_VERSION)
    updated.setdefault("mode", runtime_routing_mode())
    updated.setdefault("primary_path", FAST_PATH)
    updated.setdefault("overlays", [])
    decisions = dict(updated.get("decisions", {}) or {})
    factual, blockers = deterministic_factual_eligibility(state)
    legacy_evidence = review_profile != "metadata"
    evidence = _decision(
        recommended=not factual and review_profile != "metadata",
        legacy=legacy_evidence,
        required_reason=(
            "SECURITY_EVIDENCE_REVIEW_REQUIRED" if review_profile == "security" else "ANALYST_EVIDENCE_REVIEW_REQUIRED"
        ),
        skipped_reason="EVIDENCE_REVIEW_SKIPPED_VALIDATED_FACTS",
    )
    evidence["role"] = "security" if review_profile == "security" else "analyst"
    evidence["eligibility_blockers"] = blockers
    decisions["evidence_review"] = evidence
    summary = _decision(
        recommended=not factual and review_profile != "metadata",
        legacy=review_profile != "metadata",
        required_reason=(
            "SECURITY_SUMMARY_MODEL_REQUIRED" if review_profile == "security" else "ANALYST_SUMMARY_MODEL_REQUIRED"
        ),
        skipped_reason="SUMMARY_RENDERED_DETERMINISTICALLY",
    )
    summary["summary_mode"] = (
        "security_model" if summary["required"] and review_profile == "security"
        else "analyst_model" if summary["required"]
        else "deterministic"
    )
    summary["eligibility_blockers"] = blockers
    decisions["summary"] = summary
    updated["decisions"] = decisions
    if evidence["required"]:
        overlays = list(updated.get("overlays", []) or [])
        if ESCALATED_REVIEW_PATH not in overlays:
            overlays.append(ESCALATED_REVIEW_PATH)
        updated["overlays"] = overlays
    return updated


def mark_repair_path(routing: dict[str, Any] | None) -> dict[str, Any]:
    updated = dict(routing or {})
    overlays = list(updated.get("overlays", []) or [])
    if REPAIR_PATH not in overlays:
        overlays.append(REPAIR_PATH)
    updated["overlays"] = overlays
    reasons = list(updated.get("reason_codes", []) or [])
    if "REPAIR_PATH_ENTERED" not in reasons:
        reasons.append("REPAIR_PATH_ENTERED")
    updated["reason_codes"] = reasons
    return updated
