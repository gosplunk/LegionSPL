#!/usr/bin/env python3
"""Classify semantic validation outcomes without weakening safety authority."""

from __future__ import annotations

from typing import Any, Iterable


SEMANTIC_DISPOSITION_VERSION = "2.0"
SEMANTIC_DISPOSITION_MODES = {"observe", "prefer", "enforce"}

EXECUTE = "execute"
BOUNDED_RECOVERY = "bounded_recovery"
CLARIFICATION_REQUIRED = "clarification_required"
HARD_BLOCK = "hard_block"
UNPROVEN_WARNING = "unproven_warning"

# Orthogonal guardrail outcome.  ``disposition`` above remains the workflow
# action used by existing callers; this value explains *why* that action was
# selected and owns the display/execution/repair policy in one place.
SAFETY_BLOCK = "safety_block"
AUTHORITY_BLOCK = "authority_block"
SEMANTIC_CONTRADICTION = "semantic_contradiction"
PASS = "pass"


_SAFETY_BLOCK_MARKERS = (
    "guardrail_blocked",
    "tool_not_allowed",
    "query_policy",
    "policy:",
    "safety:",
    "structure:",
    "query_budget",
    "budget_exhausted",
    "disallowed_tool",
    "blocked_command",
    "destructive",
    "unsafe_",
    "protected_",
    "holdout_",
)

_AUTHORITY_BLOCK_MARKERS = (
    "coverage_access_denied",
    "coverage_policy_denied",
    "environment:",
    "explicit_index_lock",
    "explicit_sourcetype_lock",
    "index_scope_mismatch",
    "sourcetype_scope_mismatch",
    "intent_scope_authority_missing",
    "intent_scope_unauthorized",
    "intent_scope_non_internal_exclusion_missing",
    "conflicting_platform",
    "platform_coherence",
    "platform_scope",
    "coherence_",
)

_SEMANTIC_CONTRADICTION_MARKERS = (
    "intent_scope_invalid_command:",
    "intent_scope_invalid_time_selector:",
    "unrepresentable_time",
    "time_expression_unsupported",
    "ordering_expression_unsupported",
    "required_time_window_mismatch",
    "conflicting_literal",
    "literal_conflict",
    "future_time_window_unsupported",
    "local_datetime_ambiguous",
    "local_datetime_nonexistent",
    "boolean_expression_unsupported",
    "unsupported_boolean",
    "intent_scope_required_",
    "required_measure_missing",
    "required_dimension_missing",
    "intent_scope_field_case_mismatch",
    "required_numeric_sort_missing",
    "required_sort_field_missing",
    "required_sort_precedence_missing",
    "exact_output_schema_mismatch",
    "unauthorized_dimension",
    "required_ranking_missing",
    "required_ranking_limit_missing",
    "required_ranking_direction_missing",
    "required_ranking_measure_mismatch",
    "required_output_missing",
    "required_predicate_missing",
    "required_predicate_group_missing",
    "required_aggregate_output_removed",
    "intent_contract:",
)

_NON_REPAIRABLE_CONTRADICTION_MARKERS = (
    "time_expression_unsupported",
    "ordering_expression_unsupported",
    "conflicting_literal",
    "literal_conflict",
    "boolean_expression_unsupported",
    "unsupported_boolean",
)

_CLARIFICATION_MARKERS = (
    "coverage_authority_required",
    "multi_dataset_scope_unresolved",
    "ratio_numerator_unresolved",
    "ratio_numerator_semantics_unresolved",
    "multiple_safe_interpretations",
    "materially_ambiguous",
    "clarification_required",
)

_RECOVERABLE_MARKERS = (
    "spl_count_empty_argument",
    "semantic_role_unresolved",
    "semantic_binding_unresolved",
    "field_binding",
    "required_field_missing",
    "intent_mismatch",
    "composition_link",
    "required_predicate_missing",
    "required_predicate_group_missing",
    "required_measure_missing",
    "required_dimension_missing",
    "required_ranking_missing",
    "required_ranking_limit_missing",
    "required_ranking_direction_missing",
    "required_output_missing",
    "required_time_bin_missing",
    "required_time_bin_mismatch",
    "required_post_aggregation_threshold",
    "unsupported_field",
    "filter:",
    "dimension:",
    "measure:",
    "shape:",
    "output_field:",
    "result_schema_missing_field",
    "intent_contract:",
)

# These are verifier limits, not evidence that the query contradicted the
# immutable analyst contract.  Concrete unauthorized/missing scope findings
# remain in the hard-block marker set above.
_UNPROVEN_WARNING_MARKERS = (
    "intent_scope_unproven:",
    "coverage_union_unproven_",
    "spl_parse_unavailable",
    "spl_parse_timeout",
    "required_derivation_missing",
)


def semantic_disposition_mode(env: dict[str, str] | None = None) -> str:
    """Return the controlled rollout mode; prefer enables bounded recovery."""
    if env is None:
        from runtime_config import get_semantic_disposition_mode

        return get_semantic_disposition_mode()
    value = str(env.get("AGTSMITH_SEMANTIC_DISPOSITION_MODE", "prefer")).strip().casefold()
    return value if value in SEMANTIC_DISPOSITION_MODES else "prefer"


def _normalized_failures(failures: Iterable[Any] | None) -> list[str]:
    return list(
        dict.fromkeys(
            str(item).strip()
            for item in (failures or ())
            if str(item).strip()
        )
    )


def _role_recovery_hints(
    failures: list[str],
    field_strategy: dict[str, Any] | None,
) -> dict[str, str]:
    strategy = field_strategy if isinstance(field_strategy, dict) else {}
    roles = strategy.get("roles", {}) if isinstance(strategy.get("roles"), dict) else {}
    hints: dict[str, str] = {}
    for failure in failures:
        lowered = failure.casefold()
        if "semantic_role_unresolved:" not in lowered and "unsupported_field:" not in lowered:
            continue
        role = failure.rsplit(":", 1)[-1].strip().casefold()
        details = roles.get(role, {}) if isinstance(roles.get(role), dict) else {}
        binding_status = str(details.get("binding_status", "")).casefold()
        classification = str(details.get("classification", details.get("binding_kind", ""))).casefold()
        candidate_fields = details.get("candidate_fields", [])
        if binding_status == "verified" or details.get("trusted_fields"):
            hints[role] = "verified"
        elif classification in {"regex_fallback", "rex", "json", "spath", "structured"}:
            hints[role] = "extract"
        elif isinstance(candidate_fields, list) and candidate_fields:
            hints[role] = "probe"
        else:
            hints[role] = "reason"
    return hints


def classify_semantic_disposition(
    failures: Iterable[Any] | None,
    *,
    safety_ok: bool = True,
    safety_reason: str = "",
    field_strategy: dict[str, Any] | None = None,
    after_recovery: bool = False,
    phase: str = "final",
    coverage_decision: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Partition failures into safety blocks, recoverable gaps, and clarifications."""
    items = _normalized_failures(failures)
    if isinstance(coverage_decision, dict):
        coverage_proof=coverage_decision.get('proof',coverage_decision)
        if isinstance(coverage_proof,dict) and coverage_proof.get('reason') in {'coverage_access_denied','coverage_policy_denied'}:
            items=_normalized_failures([*items,coverage_proof['reason']])
    safety: list[str] = []
    authority: list[str] = []
    contradictions: list[str] = []
    unproven: list[str] = []
    recoverable: list[str] = []
    clarification: list[str] = []
    if not safety_ok:
        safety.append(str(safety_reason or "safety_gate_failed"))
    for item in items:
        lowered = item.casefold()
        if lowered.startswith(("structure:unverified_sourcetype:", "unverified_sourcetype:",
                               "environment:unverified_requested_index:")):
            # Missing cached inventory is an environment uncertainty. Retain
            # the candidate and ask for scope/access confirmation; do not
            # authorize execution or repair it into a different dataset.
            clarification.append(item)
        elif any(marker in lowered for marker in _UNPROVEN_WARNING_MARKERS):
            # Preserve the finding for UI and telemetry, but do not claim a
            # demonstrated safety or analyst-intent contradiction.
            unproven.append(item)
            recoverable.append(item)
        elif any(marker in lowered for marker in _SAFETY_BLOCK_MARKERS):
            safety.append(item)
        elif any(marker in lowered for marker in _AUTHORITY_BLOCK_MARKERS):
            authority.append(item)
        elif any(marker in lowered for marker in _CLARIFICATION_MARKERS):
            clarification.append(item)
        elif any(marker in lowered for marker in _SEMANTIC_CONTRADICTION_MARKERS):
            contradictions.append(item)
            recoverable.append(item)
        elif any(marker in lowered for marker in _RECOVERABLE_MARKERS):
            contradictions.append(item)
            recoverable.append(item)
        else:
            # A verifier failure without a classification proves neither a
            # safety violation nor analytical correctness. Preserve it as a
            # proof gap; only bounded evidence collection may proceed.
            unproven.append(item)
            recoverable.append(item)

    if safety:
        guardrail_disposition = SAFETY_BLOCK
    elif authority:
        guardrail_disposition = AUTHORITY_BLOCK
    elif contradictions:
        guardrail_disposition = SEMANTIC_CONTRADICTION
    elif clarification:
        # Coverage/meaning ambiguity retains the existing analyst-clarification
        # path and never gains execution authority.
        guardrail_disposition = CLARIFICATION_REQUIRED
    elif unproven:
        guardrail_disposition = UNPROVEN_WARNING
    else:
        guardrail_disposition = PASS

    non_repairable_contradictions = [
        item
        for item in contradictions
        if any(
            marker in item.casefold()
            for marker in _NON_REPAIRABLE_CONTRADICTION_MARKERS
        )
    ]
    hard = list(
        dict.fromkeys([*safety, *authority, *non_repairable_contradictions])
    )
    if after_recovery:
        # Invalid generated commands are query failures, not missing analyst meaning.
        generated_contract_defects = ('intent_scope_invalid_command:',
            'intent_scope_invalid_time_selector:',
            'intent_scope_required_raw_search_term_missing', 'intent_scope_required_record_limit_')
        hard.extend(item for item in contradictions if any(marker in item.casefold() for marker in generated_contract_defects))
    recoverable = [item for item in recoverable if item not in hard]
    role_hints = _role_recovery_hints(recoverable, field_strategy)
    if hard:
        disposition = HARD_BLOCK
    elif clarification:
        disposition = CLARIFICATION_REQUIRED
    elif recoverable and after_recovery:
        clarification = list(dict.fromkeys([*clarification, *recoverable]))
        recoverable = []
        disposition = CLARIFICATION_REQUIRED
    elif recoverable:
        # Pure proof limits may proceed through bounded parser/probe evidence.
        # Defects with a targeted correction remain bounded recovery.
        disposition = BOUNDED_RECOVERY
    else:
        disposition = EXECUTE
    display_allowed = guardrail_disposition != SAFETY_BLOCK
    execution_allowed = guardrail_disposition == PASS
    repair_needed = bool(
        guardrail_disposition in {SEMANTIC_CONTRADICTION, UNPROVEN_WARNING}
        and not non_repairable_contradictions
    ) or bool(
        authority
        and any(
            marker in item.casefold()
            for item in authority
            for marker in ("explicit_index_lock", "explicit_sourcetype_lock")
        )
    )
    can_probe = not hard and not safety and not authority and (bool(unproven) or disposition in {EXECUTE, BOUNDED_RECOVERY, UNPROVEN_WARNING})
    metadata_discovery_allowed = False
    if phase == "planning" and isinstance(coverage_decision, dict):
        proof = coverage_decision.get("proof", coverage_decision)
        proof = proof if isinstance(proof, dict) else {}
        coverage_gaps = [item for item in clarification if "coverage_authority_required" in item.casefold()]
        other_clarifications = [item for item in clarification if item not in coverage_gaps]
        permitted = (proof.get("planning_allowed") is True and not hard
                     and not other_clarifications and not after_recovery)
        can_probe = permitted and proof.get("can_probe") is True
        metadata_discovery_allowed = permitted and proof.get("metadata_discovery_allowed") is True
        if permitted and coverage_gaps and (can_probe or metadata_discovery_allowed):
            # A missing completeness/mapping proof can justify bounded evidence
            # collection only for this explicit decision and workflow phase.
            unproven = list(dict.fromkeys([*unproven, *coverage_gaps]))
            recoverable = list(dict.fromkeys([*recoverable, *coverage_gaps]))
            clarification = other_clarifications
            disposition = BOUNDED_RECOVERY
            guardrail_disposition = UNPROVEN_WARNING
        execution_allowed = False
    return {
        "version": SEMANTIC_DISPOSITION_VERSION,
        "mode": semantic_disposition_mode(),
        "disposition": disposition,
        "guardrail_disposition": guardrail_disposition,
        "safety_blocks": list(dict.fromkeys(safety)),
        "authority_blocks": list(dict.fromkeys(authority)),
        "semantic_contradictions": list(dict.fromkeys(contradictions)),
        "unproven_warnings": list(dict.fromkeys(unproven)),
        "hard_blocks": list(dict.fromkeys(hard)),
        "recoverable_gaps": list(dict.fromkeys(recoverable)),
        "clarification_reasons": list(dict.fromkeys(clarification)),
        "role_recovery": role_hints,
        "can_probe": can_probe,
        "metadata_discovery_allowed": metadata_discovery_allowed,
        "phase": phase,
        "final_query_allowed": execution_allowed,
        "candidate_display_allowed": display_allowed,
        "candidate_execution_allowed": execution_allowed,
        "candidate_repair_needed": repair_needed,
        "candidate_warning_reasons": list(dict.fromkeys(unproven)),
        "after_recovery": bool(after_recovery),
    }


def semantic_report_execution_allowed(report: dict[str, Any] | None) -> bool:
    """Return the centralized execution decision for a validation report."""
    payload = report if isinstance(report, dict) else {}
    disposition = (
        payload.get("semantic_disposition", {})
        if isinstance(payload.get("semantic_disposition"), dict)
        else payload
    )
    if "candidate_execution_allowed" in disposition:
        return bool(disposition.get("candidate_execution_allowed"))
    return bool(payload.get("passed", False))


def semantic_report_repair_needed(report: dict[str, Any] | None) -> bool:
    """Return whether one bounded semantic repair is warranted."""
    payload = report if isinstance(report, dict) else {}
    disposition = (
        payload.get("semantic_disposition", {})
        if isinstance(payload.get("semantic_disposition"), dict)
        else payload
    )
    return bool(disposition.get("candidate_repair_needed", False))


def clarification_prompt(disposition: dict[str, Any] | None) -> str:
    """Produce a concise analyst-facing clarification without debug internals."""
    payload = disposition if isinstance(disposition, dict) else {}
    reasons = [
        str(item)
        for item in payload.get("clarification_reasons", [])
        if str(item).strip()
    ]
    if any("unverified_requested_index:" in item.casefold() for item in reasons):
        return (
            "The requested index could not be verified in the available environment metadata. "
            "Please confirm the exact index and access, or refresh discovery. "
            "This query was not executed."
        )
    if any("unverified_sourcetype:" in item.casefold() for item in reasons):
        source = "requested" if any(":explicit_request:" in item for item in reasons) else "candidate"
        return (
            f"The {source} sourcetype could not be verified in the available environment metadata. "
            "Please confirm the exact dataset and access, or refresh discovery. "
            "This query was not executed."
        )
    if any("multi_dataset_scope" in item.casefold() for item in reasons):
        return "Which data source or relationship should define the scope for this comparison?"
    if any("ratio" in item.casefold() for item in reasons):
        return "What should count as the numerator for this percentage?"
    roles = sorted(
        {
            item.rsplit(":", 1)[-1].replace("_", " ")
            for item in reasons
            if ":" in item
        }
    )
    if roles:
        return "Which field or event meaning should represent " + ", ".join(roles[:3]) + "?"
    return "Which of the plausible interpretations should this investigation use?"
