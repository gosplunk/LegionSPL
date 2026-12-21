"""Shared final-answer query gate; diagnostic transport stays separate."""
from __future__ import annotations

import hashlib
import json
from typing import Any


def require_analyst_query_authorized(
    question: str,
    query_args: dict[str, Any],
    *,
    requirement_contract: Any = None,
    analytical_plan: Any = None,
    field_strategy: dict[str, Any] | None = None,
    clarification_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Recheck policy and ingest-owned semantics immediately before execution.

    This authorizes only an analytical answer to the supplied question. Internal
    discovery/baseline probes must use their separate bounded transport path.
    """
    from analyst_requirements import (
        build_analyst_requirement_contract, parse_analyst_requirement_contract,
    )
    from intent_scope import evaluate_candidate_intent
    from query_policy import validate_query_args

    if not isinstance(question, str) or not question.strip():
        raise PermissionError("analyst_execution_blocked:question_missing")
    derived = build_analyst_requirement_contract(question, clarification_context=clarification_context)
    contract = derived if requirement_contract is None else parse_analyst_requirement_contract(requirement_contract)
    expected_hash = hashlib.sha256(question.encode()).hexdigest()
    if contract is None or contract.population_authority.question_sha256 != expected_hash:
        raise PermissionError("analyst_execution_blocked:contract_question_mismatch")
    # A fingerprint string alone is not proof: caller/model-supplied predicates
    # must not be smuggled under an authentic question hash. Rebuild immutable
    # population authority from the original question before accepting it.
    from spl_summary_authority import contracts_wire_identical
    if (field_strategy or {}).get("model_first_intent") and not contracts_wire_identical(contract.to_dict(), derived.to_dict()):
        from model_first_intent import rederive
        interpreted = rederive(question, derived, field_strategy["model_first_intent"])
        if interpreted is not None:
            derived = interpreted
    if not contracts_wire_identical(contract.to_dict(), derived.to_dict()):
        raise PermissionError("analyst_execution_blocked:contract_authority_mismatch")
    if not isinstance(query_args, dict):
        raise PermissionError("analyst_execution_blocked:query_args_invalid")
    policy_ok, policy_reason = validate_query_args(query_args, question=question)
    if not policy_ok:
        raise PermissionError("analyst_execution_blocked:policy:" + policy_reason.split(":", 1)[0])
    from windows_event_request import requirement as windows_requirement
    if windows_requirement(contract) and (clarification_context or {}).get("model_first_spl") and not (field_strategy or {}).get("model_first_writer"):
        raise PermissionError("analyst_execution_blocked:windows_writer_receipt_missing")
    report = evaluate_candidate_intent(
        contract, query_args, analytical_plan=analytical_plan,
        field_strategy=field_strategy,
    )
    from semantic_disposition import semantic_report_execution_allowed

    if not semantic_report_execution_allowed(report):
        codes = sorted({str(item).split(":", 1)[0] for item in report.get("failures", [])})
        raise PermissionError("analyst_execution_blocked:intent:" + ";".join(codes[:8]))
    # Literal/alternate authentication phrasing can use the normal path without
    # broad coverage discovery. Its final query still obeys configured dataset
    # scope; provenance never grants access or supplies semantic evidence.
    from event_frequency import requirement as frequency_requirement
    from scalar_average_request import average_requirement
    if (windows_requirement(contract) or (field_strategy or {}).get('grouped_observations') or frequency_requirement(contract) or average_requirement(contract) or contract.authentication_sequence or any(p.required and p.semantic_role == 'authentication_outcome' for p in contract.predicates)
            or dict(contract.coverage_request).get('concept_id') == 'AUTHENTICATION_ACTIVITY'):
        from environment_profile import load_dataset_provenance_registry, query_dataset_provenance
        registry = load_dataset_provenance_registry()
        if registry.get('status') in {'invalid', 'environment_mismatch'}:
            raise PermissionError('analyst_execution_blocked:dataset_scope_configuration_invalid')
        if registry.get('status') == 'available':
            scope = query_dataset_provenance(str(query_args.get('query', '')), registry=registry)
            if scope.get('status') != 'available':
                raise PermissionError('analyst_execution_blocked:dataset_scope_unresolved')
            from investigation_discovery import permitted_candidates
            scoped = permitted_candidates(question, {'environment_id':registry['environment_id'],
                'discovery':{'candidates':[{'dataset':row['dataset']} for row in scope['datasets']]}},
                candidate_limit=None)
            if scoped.get('scope_error') or scoped.get('excluded_candidates'):
                raise PermissionError('analyst_execution_blocked:dataset_scope_not_permitted')
    report["execution_query_sha256"] = hashlib.sha256(
        json.dumps(query_args, sort_keys=True, separators=(",", ":"), default=str).encode()
    ).hexdigest()
    report["execution_policy"] = policy_reason
    return report


def validate_source_bound_plan(state):
    """Recheck a native compiled candidate and preserve the graph validation contract."""

    plan = state.get("final_plan") or state.get("writer_output") or {}
    try:
        if not plan:
            raise PermissionError(state.get("guardrail_reason") or "No verified source.")
        if plan.get("selected_tool") != "splunk_run_query":
            raise PermissionError("The verified event operation requires a native search.")
        if any(k in (state.get("field_strategy_output") or {}) for k in ("event_frequency", "grouped_observations", "index_activity", "windows_events")):
            from result_collection_budget import trusted_collection_limit
            if plan["tool_args"].get("row_limit") != trusted_collection_limit(state.get("result_collection_budget")):
                raise PermissionError("The answer search must preserve the request-owned collection budget.")
        report = require_analyst_query_authorized(
            state["question"],
            plan["tool_args"],
            requirement_contract=state["analyst_requirement_contract"],
            field_strategy=state.get("field_strategy_output"),
            clarification_context=state.get("clarification_context"),
        )
    except PermissionError as exc:
        return {
            "validation_ok": False,
            "supported": False,
            "failed_stage": "validate_final_plan",
            "validation_reason": str(exc),
            "guardrail_reason": str(exc),
            "requirement_validation_output": {"passed": False, "failures": [str(exc)]},
        }
    return {
        "validation_ok": True,
        "supported": True,
        "validation_reason": "source_bound_plan_authorized",
        "requirement_validation_output": report,
        "final_plan": plan,
    }
