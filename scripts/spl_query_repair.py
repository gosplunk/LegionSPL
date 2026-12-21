#!/usr/bin/env python3
"""One-pass SPL repair helper with RAG + environment-aware deterministic validation."""

from __future__ import annotations

import json
import re
from typing import Any

import httpx

from environment_profile import validate_query_against_environment
from intent_field_contracts import validate_platform_sourcetype_coherence, validate_intent_platform_scope, validate_query_for_intent
from minimal_question_to_answer import OLLAMA_HOST, map_question_to_template, template_to_query_args
from ollama_client import call_ollama_json
from query_policy import validate_query_args
from spl_rag_context import build_role_rag_context
from spl_writer_prompt import build_repair_system_prompt


def _extract_json_object(text: str) -> dict[str, Any]:
    if not text:
        raise ValueError("empty_model_text")
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```[a-zA-Z]*\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        obj = json.loads(cleaned)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass
    match = re.search(r"\{[\s\S]*\}", cleaned)
    if not match:
        raise ValueError("json_object_not_found")
    obj = json.loads(match.group(0))
    if not isinstance(obj, dict):
        raise ValueError("json_object_not_dict")
    return obj


def _normalize_query_args(args: dict[str, Any]) -> dict[str, Any]:
    src = dict(args if isinstance(args, dict) else {})
    out: dict[str, Any] = {}
    query = str(src.get("query", "")).strip()
    if not query and "search" in src:
        query = str(src.get("search", "")).strip()
    from spl_query_normalize import normalize_search_prefix
    query = normalize_search_prefix(query)
    out["query"] = query
    out["earliest_time"] = str(src.get("earliest_time", "")).strip() or "-7d"
    latest = str(src.get("latest_time", "")).strip() or "now"
    out["latest_time"] = "now" if latest.lower() == "now()" else latest
    try:
        rl = int(src.get("row_limit", 10))
    except Exception:
        rl = 10
    out["row_limit"] = max(1, min(200, rl))
    from request_time_contract import lower_equivalent_inline_absolute_times
    out, _time_lowerings = lower_equivalent_inline_absolute_times(out)
    return out


def _validate_query(
    args: dict[str, Any],
    *,
    question: str,
    intent: str = "",
    requirement_contract: Any = None,
    field_strategy: dict[str, Any] | None = None,
    analytical_plan: Any = None,
) -> tuple[bool, str]:
    ok, reason = validate_query_args(args, question=question)
    if not ok:
        return False, f"policy:{reason}"
    env_ok, env_reason = validate_query_against_environment(args)
    if not env_ok:
        return False, f"environment:{env_reason}"
    intent_name = (intent or "").strip()
    if not intent_name:
        template = map_question_to_template(question)
        intent_name = str(getattr(template, "intent", "") or "").strip()
    if intent_name:
        contract_ok, contract_reason = validate_query_for_intent(
            intent_name,
            args,
            question=question,
        )
        intent_failure = "" if contract_ok else f"intent:{contract_reason}"
        query_text = str(args.get("query", "")).strip()
        coherent, coherence_reason = validate_platform_sourcetype_coherence(query_text, intent_name)
        if not coherent:
            return False, f"coherence:{coherence_reason}"
        scope_ok, scope_reason = validate_intent_platform_scope(query_text, intent_name, question=question)
        if not scope_ok:
            return False, f"scope:{scope_reason}"
    else:
        intent_failure = ""
    from analyst_requirements import (
        build_analyst_requirement_contract,
        evaluate_candidate_requirements,
    )

    authoritative = requirement_contract or build_analyst_requirement_contract(question)
    requirement_report = evaluate_candidate_requirements(
        authoritative,
        args,
        field_strategy=field_strategy,
    )
    if not requirement_report.get("passed", False):
        return False, "analyst_requirement:" + ";".join(requirement_report.get("failures", []))
    if analytical_plan is not None:
        from spl_semantic_coverage import evaluate_semantic_coverage

        coverage = evaluate_semantic_coverage(
            question=question,
            analytical_plan=analytical_plan,
            query_args=args,
            field_strategy=field_strategy,
            requirement_contract=authoritative,
        )
        if not coverage.get("passed", False):
            coverage_failures = list(
                dict.fromkeys(
                    [
                        *coverage.get("hard_failures", []),
                        *coverage.get("recoverable_gaps", []),
                        *coverage.get("clarification_reasons", []),
                    ]
                )
            )
            return False, "analytical_plan:" + ";".join(coverage_failures)
        # A typed plan is the authoritative analytical shape. Legacy named
        # intent contracts may describe an older fixed grouping (for example
        # client IP) and must not override an explicit approved dimension.
        return True, "query_valid_against_approved_analytical_plan"
    if intent_failure:
        return False, intent_failure
    return True, "query_valid"


def attempt_query_repair_once(
    *,
    question: str,
    failed_query_args: dict[str, Any],
    failure_reason: str,
    model: str,
    intent: str = "",
    rag_max_chars: int = 1600,
    timeout: float = 180.0,
    requirement_contract: Any = None,
    field_strategy: dict[str, Any] | None = None,
    analytical_plan: Any = None,
    semantic_bindings: dict[str, Any] | None = None,
    validation_errors: dict[str, Any] | None = None,
    expected_output_schema: list[str] | None = None,
    correction_category: str = "static_validation",
    allow_template_fallback: bool = True,
    defer_runtime_validation: bool = False,
    repair_call_role: str = "repair",
) -> dict[str, Any]:
    """Try one bounded model-assisted repair pass.

    Template fallback remains available for legacy static-validation callers,
    but Phase 4 candidate validation disables it explicitly so a failed repair
    cannot silently change the approved analytical operation.
    """
    candidate = _normalize_query_args(failed_query_args if isinstance(failed_query_args, dict) else {})
    if failure_reason == "REGEX_REX_LITERAL_MALFORMED":
        from analyst_execution_gate import require_analyst_query_authorized
        from regex_sme import correct_misplaced_rex_source
        from request_output_contract import requested_rex
        corrected = correct_misplaced_rex_source(candidate["query"], requested_rex(question))
        if corrected is not None:
            corrected_args = {**candidate, "query": corrected}
            try:
                require_analyst_query_authorized(
                    question, corrected_args, requirement_contract=requirement_contract,
                    analytical_plan=analytical_plan, field_strategy=field_strategy)
            except PermissionError:
                pass  # The existing repair path must address all remaining failures.
            else:
                from scripts.inference_tasks import claim_query_repair
                claim_query_repair()
                return {"attempted": True, "ok": True, "args": corrected_args, "model": "",
                        "source": "analyst_rex_operand_syntax", "failure_reason": failure_reason,
                        "repair_reason": "moved_declared_rex_source_to_field_option",
                        "requires_native_revalidation": True}
    intent_name = (intent or "").strip()
    if not intent_name:
        intent_name = str(getattr(map_question_to_template(question), "intent", "") or "").strip()
    rag_context = build_role_rag_context(
        question,
        intent=intent_name,
        role="repair",
        max_chars=min(1000, rag_max_chars),
        failure_reason=failure_reason,
    )
    from analyst_requirements import build_analyst_requirement_contract, compact_contract

    authoritative = requirement_contract or build_analyst_requirement_contract(question)
    template_args = template_to_query_args(map_question_to_template(question), question)
    canonical_template_query = str(template_args.get("query", "")).strip()
    try:
        from analyst_requirements import evaluate_candidate_requirements
        if not evaluate_candidate_requirements(
            authoritative, {"query": canonical_template_query}
        ).get("passed", False):
            canonical_template_query = ""
    except Exception:
        pass
    system = build_repair_system_prompt(intent=intent_name, compact=True)
    from spl_requirement_identifiers import requirement_identifier_guide
    from spl_field_strategy import strategy_prompt_payload
    payload = {
        "question": question,
        "intent": intent_name,
        "failure_reason": failure_reason,
        "failed_query_args": candidate,
        "canonical_template_query": canonical_template_query,
        "analyst_requirement_contract": compact_contract(authoritative),
        "requirement_identifier_guide": requirement_identifier_guide(authoritative, question=question),
        "field_strategy": strategy_prompt_payload(field_strategy),
        "approved_analytical_plan": (
            analytical_plan.to_dict()
            if hasattr(analytical_plan, "to_dict")
            else (analytical_plan if isinstance(analytical_plan, dict) else {})
        ),
        "verified_semantic_bindings": (
            semantic_bindings if isinstance(semantic_bindings, dict) else {}
        ),
        "validation_errors": (
            validation_errors if isinstance(validation_errors, dict) else {}
        ),
        "repair_obligations": re.findall(
            r"(?:REQUIRED_MEASURE_MISSING|REQUIRED_DIMENSION_MISSING|UNAUTHORIZED_DIMENSION|"
            r"INTENT_SCOPE_UNAUTHORIZED_GROUPING)(?::[^;\n]+)?",
            str(failure_reason or ""),
        ),
        "required_output_schema": [
            str(item).strip()
            for item in (compact_contract(authoritative).get("output_projection") or expected_output_schema or [])
            if str(item).strip()
        ],
        "correction_boundary": {
            "category": str(correction_category or "static_validation"),
            "may_change_analyst_requirements": False,
            "may_change_dataset_scope": False,
            "may_invent_field_bindings": False,
            "attempt_limit": 1,
        },
        "constraints": {
            "query_must_start_with_search": True,
            "earliest_time_required": True,
            "latest_time_required": True,
            "row_limit_max": 200,
            "read_only_only": True,
            "environment_binding_required": True,
        },
        "rag_context": rag_context,
    }
    from recovery_contract import repair_contract_feedback
    payload['targeted_recovery'] = repair_contract_feedback(authoritative, candidate, failure_reason)
    projection = payload["analyst_requirement_contract"].get("output_projection", [])
    if projection:
        from copy import deepcopy
        payload["approved_analytical_plan"] = deepcopy(payload["approved_analytical_plan"])
        approved_analysis = payload["approved_analytical_plan"].get("analysis")
        if isinstance(approved_analysis, dict):
            approved_analysis["output_fields"] = list(projection)
    from spl_prompt_packets import make_prompt_packet

    packet = make_prompt_packet(
        "repair",
        system,
        payload,
        # Syntax evidence is bounded to500 characters and must reach the actual
        # repair model; dropping it recreates the demonstrated producer gap.
        optional_keys=("canonical_template_query",),
    )
    payload = packet.payload
    model_error = ""
    failure_kind = "model_output_invalid"
    coherence_failed = "coherence" in str(failure_reason).lower() or "platform_coherence" in str(failure_reason).lower()
    try:
        from scripts.role_output_contracts import REPAIR_RESPONSE_SCHEMA
        repaired = call_ollama_json(
            model=model,
            system_prompt=system,
            user_payload=payload,
            timeout=timeout,
            call_role=repair_call_role,
            context_manifest=packet.manifest,
            response_schema=REPAIR_RESPONSE_SCHEMA,
        )
        raw = str(repaired.get("_raw_text_preview", ""))
        repaired_args = _normalize_query_args(repaired)
        from spl_field_binding import constrain_query_to_explicit_dataset_locks
        repaired_args["query"] = constrain_query_to_explicit_dataset_locks(
            repaired_args.get("query", ""), authoritative
        )
        ok, reason = _validate_query(
            repaired_args,
            question=question,
            intent=intent_name,
            requirement_contract=authoritative,
            field_strategy=field_strategy,
            analytical_plan=analytical_plan,
        )
        policy_ok, _ = validate_query_args(repaired_args, question=question)
        if ok or (defer_runtime_validation and policy_ok):
            return {
                "ok": True,
                "attempted": True,
                "args": repaired_args,
                "model": model,
                "repair_reason": str(repaired.get("repair_reason", "model_repair_pass")),
                "validation_reason": reason,
                "requires_native_revalidation": not ok,
                "source": "model_repair",
                "raw_preview": raw[:600],
            }
        model_error = f"model_repair_invalid:{reason}"
        coherence_failed = reason.startswith("coherence:") or reason.startswith("intent:platform_coherence")
    except Exception as exc:
        typed = getattr(exc, 'inference_failure_kind', None) or getattr(exc, 'failure_kind', None)
        failure_kind = typed if typed in {'reasoning_only_exhaustion', 'output_budget_exhausted',
            'missing_final_answer', 'interrupted_response', 'timeout', 'cancelled', 'provider_failure',
            'output_contract_failure', 'role_incompatible', 'completion_unknown', 'transport_failure'} else 'unknown'
        model_error = f"model_repair_exception:{type(exc).__name__}:{exc}"
        coherence_failed = "coherence" in str(failure_reason).lower() or "platform_coherence" in str(failure_reason).lower()

    if not allow_template_fallback:
        return {
            "ok": False,
            "attempted": True,
            "args": candidate,
            "model": model,
            "repair_reason": model_error or "repair_failed",
            "validation_reason": model_error or "repair_failed",
            "source": "repair_failed",
            "failure_kind": failure_kind,
            "raw_preview": "",
        }

    # Deterministic fallback if model repair fails or platform coherence is still broken.
    template_args = _normalize_query_args(template_to_query_args(map_question_to_template(question), question))
    from spl_field_binding import constrain_query_to_explicit_dataset_locks
    template_args["query"] = constrain_query_to_explicit_dataset_locks(
        template_args.get("query", ""), authoritative
    )
    ok, reason = _validate_query(
        template_args,
        question=question,
        intent=intent_name,
        requirement_contract=authoritative,
        field_strategy=field_strategy,
        analytical_plan=analytical_plan,
    )
    if ok:
        return {
            "ok": True,
            "attempted": True,
            "args": template_args,
            "model": "deterministic_template_fallback",
            "repair_reason": f"template_fallback_after_{model_error or 'model_repair_failure'}",
            "validation_reason": reason,
            "source": "template_fallback_repair",
            "raw_preview": "",
        }
    if coherence_failed or reason.startswith("coherence:") or reason.startswith("intent:platform_coherence"):
        return {
            "ok": False,
            "attempted": True,
            "args": template_args,
            "model": model,
            "repair_reason": f"template_fallback_still_incoherent:{reason}",
            "validation_reason": reason,
            "source": "template_fallback_incoherent",
            "raw_preview": "",
        }
    return {
        "ok": False,
        "attempted": True,
        "args": candidate,
        "model": model,
        "repair_reason": model_error or "repair_failed",
        "validation_reason": reason,
        "source": "repair_failed",
        "failure_kind": failure_kind,
        "raw_preview": "",
    }
