#!/usr/bin/env python3
"""Deterministic, budgeted candidate ranking and live evidence scoring."""

from __future__ import annotations

import hashlib
import json
import os
import time
from copy import deepcopy
from typing import Any, Callable

MAX_CANDIDATES = 3
MAX_PROBES = 2
PROBE_ROW_LIMIT = 5
PROBE_TIMEOUT_SECONDS = 15.0
TOTAL_PROBE_BUDGET_SECONDS = 45.0
from scripts.investigation_search_budget import configured_search_limit, MAX_SEARCH_LIMIT
MAX_GLOBAL_QUERY_EXECUTIONS = 5

ProbeRunner = Callable[[dict[str, Any], float], dict[str, Any]]
ParserRunner = Callable[[str], dict[str, Any]]

_FIELD_ALIASES = {
    "clientip": "src_ip",
    "client_ip": "src_ip",
    "sourceip": "src_ip",
    "source_ip": "src_ip",
    "sourceaddress": "src_ip",
    "source_address": "src_ip",
    "username": "user",
    "user_name": "user",
    "account": "user",
    "account_name": "user",
    "hostname": "host",
    "dest_host": "host",
    "outcome": "action",
    "result": "action",
}


def _bounded_env_int(name: str, default: int, maximum: int) -> int:
    try:
        value = int(str(os.getenv(name, default)).strip())
    except (TypeError, ValueError):
        value = default
    return max(0, min(maximum, value))


def _bounded_env_float(name: str, default: float, maximum: float) -> float:
    try:
        value = float(str(os.getenv(name, default)).strip())
    except (TypeError, ValueError):
        value = default
    return max(0.0, min(maximum, value))


def new_query_budget() -> dict[str, Any]:
    """Create the shared evidence/execution query budget."""
    limit = configured_search_limit()
    return {
        "version": "1.0",
        "limit": limit,
        "used": 0,
        "remaining": limit,
        "events": [],
        "exhausted": limit == 0,
    }


def reserve_query(
    budget: dict[str, Any] | None,
    *,
    purpose: str,
    candidate_id: str = "",
) -> tuple[bool, dict[str, Any]]:
    """Reserve one live query before execution and record minimal telemetry."""
    updated = deepcopy(budget) if isinstance(budget, dict) else new_query_budget()
    limit = max(0, min(MAX_SEARCH_LIMIT, int(updated.get("limit", 0) or 0)))
    used = max(0, int(updated.get("used", 0) or 0))
    if used >= limit:
        updated.update({"limit": limit, "used": used, "remaining": 0, "exhausted": True})
        return False, updated
    used += 1
    events = list(updated.get("events", [])) if isinstance(updated.get("events"), list) else []
    events.append(
        {
            "ordinal": used,
            "purpose": str(purpose),
            "candidate_id": str(candidate_id),
        }
    )
    updated.update(
        {
            "limit": limit,
            "used": used,
            "remaining": max(0, limit - used),
            "events": events,
            "exhausted": used >= limit,
        }
    )
    return True, updated


def _fingerprint(candidate: dict[str, Any]) -> str:
    args = candidate.get("tool_args", {}) if isinstance(candidate.get("tool_args"), dict) else {}
    payload = {
        "tool": str(candidate.get("selected_tool", "")),
        "intent": str(candidate.get("intent", "")),
        "args": args,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def _canonical_field(value: Any) -> str:
    field = str(value or "").strip().casefold()
    return _FIELD_ALIASES.get(field, field)


def _rows(splunk_data: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
    structured = splunk_data.get("structured", {}) if isinstance(splunk_data, dict) else {}
    raw_rows = structured.get("results", []) if isinstance(structured, dict) else []
    rows = [dict(row) for row in raw_rows if isinstance(row, dict)] if isinstance(raw_rows, list) else []
    total = structured.get("total_rows") if isinstance(structured, dict) else None
    return rows, total if isinstance(total, int) else len(rows)


def score_live_evidence(
    coverage_report: dict[str, Any] | None,
    splunk_data: dict[str, Any],
    *, scoped_partial: bool = False,
) -> dict[str, Any]:
    """Score returned row schema and reject semantically unrelated nonzero rows."""
    from spl_candidate_validation import (
        ResultValidationSpec, result_evidence_is_well_formed, result_evidence_completeness, validate_result_evidence,
    )

    if (not result_evidence_is_well_formed(splunk_data)
            or result_evidence_completeness(splunk_data) != "complete" and not scoped_partial):
        return validate_result_evidence(ResultValidationSpec(), splunk_data)
    report = coverage_report if isinstance(coverage_report, dict) else {}
    spec = report.get("spec", {}) if isinstance(report.get("spec"), dict) else {}
    required = {
        _canonical_field(item)
        for item in spec.get("output_fields", [])
        if str(item).strip()
    }
    rows, total_rows = _rows(splunk_data)
    actual = {
        _canonical_field(field)
        for row in rows
        for field in row
        if str(field).strip()
    }
    matched = required & actual
    schema_score = 1.0 if not required else round(len(matched) / len(required), 4)
    missing = sorted(required - actual)

    if not rows and total_rows <= 0:
        status = "zero_result_unclassified"
        evidence_score = 0.35
        accepted = True
        rejected = False
        reason = "zero_rows_require_base_data_diagnostic"
    elif required and not matched:
        status = "unrelated_nonzero"
        evidence_score = 0.0
        accepted = False
        rejected = True
        reason = "nonzero_rows_have_no_requested_output_fields"
    elif missing:
        status = "missing_required_fields"
        evidence_score = round(0.55 * schema_score, 4)
        accepted = False
        rejected = True
        reason = "nonzero_rows_omit_requested_output_fields"
    else:
        status = "related_nonzero"
        evidence_score = 1.0
        accepted = True
        rejected = False
        reason = "result_schema_satisfies_coverage_spec"

    return {
        "status": status,
        "score": evidence_score,
        "schema_score": schema_score,
        "required_fields": sorted(required),
        "actual_fields": sorted(actual),
        "matched_fields": sorted(matched),
        "missing_fields": missing,
        "rows_returned": len(rows),
        "total_rows": total_rows,
        "accepted": accepted,
        "rejected": rejected,
        "reason": reason,
    }


def confidence_cap_for_evidence(evidence: dict[str, Any] | None) -> float:
    status = str((evidence or {}).get("status", "not_scored"))
    return {
        "related_nonzero": 0.95,
        "zero_result_unclassified": 0.55,
        "valid_zero_result": 0.55,
        "no_base_data": 0.35,
        "missing_required_fields": 0.45,
        "unrelated_nonzero": 0.25,
        "probe_timeout": 0.35,
        "probe_error": 0.30,
        "probe_incomplete": 0.30,
        "budget_exhausted": 0.30,
        "SPL_PARSE_FAILED": 0.20,
        "SPL_PARSE_UNAVAILABLE": 0.45,
        "RESULT_VALIDATION_PASSED": 0.95,
        "VALIDATED_ZERO": 0.60,
        "NO_DATA_IN_SCOPE": 0.45,
        "ZERO_UNCLASSIFIED": 0.30,
    }.get(status, 0.60)


def _static_report(candidate: dict[str, Any]) -> dict[str, Any]:
    report = candidate.get("semantic_coverage", {})
    return report if isinstance(report, dict) else {}


def _requested_population_proven(report: dict[str, Any]) -> bool:
    """Require the independent immutable-intent and semantic proofs, not a score."""
    requirements = report.get('analyst_requirements') or {}
    candidate = requirements.get('candidate') or {}
    scope = candidate.get('intent_scope') or {}
    return bool(report.get('passed') is True and requirements.get('passed') is True
        and candidate.get('passed') is True and scope.get('passed') is True
        and scope.get('selection_proof_complete') is True
        and not any(report.get(key) for key in ('hard_failures', 'recoverable_gaps',
            'clarification_reasons', 'validation_failures')))


def _source_priority(source: str) -> int:
    source_l = str(source or "").casefold()
    if "analytical_plan" in source_l or "primary" in source_l:
        return 3
    if "repair" in source_l:
        return 2
    if "fallback" in source_l or "template" in source_l or "oracle" in source_l:
        return 1
    return 0


def _rank_key(candidate: dict[str, Any]) -> tuple[Any, ...]:
    report = _static_report(candidate)
    from semantic_disposition import semantic_report_execution_allowed

    hard_failures = report.get("hard_failures", []) if isinstance(report.get("hard_failures"), list) else []
    evidence = candidate.get("live_evidence", {})
    evidence = evidence if isinstance(evidence, dict) else {}
    return (
        1 if not hard_failures and semantic_report_execution_allowed(report) else 0,
        1 if not evidence.get("rejected", False) else 0,
        float(report.get("static_score", candidate.get("static_score", 0.0)) or 0.0),
        float(evidence.get("score", 0.0) or 0.0),
        float(evidence.get("schema_score", 0.0) or 0.0),
        _source_priority(str(candidate.get("candidate_source", candidate.get("source", "")))),
        str(candidate.get("candidate_id", "")),
    )


def _probe_candidate(
    candidate: dict[str, Any],
    *,
    probe_runner: ProbeRunner,
    timeout_seconds: float,
    complete_request: bool = False,
) -> dict[str, Any]:
    started = time.monotonic()
    args = deepcopy(candidate.get("tool_args", {}))
    requested = args.get("row_limit", PROBE_ROW_LIMIT)
    if isinstance(requested, bool) or not isinstance(requested, int) or requested < 1:
        return {"status": "probe_error", "accepted": False, "rejected": True,
                "score": 0.0, "schema_score": 0.0, "reason": "invalid_probe_request_row_limit"}
    cap = min(200, requested)
    args["row_limit"] = cap if complete_request else min(PROBE_ROW_LIMIT, cap)
    try:
        data = probe_runner(args, timeout_seconds)
        structured = data.get("structured", {}) if isinstance(data, dict) else {}
        rows = structured.get("results", []) if isinstance(structured, dict) else []
        total = structured.get("total_rows") if isinstance(structured, dict) else None
        partial = bool(isinstance(structured, dict) and structured.get("truncated")) or (
            isinstance(total, int) and not isinstance(total, bool)
            and isinstance(rows, list) and total > len(rows)
        )
        if partial:
            return {"status": "probe_incomplete", "accepted": False, "rejected": True,
                    "score": 0.0, "schema_score": 0.0, "reason": "probe_result_truncated",
                    "rows_returned": len(rows) if isinstance(rows, list) else 0,
                    "total_rows": total, "probe_row_limit": args["row_limit"],
                    "request_row_limit": cap, "duration_ms": int((time.monotonic()-started)*1000)}
        from spl_candidate_validation import (
            build_result_validation_spec,
            validate_result_evidence,
        )

        analytical_plan = candidate.get("analytical_plan")
        if analytical_plan is not None:
            spec = build_result_validation_spec(
                analytical_plan,
                coverage_report=_static_report(candidate),
                capability=(
                    candidate.get("deterministic_capability", {})
                    if isinstance(candidate.get("deterministic_capability"), dict)
                    else {}
                ),
            )
            evidence = validate_result_evidence(spec, data)
            evidence["status"] = str(evidence.get("status", "RESULT_VALIDATION_PASSED"))
        else:
            from source_execution import retained_branch_result
            scoped_partial = bool(structured.get('is_partial') and retained_branch_result(data, args))
            evidence = score_live_evidence(_static_report(candidate), data, scoped_partial=scoped_partial)
            if scoped_partial and evidence.get('accepted'):
                evidence.update(status='partial_source_results', reason='successful_source_results_retained_with_failed_branches',
                    answer_complete=False, source_execution=deepcopy(structured['source_execution']))
        evidence["_probe_data"] = data
        evidence["_probe_args"] = deepcopy(args)
        evidence["duration_ms"] = int((time.monotonic() - started) * 1000)
        return evidence
    except Exception as exc:
        elapsed_ms = int((time.monotonic() - started) * 1000)
        timeout = isinstance(exc, TimeoutError) or "timeout" in type(exc).__name__.casefold()
        from scripts.mcp_result_status import bounded_backend_metadata
        backend_failure = bounded_backend_metadata(getattr(exc, "terminal_metadata", None))
        return {
            "backend_failure": backend_failure,
            "error_type": type(exc).__name__,
            "status": "probe_timeout" if timeout else "probe_incomplete" if str(exc) == "mcp_truncated" else "probe_error",
            "score": 0.0,
            "schema_score": 0.0,
            "accepted": False,
            "rejected": True,
            "reason": f"{type(exc).__name__}:{exc}",
            "duration_ms": elapsed_ms,
            "rows_returned": 0,
            "probe_row_limit": args["row_limit"],
            "request_row_limit": cap,
        }


def select_semantic_candidate(
    *,
    candidates: list[dict[str, Any]],
    mode: str,
    probe_runner: ProbeRunner,
    parser_runner: ParserRunner | None = None,
    baseline_runner: ProbeRunner | None = None,
    query_budget: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Collect at most three candidates, probe two, and rank deterministically."""
    candidate_limit = _bounded_env_int("AGTSMITH_MAX_SEMANTIC_CANDIDATES", MAX_CANDIDATES, MAX_CANDIDATES)
    probe_limit = _bounded_env_int("AGTSMITH_MAX_SEMANTIC_PROBES", MAX_PROBES, MAX_PROBES)
    per_probe_timeout = _bounded_env_float(
        "AGTSMITH_SEMANTIC_PROBE_TIMEOUT_SEC",
        PROBE_TIMEOUT_SECONDS,
        PROBE_TIMEOUT_SECONDS,
    )
    total_probe_budget = _bounded_env_float(
        "AGTSMITH_TOTAL_PROBE_BUDGET_SEC",
        TOTAL_PROBE_BUDGET_SECONDS,
        TOTAL_PROBE_BUDGET_SECONDS,
    )
    budget = deepcopy(query_budget) if isinstance(query_budget, dict) else new_query_budget()
    from scripts.investigation_search_budget import search_dispatch_budget_snapshot

    transport_budget = search_dispatch_budget_snapshot()
    if transport_budget is not None:
        limit = min(int(budget["limit"]), transport_budget["limit"])
        used = max(int(budget["used"]), transport_budget["used"])
        remaining = max(0, limit - used)
        budget.update(limit=limit, used=used, remaining=remaining, exhausted=remaining == 0)
        # Discovery can dispatch outside the candidate ledger. With only the
        # answer slot left, selecting a five-row exploratory probe strands it.
        if remaining and transport_budget["remaining"] == transport_budget["reserved_answer"]:
            already_used = int(budget.get("reserved_final_queries_used", 0))
            budget["reserved_final_queries"] = max(int(budget.get("reserved_final_queries", 0)), already_used + 1)
        if not remaining:
            probe_limit = 0
    total_probe_budget = max(0.0, total_probe_budget - float(budget.get("evidence_probe_seconds", 0)))
    remaining_reservation = max(0, int(budget.get('reserved_final_queries', 0))
                                - int(budget.get('reserved_final_queries_used', 0)))
    if remaining_reservation:
        available = max(0, int(budget.get('remaining', 0)))
        # A complete, validated candidate search can occupy the final slot and
        # be reused by run_tool. A five-row preview would strand the request
        # after discovery, or require a second execution beyond its budget.
        probe_limit = min(probe_limit, max(1 if available else 0,
                                         available-remaining_reservation))

    collected: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in candidates:
        if not isinstance(raw, dict) or len(collected) >= candidate_limit:
            continue
        candidate = deepcopy(raw)
        candidate_id = _fingerprint(candidate)
        if candidate_id in seen:
            continue
        seen.add(candidate_id)
        candidate["candidate_id"] = candidate_id
        candidate.setdefault("candidate_source", candidate.get("source", "unknown"))
        candidate.setdefault("live_evidence", {"status": "not_probed", "score": 0.0})
        collected.append(candidate)

    static_ranked = sorted(collected, key=_rank_key, reverse=True)
    probe_started = time.monotonic()
    probes_used = 0
    reserved_answer_seconds = 0.0
    reserved_answer_timeout = None
    mode_l = str(mode or "observe").strip().casefold()
    for candidate in static_ranked:
        if probes_used >= probe_limit:
            break
        report = _static_report(candidate)
        disposition = (
            report.get("semantic_disposition", {})
            if isinstance(report.get("semantic_disposition"), dict)
            else {}
        )
        recovery_eligible = (
            str(disposition.get("disposition", "")) in {"bounded_recovery", "unproven_warning"}
            and bool(disposition.get("can_probe", True))
        )
        if report.get("hard_failures") or (
            not report.get("passed", True) and not recovery_eligible
        ):
            continue
        if str(candidate.get("selected_tool", "")) != "splunk_run_query":
            continue
        parser_report: dict[str, Any] = {
            "status": "not_requested",
            "passed": False,
            "available": False,
            "reason_code": "SPL_PARSE_NOT_REQUESTED",
        }
        if parser_runner is not None:
            query = str((candidate.get("tool_args", {}) or {}).get("query", "")).strip()
            try:
                parser_report = parser_runner(query)
            except Exception as exc:
                parser_report = {
                    "status": "SPL_PARSE_UNAVAILABLE",
                    "passed": False,
                    "available": False,
                    "reason_code": f"SPL_PARSE_RUNNER:{type(exc).__name__}",
                }
        candidate["parser_validation"] = parser_report
        from spl_candidate_validation import parser_failure_is_definitive

        if parser_failure_is_definitive(parser_report):
            candidate["live_evidence"] = {
                "status": str(parser_report.get("status", "SPL_PARSE_FAILED")),
                "score": 0.0,
                "schema_score": 0.0,
                "accepted": False,
                "rejected": True,
                "reason": str(parser_report.get("reason_code", "SPL_PARSE_FAILED")),
                "reason_codes": [str(parser_report.get("reason_code", "SPL_PARSE_FAILED"))],
            }
            candidate["validation_decision"] = "blocked"
            continue
        elapsed = time.monotonic() - probe_started - reserved_answer_seconds
        remaining = total_probe_budget - elapsed
        from semantic_disposition import semantic_report_execution_allowed
        execution_allowed = semantic_report_execution_allowed(report)
        reserved_answers = max(0, int(budget.get('reserved_final_queries', 0))
                               - int(budget.get('reserved_final_queries_used', 0)))
        use_reserved_answer = bool(execution_allowed and reserved_answers
            and int(budget.get('remaining', 0)) > 0)
        if remaining <= 0 and not use_reserved_answer:
            candidate['live_evidence'] = {'status': 'budget_exhausted', 'accepted': False,
                'rejected': True, 'score': 0.0, 'schema_score': 0.0,
                'reason': 'exploratory_evidence_time_budget_exhausted'}
            continue
        if reserved_answers and int(budget.get('remaining', 0)) <= reserved_answers and not execution_allowed:
            candidate['live_evidence'] = {'status': 'budget_exhausted', 'accepted': False,
                'rejected': True, 'score': 0.0, 'schema_score': 0.0,
                'reason': 'final_search_reservation_requires_supported_semantics'}
            continue
        if use_reserved_answer:
            # Discovery and candidate exploration have a finite shared clock.
            # The reserved answer search is actual bounded execution, with its
            # existing MCP timeout and the outer investigation deadline. It
            # must not inherit an already-spent exploratory allowance.
            from runtime_config import bound_investigation_timeout, get_mcp_request_timeout_sec, InvestigationTimeout
            try:
                timeout_seconds = bound_investigation_timeout(min(300.0, get_mcp_request_timeout_sec()))
            except InvestigationTimeout as exc:
                candidate['live_evidence'] = {'status': 'probe_timeout', 'accepted': False,
                    'rejected': True, 'score': 0.0, 'schema_score': 0.0,
                    'reason': str(exc), 'error_type': type(exc).__name__}
                break
            reserved_answer_timeout = timeout_seconds
        else:
            timeout_seconds = min(per_probe_timeout, remaining)
        request_limit = (candidate.get('tool_args') or {}).get('row_limit', PROBE_ROW_LIMIT)
        full_request = use_reserved_answer or (type(request_limit) is int and 1 <= request_limit <= PROBE_ROW_LIMIT)
        branch_count = max(1, len(candidate.get('source_execution_branches') or []))
        if int(budget.get('remaining', 0)) < branch_count:
            candidate['live_evidence'] = {'status': 'budget_exhausted', 'accepted': False,
                'rejected': True, 'reason': 'source_answer_capacity_not_reserved'}
            continue
        reserved, budget = reserve_query(
            budget,
            purpose="candidate_answer_search" if full_request else "semantic_candidate_probe",
            candidate_id=str(candidate["candidate_id"]),
        )
        if not reserved:
            candidate["live_evidence"] = {
                "status": "budget_exhausted",
                "score": 0.0,
                "accepted": False,
                "rejected": True,
                "reason": "global_query_budget_exhausted",
            }
            break
        if use_reserved_answer:
            budget['reserved_final_queries_used'] = int(budget.get('reserved_final_queries_used', 0)) + branch_count
        for _ in range(branch_count - 1):
            _, budget = reserve_query(budget, purpose='source_answer_search', candidate_id=str(candidate['candidate_id']))
        search_started = time.monotonic()
        candidate["live_evidence"] = _probe_candidate(
            candidate,
            probe_runner=probe_runner,
            timeout_seconds=timeout_seconds,
            complete_request=use_reserved_answer,
        )
        if use_reserved_answer:
            reserved_answer_seconds += time.monotonic() - search_started
        probes_used += 1
        evidence = candidate["live_evidence"]
        # Five rows are a schema probe, not the final answer's row authority.
        # A proven truncated probe gets one complete bounded request only when
        # the existing per-configuration query, probe, and time budgets permit.
        if (
            evidence.get("status") == "probe_incomplete"
            and evidence.get("probe_row_limit", 0) < evidence.get("request_row_limit", 0)
            and probes_used < probe_limit
        ):
            completion_remaining = total_probe_budget - (time.monotonic() - probe_started)
            if completion_remaining > 0:
                completion_reserved, budget = reserve_query(
                    budget, purpose="semantic_candidate_completeness_probe",
                    candidate_id=str(candidate["candidate_id"]),
                )
                if completion_reserved:
                    initial_probe = dict(evidence)
                    candidate["live_evidence"] = _probe_candidate(
                        candidate, probe_runner=probe_runner,
                        timeout_seconds=min(per_probe_timeout, completion_remaining),
                        complete_request=True,
                    )
                    candidate["live_evidence"]["initial_probe"] = initial_probe
                    probes_used += 1
                    evidence = candidate["live_evidence"]
        if isinstance(evidence, dict):
            probe_data = evidence.pop("_probe_data", None)
            probe_args = evidence.pop("_probe_args", None)
            if evidence.get("accepted") and isinstance(probe_data, dict):
                candidate["_completed_probe"] = {
                    "candidate_id": candidate["candidate_id"],
                    "query_args": deepcopy(candidate.get("tool_args", {})),
                    "probe_args": probe_args,
                    "data": {key: deepcopy(probe_data[key]) for key in ("structured", "source", "execution_ms") if key in probe_data},
                }
        if (
            isinstance(evidence, dict)
            and evidence.get("zero_answer")
            and candidate.get("analytical_plan") is not None
        ):
            from spl_candidate_validation import (
                build_result_validation_spec,
                classify_zero_result,
            )
            from spl_plan_compiler import compile_dataset_probe

            result_spec = build_result_validation_spec(
                candidate.get("analytical_plan"),
                coverage_report=_static_report(candidate),
                capability=(
                    candidate.get("deterministic_capability", {})
                    if isinstance(candidate.get("deterministic_capability"), dict)
                    else {}
                ),
            )
            baseline_data: dict[str, Any] | None = None
            zero = classify_zero_result(evidence, has_predicates=result_spec.has_predicates,
                result_data=probe_data, requested_population_proven=_requested_population_proven(report))
            if (
                not zero.get('accepted')
                and result_spec.has_predicates
                and baseline_runner is not None
                and probes_used < probe_limit
            ):
                baseline_remaining = total_probe_budget - (
                    time.monotonic() - probe_started
                )
                if baseline_remaining > 0:
                    reserved, budget = reserve_query(
                        budget,
                        purpose="candidate_zero_baseline",
                        candidate_id=str(candidate["candidate_id"]),
                    )
                else:
                    reserved = False
                if reserved:
                    probes_used += 1
                    try:
                        parsed = candidate.get("analytical_plan", {})
                        execution = parsed.get("execution", {}) if isinstance(parsed, dict) else {}
                        baseline_data = baseline_runner(
                            {
                                "query": compile_dataset_probe(parsed),
                                "earliest_time": str(execution.get("earliest", "-7d")),
                                "latest_time": str(execution.get("latest", "now")),
                                "row_limit": 1,
                            },
                            min(PROBE_TIMEOUT_SECONDS, max(0.1, baseline_remaining)),
                        )
                    except Exception:
                        baseline_data = None
            if not zero.get('accepted'):
                zero = classify_zero_result(evidence,
                    has_predicates=result_spec.has_predicates, baseline_data=baseline_data)
            candidate["zero_classification"] = zero
            if zero.get("accepted") and evidence.get("accepted"):
                evidence["status"] = str(zero.get("status"))
                evidence["reason"] = str(zero.get("reason_code", ""))
            elif not zero.get("accepted"):
                evidence.update(
                    {
                        "status": str(zero.get("status", "ZERO_UNCLASSIFIED")),
                        "accepted": False,
                        "rejected": True,
                        "score": 0.0,
                        "reason": str(zero.get("reason_code", "ZERO_BASELINE_UNAVAILABLE")),
                    }
                )
        parser_status = str(parser_report.get("status", "not_requested"))
        parser_passed = bool(parser_report.get("passed"))
        if mode_l == "enforce" and parser_runner is not None and not parser_passed:
            evidence.update(
                {
                    "accepted": False,
                    "rejected": True,
                    "score": 0.0,
                    "reason": str(parser_report.get("reason_code", "SPL_PARSE_UNAVAILABLE")),
                }
            )
        from semantic_disposition import semantic_report_execution_allowed
        semantics_proven = semantic_report_execution_allowed(report)
        candidate["validation_decision"] = (
            "approved" if evidence.get("accepted") and semantics_proven else "blocked"
        )
        if not semantics_proven:
            candidate["validation_reason"] = "request_semantics_unresolved"
        elif not evidence.get("accepted"):
            candidate["validation_reason"] = str(evidence.get("reason", evidence.get("status", "")))
        else:
            candidate["validation_reason"] = (
                "parser_and_probe_passed" if parser_passed else f"probe_passed_parser_{parser_status}"
            )
        if use_reserved_answer:
            # One reserved execution resolves the answer boundary. It cannot
            # become a fresh allowance for comparing further candidates.
            break

    ranked = sorted(static_ranked, key=_rank_key, reverse=True)
    original_id = collected[0]["candidate_id"] if collected else ""
    best = ranked[0] if ranked else None
    shadow_selected_id = str((best or {}).get("candidate_id", ""))
    selected = next((item for item in collected if item["candidate_id"] == original_id), best)
    blocked = False
    if mode_l in {"prefer", "enforce"}:
        selected = best
    if mode_l in {"prefer", "enforce"}:
        evidence = (selected or {}).get("live_evidence", {})
        selected_report = _static_report(selected or {})
        from semantic_disposition import semantic_report_execution_allowed

        compatibility_allowed = mode_l != "enforce" or not selected_report.get(
            "compatibility_candidate"
        ) or bool(
            (selected or {}).get("fallback_only")
        )
        blocked = not bool(
            selected
            and semantic_report_execution_allowed(selected_report)
            and compatibility_allowed
            and (
                str(selected.get("selected_tool", "")) != "splunk_run_query"
                or (isinstance(evidence, dict) and evidence.get("accepted", False))
            )
        )
    elif mode_l == "observe" and selected:
        parser = selected.get("parser_validation", {})
        evidence = selected.get("live_evidence", {})
        blocked = bool(
            str(parser.get("status", "")) in {"SPL_PARSE_FAILED", "SPL_PARSE_RESPONSE_INVALID"}
            or (
                isinstance(evidence, dict)
                and evidence.get("rejected", False)
                and str(evidence.get("status", ""))
                not in {"probe_timeout", "probe_error", "budget_exhausted"}
            )
        )

    telemetry = [
        {
            "candidate_id": item["candidate_id"],
            "source": item.get("candidate_source", item.get("source", "")),
            "static_score": float(_static_report(item).get("static_score", 0.0) or 0.0),
            "hard_failures": list(_static_report(item).get("hard_failures", [])),
            "recoverable_gaps": list(
                _static_report(item).get("recoverable_gaps", [])
            ),
            "semantic_disposition": str(
                (
                    _static_report(item).get("semantic_disposition", {})
                    if isinstance(
                        _static_report(item).get("semantic_disposition"), dict
                    )
                    else {}
                ).get("disposition", "execute")
            ),
            "evidence_status": (item.get("live_evidence", {}) or {}).get("status", "not_probed"),
            "evidence_score": float((item.get("live_evidence", {}) or {}).get("score", 0.0) or 0.0),
            "schema_score": float((item.get("live_evidence", {}) or {}).get("schema_score", 0.0) or 0.0),
            "rows_returned": int((item.get("live_evidence", {}) or {}).get("rows_returned", 0) or 0),
            "parser_status": (item.get("parser_validation", {}) or {}).get("status", "not_requested"),
            "validation_decision": item.get("validation_decision", "not_validated"),
        }
        for item in ranked
    ]
    reusable_execution = deepcopy((selected or {}).get("_completed_probe", {})) if not blocked else {}
    for item in collected:
        item.pop("_completed_probe", None)
    elapsed_seconds = time.monotonic() - probe_started
    budget['evidence_probe_seconds'] = float(budget.get('evidence_probe_seconds', 0)) + max(0.0, elapsed_seconds - reserved_answer_seconds)
    budget['answer_search_seconds'] = float(budget.get('answer_search_seconds', 0)) + reserved_answer_seconds
    return {
        "reusable_execution": reusable_execution,
        "version": "2.0" if parser_runner is not None else "1.0",
        "mode": mode_l,
        "limits": {
            "max_candidates": candidate_limit,
            "max_probes": probe_limit,
            "probe_row_limit": PROBE_ROW_LIMIT,
            "probe_timeout_seconds": per_probe_timeout,
            "total_probe_budget_seconds": total_probe_budget,
            "reserved_answer_timeout_seconds": reserved_answer_timeout,
            "max_global_queries": int(budget.get("limit", 0) or 0),
        },
        "candidate_count": len(collected),
        "probes_used": probes_used,
        "probe_elapsed_ms": int((time.monotonic() - probe_started) * 1000),
        "selected_candidate": deepcopy(selected) if selected else {},
        "selected_candidate_id": str((selected or {}).get("candidate_id", "")),
        "shadow_selected_candidate_id": shadow_selected_id,
        "observe_preserved_original": mode_l == "observe",
        "blocked": blocked,
        "ranked_candidates": ranked,
        "telemetry": telemetry,
        "query_budget": budget,
        "confidence_cap": confidence_cap_for_evidence(
            (selected or {}).get("live_evidence", {}) if selected else {}
        ),
    }


def reusable_candidate_result(selection: dict[str, Any], query_args: dict[str, Any]) -> dict[str, Any] | None:
    """Reuse this run's complete authorized probe, never a partial or stale row set."""
    from spl_candidate_validation import result_evidence_completeness
    receipt = selection.get("reusable_execution", {})
    selected = selection.get("selected_candidate", {})
    if (selection.get("blocked") or not isinstance(receipt, dict)
            or selected.get("validation_decision") != "approved"
            or not receipt.get("candidate_id")
            or receipt["candidate_id"] != selection.get("selected_candidate_id")
            or receipt.get("query_args") != query_args):
        return None
    probe_args = receipt.get("probe_args", {})
    if not isinstance(probe_args, dict) or not isinstance(query_args.get("row_limit"), int):
        return None
    if ({key: value for key, value in probe_args.items() if key != "row_limit"}
            != {key: value for key, value in query_args.items() if key != "row_limit"}):
        return None
    cap = probe_args.get("row_limit")
    if type(cap) is not int or not 1 <= cap <= query_args["row_limit"]:
        return None
    data = receipt.get("data", {})
    structured = data.get("structured", {}) if isinstance(data, dict) else {}
    from source_execution import retained_branch_result
    if (result_evidence_completeness(data) != "complete" and not retained_branch_result(data, query_args)
            or structured.get("truncated") is not False
            or structured.get("total_rows") != len(structured.get("results", []))):
        return None
    return {**deepcopy(data), "execution_reused": True, "execution_origin": "complete_candidate_probe"}
