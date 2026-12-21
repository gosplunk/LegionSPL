#!/usr/bin/env python3
"""Splunk-native parsing and deterministic bounded-result validation.

This module deliberately does not execute searches.  Search execution remains
behind the existing MCP/query-budget boundary in ``semantic_candidate_select``.
"""

from __future__ import annotations

import base64
import math
import re
import time
from dataclasses import asdict, dataclass
from decimal import Decimal, InvalidOperation
from typing import Any

import httpx
from scripts.bounded_http import bounded_http_client

from runtime_config import InvestigationTimeout, bound_investigation_timeout, get_runtime_secret, get_splunk_base_url
from scripts.investigation_context import InvestigationCancelled
from spl_query_schema import AnalyticalPlan, parse_analytical_plan


VALIDATION_VERSION = "1.0"
PARSER_TIMEOUT_SECONDS = 5.0
SPL_PARSE_PASSED = "SPL_PARSE_PASSED"
SPL_PARSE_FAILED = "SPL_PARSE_FAILED"
SPL_PARSE_UNAVAILABLE = "SPL_PARSE_UNAVAILABLE"
SPL_PARSE_RESPONSE_INVALID = "SPL_PARSE_RESPONSE_INVALID"
RESULT_VALIDATION_PASSED = "RESULT_VALIDATION_PASSED"
RESULT_EVIDENCE_INVALID = "RESULT_EVIDENCE_INVALID"
RESULT_EVIDENCE_INCOMPLETE = "RESULT_EVIDENCE_INCOMPLETE"
RESULT_SCHEMA_MISSING_FIELD = "RESULT_SCHEMA_MISSING_FIELD"
RESULT_NUMERIC_INVALID = "RESULT_NUMERIC_INVALID"
RESULT_TOP_N_EXCEEDED = "RESULT_TOP_N_EXCEEDED"
RESULT_PERCENTAGE_OUT_OF_RANGE = "RESULT_PERCENTAGE_OUT_OF_RANGE"
RESULT_FILTERED_COUNT_EXCEEDS_TOTAL = "RESULT_FILTERED_COUNT_EXCEEDS_TOTAL"
RESULT_RATIO_ZERO_POLICY_VIOLATED = "RESULT_RATIO_ZERO_POLICY_VIOLATED"
RESULT_AGGREGATE_ROW_MISSING = "RESULT_AGGREGATE_ROW_MISSING"
RESULT_AGGREGATE_ROW_COUNT_INVALID = "RESULT_AGGREGATE_ROW_COUNT_INVALID"
VALIDATED_ZERO = "VALIDATED_ZERO"
NO_DATA_IN_SCOPE = "NO_DATA_IN_SCOPE"
ZERO_UNCLASSIFIED = "ZERO_UNCLASSIFIED"

_SECRET_REDACTIONS = (
    re.compile(r"(?i)(authorization\s*[:=]\s*)(?:bearer|splunk|basic)\s+\S+"),
    re.compile(r"(?i)((?:api[_-]?key|token|password)\s*[:=]\s*)\S+"),
)


def _sanitize_message(value: Any, *, limit: int = 500) -> str:
    text = " ".join(str(value or "").split())
    for pattern in _SECRET_REDACTIONS:
        text = pattern.sub(r"\1<redacted>", text)
    return text[:limit]


def _parser_auth_headers() -> tuple[dict[str, str], str]:
    user = get_runtime_secret("SPLUNK_USER", "")
    password = get_runtime_secret(
        "SPLUNK_PASS", get_runtime_secret("SPLUNK_PASSWORD", "")
    )
    if user and password:
        encoded = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        return {"Authorization": f"Basic {encoded}"}, "basic"
    # MCP encrypted tokens are scoped to /services/mcp and cannot authenticate
    # direct REST endpoints. A parser credential must be explicitly supplied.
    token = get_runtime_secret("SPLUNK_REST_BEARER_TOKEN", "")
    if token:
        return {"Authorization": f"Bearer {token}"}, "bearer"
    return {}, "missing"


def _response_messages(payload: Any) -> list[dict[str, str]]:
    if not isinstance(payload, dict):
        return []
    raw = payload.get("messages", payload.get("error", []))
    if isinstance(raw, dict):
        raw = [raw]
    if isinstance(raw, str):
        raw = [{"type": "ERROR", "text": raw}]
    messages: list[dict[str, str]] = []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict):
                messages.append(
                    {
                        "type": str(item.get("type", item.get("level", ""))).upper(),
                        "text": _sanitize_message(item.get("text", item.get("message", item))),
                    }
                )
            elif str(item).strip():
                messages.append({"type": "ERROR", "text": _sanitize_message(item)})
    return messages


def validate_spl_with_parser(
    query: str,
    *,
    timeout_seconds: float = PARSER_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Parse one already policy-approved SPL query without running a search."""
    started = time.monotonic()
    request_timeout = bound_investigation_timeout(max(0.1, min(PARSER_TIMEOUT_SECONDS, float(timeout_seconds))))
    headers, auth_kind = _parser_auth_headers()
    base = get_splunk_base_url().rstrip("/")
    report: dict[str, Any] = {
        "version": VALIDATION_VERSION,
        "status": SPL_PARSE_UNAVAILABLE,
        "passed": False,
        "available": False,
        "reason_code": "SPL_PARSE_AUTH_MISSING",
        "auth_kind": auth_kind,
        "http_status": None,
        "commands": [],
        "messages": [],
    }
    if not str(query or "").strip():
        report.update(
            {
                "status": SPL_PARSE_FAILED,
                "available": True,
                "reason_code": "SPL_PARSE_QUERY_MISSING",
            }
        )
        report["duration_ms"] = int((time.monotonic() - started) * 1000)
        return report
    if not headers:
        report["availability_detail"] = "direct_rest_credentials_missing"
        report["duration_ms"] = int((time.monotonic() - started) * 1000)
        return report

    url = f"{base}/services/search/v2/parser"
    form = {
        "q": str(query).strip(),
        "parse_only": "true",
        "enable_lookups": "false",
        "reload_macros": "false",
        "output_mode": "json",
    }
    try:
        with bounded_http_client(
            timeout=request_timeout,
            verify=_scoped_splunk_tls(),
            follow_redirects=False,
        ) as client:
            response = client.post(
                url,
                headers={
                    **headers,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
                data=form,
            )
        bound_investigation_timeout(request_timeout)
        report["http_status"] = int(response.status_code)
        try:
            payload: Any = response.json()
        except Exception:
            payload = {}
        messages = _response_messages(payload)
        report["messages"] = messages
        error_messages = [item for item in messages if item.get("type") in {"ERROR", "FATAL"}]
        if response.status_code in {401, 403}:
            report.update(
                {
                    "reason_code": "SPL_PARSE_AUTH_REJECTED",
                    "availability_detail": f"http_{response.status_code}",
                }
            )
        elif response.status_code in {404, 405}:
            report.update(
                {
                    "reason_code": "SPL_PARSE_ENDPOINT_UNAVAILABLE",
                    "availability_detail": f"http_{response.status_code}",
                }
            )
        elif response.status_code in {408, 429} or response.status_code >= 500:
            report.update(
                {
                    "reason_code": "SPL_PARSE_SERVICE_UNAVAILABLE",
                    "availability_detail": f"http_{response.status_code}",
                }
            )
        elif response.status_code >= 400 or error_messages:
            report.update(
                {
                    "status": SPL_PARSE_FAILED,
                    "available": True,
                    "reason_code": "SPL_PARSE_SYNTAX_REJECTED",
                }
            )
        elif (
            isinstance(payload, dict)
            and isinstance(payload.get("commands"), list)
            and payload["commands"]
            and all(
                isinstance(item, dict)
                and isinstance(item.get("command"), str)
                and item["command"].strip()
                for item in payload["commands"]
            )
        ):
            commands = [
                str(item.get("command", "")).strip()
                for item in payload["commands"]
                if isinstance(item, dict) and str(item.get("command", "")).strip()
            ]
            report.update(
                {
                    "status": SPL_PARSE_PASSED,
                    "passed": True,
                    "available": True,
                    "reason_code": SPL_PARSE_PASSED,
                    "commands": commands,
                }
            )
        else:
            report.update(
                {
                    "status": SPL_PARSE_RESPONSE_INVALID,
                    "available": True,
                    "reason_code": SPL_PARSE_RESPONSE_INVALID,
                }
            )
    except (InvestigationCancelled, InvestigationTimeout):
        raise
    except (httpx.TimeoutException, TimeoutError):
        report["reason_code"] = "SPL_PARSE_TIMEOUT"
    except Exception as exc:
        report["reason_code"] = f"SPL_PARSE_TRANSPORT:{type(exc).__name__}"
        report["messages"] = [{"type": "ERROR", "text": _sanitize_message(exc)}]
    report["duration_ms"] = int((time.monotonic() - started) * 1000)
    return report


@dataclass(frozen=True)
class ResultValidationSpec:
    version: str = VALIDATION_VERSION
    required_fields: tuple[str, ...] = ()
    dimensions: tuple[str, ...] = ()
    time_field: str = ""
    numeric_fields: tuple[str, ...] = ()
    count_fields: tuple[str, ...] = ()
    event_count_fields: tuple[str, ...] = ()
    nullable_numeric_fields: tuple[str, ...] = ()
    ranking_limit: int | None = None
    bounded_percentage_fields: tuple[str, ...] = ()
    count_relations: tuple[tuple[str, str], ...] = ()
    ratio_zero_policies: tuple[tuple[str, str, str], ...] = ()
    ungrouped_aggregate: bool = False
    aggregate_row_may_be_filtered: bool = False
    has_predicates: bool = False

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        for key in (
            "required_fields",
            "dimensions",
            "numeric_fields",
            "count_fields",
            "event_count_fields",
            "nullable_numeric_fields",
            "bounded_percentage_fields",
            "count_relations",
            "ratio_zero_policies",
        ):
            payload[key] = [list(item) if isinstance(item, tuple) else item for item in payload[key]]
        return payload


def _unique(values: list[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(item for item in values if item))


def build_result_validation_spec(
    analytical_plan: AnalyticalPlan | dict[str, Any] | None,
    *,
    coverage_report: dict[str, Any] | None = None,
    capability: dict[str, Any] | None = None,
) -> ResultValidationSpec:
    plan = parse_analytical_plan(analytical_plan)
    capability = capability if isinstance(capability, dict) else {}
    coverage_report = coverage_report if isinstance(coverage_report, dict) else {}
    coverage_spec = (
        coverage_report.get("spec", {})
        if isinstance(coverage_report.get("spec"), dict)
        else {}
    )
    required = [
        str(item).strip()
        for item in capability.get("expected_output_fields", [])
        if str(item).strip()
    ]
    if plan is not None and not required:
        required = list(plan.output_fields)
    if not required:
        required = [
            str(item).strip()
            for item in coverage_spec.get("output_fields", [])
            if str(item).strip()
        ]
    if plan is None:
        return ResultValidationSpec(required_fields=_unique(required))

    dimensions = list(plan.dimensions)
    time_field = ""
    if plan.time_bin:
        time_field = str(plan.time_bin.get("alias", plan.time_bin.get("field", "_time"))).strip()
        if time_field and time_field not in dimensions:
            dimensions.insert(0, time_field)

    measures = {
        str(item.get("name", "")).strip(): item
        for item in plan.measures
        if str(item.get("name", "")).strip()
    }
    numeric = [
        name
        for name, item in measures.items()
        if str(item.get("function", "")).strip().casefold() in {"count", "dc", "sum", "avg"}
    ]
    nullable: list[str] = [
        name
        for name, item in measures.items()
        if str(item.get("function", "")).strip().casefold() in {"sum", "avg"}
    ]
    bounded_percentages: list[str] = []
    count_relations: list[tuple[str, str]] = []
    ratio_policies: list[tuple[str, str, str]] = []
    for ratio in plan.ratios:
        name = str(ratio.get("name", "")).strip()
        numerator = str(ratio.get("numerator", "")).strip()
        denominator = str(ratio.get("denominator", "")).strip()
        policy = str(ratio.get("zero_policy", "null")).strip().casefold()
        if not name:
            continue
        numeric.append(name)
        if policy == "null":
            nullable.append(name)
        ratio_policies.append((name, denominator, policy))
        numerator_measure = measures.get(numerator, {})
        denominator_measure = measures.get(denominator, {})
        is_subset_count = bool(
            str(numerator_measure.get("function", "")).casefold() == "count"
            and isinstance(numerator_measure.get("condition"), dict)
            and str(denominator_measure.get("function", "")).casefold() == "count"
            and denominator_measure.get("condition") is None
        )
        if is_subset_count:
            count_relations.append((numerator, denominator))
            if float(ratio.get("scale", 1) or 1) == 100.0:
                bounded_percentages.append(name)

    ranking_limits: list[int] = []
    for rank in plan.ranking:
        try:
            ranking_limits.append(int(rank.get("limit", plan.execution.row_limit)))
        except (TypeError, ValueError):
            continue
    return ResultValidationSpec(
        required_fields=_unique(required),
        dimensions=_unique(dimensions),
        time_field=time_field,
        numeric_fields=_unique(numeric),
        count_fields=_unique([
            name for name, item in measures.items()
            if str(item.get("function", "")).casefold() in {"count", "dc"}
        ]),
        event_count_fields=_unique([
            name for name, item in measures.items()
            if str(item.get("function", "")).casefold() == "count"
            and not item.get("field")
        ]),
        nullable_numeric_fields=_unique(nullable),
        ranking_limit=min(ranking_limits) if ranking_limits else None,
        bounded_percentage_fields=_unique(bounded_percentages),
        count_relations=tuple(count_relations),
        ratio_zero_policies=tuple(ratio_policies),
        ungrouped_aggregate=bool(plan.measures and not dimensions),
        aggregate_row_may_be_filtered=bool(plan.post_aggregation_predicates),
        has_predicates=bool(
            plan.pre_aggregation_predicates
            or plan.pre_aggregation_predicate_groups
            or plan.post_aggregation_predicates
            # stats BY drops events missing the grouping field. Empty groups
            # therefore need a dataset probe just like explicit filters.
            or dimensions
            or any(branch.filters for branch in plan.datasets)
            or any(isinstance(item.get("condition"), dict) for item in plan.measures)
        ),
    )


def _rows(splunk_data: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
    structured = splunk_data.get("structured", {}) if isinstance(splunk_data, dict) else {}
    raw_rows = structured.get("results", []) if isinstance(structured, dict) else []
    rows = [dict(item) for item in raw_rows if isinstance(item, dict)] if isinstance(raw_rows, list) else []
    total = structured.get("total_rows") if isinstance(structured, dict) else None
    return rows, total if isinstance(total, int) else len(rows)


def result_evidence_is_well_formed(splunk_data: Any) -> bool:
    """Distinguish explicit empty results from failed or missing evidence."""
    from scripts.mcp_result_status import mcp_backend_failure
    if mcp_backend_failure(splunk_data) is not None:
        return False
    if not isinstance(splunk_data, dict):
        return False
    if splunk_data.get("isError") or splunk_data.get("error"):
        return False
    for key in ("result", "raw_result"):
        result = splunk_data.get(key, {})
        if isinstance(result, dict) and (result.get("isError") or result.get("error")):
            return False
    structured = splunk_data.get("structured")
    if not isinstance(structured, dict) or structured.get("error") or structured.get("isError"):
        return False
    rows = structured.get("results")
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        return False
    if "total_rows" in structured:
        total = structured["total_rows"]
        if type(total) is not int or total < len(rows) or (not rows and total != 0):
            return False
    return True


def result_evidence_completeness(splunk_data: Any) -> str:
    """Classify transport evidence independently of analytical correctness."""
    if not splunk_data:
        return "not_executed"
    if not result_evidence_is_well_formed(splunk_data):
        return "error"
    structured = splunk_data["structured"]
    rows = structured["results"]
    total = structured.get("total_rows", len(rows))
    if (structured.get("truncated") or splunk_data.get("truncated")
            or structured.get("is_partial") or structured.get("partial")
            or total > len(rows)):
        return "incomplete"
    return "complete"


def _decimal(value: Any) -> Decimal | None:
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    try:
        parsed = Decimal(str(value).replace(",", ""))
    except (InvalidOperation, ValueError):
        return None
    return parsed if parsed.is_finite() else None


def validate_result_evidence(
    spec: ResultValidationSpec,
    splunk_data: dict[str, Any],
) -> dict[str, Any]:
    rows, total_rows = _rows(splunk_data)
    actual = {str(field).strip() for row in rows for field in row if str(field).strip()}
    missing = sorted(set(spec.required_fields) - actual)
    failures: list[str] = []
    details: list[dict[str, Any]] = []
    zero_rows = not rows and total_rows <= 0

    if not result_evidence_is_well_formed(splunk_data):
        failures.append(RESULT_EVIDENCE_INVALID)
    elif result_evidence_completeness(splunk_data) != "complete":
        failures.append(RESULT_EVIDENCE_INCOMPLETE)

    if zero_rows and spec.ungrouped_aggregate and not spec.aggregate_row_may_be_filtered:
        failures.append(RESULT_AGGREGATE_ROW_MISSING)
    if spec.ungrouped_aggregate and len(rows) > 1:
        failures.append(RESULT_AGGREGATE_ROW_COUNT_INVALID)
    elif not zero_rows and missing:
        failures.append(RESULT_SCHEMA_MISSING_FIELD)
        details.append({"reason_code": RESULT_SCHEMA_MISSING_FIELD, "fields": missing})

    for row_number, row in enumerate(rows):
        row_fields = {str(item).strip() for item in row}
        missing_dimensions = sorted(
            (set(spec.dimensions) | (set(spec.required_fields) - set(spec.nullable_numeric_fields)))
            - row_fields
        )
        if missing_dimensions:
            failures.append(RESULT_SCHEMA_MISSING_FIELD)
            details.append(
                {
                    "reason_code": RESULT_SCHEMA_MISSING_FIELD,
                    "row": row_number,
                    "fields": missing_dimensions,
                }
            )
        for field_name in spec.numeric_fields:
            if field_name not in row:
                continue
            parsed = _decimal(row.get(field_name))
            if parsed is None and not (
                field_name in spec.nullable_numeric_fields
                and (row.get(field_name) is None or str(row.get(field_name)).strip() == "")
            ):
                failures.append(RESULT_NUMERIC_INVALID)
                details.append(
                    {"reason_code": RESULT_NUMERIC_INVALID, "row": row_number, "field": field_name}
                )
            elif parsed is not None and field_name in spec.count_fields and (
                parsed < 0 or parsed != parsed.to_integral_value()
            ):
                failures.append(RESULT_NUMERIC_INVALID)
                details.append(
                    {"reason_code": RESULT_NUMERIC_INVALID, "row": row_number, "field": field_name}
                )
        for field_name in spec.bounded_percentage_fields:
            if field_name not in row:
                continue
            parsed = _decimal(row.get(field_name))
            if parsed is not None and not (Decimal("0") <= parsed <= Decimal("100")):
                failures.append(RESULT_PERCENTAGE_OUT_OF_RANGE)
                details.append(
                    {
                        "reason_code": RESULT_PERCENTAGE_OUT_OF_RANGE,
                        "row": row_number,
                        "field": field_name,
                    }
                )
        for numerator, denominator in spec.count_relations:
            if numerator not in row or denominator not in row:
                continue
            numerator_value = _decimal(row.get(numerator))
            denominator_value = _decimal(row.get(denominator))
            if (
                numerator_value is not None
                and denominator_value is not None
                and numerator_value > denominator_value
            ):
                failures.append(RESULT_FILTERED_COUNT_EXCEEDS_TOTAL)
                details.append(
                    {
                        "reason_code": RESULT_FILTERED_COUNT_EXCEEDS_TOTAL,
                        "row": row_number,
                        "numerator": numerator,
                        "denominator": denominator,
                    }
                )
        for ratio, denominator, policy in spec.ratio_zero_policies:
            if ratio not in row or denominator not in row:
                continue
            denominator_value = _decimal(row.get(denominator))
            ratio_value = _decimal(row.get(ratio))
            if denominator_value == 0:
                expected = None if policy == "null" else Decimal("0")
                if ratio_value != expected:
                    failures.append(RESULT_RATIO_ZERO_POLICY_VIOLATED)
                    details.append(
                        {
                            "reason_code": RESULT_RATIO_ZERO_POLICY_VIOLATED,
                            "row": row_number,
                            "field": ratio,
                        }
                    )

    if spec.ranking_limit is not None and total_rows > spec.ranking_limit:
        failures.append(RESULT_TOP_N_EXCEEDED)
        details.append(
            {
                "reason_code": RESULT_TOP_N_EXCEEDED,
                "rows": total_rows,
                "limit": spec.ranking_limit,
            }
        )

    zero_answer = zero_rows
    if spec.ungrouped_aggregate and rows:
        primary_values = [
            _decimal(rows[0].get(field_name))
            for field_name in spec.event_count_fields
            if field_name in rows[0]
        ]
        # Zero sums, averages, or distinct counts do not prove absent events.
        zero_answer = bool(primary_values) and all(value == Decimal("0") for value in primary_values)
    unique_failures = list(dict.fromkeys(failures))
    accepted = not unique_failures
    return {
        "version": VALIDATION_VERSION,
        "status": RESULT_VALIDATION_PASSED if accepted else unique_failures[0],
        "passed": accepted,
        "accepted": accepted,
        "rejected": not accepted,
        "reason_codes": unique_failures,
        "details": details,
        "expected_fields": list(spec.required_fields),
        "actual_fields": sorted(actual),
        "missing_fields": missing,
        "rows_returned": len(rows),
        "total_rows": total_rows,
        "zero_answer": zero_answer and accepted,
        "spec": spec.to_dict(),
        "score": 1.0 if accepted else 0.0,
        "schema_score": (
            1.0
            if not spec.required_fields
            else round(len(set(spec.required_fields) & actual) / len(spec.required_fields), 4)
        ),
    }


def classify_zero_result(
    result_report: dict[str, Any],
    *,
    has_predicates: bool,
    baseline_data: dict[str, Any] | None = None,
    result_data: dict[str, Any] | None = None,
    requested_population_proven: bool = False,
) -> dict[str, Any]:
    if not bool(result_report.get("zero_answer")):
        return {"status": "not_applicable", "classified": True, "accepted": True}
    spec = result_report.get('spec') or {}
    if (requested_population_proven and result_report.get('passed') is True
            and spec.get('ungrouped_aggregate') is True
            and not spec.get('aggregate_row_may_be_filtered')
            and spec.get('event_count_fields')
            and result_report.get('rows_returned') == 1
            and result_evidence_completeness(result_data) == 'complete'):
        # An actual complete count answers the exact supported predicate even
        # when it is zero. A broader query could distinguish absent base data
        # from absent matches, but is a separate investigative action.
        return {'status': VALIDATED_ZERO, 'classified': True, 'accepted': True,
                'reason_code': 'REQUESTED_POPULATION_SCALAR_ZERO',
                'underlying_data_presence': 'unknown'}
    if not has_predicates:
        return {
            "status": NO_DATA_IN_SCOPE,
            "classified": True,
            "accepted": True,
            "reason_code": "UNFILTERED_ZERO_MEANS_NO_DATA",
        }
    if not result_evidence_is_well_formed(baseline_data):
        return {
            "status": ZERO_UNCLASSIFIED,
            "classified": False,
            "accepted": False,
            "reason_code": "ZERO_BASELINE_UNAVAILABLE",
        }
    _baseline_rows, baseline_total = _rows(baseline_data)
    if baseline_total <= 0:
        return {
            "status": NO_DATA_IN_SCOPE,
            "classified": True,
            "accepted": True,
            "reason_code": "DATASET_BASELINE_EMPTY",
        }
    return {
        "status": VALIDATED_ZERO,
        "classified": True,
        "accepted": True,
        "reason_code": "DATASET_PRESENT_FILTERED_RESULT_ZERO",
    }


def scalar_event_count_meaning(result: Any) -> dict[str, Any]:
    """Re-derive presentation meaning from a validated count and actual rows.

    This grants no search authority. The immutable measure, its successful
    validation, and the executed aggregate projection must agree. In
    particular, an ordinary event field named ``events`` is not an event count.
    """
    if (not isinstance(result, dict) or result.get('selected_tool') != 'splunk_run_query'
            or result.get('supported') is not True or result.get('execution_status') != 'complete'
            or result.get('results_complete') is not True
            or result.get('requested_answer_complete') is not True
            or result.get('transport_results_complete') is False
            or any(result.get(key) for key in ('truncated', 'partial', 'is_partial'))):
        return {}
    completion = result.get('analytical_completion')
    if (not isinstance(completion, dict) or completion.get('passed') is not True
            or any(completion.get(key) for key in ('failures', 'hard_blocks', 'recoverable_gaps',
                                                  'clarification_reasons', 'unresolved'))):
        return {}
    from analyst_requirements import parse_analyst_requirement_contract
    from spl_summary_authority import contracts_wire_identical
    raw_contract = result.get('analyst_requirement_contract', completion.get('captured'))
    contract = parse_analyst_requirement_contract(raw_contract)
    import hashlib
    if (contract is None or contract.population_authority.question_sha256 !=
            hashlib.sha256(str(result.get('question', '')).encode()).hexdigest()
            or not contracts_wire_identical(contract.to_dict(), completion.get('captured'))
            or len(contract.measures) != 1 or contract.measures[0].function != 'count'
            or contract.measures[0].field or contract.dimensions or contract.time.time_bin
            or contract.derivations or contract.ratio_intents or contract.multi_dataset_intents):
        return {}
    args = result.get('query_args')
    if not isinstance(args, dict):
        return {}
    from question_intelligence import spl_time_values_equivalent
    if any(not spl_time_values_equivalent(str(args.get(arg, '')), getattr(contract.time, key))
           for arg, key in (('earliest_time', 'earliest'), ('latest_time', 'latest'))):
        return {}
    from query_templates import _split_pipeline
    stages = _split_pipeline(str(args.get('query', '')))
    aggregates = [(position, re.fullmatch(
        r'(?i:stats)\s+(?i:count)(?:\(\s*\))?(?:\s+(?i:as)\s+([A-Za-z_][\w.:-]*))?', stage))
        for position, stage in enumerate(stages) if re.match(r'(?i:stats|tstats|chart|timechart)\b', stage)]
    if len(aggregates) != 1 or not aggregates[0][0] or aggregates[0][1] is None:
        return {}
    position, match = aggregates[0]
    field = match[1] or 'count'
    if field != contract.measures[0].name:
        return {}
    for stage in stages[position + 1:]:
        projection = re.fullmatch(r'(?i:fields|table)\s+' + re.escape(field), stage)
        head = re.fullmatch(r'(?i:head)\s+([1-9]\d*)', stage)
        if not (projection or head):
            return {}
    rows = result.get('spl_results_preview')
    if (not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict)
            or set(rows[0]) != {field} or type(result.get('rows_returned')) is not int
            or type(result.get('total_rows')) is not int
            or result['rows_returned'] != 1 or result['total_rows'] != 1):
        return {}
    spec = ResultValidationSpec(required_fields=(field,), numeric_fields=(field,),
        count_fields=(field,), event_count_fields=(field,), ungrouped_aggregate=True)
    data = {'structured': {'results': rows, 'total_rows': 1, 'truncated': False}}
    if not validate_result_evidence(spec, data)['passed']:
        return {}
    value = _decimal(rows[0][field])
    if value is None or value.adjusted() > 128:
        return {}
    return {'version': '1.0', 'kind': 'scalar_event_count', 'output_field': field,
            'value': str(int(value)), 'zero': value == 0,
            'source': 'validated_contract_and_executed_projection',
            'underlying_data_presence': 'unknown' if value == 0 else 'matching_records_observed'}


def parser_failure_is_definitive(report: dict[str, Any] | None) -> bool:
    return str((report or {}).get("status", "")) in {
        SPL_PARSE_FAILED,
        SPL_PARSE_RESPONSE_INVALID,
    }


def finite_number(value: Any) -> bool:
    """Small public helper for tests and diagnostic consumers."""
    parsed = _decimal(value)
    return parsed is not None and math.isfinite(float(parsed))


def _scoped_splunk_tls():
    from scripts.investigation_context import SPLUNK_TRANSPORT
    context = SPLUNK_TRANSPORT.get()
    return context if context is not None else False  # Existing non-companion transport contract.
