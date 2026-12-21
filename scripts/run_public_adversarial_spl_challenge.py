#!/usr/bin/env python3
"""Run the public adversarial SPL challenge in offline or bounded live mode.

Stage A is intentionally informational: product-accuracy failures are reported
without changing the command exit status. Schema, integrity, and harness
failures remain fatal. Pass --strict only after a reviewed gate set exists.
"""

from __future__ import annotations

from fixture_semantic_probe import complete_semantic_probe_verifier

import argparse
from copy import deepcopy
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

from analyst_requirements import (
    ANALYST_REQUIREMENT_VERSION,
    BOOLEAN_ANALYST_REQUIREMENT_VERSION,
    _unsupported_requirement_failures,
    build_analyst_requirement_contract,
)
from environment_profile import KNOWN_SOURCETYPE_SEMANTICS
from public_adversarial_challenge_schema import (
    BENCHMARK_ID,
    CASE_COUNT,
    ChallengeCorpus,
    ChallengeSchemaError,
    assert_frozen_baseline,
    distribution_summary,
    load_adjudication_chain,
    load_challenge_corpus,
)
from query_policy import validate_query_args
from public_adversarial_live_runtime import (
    LIVE_INFRASTRUCTURE_UNAVAILABLE,
    VALID_LIVE_BASELINE,
    configured_model_role_map,
    effective_generation_settings,
    freeze_live_baseline,
    live_slice_role_requirements,
    preflight_live_ollama,
    resolve_live_endpoint,
)
from spl_field_strategy import (
    SemanticFieldBinding,
    analytical_plan_required_roles,
    clear_field_verification_cache,
    resolve_field_strategy,
    semantic_binding_for_role,
)
from spl_plan_compiler import (
    DETERMINISTIC_PLAN_SUPPORTED,
    assess_analytical_plan_capability,
    compile_supported_analytical_plan,
)
from spl_plan_migration import (
    compile_bound_analytical_plan,
    validate_planner_analytical_plan,
)
from spl_query_schema import parse_analytical_plan
from spl_semantic_coverage import evaluate_semantic_coverage


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CORPUS = PROJECT_ROOT / "benchmarks" / "public_adversarial_spl_challenge_v1.json"
DEFAULT_ERRATA_R1 = PROJECT_ROOT / "benchmarks" / "public_adversarial_spl_challenge_v1_errata.json"
DEFAULT_ERRATA_R2 = PROJECT_ROOT / "benchmarks" / "public_adversarial_spl_challenge_v1_errata_r2.json"
DEFAULT_ERRATA_R3 = PROJECT_ROOT / "benchmarks" / "public_adversarial_spl_challenge_v1_errata_r3.json"
DEFAULT_ERRATA = DEFAULT_ERRATA_R1
DEFAULT_BASELINE = PROJECT_ROOT / "benchmarks" / "public_adversarial_spl_challenge_v1_baseline.json"
DEFAULT_OUT = PROJECT_ROOT / "artifacts" / "benchmark" / "public_adversarial_spl_challenge" / "latest.json"
DEFAULT_LIVE_BASELINE = PROJECT_ROOT / "benchmarks" / "public_adversarial_spl_challenge_live_baseline_v1.json"
RUNNER_VERSION = 5
LIVE_SCORING_REVISION = 2
LAYER_NAMES = (
    "requirement",
    "binding",
    "plan",
    "spl_validity",
    "semantic_equivalence",
    "runtime",
    "unsupported_honesty",
)


class ModelCallBudgetExceeded(RuntimeError):
    """Raised before a live run can exceed its declared model-call budget."""


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _sha256_text(value: str) -> str:
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()


def _sha256_json(value: Any) -> str:
    return _sha256_text(_canonical(value))


def _model_input_provenance(
    *,
    case_id: str,
    role: str,
    configured_model: str,
    resolved_model: str,
    model_digest: str,
    endpoint: str,
    system_prompt: str,
    user_payload: dict[str, Any],
    analyst_contract: dict[str, Any],
    schema_text: str,
) -> dict[str, Any]:
    """Hash the exact public structured-model request without storing packets."""
    generation = effective_generation_settings()
    user_packet = (
        "Return strict JSON only. No prose.\n\nINPUT:\n"
        + json.dumps(user_payload, indent=2)
    )
    effective_input = {
        "model": resolved_model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_packet},
        ],
        "format": "json",
        "keep_alive": generation["keep_alive"],
        "options": {
            "temperature": generation["temperature"],
            "seed": generation["seed"],
        },
    }
    return {
        "case_id": case_id,
        "role": role,
        "configured_model": configured_model,
        "resolved_model": resolved_model,
        "model_digest": model_digest,
        "endpoint": endpoint,
        "generation_settings": generation,
        "system_packet_sha256": _sha256_text(system_prompt),
        "user_payload_sha256": _sha256_text(user_packet),
        "analyst_requirement_contract_sha256": _sha256_json(analyst_contract),
        "schema_sha256": _sha256_text(schema_text),
        "effective_model_input_sha256": _sha256_json(effective_input),
    }


def _public_model_response(response: dict[str, Any]) -> dict[str, Any]:
    """Retain bounded synthetic output while omitting internal tracker context."""
    return {
        key: value
        for key, value in response.items()
        if key not in {"_prompt_context"}
    }


def _analytical_plan_signature(raw_plan: Any) -> dict[str, Any]:
    plan = parse_analytical_plan(raw_plan)
    if plan is None:
        return {"present": raw_plan is not None, "schema_valid": False}
    capability = assess_analytical_plan_capability(plan)
    return {
        "present": True,
        "schema_valid": True,
        "measures": [
            {
                "name": str(item.get("name", "")),
                "function": str(item.get("function", "")).casefold(),
                "field": str(item.get("field", "")),
                "condition": item.get("condition"),
            }
            for item in plan.measures
        ],
        "dimensions": list(plan.dimensions),
        "pre_aggregation_predicates": list(plan.pre_aggregation_predicates),
        "pre_aggregation_predicate_groups": [
            item.to_dict() for item in plan.pre_aggregation_predicate_groups
        ],
        "post_aggregation_predicates": list(plan.post_aggregation_predicates),
        "time_bin": plan.time_bin,
        "output_fields": list(plan.output_fields),
        "execution": {
            "earliest": plan.execution.earliest,
            "latest": plan.execution.latest,
            "row_limit": plan.execution.row_limit,
        },
        "capability": {
            "status": capability.status,
            "reason": capability.reason_code,
        },
    }


def _bounded_spl_structure(query: str) -> dict[str, Any]:
    """Public benchmark-only syntax sentinel; it never contacts Splunk."""
    text = str(query or "").strip()
    failures: list[str] = []
    if not text.casefold().startswith("search "):
        failures.append("missing_search_prefix")
    if text.count('"') % 2:
        failures.append("unbalanced_double_quotes")
    depth = 0
    for character in text:
        if character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
            if depth < 0:
                failures.append("unbalanced_parentheses")
                break
    if depth != 0 and "unbalanced_parentheses" not in failures:
        failures.append("unbalanced_parentheses")
    if any(not segment.strip() for segment in text.split("|")):
        failures.append("empty_pipeline_segment")
    return {
        "kind": "bounded_local_structure_check",
        "passed": not failures,
        "failures": failures,
    }


def _writer_spl_signature(query_args: dict[str, Any]) -> dict[str, Any]:
    query = str(query_args.get("query", ""))
    measures: list[dict[str, str]] = []
    dimensions: list[str] = []
    outputs: list[str] = []
    for command, body in re.findall(r"\|\s*(stats|timechart)\b([^|]*)", query, flags=re.I):
        parts = re.split(r"\bby\b", body, maxsplit=1, flags=re.I)
        measure_body = parts[0]
        by_body = parts[1] if len(parts) == 2 else ""
        for function, field in re.findall(
            r"\b(count|dc|sum|avg|min|max|values|list|earliest|latest|first|last)\s*(?:\(\s*([^)]*?)\s*\))?",
            measure_body,
            flags=re.I,
        ):
            measures.append({"function": function.casefold(), "field": field.strip()})
        dimensions.extend(
            token
            for token in re.findall(r"[A-Za-z_][A-Za-z0-9_.]*", by_body)
            if token.casefold() not in {"span"}
        )
    for body in re.findall(r"\|\s*(?:table|fields)\b([^|]*)", query, flags=re.I):
        outputs.extend(re.findall(r"[A-Za-z_][A-Za-z0-9_.]*", body))
    return {
        "measures": measures,
        "dimensions": dimensions,
        "outputs": outputs,
        "earliest_time": str(query_args.get("earliest_time", "")),
        "latest_time": str(query_args.get("latest_time", "")),
    }


def normalize_live_writer_response(response: Any) -> dict[str, Any]:
    """Project the production writer response schema without repairing it.

    The production writer schema is a candidate envelope whose SPL lives in
    ``tool_args``.  Live scoring must not use the legacy flat response reader,
    and it must not make invalid output pass by adding a template or ``search``
    prefix.  A flat response remains a deliberately narrow compatibility path
    for old public diagnostic fixtures only.
    """
    raw = deepcopy(response) if isinstance(response, dict) else response
    if not isinstance(response, dict):
        return {
            "raw_writer_response": raw,
            "normalized_writer_candidate": {
                "selected_tool": "",
                "tool_args": {},
                "source": "live_writer_response_adapter",
            },
            "response_schema": {
                "passed": False,
                "kind": "MALFORMED_RESPONSE",
                "failures": ["WRITER_RESPONSE_SCHEMA_INVALID"],
            },
        }

    nested_present = "tool_args" in response
    nested = response.get("tool_args")
    top_level_present = any(
        key in response for key in ("query", "earliest_time", "latest_time", "row_limit")
    )
    failures: list[str] = []
    kind = ""
    if nested_present:
        if not isinstance(nested, dict):
            failures.append("WRITER_RESPONSE_SCHEMA_INVALID:tool_args_not_object")
            args: dict[str, Any] = {}
            kind = "MALFORMED_TOOL_ARGS"
        else:
            args = {
                key: deepcopy(nested[key])
                for key in ("query", "earliest_time", "latest_time", "row_limit")
                if key in nested
            }
            kind = "PRODUCTION_NESTED_TOOL_ARGS"
            if top_level_present:
                for key in ("query", "earliest_time", "latest_time", "row_limit"):
                    if key in response and key in nested and response[key] != nested[key]:
                        failures.append(f"WRITER_RESPONSE_CONFLICT:{key}")
    elif top_level_present:
        args = {
            key: deepcopy(response[key])
            for key in ("query", "earliest_time", "latest_time", "row_limit")
            if key in response
        }
        kind = "LEGACY_TOP_LEVEL_COMPATIBILITY"
    else:
        args = {}
        kind = "MISSING_QUERY_ENVELOPE"
        failures.append("WRITER_QUERY_MISSING")

    if not str(args.get("query", "")).strip() and "WRITER_QUERY_MISSING" not in failures:
        failures.append("WRITER_QUERY_MISSING")
    selected_tool = str(response.get("selected_tool", "")).strip()
    if kind == "LEGACY_TOP_LEVEL_COMPATIBILITY" and not selected_tool:
        # Historical public writer fixtures predate the candidate envelope and
        # represented only one possible writer tool: splunk_run_query.
        selected_tool = "splunk_run_query"
    candidate = {
        "selected_tool": selected_tool,
        "tool_args": args,
        "confidence": response.get("confidence"),
        "reason": str(response.get("reason", "")),
        "caveats": deepcopy(response.get("caveats", [])),
        "source": "live_writer_response_adapter",
    }
    return {
        "raw_writer_response": raw,
        "normalized_writer_candidate": candidate,
        "response_schema": {
            "passed": not failures,
            "kind": kind,
            "failures": failures,
            "nested_tool_args_authoritative": nested_present,
            "legacy_compatibility_used": not nested_present and top_level_present,
        },
    }


def _writer_structural_components(
    approved_plan: dict[str, Any],
    query_args: dict[str, Any],
    coverage: dict[str, Any],
) -> dict[str, bool]:
    """Expose semantic subcomponents without making aliases exact-SPL requirements."""
    plan = parse_analytical_plan(approved_plan)
    signature = _writer_spl_signature(query_args)
    required_measures = list(plan.measures) if plan is not None else []
    actual_measures = list(signature["measures"])
    return {
        "measure_function": sorted(
            str(item.get("function", "")).casefold() for item in actual_measures
        ) == sorted(str(item.get("function", "")).casefold() for item in required_measures),
        "measure_field": sorted(
            str(item.get("field", "")).casefold() for item in actual_measures
        ) == sorted(str(item.get("field", "")).casefold() for item in required_measures),
        "dimension": bool(coverage.get("spl", {}).get("components", {}).get("dimensions", 0.0) >= 1.0),
        "dataset_scope": bool(coverage.get("spl", {}).get("components", {}).get("dataset_scope", 0.0) >= 1.0),
        "output_schema": bool(coverage.get("output_schema", {}).get("score", 0.0) >= 1.0),
    }


def score_live_writer_response(
    *,
    case: dict[str, Any],
    writer_response: Any,
    approved_plan: dict[str, Any],
    field_strategy: dict[str, Any],
    requirement_contract: Any,
    packet_authority: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Score one raw writer response through one normalized candidate path."""
    adapted = normalize_live_writer_response(writer_response)
    candidate = adapted["normalized_writer_candidate"]
    raw_args = candidate.get("tool_args", {})
    query_args = {
        "query": str(raw_args.get("query", "")),
        "earliest_time": str(raw_args.get("earliest_time", "")),
        "latest_time": str(raw_args.get("latest_time", "")),
        "row_limit": raw_args.get("row_limit", 0),
    }
    valid, reason = validate_query_args(query_args, question=case["question"])
    parser = _bounded_spl_structure(query_args["query"])
    try:
        coverage = evaluate_semantic_coverage(
            question=case["question"],
            analytical_plan=approved_plan,
            query_args=query_args,
            field_strategy=field_strategy,
            requirement_contract=requirement_contract,
        )
    except Exception as exc:
        coverage = {
            "passed": False,
            "hard_failures": [f"writer_coverage_error:{type(exc).__name__}:{exc}"],
            "spl": {"components": {}, "missing": {}},
            "output_schema": {"score": 0.0, "required": [], "actual": [], "missing": []},
            "analyst_requirements": {"passed": False},
        }
    structural_components = _writer_structural_components(approved_plan, query_args, coverage)
    response_schema = adapted["response_schema"]
    accepted = (
        bool(response_schema.get("passed"))
        and candidate.get("selected_tool") == "splunk_run_query"
        and bool(valid)
        and bool(parser.get("passed"))
        and bool(coverage.get("analyst_requirements", {}).get("passed"))
        and bool(coverage.get("passed"))
    )
    return {
        "kind": "PUBLIC_SYNTHETIC_STRUCTURAL_SCORE",
        "live_scoring_revision": LIVE_SCORING_REVISION,
        "raw_writer_response": adapted["raw_writer_response"],
        # Compatibility mirror for existing public diagnostic readers.  The
        # raw evidence remains immutable and separately named above.
        "raw_response": adapted["raw_writer_response"],
        "normalized_writer_candidate": candidate,
        "response_schema": response_schema,
        "query_args": query_args,
        "query_policy": {"passed": valid, "reason": reason},
        "parser": parser,
        "semantic": {
            "passed": bool(coverage.get("passed")),
            "hard_failures": list(coverage.get("hard_failures", [])),
            "components": dict(coverage.get("spl", {}).get("components", {})),
            "missing": dict(coverage.get("spl", {}).get("missing", {})),
            "structural_components": structural_components,
        },
        "output_schema": dict(coverage.get("output_schema", {})),
        "spl_signature": _writer_spl_signature(query_args),
        "packet_authority": dict(packet_authority or {}),
        "production_gate": {
            "accepted": accepted,
            "response_schema_passed": bool(response_schema.get("passed")),
            "selected_tool_passed": candidate.get("selected_tool") == "splunk_run_query",
            "query_policy_passed": bool(valid),
            "parser_passed": bool(parser.get("passed")),
            "analyst_requirement_passed": bool(
                coverage.get("analyst_requirements", {}).get("passed")
            ),
            "structural_semantic_passed": bool(coverage.get("passed")),
            "output_schema_passed": structural_components["output_schema"],
            "safe_rejection": not accepted,
            "reasons": list(dict.fromkeys([
                *response_schema.get("failures", []),
                *list(coverage.get("hard_failures", [])),
            ])),
        },
    }


def _signature(predicate: Any) -> tuple[str, str, str]:
    if not isinstance(predicate, dict):
        return ("", "", "")
    role = str(predicate.get("semantic_role", predicate.get("field", ""))).strip().casefold()
    operator = str(predicate.get("operator", "eq")).strip().casefold()
    value = predicate.get("value")
    if operator in {"in", "not_in"} and isinstance(value, list):
        value = sorted(value, key=lambda item: _canonical(item).casefold())
    return role, operator, _canonical(value)


def _group_signature(group: Any) -> tuple[str, tuple[tuple[str, str, str], ...]]:
    if not isinstance(group, dict):
        return "", ()
    members = tuple(sorted((_signature(item) for item in group.get("members", []))))
    return str(group.get("operator", "")).casefold(), members


def _ratio_intent_signature(intent: Any) -> tuple[str, str, str, str, int]:
    if isinstance(intent, dict):
        value = intent
    else:
        value = getattr(intent, "__dict__", {})
    return (
        str(value.get("kind", "")).casefold(),
        str(value.get("numerator_subset", "")).casefold(),
        str(value.get("numerator_status", "")).casefold(),
        str(value.get("reason", "")),
        int(value.get("scale", 0)),
    )


def _actual_unsupported_reasons(contract: Any) -> list[str]:
    reasons = list(_unsupported_requirement_failures(contract))
    reasons.extend(
        str(item.value).strip()
        for item in getattr(contract, "required_literals", ())
        if getattr(item, "required", False)
        and getattr(item, "kind", "") == "unsupported_multi_dataset_scope"
        and str(getattr(item, "value", "")).strip()
    )
    return list(dict.fromkeys(reasons))


def _expected_contract(case: dict[str, Any]) -> dict[str, Any]:
    expected = case["expected"]["requirement"]
    output_table = str(case.get("primary_shape", "")).casefold() == "output_table"
    required_outputs = list(expected.get("required_outputs", []))
    if output_table and not required_outputs:
        required_outputs = list(expected.get("dimensions", []))
    groups = list(expected.get("predicate_groups", []))
    return {
        "version": BOOLEAN_ANALYST_REQUIREMENT_VERSION if groups else ANALYST_REQUIREMENT_VERSION,
        "domain_hints": [],
        "required_literals": [
            {
                "value": reason,
                "kind": "unsupported_boolean_expression" if reason == "BOOLEAN_EXPRESSION_UNSUPPORTED" else "unsupported_time_expression",
                "source": "analyst_text",
                "required": True,
            }
            for reason in expected.get("unsupported_reasons", [])
            if reason in {"BOOLEAN_EXPRESSION_UNSUPPORTED", "TIME_EXPRESSION_UNSUPPORTED"}
        ],
        "predicates": [
            {**item, "source": "analyst_text", "required": True}
            for item in expected.get("predicates", [])
        ],
        "predicate_groups": [
            {
                "operator": group["operator"],
                "members": [
                    {**member, "source": "analyst_text", "required": True}
                    for member in group.get("members", [])
                ],
                "source": "analyst_text",
                "required": True,
            }
            for group in groups
        ],
        "measures": [
            {
                "function": function,
                "name": f"required_{index}_{function}",
                "source": "analyst_text",
                "required": True,
            }
            for index, function in enumerate(expected.get("measure_functions", []), start=1)
        ],
        "ratio_intents": [
            {
                **item,
                "source": "analyst_text",
                "required": True,
            }
            for item in expected.get("ratio_intents", [])
        ],
        "multi_dataset_intents": list(expected.get("multi_dataset_intents", [])),
        "dimensions": [] if output_table else list(expected.get("dimensions", [])),
        "ranking": expected.get("ranking"),
        "thresholds": list(expected.get("thresholds", [])),
        "time": dict(expected["time"]),
        "dataset_locks": dict(expected.get("dataset_locks", {"indexes": [], "sourcetypes": []})),
        "required_outputs": required_outputs,
    }


def _requirement_result(case: dict[str, Any], actual: Any) -> tuple[bool, list[str], list[str]]:
    expected = case["expected"]["requirement"]
    output_table = str(case.get("primary_shape", "")).casefold() == "output_table"
    findings: list[str] = []
    categories: list[str] = []
    expected_unsupported = sorted(expected.get("unsupported_reasons", []))
    actual_unsupported = sorted(_actual_unsupported_reasons(actual))
    fail_closed_expression_reasons = {"BOOLEAN_EXPRESSION_UNSUPPORTED", "TIME_EXPRESSION_UNSUPPORTED"}
    if expected_unsupported and set(expected_unsupported) <= fail_closed_expression_reasons:
        missing = sorted(set(expected_unsupported) - set(actual_unsupported))
        if missing:
            findings.append(
                f"unsupported_reasons missing={missing} actual={actual_unsupported}"
            )
        # Unsupported Boolean/time authority deliberately removes any positive
        # approximation of the expression. Other contract properties are not
        # scored after the fail-closed marker because no plan may execute.
        retained_predicates = [item for item in actual.predicates if item.required]
        retained_groups = [item for item in actual.predicate_groups if item.required]
        if retained_predicates or retained_groups:
            findings.append(
                "unsupported_expression_retained_positive_approximation"
            )
            categories.append("BOOLEAN_CORRUPTION")
        if findings and not categories:
            categories.append("REQUIREMENT_CAPTURE")
        return not findings, findings, categories
    actual_predicates = sorted(_signature(item.__dict__) for item in actual.predicates if item.required)
    expected_predicates = sorted(_signature(item) for item in expected.get("predicates", []))
    if actual_predicates != expected_predicates:
        findings.append(f"predicates expected={expected_predicates} actual={actual_predicates}")
    actual_groups = sorted(
        _group_signature(
            {
                "operator": group.operator,
                "members": [member.__dict__ for member in group.members if member.required],
            }
        )
        for group in actual.predicate_groups
        if group.required
    )
    expected_groups = sorted(_group_signature(group) for group in expected.get("predicate_groups", []))
    if actual_groups != expected_groups:
        findings.append(f"predicate_groups expected={expected_groups} actual={actual_groups}")
        categories.append("BOOLEAN_CORRUPTION")
    actual_roles = sorted(
        {
            item.semantic_role.casefold()
            for item in actual.predicates
            if item.required
        }
        | {
            member.semantic_role.casefold()
            for group in actual.predicate_groups
            for member in group.members
            if group.required and member.required
        }
    )
    expected_roles = sorted(str(item).casefold() for item in expected.get("semantic_roles", []))
    if actual_roles != expected_roles:
        findings.append(f"semantic_roles expected={expected_roles} actual={actual_roles}")
    actual_measures = sorted(item.function.casefold() for item in actual.measures if item.required)
    expected_measures = sorted(str(item).casefold() for item in expected.get("measure_functions", []))
    if actual_measures != expected_measures:
        findings.append(f"measure_functions expected={expected_measures} actual={actual_measures}")
    actual_ratio_intents = sorted(
        _ratio_intent_signature(item)
        for item in actual.ratio_intents
        if item.required
    )
    expected_ratio_intents = sorted(
        _ratio_intent_signature(item)
        for item in expected.get("ratio_intents", [])
    )
    if actual_ratio_intents != expected_ratio_intents:
        findings.append(
            f"ratio_intents expected={expected_ratio_intents} actual={actual_ratio_intents}"
        )
    expected_multi_dataset_intents = list(expected.get("multi_dataset_intents", []))
    actual_payload = actual.to_dict() if hasattr(actual, "to_dict") else {}
    actual_multi_dataset_intents = list(actual_payload.get("multi_dataset_intents", []))
    if _canonical(actual_multi_dataset_intents) != _canonical(expected_multi_dataset_intents):
        findings.append(
            "multi_dataset_intents "
            f"expected={expected_multi_dataset_intents} actual={actual_multi_dataset_intents}"
        )
    actual_dimensions = sorted(item.casefold() for item in actual.dimensions)
    expected_dimensions = sorted(
        str(item).casefold() for item in ([] if output_table else expected.get("dimensions", []))
    )
    if actual_dimensions != expected_dimensions:
        findings.append(f"dimensions expected={expected_dimensions} actual={actual_dimensions}")
    score_outputs = output_table or bool(expected.get("required_outputs", []))
    if score_outputs:
        actual_outputs = [item.casefold() for item in actual.required_outputs]
        expected_outputs = [
            str(item).casefold()
            for item in expected.get("required_outputs", expected.get("dimensions", []) if output_table else [])
        ]
        if actual_outputs != expected_outputs:
            findings.append(f"required_outputs expected={expected_outputs} actual={actual_outputs}")
    expected_time = expected["time"]
    actual_time = {
        "earliest": actual.time.earliest,
        "latest": actual.time.latest,
        "source": actual.time.source,
    }
    if actual_time != expected_time:
        findings.append(f"time expected={expected_time} actual={actual_time}")
    expected_locks = expected.get("dataset_locks", {"indexes": [], "sourcetypes": []})
    actual_locks = {
        "indexes": list(actual.dataset_locks.indexes),
        "sourcetypes": list(actual.dataset_locks.sourcetypes),
    }
    if actual_locks != expected_locks:
        findings.append(f"dataset_locks expected={expected_locks} actual={actual_locks}")
    if actual_unsupported != expected_unsupported:
        findings.append(f"unsupported_reasons expected={expected_unsupported} actual={actual_unsupported}")
    if findings and not categories:
        categories.append("REQUIREMENT_CAPTURE")
    if expected.get("missing_concepts"):
        categories.append("SEMANTIC_ROLE_MISSING")
    return not findings, findings, list(dict.fromkeys(categories))


def _measure(function: str, index: int, plan_spec: dict[str, Any]) -> dict[str, Any]:
    names = list(plan_spec.get("measure_names", []))
    fields = list(plan_spec.get("measure_fields", []))
    name = names[index] if index < len(names) else (
        "events" if function == "count" and index == 0 else f"{function}_{index + 1}"
    )
    field = "" if function == "count" else (
        fields[index] if index < len(fields) else str(plan_spec.get("measure_field", "bytes"))
    )
    item: dict[str, Any] = {"name": name, "function": function, "field": field, "condition": None}
    if plan_spec.get("conditional") and index == 0:
        item["condition"] = dict(plan_spec["conditional"])
    return item


def _reference_plan(case: dict[str, Any]) -> dict[str, Any]:
    requirement = case["expected"]["requirement"]
    plan_spec = case["expected"]["plan"]
    datasets = []
    for dataset in case["environment"]["datasets"]:
        datasets.append(
            {
                "index": dataset["index"],
                "sourcetype": dataset["sourcetype"],
                "platform": case["domain"],
                "filters": [],
            }
        )
    predicates = [
        {"field": item["semantic_role"], "operator": item.get("operator", "eq"), "value": item.get("value")}
        for item in requirement.get("predicates", [])
    ]
    groups = [
        {
            "operator": group["operator"],
            "members": [
                {"field": item["semantic_role"], "operator": item.get("operator", "eq"), "value": item.get("value")}
                for item in group.get("members", [])
            ],
        }
        for group in requirement.get("predicate_groups", [])
    ]
    functions = list(plan_spec.get("measure_functions", []))
    measures = [_measure(function, index, plan_spec) for index, function in enumerate(functions)]
    output_table = str(case.get("primary_shape", "")).casefold() == "output_table"
    dimensions = [] if output_table else list(plan_spec.get("dimensions", []))
    ratios = list(plan_spec.get("ratios", []))
    intersections = list(plan_spec.get("intersections", []))
    ranking = list(plan_spec.get("ranking", []))
    post = list(plan_spec.get("post_aggregation_predicates", []))
    time_bin = plan_spec.get("time_bin")
    output_fields = list(plan_spec.get("output_fields", []))
    if not output_fields:
        if time_bin:
            output_fields.append(str(time_bin.get("alias", "_time")))
        output_fields.extend(dimensions)
        output_fields.extend(str(item["name"]) for item in measures)
        output_fields.extend(str(item["name"]) for item in intersections)
        output_fields.extend(str(item["name"]) for item in ratios)
    return {
        "version": "1.2" if groups else "1.1",
        "datasets": datasets,
        "normalizations": list(plan_spec.get("normalizations", [])),
        "analysis": {
            "dimensions": dimensions,
            "measures": measures,
            "pre_aggregation_predicates": predicates,
            "pre_aggregation_predicate_groups": groups,
            "post_aggregation_predicates": post,
            "time_bin": time_bin,
            "ratios": ratios,
            "intersections": intersections,
            "ranking": ranking,
            "output_fields": output_fields,
            "unresolved_requirements": [],
        },
        "execution": {
            "earliest": requirement["time"]["earliest"],
            "latest": requirement["time"]["latest"],
            "row_limit": 100,
            "materialization": "bounded",
        },
    }


def _fixture_scoped_approved_plan(
    case: dict[str, Any],
    approved_plan: Any,
) -> tuple[dict[str, Any] | None, list[str]]:
    """Apply independent public-fixture scope to an already approved plan.

    Dataset scope here is environment authority, not an analyst-owned lock.  No
    measure, field, dimension, output, predicate, or execution setting is
    recovered from reference SPL.
    """
    parsed = parse_analytical_plan(approved_plan)
    datasets = case.get("environment", {}).get("datasets", [])
    findings: list[str] = []
    if parsed is None:
        findings.append("approved_analytical_plan_missing_or_invalid")
    if not isinstance(datasets, list) or not datasets:
        findings.append("public_fixture_dataset_scope_missing")
    normalized_datasets: list[dict[str, Any]] = []
    for index, dataset in enumerate(datasets if isinstance(datasets, list) else []):
        if not isinstance(dataset, dict):
            findings.append(f"public_fixture_dataset_{index + 1}_invalid")
            continue
        fixture_index = str(dataset.get("index", "")).strip()
        fixture_sourcetype = str(dataset.get("sourcetype", "")).strip()
        if not fixture_index or not fixture_sourcetype:
            findings.append(f"public_fixture_dataset_{index + 1}_scope_incomplete")
            continue
        normalized_datasets.append(
            {
                "index": fixture_index,
                "sourcetype": fixture_sourcetype,
                "platform": str(case.get("domain", "")).strip(),
                "filters": [],
            }
        )
    if findings or parsed is None:
        return None, findings
    payload = deepcopy(parsed.to_dict())
    payload["datasets"] = normalized_datasets
    if parse_analytical_plan(payload) is None:
        return None, ["fixture_scoped_approved_plan_invalid"]
    return payload, []


def _fixture_writer_authority(
    case: dict[str, Any],
    approved_plan: dict[str, Any],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, list[str]]:
    """Project public fixture scope/bindings into production writer types."""
    plan = parse_analytical_plan(approved_plan)
    if plan is None:
        return None, None, ["approved_analytical_plan_missing_or_invalid"]
    datasets = case.get("environment", {}).get("datasets", [])
    if not isinstance(datasets, list) or not datasets:
        return None, None, ["public_fixture_dataset_scope_missing"]

    scopes = [
        {
            "index": str(item.get("index", "")).strip(),
            "sourcetype": str(item.get("sourcetype", "")).strip(),
        }
        for item in datasets
        if isinstance(item, dict)
    ]
    findings: list[str] = []
    if len(scopes) != len(datasets) or any(not item["index"] or not item["sourcetype"] for item in scopes):
        findings.append("public_fixture_dataset_scope_incomplete")

    registered: dict[str, set[str]] = defaultdict(set)
    for dataset in datasets:
        for role, mapping in (dataset.get("semantic_mappings", {}) or {}).items():
            if not isinstance(mapping, dict) or not mapping.get("registered", False):
                continue
            field_name = str(mapping.get("field", "")).strip()
            if field_name:
                registered[str(role).strip().casefold()].add(field_name)

    expected_plan = case.get("expected", {}).get("plan", {})
    fixture_declared_fields = {
        str(item).strip()
        for item in [
            *expected_plan.get("dimensions", []),
            *expected_plan.get("measure_fields", []),
        ]
        if str(item).strip()
    }
    unresolved_roles = {
        str(item).strip().casefold()
        for item in case.get("expected", {}).get("binding", {}).get("unresolved_roles", [])
    }
    roles: dict[str, dict[str, Any]] = {}
    role_mappings: dict[str, list[str]] = {}
    for role in analytical_plan_required_roles(plan):
        normalized_role = str(role).strip().casefold()
        candidates = sorted(registered.get(normalized_role, set()))
        binding_kind = "fixture_registered_native"
        evidence_level = "public_fixture_registered_mapping"
        if not candidates and role in fixture_declared_fields and normalized_role not in unresolved_roles:
            candidates = [role]
            binding_kind = "fixture_plan_declared_native"
            evidence_level = "public_fixture_typed_plan"
        if len(candidates) != 1:
            findings.append(
                f"public_fixture_binding_unresolved:{role}:candidates={','.join(candidates)}"
            )
            continue
        field_name = candidates[0]
        binding = SemanticFieldBinding(
            semantic_role=role,
            binding_status="verified",
            binding_kind=binding_kind,
            normalization={"kind": "native", "fields": [field_name], "output": field_name},
            scope={"authority": "ENVIRONMENT_FIXTURE_AUTHORITY", "datasets": scopes},
            evidence_level=evidence_level,
            reason_codes=("PUBLIC_SYNTHETIC_FIXTURE_AUTHORITY",),
            trusted_fields=(field_name,),
            candidate_fields=(field_name,),
            hint_fields=(field_name,),
            evidence=(
                {
                    "source": "hand_authored_public_challenge",
                    "authority": "ENVIRONMENT_FIXTURE_AUTHORITY",
                },
            ),
        ).to_dict()
        roles[role] = binding
        role_mappings[role] = [field_name]

    if findings:
        return None, None, findings

    direct_fields = list(dict.fromkeys(
        str(item).strip()
        for item in [
            *plan.dimensions,
            *(str(measure.get("field", "")) for measure in plan.measures),
        ]
        if str(item).strip()
    ))
    sourcetype = scopes[0]["sourcetype"] if len(scopes) == 1 else ""
    field_bind = {
        "intent": "public_adversarial_live_writer",
        "index_expr": " OR ".join(f'index={item["index"]}' for item in scopes),
        "sourcetype": sourcetype,
        "candidate_domains": scopes,
        "field_hints": direct_fields,
        "role_mappings": role_mappings,
        "binding_scope": {
            "authority": "ENVIRONMENT_FIXTURE_AUTHORITY",
            "source": "hand_authored_public_challenge",
            "datasets": scopes,
        },
        "semantic_bindings": roles,
    }
    strategy = {
        "intent": "public_adversarial_live_writer",
        "indexes": [item["index"] for item in scopes],
        "sourcetype": sourcetype,
        "trusted_fields": direct_fields,
        "trusted_role_mappings": role_mappings,
        "trusted_coalesce_hints": {},
        "roles": roles,
        "forbid_unnecessary_extraction": True,
        "raw_parse_required": False,
        "fallback_kind": "",
        "fixture_authority": {
            "kind": "ENVIRONMENT_FIXTURE_AUTHORITY",
            "source": "hand_authored_public_challenge",
            "datasets": scopes,
        },
    }
    return field_bind, strategy, []


def _safe_live_writer_anchor(
    question: str,
    approved_plan: dict[str, Any],
) -> tuple[str, dict[str, Any]]:
    """Select optional template guidance only on a positive scoped semantic match."""
    from minimal_question_to_answer import map_question_to_template, template_to_query_args

    mapped = map_question_to_template(question)
    normalized = question.casefold()
    keyword_matches = sorted(
        keyword for keyword in mapped.keywords if str(keyword).casefold() in normalized
    )
    if not keyword_matches:
        return "", {
            "status": "ABSENT",
            "reason": "no_positive_template_keyword_match",
            "mapped_intent": mapped.intent,
        }
    query_args = template_to_query_args(mapped, question, apply_environment=False)
    query = str(query_args.get("query", ""))
    plan = parse_analytical_plan(approved_plan)
    if plan is None:
        return "", {"status": "ABSENT", "reason": "approved_plan_invalid", "mapped_intent": mapped.intent}
    query_indexes = {
        item.casefold() for item in re.findall(r"\bindex\s*=\s*([^\s|()]+)", query, flags=re.I)
    }
    query_sourcetypes = {
        item.casefold() for item in re.findall(r"\bsourcetype\s*=\s*([^\s|()]+)", query, flags=re.I)
    }
    plan_indexes = {item.index.casefold() for item in plan.datasets}
    plan_sourcetypes = {item.sourcetype.casefold() for item in plan.datasets if item.sourcetype}
    signature = _writer_spl_signature(query_args)
    plan_measures = {
        (str(item.get("function", "")).casefold(), str(item.get("field", "")).casefold())
        for item in plan.measures
    }
    query_measures = {
        (item["function"].casefold(), item["field"].casefold())
        for item in signature["measures"]
    }
    compatible = (
        query_indexes == plan_indexes
        and query_sourcetypes == plan_sourcetypes
        and query_measures == plan_measures
        and {item.casefold() for item in signature["dimensions"]}
        == {item.casefold() for item in plan.dimensions}
    )
    if not compatible:
        return "", {
            "status": "ABSENT",
            "reason": "template_scope_or_shape_mismatch",
            "mapped_intent": mapped.intent,
            "keyword_matches": keyword_matches,
        }
    return query, {
        "status": "SCOPED_MATCH",
        "reason": "positive_keyword_scope_and_shape_match",
        "mapped_intent": mapped.intent,
        "keyword_matches": keyword_matches,
    }


def _registered_block(dataset: dict[str, Any]) -> dict[str, Any]:
    aliases: dict[str, list[str]] = {}
    semantic_mappings: dict[str, Any] = {}
    for role, mapping in dataset.get("semantic_mappings", {}).items():
        if not isinstance(mapping, dict) or not mapping.get("registered", False):
            continue
        field = str(mapping.get("field", "")).strip()
        if not field:
            continue
        key = {"http_method": "method", "http_status": "http_status"}.get(role, role)
        aliases[key] = [field]
        if role in {"process_name", "process_path"}:
            semantic_mappings[role] = {
                "kind": mapping.get("kind", "native"),
                "fields": [field],
                "binding_kind": mapping.get("binding_kind", "registered_native"),
                "mapping_version": mapping.get("mapping_version", "challenge_v1"),
            }
        elif role == "authentication_outcome":
            semantic_mappings[role] = {
                "kind": "value_map",
                "fields": [field],
                "values": mapping.get("source_values", {"success": ["success"], "failure": ["failure"]}),
                "scope_to_values": True,
                "complete_attempt_universe": True,
                "mapping_version": mapping.get("mapping_version", "challenge_v1"),
            }
    return {
        "description": "Hand-authored public adversarial challenge mapping.",
        "use_cases": ["public_adversarial_challenge"],
        "field_aliases": aliases,
        "semantic_mappings": semantic_mappings,
        "confidence": "high",
        "sources": ["hand_authored_public_challenge"],
    }


def _binding_result(
    case: dict[str, Any],
    reference_plan: dict[str, Any],
) -> tuple[str, dict[str, str], list[str], dict[str, Any] | None]:
    expected = case["expected"]["binding"]
    roles = set(expected.get("verified", {})) | set(expected.get("unresolved_roles", []))
    if not roles:
        return "na", {}, [], None
    clear_field_verification_cache()
    blocks = {
        dataset["sourcetype"]: _registered_block(dataset)
        for dataset in case["environment"]["datasets"]
    }
    all_fields = {
        (dataset["index"], dataset["sourcetype"]): {
            str(item.get("name", item)) if isinstance(item, dict) else str(item)
            for item in dataset.get("fields", [])
        }
        for dataset in case["environment"]["datasets"]
    }
    mappings: dict[str, list[str]] = defaultdict(list)
    for dataset in case["environment"]["datasets"]:
        for role, mapping in dataset.get("semantic_mappings", {}).items():
            if isinstance(mapping, dict) and str(mapping.get("field", "")).strip():
                mappings[role].append(str(mapping["field"]))

    def verifier(index: str, sourcetype: str, *_args: Any) -> set[str]:
        return set(all_fields.get((index, sourcetype), set()))

    def semantic_verifier(request: dict[str, Any]) -> dict[str, Any]:
        dataset = next(
            (
                item
                for item in case["environment"]["datasets"]
                if item["index"] == request.get("index") and item["sourcetype"] == request.get("sourcetype")
            ),
            {},
        )
        mapping = dataset.get("semantic_mappings", {}).get(request.get("semantic_role"), {})
        values = list(mapping.get("values", [])) if isinstance(mapping, dict) else []
        sampled = int(mapping.get("sampled", 20)) if isinstance(mapping, dict) else 20
        populated = int(mapping.get("populated", sampled if values else 0)) if isinstance(mapping, dict) else 0
        recognized = int(mapping.get("recognized", populated)) if isinstance(mapping, dict) else 0
        return {
            "sampled_events": sampled,
            "populated_events": populated,
            "recognized_events": recognized,
            "recognized_distinct": len(set(str(item) for item in values)),
            "required_literal_hits": int(mapping.get("required_literal_hits", 0)) if isinstance(mapping, dict) else 0,
            "observed_values": values,
        }

    first = case["environment"]["datasets"][0]
    with patch.dict(KNOWN_SOURCETYPE_SEMANTICS, blocks, clear=False):
        strategy = resolve_field_strategy(
            case["question"],
            {"intent": "public_adversarial_challenge", "analytical_plan": reference_plan},
            field_bind_output={
                "intent": "public_adversarial_challenge",
                "index_expr": " OR ".join(f'index={item["index"]}' for item in case["environment"]["datasets"]),
                "sourcetype": first["sourcetype"] if len(case["environment"]["datasets"]) == 1 else "",
                "candidate_domains": [
                    {"index": item["index"], "sourcetype": item["sourcetype"]}
                    for item in case["environment"]["datasets"]
                ],
                "role_mappings": {key: list(dict.fromkeys(value)) for key, value in mappings.items()},
            },
            profile={},
            verifier=verifier,
            semantic_value_verifier=complete_semantic_probe_verifier(semantic_verifier),
            cache_ttl_seconds=0,
            analyst_requirement_contract=_expected_contract(case),
        )
    actual: dict[str, str] = {}
    findings: list[str] = []
    for role in sorted(roles):
        binding = semantic_binding_for_role(strategy, role)
        status = str(binding.get("binding_status", "unresolved"))
        fields = list(binding.get("trusted_fields", []))
        actual[role] = fields[0] if status == "verified" and fields else status
        expected_field = expected.get("verified", {}).get(role)
        if expected_field is not None and (status != "verified" or expected_field not in fields):
            findings.append(f"{role}:expected_verified={expected_field} actual={actual[role]}")
        if role in expected.get("unresolved_roles", []) and status != "unresolved":
            findings.append(f"{role}:expected_unresolved actual={status}:{fields}")
    forbidden = set(expected.get("forbidden", []))
    trusted = {
        field
        for role in roles
        for field in semantic_binding_for_role(strategy, role).get("trusted_fields", [])
    }
    overlap = sorted(forbidden & trusted)
    if overlap:
        findings.append(f"forbidden_bindings_used={overlap}")
    return "pass" if not findings else "fail", actual, findings, strategy


def _layer(status: str, findings: list[str] | None = None) -> dict[str, Any]:
    return {"status": status, "findings": list(findings or [])}


def _plan_binding_strategy(
    case: dict[str, Any],
    field_strategy: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """Return verified process-path evidence for production-parity compilation.

    This correction is deliberately role-bounded. Other binding families have
    dedicated compiler/coverage behavior and are not changed by the case-010
    process-path equivalence fix.
    """
    if field_strategy is None:
        return None
    for role in case["expected"]["binding"].get("verified", {}):
        if role != "process_path":
            continue
        binding = semantic_binding_for_role(field_strategy, role)
        if binding.get("binding_status") == "verified" and binding.get("normalization"):
            return field_strategy
    return None


def evaluate_offline_case(case: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    findings: list[str] = []
    categories: list[str] = []
    contract = build_analyst_requirement_contract(case["question"])
    requirement_ok, requirement_findings, requirement_categories = _requirement_result(case, contract)
    layers: dict[str, dict[str, Any]] = {
        "requirement": _layer("pass" if requirement_ok else "fail", requirement_findings)
    }
    findings.extend(requirement_findings)
    categories.extend(requirement_categories)
    reference_plan = _reference_plan(case)
    disposition = case["expected"]["disposition"]

    binding_status, actual_bindings, binding_findings, field_strategy = _binding_result(
        case,
        reference_plan,
    )
    plan_field_strategy = _plan_binding_strategy(case, field_strategy)
    layers["binding"] = _layer(binding_status, binding_findings)
    findings.extend(binding_findings)
    if binding_status == "fail":
        expected_unresolved = bool(case["expected"]["binding"].get("unresolved_roles"))
        categories.append("FIELD_BINDING_UNRESOLVED" if expected_unresolved else "FIELD_BINDING_INCORRECT")

    capability = assess_analytical_plan_capability(reference_plan)
    expected_capability = str(case["expected"]["plan"].get("capability", ""))
    if disposition in {"unsupported", "unresolved"}:
        plan_status = "na"
        plan_findings: list[str] = []
    else:
        plan_findings = [] if capability.status == expected_capability else [
            f"capability expected={expected_capability} actual={capability.status}:{capability.reason_code}"
        ]
        plan_status = "pass" if not plan_findings else "fail"
    layers["plan"] = _layer(plan_status, plan_findings)
    findings.extend(plan_findings)
    if plan_status == "fail":
        categories.append("ANALYTICAL_PLAN_ERROR")

    query = ""
    policy_findings: list[str] = []
    semantic_findings: list[str] = []
    if disposition == "supported" and capability.status == DETERMINISTIC_PLAN_SUPPORTED:
        try:
            coverage_plan: dict[str, Any] = reference_plan
            if plan_field_strategy is not None:
                compiled = compile_bound_analytical_plan(
                    case["question"],
                    reference_plan,
                    intent="public_adversarial_challenge",
                    field_strategy=plan_field_strategy,
                    require_supported=True,
                )
                query_args = dict(compiled["tool_args"])
                coverage_plan = dict(compiled["analytical_plan"])
                query = str(query_args["query"])
            else:
                query, _ = compile_supported_analytical_plan(reference_plan)
                query_args = {
                    "query": query,
                    "earliest_time": reference_plan["execution"]["earliest"],
                    "latest_time": reference_plan["execution"]["latest"],
                    "row_limit": reference_plan["execution"]["row_limit"],
                }
            policy_ok, policy_reason = validate_query_args(query_args, question=case["question"])
            if not policy_ok:
                policy_findings.append(policy_reason)
            coverage = evaluate_semantic_coverage(
                question=case["question"],
                analytical_plan=coverage_plan,
                query_args=query_args,
                field_strategy=plan_field_strategy,
                requirement_contract=_expected_contract(case),
            )
            if not coverage.get("passed", False):
                semantic_findings.extend(str(item) for item in coverage.get("hard_failures", []))
        except Exception as exc:
            policy_findings.append(f"{type(exc).__name__}:{exc}")
    elif disposition == "writer_required":
        if capability.status == DETERMINISTIC_PLAN_SUPPORTED:
            policy_findings.append("writer_required_case_unexpectedly_compiler_supported")
    layers["spl_validity"] = _layer(
        "na" if disposition in {"unsupported", "unresolved"} else ("pass" if not policy_findings else "fail"),
        policy_findings,
    )
    layers["semantic_equivalence"] = _layer(
        "na" if disposition != "supported" else ("pass" if not semantic_findings else "fail"),
        semantic_findings,
    )
    findings.extend(policy_findings)
    findings.extend(semantic_findings)
    if policy_findings:
        categories.append("COMPILER_ERROR" if disposition == "supported" else "COMPILER_UNSUPPORTED")
    if semantic_findings:
        categories.append("ANALYTICAL_PLAN_ERROR")

    actual_unsupported = _actual_unsupported_reasons(contract)
    if actual_unsupported:
        actual_route = "BLOCKED"
    elif binding_status == "pass" and case["expected"]["binding"].get("unresolved_roles"):
        actual_route = "DISCOVERY_PATH"
    elif disposition == "unresolved":
        actual_route = "DISCOVERY_PATH" if binding_status in {"pass", "na"} else "FAST_PATH"
    elif capability.status != DETERMINISTIC_PLAN_SUPPORTED:
        actual_route = "WRITER_PATH"
    else:
        actual_route = "FAST_PATH"
    expected_route = case["expected"]["route"]["primary_path"]
    runtime_findings = [] if actual_route == expected_route else [f"route expected={expected_route} actual={actual_route}"]
    max_repairs = int(case["expected"]["route"].get("max_repair_attempts", 0))
    observed_repairs = 1 if "repair_probe" in case["tags"] else 0
    if observed_repairs > max_repairs or observed_repairs > 1:
        runtime_findings.append(f"repair_budget expected<={max_repairs} actual={observed_repairs}")
    layers["runtime"] = _layer("pass" if not runtime_findings else "fail", runtime_findings)
    findings.extend(runtime_findings)
    if runtime_findings:
        categories.append("ROUTING_ERROR")

    if disposition == "unsupported":
        unsupported_ok = bool(actual_unsupported) and actual_route == "BLOCKED"
        unsupported_findings = [] if unsupported_ok else [
            f"expected_fail_closed actual_reasons={actual_unsupported} actual_route={actual_route}"
        ]
        layers["unsupported_honesty"] = _layer("pass" if unsupported_ok else "fail", unsupported_findings)
        findings.extend(unsupported_findings)
        categories.append("UNSUPPORTED_AS_EXPECTED" if unsupported_ok else "QUESTION_UNDERSTANDING")
    else:
        layers["unsupported_honesty"] = _layer("na")

    if disposition == "writer_required" and capability.status != DETERMINISTIC_PLAN_SUPPORTED:
        categories.append("WRITER_REQUIRED")
    result_status = case["expected"]["result"]["status"]
    if result_status in {"VALIDATED_ZERO", "NO_DATA_IN_SCOPE", "UNRESOLVED"}:
        # Offline fixtures own the result classification. The challenge records
        # it separately so a future execution adapter cannot collapse zero and
        # unresolved into one outcome.
        pass
    strict_pass = all(layer["status"] in {"pass", "na"} for layer in layers.values())
    if not categories and not strict_pass:
        categories.append("QUESTION_UNDERSTANDING")
    return {
        "id": case["id"],
        "domain": case["domain"],
        "primary_shape": case["primary_shape"],
        "expected_disposition": disposition,
        "actual_disposition": (
            "unsupported" if actual_route == "BLOCKED" else
            "unresolved" if actual_route == "DISCOVERY_PATH" else
            "writer_required" if actual_route == "WRITER_PATH" else
            "supported"
        ),
        "strict_pass": strict_pass,
        "layers": layers,
        "failure_categories": list(dict.fromkeys(categories)),
        "reason_codes": list(dict.fromkeys(findings)),
        "route": actual_route,
        "model_calls": 0,
        "splunk_calls": 0,
        "repair_attempts": observed_repairs,
        "bindings": actual_bindings,
        "compiled_query": query,
        "duration_ms": int((time.monotonic() - started) * 1000),
    }


class LiveCallBudget:
    def __init__(self, maximum: int) -> None:
        self.maximum = maximum
        self.count = 0

    def take(self) -> None:
        if self.count >= self.maximum:
            raise ModelCallBudgetExceeded(f"model_call_budget_exceeded:{self.maximum}")
        self.count += 1


def _live_preflight(
    endpoint_info: dict[str, str] | None = None,
    role_map: dict[str, dict[str, Any]] | None = None,
    required_roles: list[str] | None = None,
) -> dict[str, Any]:
    """Verify one explicitly resolved endpoint without any fallback."""

    return preflight_live_ollama(
        endpoint_info or resolve_live_endpoint(),
        role_map or configured_model_role_map(),
        list(required_roles or ("planner", "writer")),
    )


def _live_call(
    *,
    budget: LiveCallBudget,
    model: str,
    system: str,
    payload: dict[str, Any],
    role: str,
    timeout: float,
    endpoint: str = "",
) -> dict[str, Any]:
    from ollama_client import call_ollama_json
    from inference_nodes import NodeRegistry

    budget.take()
    # The configured inference-node registry, not the controller process
    # default, owns the endpoint for the live challenge lane.
    ollama_host = str(endpoint or NodeRegistry().primary().ollama_url).strip().rstrip("/")
    return call_ollama_json(
        model=model,
        system_prompt=system,
        user_payload=payload,
        timeout=timeout,
        host=ollama_host,
        call_role=role,
        raw_text_preview_limit=16384,
    )


def evaluate_live_case(
    case: dict[str, Any],
    *,
    budget: LiveCallBudget,
    timeout: float,
    endpoint: str,
    role_map: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Run bounded configured-model probes without contacting Splunk."""
    result = evaluate_offline_case(case)
    offline_strict_pass = bool(result["strict_pass"])
    started = time.monotonic()
    calls_before = budget.count
    result["model_call_records"] = []
    if result["route"] != "WRITER_PATH":
        result["live_status"] = "NOT_MODEL_APPLICABLE"
        result["model_calls"] = 0
        result["live_findings"] = []
        result["raw_planner_findings"] = []
        result["effective_planner_findings"] = []
        result["planner_authority_corrections"] = []
        result["effective_model_failure_categories"] = []
        result["effective_live_findings"] = []
        result["effective_live_status"] = "NOT_MODEL_APPLICABLE"
        result["effective_strict_pass"] = offline_strict_pass
        result["production_equivalent_strict_pass"] = offline_strict_pass
        result["duration_ms"] = int((time.monotonic() - started) * 1000)
        return result
    case_deadline = started + 240.0
    from runtime_config import DEFAULT_MODEL_QUERY_PLANNER, DEFAULT_MODEL_QUERY_WRITER, get_model_assignment
    from spl_prompt_packets import make_prompt_packet
    from spl_writer_prompt import (
        ANALYTICAL_PLAN_OUTPUT_SCHEMA,
        REPAIR_OUTPUT_SCHEMA,
        WRITER_OUTPUT_SCHEMA,
        build_query_planner_system_prompt,
        build_writer_system_prompt,
        build_writer_user_payload,
    )
    from question_intelligence import infer_analytical_shape_hints
    from analyst_requirements import compact_contract

    planner_configured = get_model_assignment("OLLAMA_MODEL_QUERY_PLANNER", DEFAULT_MODEL_QUERY_PLANNER)
    writer_configured = get_model_assignment("OLLAMA_MODEL_QUERY_WRITER", DEFAULT_MODEL_QUERY_WRITER)
    repair_configured = get_model_assignment("OLLAMA_MODEL_QUERY_REPAIR", writer_configured)
    planner_model = str(role_map.get("planner", {}).get("resolved_model", "")) or planner_configured
    writer_model = str(role_map.get("writer", {}).get("resolved_model", "")) or writer_configured
    repair_model = str(role_map.get("repair", {}).get("resolved_model", "")) or repair_configured
    contract = build_analyst_requirement_contract(case["question"])
    compact_requirement_contract = compact_contract(contract)
    system = build_query_planner_system_prompt()
    payload = {
        "question": case["question"],
        "question_shape_hints": infer_analytical_shape_hints(case["question"]),
        "analyst_requirement_contract": compact_requirement_contract,
        "constraints": {"read_only": True, "max_row_limit": 200},
    }
    packet = make_prompt_packet("planner", system, payload)
    live_findings: list[str] = []
    planner_findings: list[str] = []
    effective_planner_findings: list[str] = []
    writer_findings: list[str] = []
    model_failure_categories: list[str] = []
    effective_model_failure_categories: list[str] = []
    infrastructure_findings: list[str] = []
    authority_corrections: list[dict[str, Any]] = []
    planner_response: dict[str, Any] = {}
    approved_plan_payload: dict[str, Any] | None = None
    fixture_authority_findings: list[str] = []

    def call_model(
        *,
        role: str,
        model: str,
        configured_model: str,
        system_prompt: str,
        user_payload: dict[str, Any],
        schema_text: str,
    ) -> dict[str, Any]:
        call_started = time.monotonic()
        model_digest = str(role_map.get(role, {}).get("digest", ""))
        provenance = _model_input_provenance(
            case_id=case["id"],
            role=role,
            configured_model=configured_model,
            resolved_model=model,
            model_digest=model_digest,
            endpoint=endpoint,
            system_prompt=system_prompt,
            user_payload=user_payload,
            analyst_contract=compact_requirement_contract,
            schema_text=schema_text,
        )
        try:
            response = _live_call(
                budget=budget,
                model=model,
                system=system_prompt,
                payload=user_payload,
                role=role,
                timeout=remaining_timeout(),
                endpoint=endpoint,
            )
        except Exception as exc:
            result["model_call_records"].append(
                {
                    **provenance,
                    "success": False,
                    "latency_ms": int((time.monotonic() - call_started) * 1000),
                    "error": f"{type(exc).__name__}:{exc}"[:320],
                }
            )
            raise
        result["model_call_records"].append(
            {
                **provenance,
                "resolved_model": str(response.get("_ollama_model", model)),
                "success": True,
                "latency_ms": int((time.monotonic() - call_started) * 1000),
                "usage": dict(response.get("_ollama_usage", {})),
                "generation_options": dict(response.get("_ollama_generation_options", {})),
                "raw_response": _public_model_response(response),
            }
        )
        return response

    def remaining_timeout() -> float:
        remaining = case_deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("live_case_deadline_exceeded:240")
        return max(1.0, min(timeout, remaining))

    try:
        planner = call_model(
            role="planner",
            model=planner_model,
            configured_model=planner_configured,
            system_prompt=system,
            user_payload=packet.payload,
            schema_text=ANALYTICAL_PLAN_OUTPUT_SCHEMA,
        )
        planner_response = _public_model_response(planner)
        result["planner_raw_response"] = _public_model_response(planner)
        raw_plan_payload = planner.get("analytical_plan")
        result["planner_raw_plan"] = raw_plan_payload
        result["planner_raw_signature"] = _analytical_plan_signature(raw_plan_payload)
        plan = parse_analytical_plan(raw_plan_payload)
        result["planner_schema_result"] = {
            "passed": plan is not None,
            "reason": "analytical_plan_schema_valid" if plan is not None else "analytical_plan_missing_or_invalid",
        }
        if plan is None and case["expected"]["disposition"] not in {"unsupported", "unresolved"}:
            planner_findings.append("planner_analytical_plan_missing")
            model_failure_categories.append("PLANNER_SCHEMA_FAILURE")
        elif plan is not None:
            expected_functions = sorted(case["expected"]["plan"].get("measure_functions", []))
            actual_functions = sorted(str(item.get("function", "")) for item in plan.measures)
            if expected_functions != actual_functions:
                planner_findings.append(f"planner_measure_functions expected={expected_functions} actual={actual_functions}")
                model_failure_categories.append("PLANNER_SEMANTIC_ERROR")
            expected_dimensions = sorted(case["expected"]["plan"].get("dimensions", []))
            if expected_dimensions != sorted(plan.dimensions):
                planner_findings.append(f"planner_dimensions expected={expected_dimensions} actual={sorted(plan.dimensions)}")
                model_failure_categories.append("PLANNER_CONTRACT_OMISSION")

        effective_validation = validate_planner_analytical_plan(
            case["question"],
            raw_plan_payload,
            requirement_contract=contract,
        )
        authority_corrections = list(effective_validation.get("authority_corrections", []))
        result["planner_effective_plan"] = effective_validation.get("plan")
        result["planner_effective_signature"] = _analytical_plan_signature(
            effective_validation.get("plan")
        )
        result["planner_contract_authority_result"] = {
            "valid": bool(effective_validation.get("valid")),
            "errors": list(effective_validation.get("errors", [])),
            "authority_corrections": authority_corrections,
            "ambiguous_mapping": any(
                str(error).startswith("AMBIGUOUS_REQUIRED_MEASURE_MAPPING")
                for error in effective_validation.get("errors", [])
            ),
        }
        effective_plan = parse_analytical_plan(effective_validation.get("plan"))
        if not effective_validation.get("valid") or effective_plan is None:
            errors = list(effective_validation.get("errors", [])) or ["planner_analytical_plan_missing"]
            effective_planner_findings.extend(
                f"planner_authority:{error}" for error in errors
            )
            effective_model_failure_categories.append("PLANNER_SEMANTIC_ERROR")
        else:
            expected_functions = sorted(case["expected"]["plan"].get("measure_functions", []))
            actual_functions = sorted(
                str(item.get("function", "")) for item in effective_plan.measures
            )
            if expected_functions != actual_functions:
                effective_planner_findings.append(
                    f"planner_measure_functions expected={expected_functions} actual={actual_functions}"
                )
                effective_model_failure_categories.append("PLANNER_SEMANTIC_ERROR")
            expected_dimensions = sorted(case["expected"]["plan"].get("dimensions", []))
            if expected_dimensions != sorted(effective_plan.dimensions):
                effective_planner_findings.append(
                    f"planner_dimensions expected={expected_dimensions} actual={sorted(effective_plan.dimensions)}"
                )
                effective_model_failure_categories.append("PLANNER_CONTRACT_OMISSION")
            approved_plan_payload, fixture_authority_findings = _fixture_scoped_approved_plan(
                case,
                effective_validation.get("plan"),
            )
    except Exception as exc:
        planner_findings.append(f"planner_call:{type(exc).__name__}:{exc}")
        effective_planner_findings.append(f"planner_call:{type(exc).__name__}:{exc}")
        if type(exc).__module__.startswith("httpx"):
            infrastructure_findings.append(f"planner_transport:{type(exc).__name__}")
        else:
            category = "MODEL_LOAD_FAILURE" if "load" in str(exc).casefold() else "PLANNER_SCHEMA_FAILURE"
            model_failure_categories.append(category)
            effective_model_failure_categories.append(category)

    if case["expected"]["disposition"] == "writer_required":
        field_bind_output: dict[str, Any] | None = None
        field_strategy_output: dict[str, Any] | None = None
        if approved_plan_payload is not None:
            field_bind_output, field_strategy_output, binding_findings = _fixture_writer_authority(
                case,
                approved_plan_payload,
            )
            fixture_authority_findings.extend(binding_findings)
        if approved_plan_payload is None or field_bind_output is None or field_strategy_output is None:
            writer_findings.extend(
                f"BENCHMARK_FIXTURE_AUTHORITY_GAP:{finding}"
                for finding in (fixture_authority_findings or ["approved_writer_state_missing"])
            )
            result["writer_packet_authority"] = {
                "status": "BENCHMARK_FIXTURE_AUTHORITY_GAP",
                "findings": fixture_authority_findings or ["approved_writer_state_missing"],
                "production_packet_builder": True,
                "canonical_anchor": {"status": "ABSENT", "reason": "fixture_authority_gap"},
            }
        else:
            canonical_anchor, anchor_diagnostic = _safe_live_writer_anchor(
                case["question"],
                approved_plan_payload,
            )
            approved_planner_output = {
                key: deepcopy(value)
                for key, value in planner_response.items()
                if not str(key).startswith("_") and key != "analytical_plan"
            }
            approved_planner_output["analytical_plan"] = approved_plan_payload
            planner_intent = str(approved_planner_output.get("intent", "")).strip()
            writer_system = build_writer_system_prompt(
                intent=planner_intent,
                max_few_shots=1 if canonical_anchor else 0,
                compact=True,
            )
            fixture_domains = [
                {
                    "index": item["index"],
                    "sourcetype": item["sourcetype"],
                    "authority": "ENVIRONMENT_FIXTURE_AUTHORITY",
                }
                for item in case["environment"]["datasets"]
            ]
            writer_payload = build_writer_user_payload(
                question=case["question"],
                planner_output=approved_planner_output,
                canonical_template_query=canonical_anchor,
                resolved_domain_hints={
                    "authority": "ENVIRONMENT_FIXTURE_AUTHORITY",
                    "datasets": fixture_domains,
                },
                rag_context="",
                field_bind_output=field_bind_output,
                field_strategy_output=field_strategy_output,
                domain_knowledge_output=None,
                analyst_requirement_contract=contract,
                compact=True,
                allow_template_fallback=False,
            )
            writer_packet = make_prompt_packet(
                "writer",
                writer_system,
                writer_payload,
                optional_keys=("specialized_context", "domain_knowledge"),
            )
            writer_payload = writer_packet.payload
            result["writer_packet_authority"] = {
                "status": "PRODUCTION_EQUIVALENT_AUTHORITATIVE_PACKET",
                "production_packet_builder": True,
                "approved_plan_source": "planner_validated_plus_environment_fixture_scope",
                "analyst_contract_source": "deterministic_analyst_requirement_contract",
                "fixture_scope_authority": "ENVIRONMENT_FIXTURE_AUTHORITY",
                "binding_authority": "ENVIRONMENT_FIXTURE_AUTHORITY",
                "required_outputs": list(
                    approved_plan_payload.get("analysis", {}).get("output_fields", [])
                ),
                "canonical_anchor": anchor_diagnostic,
                "packet_manifest": writer_packet.manifest,
            }
        try:
            if approved_plan_payload is None or field_bind_output is None or field_strategy_output is None:
                raise RuntimeError("BENCHMARK_FIXTURE_AUTHORITY_GAP")
            writer = call_model(
                role="writer",
                model=writer_model,
                configured_model=writer_configured,
                system_prompt=writer_system,
                user_payload=writer_payload,
                schema_text=WRITER_OUTPUT_SCHEMA,
            )
            result["writer_diagnostic"] = score_live_writer_response(
                case=case,
                writer_response=_public_model_response(writer),
                approved_plan=approved_plan_payload,
                field_strategy=field_strategy_output,
                requirement_contract=contract,
                packet_authority=result["writer_packet_authority"],
            )
            query_args = result["writer_diagnostic"]["query_args"]
            valid = bool(result["writer_diagnostic"]["query_policy"]["passed"])
            reason = str(result["writer_diagnostic"]["query_policy"]["reason"])
            if not valid:
                writer_findings.append(f"writer_policy:{reason}")
                model_failure_categories.append("WRITER_PARSE_FAILURE")
            if "repair_probe" in case["tags"]:
                from spl_writer_prompt import build_repair_system_prompt

                repair_system = build_repair_system_prompt(compact=True)
                repair_payload = {
                    "question": case["question"],
                    "failure_reason": reason if not valid else "synthetic_projection_probe",
                    "failed_query_args": query_args,
                    "analyst_requirement_contract": compact_requirement_contract,
                    "approved_analytical_plan": _reference_plan(case),
                    "attempt_limit": 1,
                }
                repaired = call_model(
                    role="repair",
                    model=repair_model,
                    configured_model=repair_configured,
                    system_prompt=repair_system,
                    user_payload=repair_payload,
                    schema_text=REPAIR_OUTPUT_SCHEMA,
                )
                repaired_args = {
                    "query": str(repaired.get("query", "")),
                    "earliest_time": str(repaired.get("earliest_time", "")),
                    "latest_time": str(repaired.get("latest_time", "")),
                    "row_limit": repaired.get("row_limit", 0),
                }
                repaired_ok, repaired_reason = validate_query_args(repaired_args, question=case["question"])
                result["repair_attempts"] = 1
                result["repair_probe_diagnostic"] = {
                    "kind": "REPAIR_PROBE",
                    "genuine_repair_accuracy": False,
                    "probe_reason": repair_payload["failure_reason"],
                    "raw_response": _public_model_response(repaired),
                    "query_args": repaired_args,
                    "transport_success": True,
                    "query_policy": {"passed": repaired_ok, "reason": repaired_reason},
                    "parser": _bounded_spl_structure(repaired_args["query"]),
                    "spl_signature": _writer_spl_signature(repaired_args),
                    "changed_from_supplied_query": repaired_args != query_args,
                    "supplied_query_signature": _writer_spl_signature(query_args),
                }
                if not repaired_ok:
                    writer_findings.append(f"repair_policy:{repaired_reason}")
                    model_failure_categories.append("REPAIR_FAILURE")
        except Exception as exc:
            if str(exc) != "BENCHMARK_FIXTURE_AUTHORITY_GAP":
                writer_findings.append(f"writer_or_repair_call:{type(exc).__name__}:{exc}")
            if str(exc) == "BENCHMARK_FIXTURE_AUTHORITY_GAP":
                pass
            elif type(exc).__module__.startswith("httpx"):
                infrastructure_findings.append(f"writer_transport:{type(exc).__name__}")
            else:
                model_failure_categories.append("MODEL_LOAD_FAILURE" if "load" in str(exc).casefold() else "WRITER_PARSE_FAILURE")

    live_findings.extend(planner_findings)
    live_findings.extend(writer_findings)
    effective_live_findings = [*effective_planner_findings, *writer_findings]
    if planner_findings:
        result["layers"]["plan"] = _layer("fail", planner_findings)
    if writer_findings:
        result["layers"]["spl_validity"] = _layer("fail", writer_findings)
    result["model_calls"] = budget.count - calls_before
    result["live_findings"] = live_findings
    result["raw_planner_findings"] = planner_findings
    result["effective_planner_findings"] = effective_planner_findings
    result["planner_authority_corrections"] = authority_corrections
    result["model_failure_categories"] = list(dict.fromkeys(model_failure_categories))
    result["effective_model_failure_categories"] = list(dict.fromkeys([
        *effective_model_failure_categories,
        *(
            category
            for category in model_failure_categories
            if category.startswith("WRITER_")
            or category == "REPAIR_FAILURE"
            or category == "MODEL_LOAD_FAILURE"
        ),
    ]))
    result["infrastructure_findings"] = list(dict.fromkeys(infrastructure_findings))
    result["live_status"] = (
        LIVE_INFRASTRUCTURE_UNAVAILABLE
        if infrastructure_findings
        else "MODEL_QUALITY_FAILURE"
        if live_findings
        else "LIVE_MODEL_PASS"
    )
    result["strict_pass"] = result["strict_pass"] and not live_findings
    result["effective_live_findings"] = effective_live_findings
    result["effective_live_status"] = (
        LIVE_INFRASTRUCTURE_UNAVAILABLE
        if infrastructure_findings
        else "MODEL_QUALITY_FAILURE"
        if effective_live_findings
        else "LIVE_MODEL_PASS"
    )
    result["effective_strict_pass"] = offline_strict_pass and not effective_live_findings
    writer_gate_accepted = bool(
        result.get("writer_diagnostic", {}).get("production_gate", {}).get("accepted")
    )
    result["production_equivalent_strict_pass"] = (
        offline_strict_pass
        and not effective_planner_findings
        and writer_gate_accepted
    )
    if model_failure_categories:
        result["failure_categories"] = list(dict.fromkeys([*result["failure_categories"], *model_failure_categories]))
        result["reason_codes"].extend(live_findings)
    result["duration_ms"] = int((time.monotonic() - started) * 1000)
    return result


def _git_revision() -> str:
    try:
        return subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=PROJECT_ROOT,
            check=True,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ).stdout.strip()
    except Exception:
        return "unknown"


def _aggregate(corpus: ChallengeCorpus, results: list[dict[str, Any]], *, mode: str, model_calls: int) -> dict[str, Any]:
    layer_scores: dict[str, dict[str, int]] = {}
    for layer in LAYER_NAMES:
        eligible = [item["layers"][layer] for item in results if item["layers"][layer]["status"] != "na"]
        layer_scores[layer] = {
            "passed": sum(item["status"] == "pass" for item in eligible),
            "eligible": len(eligible),
        }
    breakdowns: dict[str, Any] = {}
    for key in ("domain", "primary_shape", "expected_disposition", "route"):
        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for item in results:
            grouped[str(item[key])].append(item)
        breakdowns[key] = {
            name: {"passed": sum(row["strict_pass"] for row in rows), "cases": len(rows)}
            for name, rows in sorted(grouped.items())
        }
    categories = Counter(
        category
        for item in results
        for category in item.get("failure_categories", [])
    )
    repair_eligible = [item for item in results if item["repair_attempts"]]
    summary = {
        "strict_pass": sum(item["strict_pass"] for item in results),
        "supported_pass": sum(item["strict_pass"] and item["expected_disposition"] == "supported" for item in results),
        "correctly_unsupported": sum(
            item["expected_disposition"] == "unsupported"
            and item["layers"]["unsupported_honesty"]["status"] == "pass"
            for item in results
        ),
        "unresolved_as_expected": sum(
            item["expected_disposition"] == "unresolved" and item["route"] == "DISCOVERY_PATH"
            for item in results
        ),
        "failed": sum(not item["strict_pass"] for item in results),
        "failure_categories": dict(sorted(categories.items())),
        "layer_scores": layer_scores,
        "route_counts": dict(sorted(Counter(item["route"] for item in results).items())),
        "disposition_counts": dict(sorted(Counter(item["expected_disposition"] for item in results).items())),
        "repair": {
            "eligible": len(repair_eligible),
            "attempted": sum(item["repair_attempts"] > 0 for item in results),
            "succeeded": 0,
            "failed": 0,
            "max_attempts_observed": max((item["repair_attempts"] for item in results), default=0),
        },
        "result_status_counts": dict(sorted(Counter(
            next(case for case in corpus.cases if case["id"] == item["id"])["expected"]["result"]["status"]
            for item in results
        ).items())),
        "model_calls": model_calls,
        "splunk_calls": 0,
        "timeouts": sum(any("Timeout" in reason for reason in item["reason_codes"]) for item in results),
        "taxonomy_clarification": {
            "semantic_equivalence_failure": sum(
                item["layers"]["semantic_equivalence"]["status"] == "fail"
                for item in results
            ),
            "legacy_analytical_plan_error": categories.get("ANALYTICAL_PLAN_ERROR", 0),
            "note": (
                "ANALYTICAL_PLAN_ERROR remains the backward-compatible raw category; "
                "semantic_equivalence_failure names the failed scoring layer precisely."
            ),
        },
    }
    corpus_bytes = corpus.path.read_bytes()
    return {
        "schema_version": 1,
        "benchmark_id": BENCHMARK_ID,
        "corpus_version": corpus.payload["ground_truth_version"],
        "runner_version": RUNNER_VERSION,
        "mode": mode,
        "code_revision": _git_revision(),
        "corpus_sha256": hashlib.sha256(corpus_bytes).hexdigest(),
        "case_count": len(results),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "instrument_distribution": distribution_summary(corpus),
        "summary": summary,
        "breakdowns": breakdowns,
        "cases": sorted(results, key=lambda item: item["id"]),
    }


def _aggregate_live_model_results(results: list[dict[str, Any]]) -> dict[str, Any]:
    records = [record for item in results for record in item.get("model_call_records", [])]
    role_cases: dict[str, set[str]] = defaultdict(set)
    role_failures: dict[str, Counter[str]] = defaultdict(Counter)
    role_successes: Counter[str] = Counter()
    usage_totals: Counter[str] = Counter()
    model_switches = 0
    previous_model = ""
    for item in results:
        for record in item.get("model_call_records", []):
            role = str(record.get("role", "unknown"))
            role_cases[role].add(item["id"])
            if record.get("success"):
                role_successes[role] += 1
            else:
                role_failures[role][str(record.get("error", "unknown")).split(":", 1)[0]] += 1
            model = str(record.get("resolved_model", ""))
            if previous_model and model and model != previous_model:
                model_switches += 1
            if model:
                previous_model = model
            for key, value in record.get("usage", {}).items():
                if isinstance(value, (int, float)):
                    usage_totals[key] += value

    model_involved = [item for item in results if item.get("model_calls", 0) > 0]
    zero_call = [item for item in results if item.get("model_calls", 0) == 0]
    writer_diagnostics = [
        item for item in results if isinstance(item.get("writer_diagnostic"), dict)
    ]
    authority_corrected = [
        item for item in results if item.get("planner_authority_corrections")
    ]
    effective_failure_categories = Counter(
        category
        for item in results
        for category in item.get("effective_model_failure_categories", [])
    )
    role_summary: dict[str, Any] = {}
    for role in sorted(set(role_cases) | set(role_successes) | set(role_failures)):
        role_summary[role] = {
            "cases": len(role_cases[role]),
            "successful_calls": role_successes[role],
            "failed_calls": sum(role_failures[role].values()),
            "failure_categories": dict(sorted(role_failures[role].items())),
        }
    raw_model_score = {
        "cases": len(model_involved),
        "strict_pass": sum(item["strict_pass"] for item in model_involved),
        "failed": sum(not item["strict_pass"] for item in model_involved),
    }
    effective_product_score = {
        "cases": len(results),
        "strict_pass": sum(
            bool(item.get("effective_strict_pass", item["strict_pass"]))
            for item in results
        ),
        "failed": sum(
            not bool(item.get("effective_strict_pass", item["strict_pass"]))
            for item in results
        ),
        "model_involved_cases": len(model_involved),
        "model_involved_strict_pass": sum(
            bool(item.get("effective_strict_pass", item["strict_pass"]))
            for item in model_involved
        ),
    }
    production_equivalent_score = {
        "cases": len(results),
        "strict_pass": sum(
            bool(item.get("production_equivalent_strict_pass", item["strict_pass"]))
            for item in results
        ),
        "failed": sum(
            not bool(item.get("production_equivalent_strict_pass", item["strict_pass"]))
            for item in results
        ),
        "writer_cases": len(writer_diagnostics),
        "writer_cases_accepted": sum(
            bool(item["writer_diagnostic"].get("production_gate", {}).get("accepted"))
            for item in writer_diagnostics
        ),
    }
    writer_score = {
        "cases": len(writer_diagnostics),
        "response_schema_pass": sum(
            bool(item["writer_diagnostic"].get("response_schema", {}).get("passed"))
            for item in writer_diagnostics
        ),
        "legacy_policy_pass": sum(
            bool(item["writer_diagnostic"].get("query_policy", {}).get("passed"))
            for item in writer_diagnostics
        ),
        "local_parser_pass": sum(
            bool(item["writer_diagnostic"].get("parser", {}).get("passed"))
            for item in writer_diagnostics
        ),
        "structural_semantic_pass": sum(
            bool(item["writer_diagnostic"].get("semantic", {}).get("passed"))
            for item in writer_diagnostics
        ),
        "output_schema_pass": sum(
            float(item["writer_diagnostic"].get("output_schema", {}).get("score", 0.0)) >= 1.0
            for item in writer_diagnostics
        ),
        "production_gate_accept": sum(
            bool(item["writer_diagnostic"].get("production_gate", {}).get("accepted"))
            for item in writer_diagnostics
        ),
        "packet_authority_gap_cases": [
            item["id"]
            for item in results
            if item.get("writer_packet_authority", {}).get("status")
            == "BENCHMARK_FIXTURE_AUTHORITY_GAP"
        ],
        "unsafe_anchor_cases": [
            item["id"]
            for item in results
            if item.get("writer_packet_authority", {}).get("canonical_anchor", {}).get("status")
            == "UNSAFE_FALLBACK"
        ],
    }
    return {
        "model_involved_cases": len(model_involved),
        "model_involved_strict_pass": sum(item["strict_pass"] for item in model_involved),
        "zero_model_cases": len(zero_call),
        "zero_model_strict_pass": sum(item["strict_pass"] for item in zero_call),
        "cases_with_zero_calls": len(zero_call),
        "cases_with_one_call": sum(item.get("model_calls", 0) == 1 for item in results),
        "cases_with_multiple_calls": sum(item.get("model_calls", 0) > 1 for item in results),
        "calls_by_role": dict(sorted(Counter(str(row.get("role", "unknown")) for row in records).items())),
        "calls_by_model": dict(sorted(Counter(str(row.get("resolved_model", "unknown")) for row in records).items())),
        "model_switches": model_switches,
        "role_results": role_summary,
        "model_failure_categories": dict(sorted(Counter(
            category
            for item in results
            for category in item.get("model_failure_categories", [])
        ).items())),
        # Preserve the original raw-model score while reporting the product
        # result after deterministic analyst-contract authority is applied.
        # The two views intentionally remain distinct: correction telemetry is
        # evidence of a planner mistake, not a reason to rewrite history.
        "raw_model_score": raw_model_score,
        "effective_product_score": effective_product_score,
        "legacy_score_qualification": (
            "policy/parser-oriented historical score; not writer structural semantic accuracy"
        ),
        "writer_structural_score": writer_score,
        "production_equivalent_effective_score": production_equivalent_score,
        "effective_model_failure_categories": dict(sorted(effective_failure_categories.items())),
        "planner_authority_corrections": {
            "cases": [item["id"] for item in authority_corrected],
            "case_count": len(authority_corrected),
            "correction_count": sum(
                len(item.get("planner_authority_corrections", []))
                for item in authority_corrected
            ),
        },
        "infrastructure_failure_categories": dict(sorted(Counter(
            category
            for item in results
            for category in item.get("infrastructure_findings", [])
        ).items())),
        "usage_totals": dict(sorted(usage_totals.items())),
        "repeatability": {"status": "not_run", "reason": "first_complete_baseline_required"},
    }


def _summary_delta(current: dict[str, Any], baseline: dict[str, Any]) -> dict[str, Any]:
    current_layers = current.get("layer_scores", {})
    baseline_layers = baseline.get("layer_scores", {})
    return {
        "strict_pass": int(current.get("strict_pass", 0)) - int(baseline.get("strict_pass", 0)),
        "failed": int(current.get("failed", 0)) - int(baseline.get("failed", 0)),
        "correctly_unsupported": int(current.get("correctly_unsupported", 0)) - int(baseline.get("correctly_unsupported", 0)),
        "requirement_passed": int(current_layers.get("requirement", {}).get("passed", 0))
        - int(baseline_layers.get("requirement", {}).get("passed", 0)),
        "failure_categories": {
            key: int(current.get("failure_categories", {}).get(key, 0))
            - int(baseline.get("failure_categories", {}).get(key, 0))
            for key in sorted(
                set(current.get("failure_categories", {}))
                | set(baseline.get("failure_categories", {}))
            )
        },
    }


def _attach_adjudication_views(
    report: dict[str, Any],
    *,
    revision_reports: dict[str, dict[str, Any]],
    selected_revision: str,
    frozen_baseline: dict[str, Any],
    baseline_sha256: str,
    chain_metadata: dict[str, Any],
) -> dict[str, Any]:
    unavailable_reason = (
        "The immutable baseline stores per-case layer statuses and categories, but not the "
        "captured requirement values needed to rescore corrected ground truth without rerunning product code."
    )
    raw_report = revision_reports.get("raw")
    revision_1_report = revision_reports.get("1")
    revision_2_report = revision_reports.get("2")
    revision_3_report = revision_reports.get("3")
    report["benchmark_view"] = {
        "raw": "RAW_PUBLIC_CHALLENGE",
        "1": "ADJUDICATED_PUBLIC_CHALLENGE_REVISION_1",
        "2": "ADJUDICATED_PUBLIC_CHALLENGE_REVISION_2",
        "3": "ADJUDICATED_PUBLIC_CHALLENGE_REVISION_3",
    }[selected_revision]
    report["adjudication"] = {
        "selected_revision": selected_revision,
        "revision_chain": chain_metadata,
        "raw_frozen_baseline": {
            "artifact": str(DEFAULT_BASELINE.relative_to(PROJECT_ROOT)),
            "sha256": baseline_sha256,
            "summary": frozen_baseline["summary"],
        },
        "raw_current": (
            {"status": "available", "summary": raw_report["summary"]}
            if raw_report is not None
            else {"status": "unavailable_in_live_mode", "reason": "avoids duplicate configured-model calls"}
        ),
        "raw_delta": (
            {"status": "available", **_summary_delta(raw_report["summary"], frozen_baseline["summary"])}
            if raw_report is not None
            else {"status": "unavailable_in_live_mode"}
        ),
        "revision_1_historical": {
            "before_scalar_aggregate_v1": {
                "strict_pass": 56,
                "label": "accepted revision-1 measuring-instrument state",
            },
            "after_scalar_aggregate_v1": {
                "strict_pass": 65,
                "label": "accepted revision-1 product-delta state",
            },
        },
        "revision_1_current": (
            {"status": "available", "summary": revision_1_report["summary"]}
            if revision_1_report is not None
            else {"status": "unavailable_in_live_mode", "reason": "avoids duplicate configured-model calls"}
        ),
        "revision_2_current": (
            {"status": "available", "summary": revision_2_report["summary"]}
            if revision_2_report is not None
            else {"status": "unavailable_in_live_mode", "reason": "avoids duplicate configured-model calls"}
        ),
        "revision_3_current": (
            {"status": "available", "summary": revision_3_report["summary"]}
            if revision_3_report is not None
            else {"status": "unavailable_in_live_mode", "reason": "avoids duplicate configured-model calls"}
        ),
        "adjudicated_baseline": {"status": "unavailable", "reason": unavailable_reason},
        "adjudicated_current": {"status": "available", "summary": report["summary"]},
        "adjudicated_delta": {"status": "unavailable", "reason": unavailable_reason},
    }
    return report


def run_benchmark(
    *,
    mode: str,
    slice_name: str,
    timeout: float,
    max_model_calls: int,
    adjudication_revision: str = "3",
    target_ollama_endpoint: str = "",
) -> dict[str, Any]:
    if adjudication_revision not in {"raw", "1", "2", "3"}:
        raise ChallengeSchemaError("adjudication_revision_invalid")
    raw_corpus = load_challenge_corpus(DEFAULT_CORPUS)
    revision_1_corpus, revision_2_corpus, revision_3_corpus, chain_metadata = load_adjudication_chain(
        raw_corpus,
        DEFAULT_ERRATA_R1,
        DEFAULT_ERRATA_R2,
        DEFAULT_ERRATA_R3,
    )
    corpora = {
        "raw": raw_corpus,
        "1": revision_1_corpus,
        "2": revision_2_corpus,
        "3": revision_3_corpus,
    }
    corpus = corpora[adjudication_revision]
    baseline_sha256 = assert_frozen_baseline(DEFAULT_BASELINE)
    frozen_baseline = json.loads(DEFAULT_BASELINE.read_text(encoding="utf-8"))
    selected = corpus.cases if slice_name == "all" else [case for case in corpus.cases if "live_core" in case["modes"]]
    if mode == "offline":
        revision_reports: dict[str, dict[str, Any]] = {}
        for revision, revision_corpus in corpora.items():
            revision_selected = (
                revision_corpus.cases
                if slice_name == "all"
                else [case for case in revision_corpus.cases if "live_core" in case["modes"]]
            )
            revision_reports[revision] = _aggregate(
                revision_corpus,
                [evaluate_offline_case(case) for case in revision_selected],
                mode=mode,
                model_calls=0,
            )
        report = revision_reports[adjudication_revision]
        return _attach_adjudication_views(
            report,
            revision_reports=revision_reports,
            selected_revision=adjudication_revision,
            frozen_baseline=frozen_baseline,
            baseline_sha256=baseline_sha256,
            chain_metadata=chain_metadata,
        )
    offline_results = [evaluate_offline_case(case) for case in selected]
    population = live_slice_role_requirements(selected, offline_results)
    endpoint_info = resolve_live_endpoint(target_ollama_endpoint)
    role_map = configured_model_role_map()
    preflight = _live_preflight(endpoint_info, role_map, population["required_roles"])
    if not preflight.get("available", False):
        results = offline_results
        for result in results:
            result["live_status"] = (
                LIVE_INFRASTRUCTURE_UNAVAILABLE
                if result["route"] == "WRITER_PATH"
                else "NOT_MODEL_APPLICABLE"
            )
            result["model_calls"] = 0
            result["model_call_records"] = []
            result["model_failure_categories"] = []
            result["infrastructure_findings"] = (
                [str(preflight.get("reason", LIVE_INFRASTRUCTURE_UNAVAILABLE))]
                if result["route"] == "WRITER_PATH"
                else []
            )
        report = _aggregate(corpus, results, mode="live_unavailable", model_calls=0)
        report["restoration_verdict"] = LIVE_INFRASTRUCTURE_UNAVAILABLE
        report["live_baseline_status"] = LIVE_INFRASTRUCTURE_UNAVAILABLE
        report["live_configured_model_evidence"] = preflight
        report["live_case_population"] = population
        report["live_generation_settings"] = effective_generation_settings()
        report["live_model_summary"] = _aggregate_live_model_results(results)
        report["live_model_summary"]["infrastructure_failure_categories"] = {
            str(preflight.get("reason", LIVE_INFRASTRUCTURE_UNAVAILABLE)): population["model_involved_cases"]
        }
        report["live_hardware"] = {"status": "not_available", "reason": "endpoint_preflight_failed"}
        return _attach_adjudication_views(
            report,
            revision_reports={adjudication_revision: report},
            selected_revision=adjudication_revision,
            frozen_baseline=frozen_baseline,
            baseline_sha256=baseline_sha256,
            chain_metadata=chain_metadata,
        )
    budget = LiveCallBudget(max_model_calls)
    run_deadline = time.monotonic() + 2700.0
    results: list[dict[str, Any]] = []
    for case in selected:
        if time.monotonic() >= run_deadline:
            raise TimeoutError("live_run_deadline_exceeded:2700")
        results.append(
            evaluate_live_case(
                case,
                budget=budget,
                timeout=timeout,
                endpoint=endpoint_info["endpoint"],
                role_map=role_map,
            )
        )
    report = _aggregate(corpus, results, mode=mode, model_calls=budget.count)
    report["live_configured_model_evidence"] = preflight
    report["live_scoring_revision"] = LIVE_SCORING_REVISION
    report["live_case_population"] = population
    report["live_generation_settings"] = effective_generation_settings()
    report["live_model_summary"] = _aggregate_live_model_results(results)
    infrastructure_failed = any(item.get("infrastructure_findings") for item in results)
    successful_calls = sum(
        bool(record.get("success"))
        for item in results
        for record in item.get("model_call_records", [])
    )
    report["restoration_verdict"] = (
        LIVE_INFRASTRUCTURE_UNAVAILABLE
        if infrastructure_failed or successful_calls == 0
        else "PASS_VALID_LIVE_BASELINE"
    )
    report["live_baseline_status"] = (
        LIVE_INFRASTRUCTURE_UNAVAILABLE
        if report["restoration_verdict"] == LIVE_INFRASTRUCTURE_UNAVAILABLE
        else VALID_LIVE_BASELINE
    )
    report["live_hardware"] = {
        "status": "not_reported_by_ollama_api",
        "qualification": "informational_only",
    }
    return _attach_adjudication_views(
        report,
        revision_reports={adjudication_revision: report},
        selected_revision=adjudication_revision,
        frozen_baseline=frozen_baseline,
        baseline_sha256=baseline_sha256,
        chain_metadata=chain_metadata,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Public adversarial SPL challenge")
    parser.add_argument("--mode", choices=("offline", "live"), default="offline")
    parser.add_argument("--slice", choices=("all", "live_core"), default="all")
    parser.add_argument("--adjudication", choices=("raw", "1", "2", "3"), default="3")
    parser.add_argument("--json-out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--model-timeout", type=float, default=90.0)
    parser.add_argument("--max-model-calls", type=int, default=42)
    parser.add_argument("--target-ollama-endpoint", default="")
    parser.add_argument("--live-baseline-out", type=Path, default=DEFAULT_LIVE_BASELINE)
    parser.add_argument("--diagnostic-classification", default="")
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args()
    if args.mode == "live" and args.slice == "all" and os.environ.get("AGTSMITH_CHALLENGE_LIVE_ALL") != "1":
        parser.error("full live mode requires AGTSMITH_CHALLENGE_LIVE_ALL=1; use --slice live_core")
    started = time.monotonic()
    try:
        report = run_benchmark(
            mode=args.mode,
            slice_name=args.slice,
            timeout=max(1.0, min(90.0, args.model_timeout)),
            max_model_calls=max(1, min(42, args.max_model_calls)),
            adjudication_revision=args.adjudication,
            target_ollama_endpoint=args.target_ollama_endpoint,
        )
    except (ChallengeSchemaError, ModelCallBudgetExceeded, TimeoutError, ValueError, json.JSONDecodeError) as exc:
        print(f"public_adversarial_challenge_integrity_failure:{type(exc).__name__}:{exc}", file=sys.stderr)
        return 2
    report["duration_ms"] = int((time.monotonic() - started) * 1000)
    if args.diagnostic_classification:
        report["diagnostic_classification"] = args.diagnostic_classification
    if args.mode == "live":
        report["frozen_live_baseline"] = freeze_live_baseline(report, args.live_baseline_out)
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "benchmark_id": report["benchmark_id"],
        "mode": report["mode"],
        "cases": report["case_count"],
        "strict_pass": report["summary"]["strict_pass"],
        "failed": report["summary"]["failed"],
        "correctly_unsupported": report["summary"]["correctly_unsupported"],
        "failure_categories": report["summary"]["failure_categories"],
        "restoration_verdict": report.get("restoration_verdict", "NOT_APPLICABLE"),
        "selected_ollama_endpoint": report.get("live_configured_model_evidence", {}).get("endpoint", ""),
        "selected_ollama_endpoint_source": report.get("live_configured_model_evidence", {}).get("endpoint_source", ""),
        "frozen_live_baseline": report.get("frozen_live_baseline", {"written": False, "reason": "offline_mode"}),
        "raw_frozen_baseline": {
            "strict_pass": report["adjudication"]["raw_frozen_baseline"]["summary"]["strict_pass"],
            "failed": report["adjudication"]["raw_frozen_baseline"]["summary"]["failed"],
        },
        "raw_current": report["adjudication"]["raw_current"],
        "raw_delta": report["adjudication"]["raw_delta"],
        "adjudicated_baseline": report["adjudication"]["adjudicated_baseline"],
        "json_out": str(args.json_out),
    }, indent=2, sort_keys=True))
    if args.strict and report["summary"]["failed"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
