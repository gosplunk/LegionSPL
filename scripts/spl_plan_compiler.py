#!/usr/bin/env python3
"""Deterministic, read-only compiler for versioned AnalyticalPlan objects."""

from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass
from typing import Any

from spl_query_schema import AnalyticalPlan, parse_analytical_plan, validate_analytical_plan

COMPILER_VERSION = "1.1"
DETERMINISTIC_PLAN_SUPPORTED = "DETERMINISTIC_PLAN_SUPPORTED"
DETERMINISTIC_PLAN_UNSUPPORTED = "DETERMINISTIC_PLAN_UNSUPPORTED"
ANALYTICAL_PLAN_INVALID = "ANALYTICAL_PLAN_INVALID"
SUPPORTED_MEASURE_FUNCTIONS = {"count", "dc", "sum", "avg"}
SUPPORTED_NORMALIZATION_KINDS = {"native", "coalesce"}
EMITTED_COMMAND_ALLOWLIST = {
    "search", "eval", "rex", "spath", "bin", "stats", "where",
    "sort", "head", "fields",
}


class AnalyticalPlanCompileError(ValueError):
    """Raised when a plan cannot be safely compiled."""


class AnalyticalPlanUnsupportedError(AnalyticalPlanCompileError):
    """Raised only when a valid plan is outside the authoritative compiler lane."""


@dataclass(frozen=True)
class AnalyticalPlanCapability:
    """One inspectable decision for deterministic AnalyticalPlan authority."""

    status: str
    supported: bool
    families: tuple[str, ...]
    reason_code: str
    reasons: tuple[str, ...]
    expected_output_fields: tuple[str, ...]
    compiler_version: str = COMPILER_VERSION

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["families"] = list(self.families)
        payload["reasons"] = list(self.reasons)
        payload["expected_output_fields"] = list(self.expected_output_fields)
        return payload


def _expected_output_fields(plan: AnalyticalPlan) -> tuple[str, ...]:
    """Return the plan-owned result schema in stable compiler order."""
    if plan.output_fields:
        return tuple(plan.output_fields)
    fields: list[str] = []
    if plan.time_bin:
        fields.append(
            str(plan.time_bin.get("alias", plan.time_bin.get("field", "_time"))).strip()
        )
    fields.extend(plan.dimensions)
    fields.extend(str(item.get("name", "")).strip() for item in plan.measures)
    fields.extend(str(item.get("name", "")).strip() for item in plan.intersections)
    fields.extend(str(item.get("name", "")).strip() for item in plan.ratios)
    return tuple(dict.fromkeys(item for item in fields if item))


def assess_analytical_plan_capability(
    plan: AnalyticalPlan | dict[str, Any],
    *,
    verified_normalization_outputs: set[str] | None = None,
) -> AnalyticalPlanCapability:
    """Classify a typed plan without compiling or silently widening support.

    The compiler can render a few legacy operations beyond this list, but only
    these reviewed routine families are authoritative in Phase 2.
    """
    parsed = parse_analytical_plan(plan)
    if parsed is None:
        return AnalyticalPlanCapability(
            status=ANALYTICAL_PLAN_INVALID,
            supported=False,
            families=(),
            reason_code="ANALYTICAL_PLAN_REQUIRED",
            reasons=("analytical_plan_required",),
            expected_output_fields=(),
        )
    valid, errors = validate_analytical_plan(parsed)
    expected = _expected_output_fields(parsed)
    if not valid:
        return AnalyticalPlanCapability(
            status=ANALYTICAL_PLAN_INVALID,
            supported=False,
            families=(),
            reason_code="ANALYTICAL_PLAN_SCHEMA_INVALID",
            reasons=tuple(errors),
            expected_output_fields=expected,
        )

    reasons: list[str] = []
    families: list[str] = []
    functions = {
        str(item.get("function", "")).strip().casefold()
        for item in parsed.measures
    }
    unsupported_functions = sorted(functions - SUPPORTED_MEASURE_FUNCTIONS)
    if unsupported_functions:
        reasons.append("MEASURE_FUNCTION_WRITER_REQUIRED:" + ",".join(unsupported_functions))
    verified_outputs = {
        str(item).strip().casefold()
        for item in (verified_normalization_outputs or set())
        if str(item).strip()
    }
    unsupported_normalizations = sorted(
        {
            item.kind
            for item in parsed.normalizations
            if item.kind not in SUPPORTED_NORMALIZATION_KINDS
            and item.output.casefold() not in verified_outputs
        }
    )
    if unsupported_normalizations:
        reasons.append(
            "SPECIALIZED_EXTRACTION_WRITER_REQUIRED:"
            + ",".join(unsupported_normalizations)
        )
    if parsed.intersections:
        reasons.append("INTERSECTION_WRITER_REQUIRED")
    if not parsed.output_fields:
        reasons.append("AUTHORITATIVE_OUTPUT_SCHEMA_REQUIRED")

    if parsed.measures:
        if any(
            item.get("condition") is not None
            and str(item.get("function", "")).strip().casefold() == "count"
            for item in parsed.measures
        ):
            families.append("conditional_count")
        if any(
            item.get("condition") is not None
            and str(item.get("function", "")).strip().casefold() != "count"
            for item in parsed.measures
        ):
            families.append("conditional_measure")
        if "count" in functions:
            families.append("grouped_count" if parsed.dimensions else "simple_count")
        if "dc" in functions:
            families.append("distinct_count")
        if "sum" in functions:
            families.append("sum")
        if "avg" in functions:
            families.append("average")
    else:
        families.append("output_table")
    if parsed.dimensions and not any(item in families for item in ("grouped_count",)):
        families.append("grouped_statistics")
    if parsed.time_bin:
        if not parsed.measures:
            reasons.append("TIME_SERIES_MEASURE_REQUIRED")
        families.append("time_series")
    if parsed.ranking:
        if not parsed.measures:
            reasons.append("RANKING_AGGREGATION_REQUIRED")
        families.append("top_n")
    if parsed.post_aggregation_predicates:
        numeric_operators = {"lt", "lte", "gt", "gte"}
        for predicate in parsed.post_aggregation_predicates:
            if (
                str(predicate.get("operator", "")).strip().casefold() not in numeric_operators
                or isinstance(predicate.get("value"), bool)
                or not isinstance(predicate.get("value"), (int, float))
            ):
                reasons.append("NUMERIC_POST_AGGREGATION_THRESHOLD_REQUIRED")
                break
        families.append("numeric_threshold")
    if parsed.ratios:
        families.append(
            "percentage"
            if any(float(item.get("scale", 1) or 1) == 100.0 for item in parsed.ratios)
            else "ratio"
        )

    required_dimension_outputs = set(parsed.dimensions)
    if parsed.time_bin:
        required_dimension_outputs.add(
            str(parsed.time_bin.get("alias", parsed.time_bin.get("field", "_time"))).strip()
        )
    missing_dimensions = sorted(required_dimension_outputs - set(parsed.output_fields))
    if missing_dimensions:
        reasons.append("OUTPUT_SCHEMA_MISSING_DIMENSIONS:" + ",".join(missing_dimensions))
    derived_outputs = {
        str(item.get("name", "")).strip()
        for item in [*parsed.measures, *parsed.ratios]
        if str(item.get("name", "")).strip()
    }
    if parsed.measures and not (derived_outputs & set(parsed.output_fields)):
        reasons.append("OUTPUT_SCHEMA_MISSING_ANALYTICAL_RESULT")

    families = list(dict.fromkeys(families))
    if reasons:
        return AnalyticalPlanCapability(
            status=DETERMINISTIC_PLAN_UNSUPPORTED,
            supported=False,
            families=tuple(families),
            reason_code=reasons[0].split(":", 1)[0],
            reasons=tuple(reasons),
            expected_output_fields=expected,
        )
    return AnalyticalPlanCapability(
        status=DETERMINISTIC_PLAN_SUPPORTED,
        supported=True,
        families=tuple(families),
        reason_code=DETERMINISTIC_PLAN_SUPPORTED,
        reasons=(),
        expected_output_fields=expected,
    )


def _quote(value: Any) -> str:
    text = str(value)
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _literal(value: Any) -> str:
    if isinstance(value, bool):
        return "true()" if value else "false()"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise AnalyticalPlanCompileError("non_finite_numeric_literal")
        return repr(value)
    return _quote(value)


def _eval_field(value: str) -> str:
    """Preserve schema-approved field names in SPL expression contexts."""
    return value if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value) else "'" + value + "'"


def _eval_target(value: str) -> str:
    """SPL1 assignment names use double quotes, unlike RHS references."""
    return value if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value) else _quote(value)


def _predicate(predicate: dict[str, Any], *, eval_context: bool) -> str:
    field_name = str(predicate["field"]).strip()
    if eval_context:
        field_name = _eval_field(field_name)
    operator = str(predicate["operator"]).strip().lower()
    value = predicate.get("value")
    if operator == "exists":
        return f"isnotnull({field_name})" if eval_context else f"{field_name}=*"
    if operator == "not_exists":
        return f"isnull({field_name})" if eval_context else f"NOT {field_name}=*"
    if operator in {"in", "not_in"}:
        values = ",".join(_literal(item) for item in value)
        expression = f"{field_name} IN ({values})"
        return f"NOT ({expression})" if operator == "not_in" else expression
    if eval_context and operator in {"contains", "prefix", "suffix"} and any(
        char in str(value) for char in ("%", "_")
    ):
        # LIKE treats percent and underscore as wildcards, even when these
        # characters belong to the analyst's literal. Escape a regex instead.
        pattern = re.escape(str(value))
        if operator == "prefix":
            pattern = "^" + pattern
        elif operator == "suffix":
            pattern += "$"
        return f"match({field_name},{_quote(pattern)})"
    if operator == "contains":
        return (
            f"like({field_name},{_quote('%' + str(value) + '%')})"
            if eval_context
            else f"{field_name}={_quote('*' + str(value) + '*')}"
        )
    if operator == "prefix":
        return (
            f"like({field_name},{_quote(str(value) + '%')})"
            if eval_context
            else f"{field_name}={_quote(str(value) + '*')}"
        )
    if operator == "suffix":
        return (
            f"like({field_name},{_quote('%' + str(value))})"
            if eval_context
            else f"{field_name}={_quote('*' + str(value))}"
        )
    if operator == "regex":
        return (
            f"match({field_name},{_quote(value)})"
            if eval_context
            else f"{field_name}={_quote(value)}"
        )
    if operator == "cidr":
        return (
            f"cidrmatch({_quote(value)},{field_name})"
            if eval_context else f"{field_name}={_quote(value)}"
        )
    spl_operator = {
        "eq": "=", "neq": "!=", "lt": "<", "lte": "<=",
        "gt": ">", "gte": ">=",
    }[operator]
    return f"{field_name}{spl_operator}{_literal(value)}"


def _dataset_clause(branch: Any) -> str:
    terms = ["index=* NOT index=_*" if branch.index == "*" else f"index={_quote(branch.index)}"]
    if branch.sourcetype:
        terms.append(f"sourcetype={_quote(branch.sourcetype)}")
    if branch.platform:
        terms.append(f"platform={_quote(branch.platform)}")
    terms.extend(_predicate(item, eval_context=False) for item in branch.filters)
    return "(" + " ".join(terms) + ")"


def _dataset_scope(branches: list[Any]) -> str:
    """Render equivalent branches once, grouping only their varying indexes."""
    grouped: dict[tuple[Any, ...], list[Any]] = {}
    order: list[tuple[Any, ...]] = []
    for branch in branches:
        filter_key = tuple(
            (
                str(item.get("field", "")).strip().casefold(),
                str(item.get("operator", "")).strip().casefold(),
                repr(item.get("value")),
            )
            for item in branch.filters
        )
        key = (branch.sourcetype.casefold(), branch.platform.casefold(), filter_key)
        if key not in grouped:
            grouped[key] = []
            order.append(key)
        if branch.index.casefold() not in {item.index.casefold() for item in grouped[key]}:
            grouped[key].append(branch)
    clauses: list[str] = []
    for key in order:
        members = grouped[key]
        if len(members) == 1:
            clauses.append(_dataset_clause(members[0]))
            continue
        index_terms = [
            "index=* NOT index=_*" if item.index == "*" else f"index={_quote(item.index)}"
            for item in members
        ]
        terms = ["(" + " OR ".join(index_terms) + ")"]
        branch = members[0]
        if branch.sourcetype:
            terms.append(f"sourcetype={_quote(branch.sourcetype)}")
        if branch.platform:
            terms.append(f"platform={_quote(branch.platform)}")
        terms.extend(_predicate(item, eval_context=False) for item in branch.filters)
        clauses.append("(" + " ".join(terms) + ")")
    return " OR ".join(clauses)


def _normalization_stage(normalization: Any) -> str | None:
    output = _eval_target(normalization.output)
    if normalization.kind == "native":
        source = normalization.fields[0]
        if source == normalization.output:
            return None
        return f"eval {output}={_eval_field(source)}"
    if normalization.kind == "coalesce":
        return f"eval {output}=coalesce({','.join(_eval_field(item) for item in normalization.fields)})"
    if normalization.kind == "basename":
        source = (
            _eval_field(normalization.fields[0])
            if len(normalization.fields) == 1
            else f"coalesce({','.join(_eval_field(item) for item in normalization.fields)})"
        )
        # Repository-owned cross-platform leaf extraction. The fixed pattern
        # matches the last Windows or POSIX separator; no model-supplied regex
        # participates in this normalization.
        return f'eval {output}=replace({source},"^.*[\\\\/]","")'
    if normalization.kind == "rex":
        return f"rex field={normalization.source_field} {_quote(normalization.pattern)}"
    if normalization.kind == "spath":
        return (
            f"spath input={normalization.source_field} "
            f"path={_quote(normalization.path)} output={normalization.output}"
        )
    raise AnalyticalPlanCompileError(f"normalization_kind_not_allowed:{normalization.kind}")


def _measure_expression(measure: dict[str, Any]) -> str:
    name = str(measure["name"]).strip()
    function = str(measure["function"]).strip().lower()
    field_name = str(measure.get("field", "")).strip()
    condition = measure.get("condition")
    if condition is not None:
        condition_expr = _predicate(condition, eval_context=True)
        if function == "count" and not field_name:
            return f"count(eval({condition_expr})) as {name}"
        return f"{function}(eval(if({condition_expr},{_eval_field(field_name)},null()))) as {name}"
    if function == "count":
        return f"count({field_name}) as {name}" if field_name else f"count as {name}"
    return f"{function}({field_name}) as {name}"


def _commands(query: str) -> list[str]:
    commands = ["search"]
    commands.extend(
        match.group(1).lower()
        for match in re.finditer(r"\|\s*([A-Za-z][A-Za-z0-9_]*)", query)
    )
    return commands


def compile_analytical_plan(plan: AnalyticalPlan | dict[str, Any]) -> str:
    parsed = parse_analytical_plan(plan)
    if parsed is None:
        raise AnalyticalPlanCompileError("analytical_plan_required")
    valid, errors = validate_analytical_plan(parsed)
    if not valid:
        raise AnalyticalPlanCompileError(";".join(errors))

    stages = ["search " + _dataset_scope(parsed.datasets)]
    for normalization in parsed.normalizations:
        stage = _normalization_stage(normalization)
        if stage:
            stages.append(stage)

    for predicate in parsed.pre_aggregation_predicates:
        stages.append("where " + _predicate(predicate, eval_context=True))
    for group in parsed.pre_aggregation_predicate_groups:
        members = [
            _predicate(predicate, eval_context=True)
            for predicate in group.members
        ]
        stages.append("where (" + " OR ".join(members) + ")")

    dimensions = list(parsed.dimensions)
    if parsed.time_bin:
        time_field = str(parsed.time_bin.get("field", "_time")).strip()
        alias = str(parsed.time_bin.get("alias", time_field)).strip()
        span = str(parsed.time_bin["span"]).strip()
        stages.append(f"bin {time_field} span={span}")
        if alias != time_field:
            stages.append(f"eval {_eval_target(alias)}={_eval_field(time_field)}")
        if alias not in dimensions:
            dimensions.insert(0, alias)

    measure_expressions = [_measure_expression(item) for item in parsed.measures]
    for intersection in parsed.intersections:
        name = str(intersection["name"]).strip()
        fields = [str(item).strip() for item in intersection["fields"]]
        condition = " AND ".join(f"isnotnull({_eval_field(item)})" for item in fields)
        measure_expressions.append(f"count(eval({condition})) as {name}")
    if measure_expressions:
        stats = "stats " + " ".join(measure_expressions)
        if dimensions:
            stats += " by " + " ".join(dimensions)
        stages.append(stats)

    for ratio in parsed.ratios:
        name = _eval_target(str(ratio["name"]).strip())
        numerator = _eval_field(str(ratio["numerator"]).strip())
        denominator = _eval_field(str(ratio["denominator"]).strip())
        zero_value = "0" if str(ratio.get("zero_policy", "null")).lower() == "zero" else "null()"
        scale = ratio.get("scale", 1)
        if isinstance(scale, bool) or not isinstance(scale, (int, float)) or not math.isfinite(float(scale)):
            raise AnalyticalPlanCompileError(f"ratio_scale_invalid:{name}")
        stages.append(
            f"eval {name}=if({denominator}=0,{zero_value},"
            f"({numerator}/{denominator})*{_literal(scale)})"
        )
    for predicate in parsed.post_aggregation_predicates:
        stages.append("where " + _predicate(predicate, eval_context=True))

    effective_limit = parsed.execution.row_limit
    sort_keys: list[str] = []
    for rank in parsed.ranking:
        direction = "-" if str(rank.get("direction", "desc")).lower() == "desc" else "+"
        field_name = str(rank["field"]).strip()
        comparison = str(rank.get("comparison", "auto"))
        if comparison not in {"auto", "num", "str", "ip"}:
            raise AnalyticalPlanUnsupportedError("ranking_comparison_unsupported:" + comparison)
        operand = field_name if comparison == "auto" else f"{comparison}({field_name})"
        sort_keys.append(f"{direction}{operand}")
        effective_limit = min(effective_limit, int(rank.get("limit", effective_limit)))
    if sort_keys:
        stages.append("sort 0 " + ",".join(sort_keys))
    if parsed.output_fields:
        stages.append("fields " + " ".join(parsed.output_fields))
    unranked_index_inventory = (
        not parsed.ranking
        and not parsed.time_bin
        and parsed.dimensions == ["index"]
        and len(parsed.datasets) == 1
        and parsed.datasets[0].index == "*"
        and not parsed.datasets[0].sourcetype
        and not parsed.datasets[0].filters
        and len(parsed.measures) == 1
        and parsed.measures[0].get("function") == "count"
        and not parsed.measures[0].get("field")
    )
    if not unranked_index_inventory:
        stages.append(f"head {effective_limit}")
    # Inventory asks for every populated index. Keep the transport bound, whose
    # receipt detects incomplete collection; an SPL head would hide omitted
    # groups and could falsely certify a complete answer.

    query = " | ".join(stages)
    emitted = _commands(query)
    blocked = [command for command in emitted if command not in EMITTED_COMMAND_ALLOWLIST]
    if blocked:
        raise AnalyticalPlanCompileError(f"compiler_emitted_blocked_command:{blocked[0]}")
    return query


def compile_dataset_probe(plan: AnalyticalPlan | dict[str, Any]) -> str:
    """Compile an exact-scope, event-presence diagnostic without analyst filters.

    This is intentionally not an answer candidate.  It exists only to
    distinguish a filtered zero from a dataset with no events in the same
    analyst-selected scope and time bounds.
    """
    parsed = parse_analytical_plan(plan)
    if parsed is None:
        raise AnalyticalPlanCompileError("analytical_plan_required")
    valid, errors = validate_analytical_plan(parsed)
    if not valid:
        raise AnalyticalPlanCompileError(";".join(errors))
    return "search " + _dataset_scope(parsed.datasets) + " | head 1"


def compile_supported_analytical_plan(
    plan: AnalyticalPlan | dict[str, Any],
    *,
    verified_normalization_outputs: set[str] | None = None,
) -> tuple[str, AnalyticalPlanCapability]:
    """Compile only plans approved for the authoritative deterministic lane."""
    capability = assess_analytical_plan_capability(
        plan,
        verified_normalization_outputs=verified_normalization_outputs,
    )
    if capability.status == ANALYTICAL_PLAN_INVALID:
        raise AnalyticalPlanCompileError(
            capability.reason_code + ":" + ";".join(capability.reasons)
        )
    if not capability.supported:
        raise AnalyticalPlanUnsupportedError(
            capability.reason_code + ":" + ";".join(capability.reasons)
        )
    return compile_analytical_plan(plan), capability


def analytical_plan_to_tool_args(
    plan: AnalyticalPlan | dict[str, Any],
    *,
    intent: str = "",
    require_supported: bool = False,
    verified_normalization_outputs: set[str] | None = None,
) -> dict[str, Any]:
    parsed = parse_analytical_plan(plan)
    if parsed is None:
        raise AnalyticalPlanCompileError("analytical_plan_required")
    if require_supported:
        query, capability = compile_supported_analytical_plan(
            parsed,
            verified_normalization_outputs=verified_normalization_outputs,
        )
    else:
        query = compile_analytical_plan(parsed)
        capability = None
    candidate = {
        "selected_tool": "splunk_run_query",
        "intent": intent,
        "tool_args": {
            "query": query,
            "earliest_time": parsed.execution.earliest,
            "latest_time": parsed.execution.latest,
            "row_limit": parsed.execution.row_limit,
        },
        "analytical_plan": parsed.to_dict(),
        "analytical_plan_version": parsed.version,
        "spl_plan_compiler_version": COMPILER_VERSION,
    }
    if require_supported:
        assert capability is not None
        candidate["deterministic_capability"] = capability.to_dict()
    return candidate
