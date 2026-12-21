#!/usr/bin/env python3
"""Observe/prefer/enforce routing for planner-produced AnalyticalPlan output."""

from __future__ import annotations

import os
import re
import json
from copy import deepcopy
from typing import Any

from intent_field_contracts import validate_analytical_plan_contract
from question_intelligence import (
    extract_explicit_dataset_locks,
    infer_analytical_shape_hints,
    infer_time_window,
)
from spl_plan_compiler import AnalyticalPlanCompileError, analytical_plan_to_tool_args
from spl_query_schema import (
    MAX_ANALYTICAL_ROWS,
    AnalyticalPlan,
    DatasetBranch,
    normalize_dataset_branches,
    parse_analytical_plan,
)
from spl_write_plan_slots import ROLE_GROUP_ALIASES, apply_analytical_field_bindings

ANALYTICAL_PLANNER_MODES = {"observe", "prefer", "enforce"}
_MEASURE_FUNCTION_ALIASES = {
    "average": "avg",
    "cardinality": "dc",
    "distinct": "dc",
    "distinct_count": "dc",
    "unique": "dc",
    "unique_count": "dc",
}
_UNRESOLVED_PLATFORMS = {
    "",
    "*",
    "any",
    "all",
    "unknown",
    "unresolved",
    "none",
    "null",
}


def _candidate_plan_dict(raw_plan: Any) -> dict[str, Any] | None:
    if not isinstance(raw_plan, dict):
        return None
    candidate = raw_plan.get("analytical_plan", raw_plan)
    return deepcopy(candidate) if isinstance(candidate, dict) else None


def _name_tokens(value: Any) -> set[str]:
    return {
        token
        for token in re.findall(r"[a-z0-9]+", str(value or "").casefold())
        if token not in {"pct", "percent", "percentage", "ratio", "share", "rate"}
    }


def _closest_derived_name(requested: Any, names: list[str]) -> str:
    target = _name_tokens(requested)
    if not target or not names:
        return ""
    scored = sorted(
        (
            (len(target & _name_tokens(name)), -abs(len(target) - len(_name_tokens(name))), name)
            for name in names
        ),
        reverse=True,
    )
    return scored[0][2] if scored and scored[0][0] > 0 else ""


def _safe_plan_name(value: Any, fallback: str) -> str:
    candidate = re.sub(r"[^A-Za-z0-9_]", "_", str(value or "").strip())
    candidate = re.sub(r"_+", "_", candidate).strip("_")
    if candidate and candidate[0].isdigit():
        candidate = f"derived_{candidate}"
    return candidate if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", candidate) else fallback


def _measure_condition_signature(measure: dict[str, Any]) -> tuple[str, str, str]:
    condition = measure.get("condition")
    if not isinstance(condition, dict):
        return "", "", ""
    return (
        str(condition.get("field", "")).strip().casefold(),
        str(condition.get("operator", "")).strip().casefold(),
        str(condition.get("value", "")).strip().casefold(),
    )


def _measure_matches_hint(measure: dict[str, Any], hint: dict[str, Any]) -> bool:
    function = str(measure.get("function", "")).strip().casefold()
    hint_function = str(hint.get("function", "")).strip().casefold()
    if function != hint_function:
        return False
    hint_field = str(hint.get("field_hint", hint.get("field", ""))).strip().casefold()
    actual_field = str(measure.get("field", "")).strip().casefold()
    if hint_field and hint_field != actual_field:
        return False
    if hint_function == "count" and not hint_field and actual_field:
        return False
    hint_condition = hint.get("condition")
    if isinstance(hint_condition, dict):
        return _measure_condition_signature(measure) == _measure_condition_signature(
            {"condition": hint_condition}
        )
    if hint.get("explicit_count_field") is True:
        # Scope/condition authorization is validated separately. Do not add
        # an unconditional duplicate merely because the plan uses eval().
        return True
    return not isinstance(measure.get("condition"), dict)


_CONCRETE_ANALYST_MEASURE_FUNCTIONS = {
    "count", "dc",
    "sum", "avg", "min", "max", "values", "list",
    "earliest", "latest", "first", "last",
}


def _required_concrete_measure_authority(
    question: str,
    requirement_contract: Any,
) -> list[dict[str, str]]:
    """Return only analyst-owned function+field identities safe to restore."""
    from analyst_requirements import (
        build_analyst_requirement_contract,
        parse_analyst_requirement_contract,
    )

    contract = parse_analyst_requirement_contract(
        requirement_contract or build_analyst_requirement_contract(question)
    )
    if contract is None:
        return []
    return [
        {
            "name": str(item.name).strip(),
            "function": str(item.function).strip().casefold(),
            "field": str(item.field).strip(),
        }
        for item in contract.measures
        if item.required
        and str(item.source).strip().casefold() == "analyst_text"
        and str(item.function).strip().casefold() in _CONCRETE_ANALYST_MEASURE_FUNCTIONS
        and str(item.field).strip()
    ]


def _restore_concrete_measure_authority(
    measures: list[dict[str, Any]],
    required_measures: list[dict[str, str]],
    *,
    preserve_event_count: bool = False,
) -> list[dict[str, Any]]:
    """Restore exact explicit measure identity only when matching is unique."""
    claimed: set[int] = set()
    for required in required_measures:
        required_name = required["name"].casefold()
        required_function = required["function"]
        required_field = required["field"].casefold()
        exact = [
            index
            for index, measure in enumerate(measures)
            if index not in claimed
            and not isinstance(measure.get("condition"), dict)
            and str(measure.get("function", "")).strip().casefold() == required_function
            and str(measure.get("field", "")).strip().casefold() == required_field
        ]
        if len(exact) == 1:
            claimed.add(exact[0])
            continue

        by_name = [
            index
            for index, measure in enumerate(measures)
            if index not in claimed
            and not isinstance(measure.get("condition"), dict)
            and required_name
            and str(measure.get("name", "")).strip().casefold() == required_name
        ]
        by_field = [
            index
            for index, measure in enumerate(measures)
            if index not in claimed
            and not isinstance(measure.get("condition"), dict)
            and str(measure.get("field", "")).strip().casefold() == required_field
        ]
        # Name and field are both useful mapping evidence.  If each uniquely
        # identifies a different measure, the proposal is internally
        # ambiguous and must remain fail-closed rather than picking one.
        candidates = []
        if len(by_name) == 1 and len(by_field) == 1:
            candidates = by_name if by_name == by_field else []
        elif len(by_name) == 1:
            candidates = by_name
        elif len(by_field) == 1:
            candidates = by_field
        if not candidates and len(required_measures) == 1:
            eligible = [
                index
                for index, measure in enumerate(measures)
                if index not in claimed
                and not isinstance(measure.get("condition"), dict)
                and (
                    str(measure.get("function", "")).strip().casefold() != "count"
                    or (
                        required_function in {"count", "dc"} and len(measures) == 1
                        and not preserve_event_count
                    )
                )
            ]
            candidates = eligible if len(eligible) == 1 else []
        if len(candidates) != 1:
            continue
        index = candidates[0]
        measures[index]["function"] = required_function
        measures[index]["field"] = required["field"]
        claimed.add(index)
    return measures


def _ambiguous_concrete_measure_authority(
    raw_plan: Any,
    required_measures: list[dict[str, str]],
) -> list[str]:
    """Report analyst-owned measures that cannot map to one proposal slot."""
    candidate = _candidate_plan_dict(raw_plan) or {}
    raw_measures = candidate.get("analysis", {}).get("measures", [])
    measures = [item for item in raw_measures if isinstance(item, dict)]
    failures: list[str] = []
    for required in required_measures:
        required_name = required["name"].casefold()
        required_function = required["function"]
        required_field = required["field"].casefold()
        exact = [
            index
            for index, measure in enumerate(measures)
            if not isinstance(measure.get("condition"), dict)
            and str(measure.get("function", "")).strip().casefold() == required_function
            and str(measure.get("field", "")).strip().casefold() == required_field
        ]
        if exact:
            continue
        by_name = [
            index
            for index, measure in enumerate(measures)
            if not isinstance(measure.get("condition"), dict)
            and required_name
            and str(measure.get("name", "")).strip().casefold() == required_name
        ]
        by_field = [
            index
            for index, measure in enumerate(measures)
            if not isinstance(measure.get("condition"), dict)
            and str(measure.get("field", "")).strip().casefold() == required_field
        ]
        conflicting_unique_evidence = (
            len(by_name) == 1 and len(by_field) == 1 and by_name != by_field
        )
        has_unique_evidence = (
            (len(by_name) == 1 or len(by_field) == 1)
            and not conflicting_unique_evidence
        )
        eligible = [
            index
            for index, measure in enumerate(measures)
            if not isinstance(measure.get("condition"), dict)
            and str(measure.get("function", "")).strip().casefold() != "count"
        ]
        ambiguous = conflicting_unique_evidence or (
            not has_unique_evidence
            and (
                len(by_name) > 1
                or len(by_field) > 1
                or (len(required_measures) == 1 and len(eligible) > 1)
            )
        )
        if ambiguous:
            failures.append(
                "AMBIGUOUS_REQUIRED_MEASURE_MAPPING:"
                f"{required_function}:{required['field']}"
            )
    return failures


def _measure_authority_corrections(
    question: str,
    requirement_contract: Any,
    raw_plan: Any,
    normalized_plan: Any,
) -> list[dict[str, Any]]:
    """Describe in-place contract restorations without mutating plan schema."""
    required_authority = _required_concrete_measure_authority(question, requirement_contract)
    authority = {
        (item["function"], item["field"].casefold())
        for item in required_authority
    }
    before = _candidate_plan_dict(raw_plan) or {}
    after = _candidate_plan_dict(normalized_plan) or {}
    before_measures = before.get("analysis", {}).get("measures", [])
    after_measures = after.get("analysis", {}).get("measures", [])
    corrections: list[dict[str, Any]] = []
    for index, (original, restored) in enumerate(zip(before_measures, after_measures)):
        if not isinstance(original, dict) or not isinstance(restored, dict):
            continue
        before_identity = {
            "function": str(original.get("function", "")).strip().casefold(),
            "field": str(original.get("field", "")).strip(),
        }
        after_identity = {
            "function": str(restored.get("function", "")).strip().casefold(),
            "field": str(restored.get("field", "")).strip(),
        }
        if before_identity == after_identity:
            continue
        if (after_identity["function"], after_identity["field"].casefold()) not in authority:
            continue
        required = next(
            item
            for item in required_authority
            if item["function"] == after_identity["function"]
            and item["field"].casefold() == after_identity["field"].casefold()
        )
        name_match = bool(required["name"]) and (
            str(original.get("name", "")).strip().casefold()
            == required["name"].casefold()
        )
        field_match = (
            str(original.get("field", "")).strip().casefold()
            == required["field"].casefold()
        )
        mapping_evidence = (
            "name_and_field_match"
            if name_match and field_match
            else "name_match"
            if name_match
            else "field_match"
            if field_match
            else "single_slot_fallback"
        )
        corrections.append(
            {
                "kind": "required_measure_identity",
                "authority_policy_version": "planner_contract_authority_v1",
                "mapping_evidence": mapping_evidence,
                "measure_index": index,
                "name": str(restored.get("name", "")).strip(),
                "before": before_identity,
                "after": after_identity,
                "source": "analyst_requirement_contract",
            }
        )
    return corrections


def _derived_names(analysis: dict[str, Any]) -> list[str]:
    names: list[str] = []
    for key in ("measures", "intersections", "ratios"):
        names.extend(
            str(item.get("name", "")).strip()
            for item in analysis.get(key, [])
            if isinstance(item, dict) and str(item.get("name", "")).strip()
        )
    time_bin = analysis.get("time_bin")
    if isinstance(time_bin, dict) and str(time_bin.get("alias", "")).strip():
        names.append(str(time_bin["alias"]).strip())
    return list(dict.fromkeys(names))


_PREDICATE_OPERATOR_SYMBOLS = {
    "=": "eq", "==": "eq", "!=": "neq", "<": "lt", "<=": "lte",
    ">": "gt", ">=": "gte",
}


def _canonicalize_predicate_operators(plan: dict[str, Any]) -> list[dict[str, str]]:
    """Normalize only equivalent operator spelling in defined predicate slots."""
    corrections: list[dict[str, str]] = []
    predicates: list[tuple[str, Any]] = []
    datasets = plan.get("datasets", [])
    for i, branch in enumerate(datasets if isinstance(datasets, list) else []):
        if isinstance(branch, dict) and isinstance(branch.get("filters"), list):
            predicates.extend((f"datasets[{i}].filters[{j}]", item)
                              for j, item in enumerate(branch["filters"]))
    analysis = plan.get("analysis", {})
    if isinstance(analysis, dict):
        for key in ("pre_aggregation_predicates", "post_aggregation_predicates"):
            values = analysis.get(key, [])
            if isinstance(values, list):
                predicates.extend((f"analysis.{key}[{i}]", item) for i, item in enumerate(values))
        measures = analysis.get("measures", [])
        if isinstance(measures, list):
            predicates.extend((f"analysis.measures[{i}].condition", item.get("condition"))
                              for i, item in enumerate(measures) if isinstance(item, dict))
    for location, predicate in predicates:
        if not isinstance(predicate, dict):
            continue
        before = predicate.get("operator")
        after = _PREDICATE_OPERATOR_SYMBOLS.get(before.strip()) if isinstance(before, str) else None
        if after:
            predicate["operator"] = after
            corrections.append({"location": location, "before": before, "after": after})
    return corrections


def _planner_output_binding_diagnostics(raw_plan: Any, normalized: Any, requirement_contract: Any) -> dict[str, Any]:
    """Keep declared names distinct from fields produced by analytical slots."""
    raw = _candidate_plan_dict(raw_plan) or {}
    analysis = raw.get("analysis", {})
    if not isinstance(analysis, dict):
        return {}
    declared = analysis.get("output_fields", [])
    declared = [str(item) for item in declared] if isinstance(declared, list) else []
    dimensions = analysis.get("dimensions", [])
    produced = [str(item) for item in dimensions] if isinstance(dimensions, list) else []
    produced.extend(_derived_names({key: analysis.get(key, []) if isinstance(analysis.get(key, []), list) else [] for key in ("measures", "intersections", "ratios")}))
    time_bin = analysis.get("time_bin")
    if isinstance(time_bin, dict):
        produced.append(str(time_bin.get("alias", time_bin.get("field", "_time"))))
    produced = list(dict.fromkeys(produced))
    contract = requirement_contract.to_dict() if hasattr(requirement_contract, "to_dict") else requirement_contract
    required = list(contract.get("required_outputs", [])) if isinstance(contract, dict) else []
    normalized_analysis = normalized.get("analysis", {}) if isinstance(normalized, dict) else {}
    return {
        "declared_output_fields": declared,
        "produced_output_fields": produced,
        "required_output_fields": required,
        "declared_matches_requested": bool(required) and set(declared) == set(required),
        "unbound_declared_outputs": [name for name in declared if name not in produced],
        "normalized_output_fields": normalized_analysis.get("output_fields", []),
        "authority": "diagnostic_only_no_alias_inference",
    }


def normalize_analytical_plan_candidate(
    question: str,
    raw_plan: Any,
    *,
    enforce_dataset_locks: bool = False,
    requirement_contract: Any = None,
) -> Any:
    """Canonicalize safe structural aliases before the single model repair.

    This is deliberately schema-level: it never invents filters or field
    literals. Explicit dataset locks remain authoritative, while unresolved
    scope is represented by ``*`` for later environment binding.
    """
    plan = _candidate_plan_dict(raw_plan)
    if plan is None:
        return raw_plan

    _canonicalize_predicate_operators(plan)
    locks = extract_explicit_dataset_locks(question)
    indexes = list(locks["indexes"])
    sourcetypes = list(locks["sourcetypes"])
    datasets = plan.get("datasets", [])
    datasets = [dict(item) for item in datasets if isinstance(item, dict)] if isinstance(datasets, list) else []
    if (indexes or sourcetypes) and enforce_dataset_locks:
        branch_count = max(len(indexes), len(sourcetypes), 1)
        source_branches = datasets or [{}]
        rebound: list[dict[str, Any]] = []
        for position in range(branch_count):
            source = dict(source_branches[min(position, len(source_branches) - 1)])
            source_index = str(source.get("index", "")).strip()
            if "/" in source_index:
                possible_index, possible_sourcetype = source_index.split("/", 1)
                if possible_index and possible_sourcetype:
                    source["index"] = possible_index
                    source["sourcetype"] = (
                        str("" if source.get("sourcetype") is None else source["sourcetype"]).strip()
                        or possible_sourcetype
                    )
            if indexes:
                source["index"] = indexes[min(position, len(indexes) - 1)]
            if sourcetypes:
                source["sourcetype"] = sourcetypes[min(position, len(sourcetypes) - 1)]
            rebound.append(source)
        datasets = rebound
    else:
        for branch in datasets:
            index_name = str(branch.get("index", "")).strip()
            sourcetype = str("" if branch.get("sourcetype") is None else branch["sourcetype"]).strip()
            platform = str("" if branch.get("platform") is None else branch["platform"]).strip()
            if "/" in index_name:
                possible_index, possible_sourcetype = index_name.split("/", 1)
                if possible_index and possible_sourcetype:
                    index_name = possible_index
                    sourcetype = sourcetype or possible_sourcetype
            if not index_name or "*" in index_name or index_name.casefold() in {
                "index",
                "name",
                "name-or-*",
                "unknown",
            }:
                index_name = "*"
            branch["index"] = index_name
            if sourcetype:
                branch["sourcetype"] = sourcetype
            if platform.casefold() in _UNRESOLVED_PLATFORMS:
                branch["platform"] = ""
    for branch in datasets:
        platform = str(branch.get("platform", "")).strip()
        if platform.casefold() in _UNRESOLVED_PLATFORMS:
            branch["platform"] = ""
    plan["datasets"] = datasets

    analysis = plan.get("analysis", {})
    if not isinstance(analysis, dict):
        return plan
    shape_hints = infer_analytical_shape_hints(question)
    count_authority = [
        item for item in _required_concrete_measure_authority(question, requirement_contract)
        if item["function"] == "count"
    ]
    event_count_requested = any(
        item.get("function") == "count" and not item.get("field_hint")
        for item in shape_hints.get("measures", [])
    )
    measures = analysis.get("measures", [])
    measures = [dict(item) for item in measures if isinstance(item, dict)] if isinstance(measures, list) else []
    renamed_measures: dict[str, str] = {}
    for measure in measures:
        original_name = str(measure.get("name", "")).strip()
        normalized_name = re.sub(r"[^A-Za-z0-9_]", "_", original_name)
        if normalized_name and normalized_name[0].isdigit():
            normalized_name = f"measure_{normalized_name}"
        if original_name and normalized_name and normalized_name != original_name:
            renamed_measures[original_name] = normalized_name
            measure["name"] = normalized_name
    question_l = str(question or "").casefold()
    positive_state = re.search(
        r"\b(success(?:ful)?|succeeded|allowed|ok|good)\b",
        question_l,
    )
    negative_state = re.search(
        r"\b(unsuccessful|failed|failure|denied|error|bad|non-good)\b",
        question_l,
    )
    state_comparison = positive_state and negative_state
    positive_literal = (
        "allowed"
        if positive_state and positive_state.group(1) == "allowed"
        else "ok"
        if positive_state and positive_state.group(1) == "ok"
        else "success"
    )
    state_field = next(
        (
            field_name
            for field_name in ("result", "state", "status", "outcome", "action")
            if re.search(rf"\b{field_name}s?\b", question_l)
        ),
        "",
    )
    for measure in measures:
        function = str(measure.get("function", "")).strip().casefold()
        measure["function"] = _MEASURE_FUNCTION_ALIASES.get(function, function)
        if measure["function"] == "exists":
            field_name = str(measure.get("field", "")).strip()
            measure["function"] = "count"
            measure.pop("field", None)
            if field_name and not isinstance(measure.get("condition"), dict):
                measure["condition"] = {
                    "field": field_name,
                    "operator": "exists",
                    "value": None,
                }
        if measure["function"] == "count":
            # Incidental model fields must still disappear from event count.
            # A concrete field count is allowed only by analyst-owned text.
            requested_count_fields = {item["field"].casefold() for item in count_authority}
            if str(measure.get("field", "")).casefold() not in requested_count_fields:
                measure.pop("field", None)
                if len(count_authority) == 1 and len(measures) == 1 and not event_count_requested:
                    measure["field"] = count_authority[0]["field"]
        elif not re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_.:-]*",
            str(measure.get("field", "")).strip(),
        ):
            inferred_field = re.sub(
                r"(?:^distinct_|^unique_|_cardinality$|_count$)",
                "",
                str(measure.get("name", "")).strip(),
            )
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.:-]*", inferred_field):
                measure["field"] = inferred_field
        measure_name = str(measure.get("name", "")).casefold()
        if (
            state_comparison
            and state_field
            and measure["function"] == "count"
            and not isinstance(measure.get("condition"), dict)
        ):
            if re.search(r"(?:^|_)(?:unsuccess|fail|error|bad|non_good)", measure_name):
                measure["condition"] = {
                    "field": state_field,
                    "operator": "neq",
                    "value": positive_literal,
                }
            elif re.search(
                r"(?:^|_)(?:success|succeed|allow|good|ok)",
                measure_name,
            ):
                measure["condition"] = {
                    "field": state_field,
                    "operator": "eq",
                    "value": positive_literal,
                }
    measures = _restore_concrete_measure_authority(
        measures,
        _required_concrete_measure_authority(question, requirement_contract),
        preserve_event_count=event_count_requested,
    )
    raw_ratios = analysis.get("ratios", [])
    if (
        isinstance(raw_ratios, list)
        and raw_ratios
        and not any(
            item.get("function") == "count"
            and not isinstance(item.get("condition"), dict)
            for item in measures
        )
    ):
        existing_names = {
            str(item.get("name", "")).strip()
            for item in measures
        }
        total_name = "total_events"
        suffix = 2
        while total_name in existing_names:
            total_name = f"total_events_{suffix}"
            suffix += 1
        measures.insert(
            0,
            {"name": total_name, "function": "count"},
        )
    analysis["measures"] = measures

    # Recover omitted compositional primitives from the deterministic question
    # contract. These additions are structural only: fields come from the
    # question's stable semantic roles or the proposed plan, never from output
    # words such as "counts" or "values".
    for hint in shape_hints.get("measures", []):
        if not isinstance(hint, dict):
            continue
        if any(_measure_matches_hint(item, hint) for item in measures):
            continue
        function = str(hint.get("function", "")).strip().casefold()
        field_hint = str(hint.get("field_hint", "")).strip()
        condition = hint.get("condition")
        if function != "count" and not field_hint:
            continue
        fallback = f"{function}_events" if function else "derived_measure"
        name = _safe_plan_name(hint.get("name_hint"), fallback)
        existing_names = {
            str(item.get("name", "")).strip()
            for item in measures
            if str(item.get("name", "")).strip()
        }
        base_name = name
        suffix = 2
        while name in existing_names:
            name = f"{base_name}_{suffix}"
            suffix += 1
        measure: dict[str, Any] = {"name": name, "function": function}
        if function != "count" or hint.get("explicit_count_field") is True:
            measure["field"] = field_hint
        if isinstance(condition, dict):
            measure["condition"] = deepcopy(condition)
        measures.append(measure)
    analysis["measures"] = measures
    measure_names = [str(item.get("name", "")).strip() for item in measures if str(item.get("name", "")).strip()]
    unconditional_counts = [
        str(item.get("name", "")).strip()
        for item in measures
        if item.get("function") == "count"
        and not isinstance(item.get("condition"), dict)
        and str(item.get("name", "")).strip()
    ]
    conditional_counts = [
        str(item.get("name", "")).strip()
        for item in measures
        if item.get("function") == "count"
        and isinstance(item.get("condition"), dict)
        and str(item.get("name", "")).strip()
    ]

    intersections = analysis.get("intersections", [])
    intersections = (
        [dict(item) for item in intersections if isinstance(item, dict)]
        if isinstance(intersections, list)
        else []
    )
    # The intersection primitive is evaluated against event fields before
    # aggregation. Models often copy the output aliases of ``values`` measures
    # (for example ``host_values``) into ``intersection.fields``. That is
    # structurally plausible but compiles to isnotnull(host_values), which is
    # not the source field and silently changes the aggregate result. Resolve
    # only exact values/list measure aliases; do not infer arbitrary fields.
    value_measure_fields = {
        str(item.get("name", "")).strip().casefold(): str(item.get("field", "")).strip()
        for item in measures
        if (
            item.get("function") in {"values", "list"}
            and str(item.get("name", "")).strip()
            and str(item.get("field", "")).strip()
        )
    }
    for intersection in intersections:
        fields = intersection.get("fields", [])
        if not isinstance(fields, list):
            continue
        intersection["fields"] = [
            value_measure_fields.get(str(field).strip().casefold(), str(field).strip())
            for field in fields
            if str(field).strip()
        ]
    intersection_fields = [
        str(item.get("field", "")).strip()
        for item in measures
        if item.get("function") in {"values", "list"} and str(item.get("field", "")).strip()
    ]
    if not intersections and shape_hints.get("intersections"):
        hint = shape_hints["intersections"][0]
        hinted_fields = (
            [
                str(item).strip()
                for item in hint.get("fields", [])
                if str(item).strip()
            ]
            if isinstance(hint, dict) and isinstance(hint.get("fields"), list)
            else []
        )
        intersection_fields.extend(hinted_fields)
        if len(set(intersection_fields)) >= 2:
            intersections = [
                {
                    "name": _safe_plan_name(
                        hint.get("name_hint") if isinstance(hint, dict) else "",
                        "intersection_events",
                    ),
                    "fields": list(dict.fromkeys(intersection_fields))[:2],
                }
            ]
    collected_fields = re.search(
        r"\bcollect\b[^,.!?;]*?\b([A-Za-z_][A-Za-z0-9_.:-]*)\b"
        r"\s+and\s+([A-Za-z_][A-Za-z0-9_.:-]*)\b(?:\s+values?)?",
        str(question or ""),
        flags=re.IGNORECASE,
    )
    if collected_fields:
        intersection_fields.extend(
            [collected_fields.group(1), collected_fields.group(2)]
        )
    for intersection in intersections:
        fields = intersection.get("fields", [])
        fields = [str(item).strip() for item in fields if str(item).strip()] if isinstance(fields, list) else []
        if len(set(fields)) < 2 and len(set(intersection_fields)) >= 2:
            intersection["fields"] = list(dict.fromkeys(intersection_fields))[:2]
        elif len(set(fields)) < 2:
            intersection["fields"] = []
    intersections = [
        intersection
        for intersection in intersections
        if len(
            {
                str(item).strip()
                for item in intersection.get("fields", [])
                if str(item).strip()
            }
        )
        >= 2
    ]
    analysis["intersections"] = intersections
    intersection_names = [
        str(item.get("name", "")).strip()
        for item in intersections
        if str(item.get("name", "")).strip()
    ]

    ratios = analysis.get("ratios", [])
    if not ratios and shape_hints.get("ratios"):
        unconditional = [
            str(item.get("name", "")).strip()
            for item in measures
            if item.get("function") == "count"
            and not isinstance(item.get("condition"), dict)
            and str(item.get("name", "")).strip()
        ]
        conditional = [
            str(item.get("name", "")).strip()
            for item in measures
            if isinstance(item.get("condition"), dict)
            and str(item.get("name", "")).strip()
        ]
        if not unconditional:
            measures.insert(0, {"name": "total_events", "function": "count"})
            unconditional = ["total_events"]
        if conditional:
            ratio_hint = shape_hints["ratios"][0]
            ratios = [
                {
                    "name": _safe_plan_name(ratio_hint.get("name_hint"), "derived_pct"),
                    "numerator": conditional[0],
                    "denominator": unconditional[0],
                    "scale": ratio_hint.get("scale", 100),
                    "zero_policy": "null",
                }
            ]
    ratios = [dict(item) for item in ratios if isinstance(item, dict)] if isinstance(ratios, list) else []
    for ratio in ratios:
        numerator = str(ratio.get("numerator", "")).strip()
        denominator = str(ratio.get("denominator", "")).strip()
        numerator = renamed_measures.get(numerator, numerator)
        denominator = renamed_measures.get(denominator, denominator)
        if denominator not in measure_names and unconditional_counts:
            denominator = _closest_derived_name(denominator, unconditional_counts) or unconditional_counts[0]
        if numerator not in measure_names:
            candidates = [name for name in conditional_counts if name != denominator]
            numerator = _closest_derived_name(ratio.get("name", numerator), candidates) or (
                candidates[0] if len(candidates) == 1 else numerator
            )
        ratio["numerator"] = numerator
        ratio["denominator"] = denominator
        ratio["zero_policy"] = (
            str(ratio.get("zero_policy", "null")).strip().casefold()
            if str(ratio.get("zero_policy", "null")).strip().casefold() in {"null", "zero"}
            else "null"
        )
        scale = ratio.get("scale", 100 if re.search(r"pct|percent|share", str(ratio.get("name", "")), re.I) else 1)
        ratio["scale"] = scale if isinstance(scale, (int, float)) and not isinstance(scale, bool) and 0 < scale <= 10000 else 1
    analysis["ratios"] = ratios
    ratio_names = [str(item.get("name", "")).strip() for item in ratios if str(item.get("name", "")).strip()]
    if not analysis.get("time_bin") and shape_hints.get("time_bin"):
        analysis["time_bin"] = {
            "field": "_time",
            "span": str(shape_hints["time_bin"]).strip(),
            "alias": "bucket",
        }

    result_fields = list(
        dict.fromkeys(
            [
                *[str(item).strip() for item in analysis.get("dimensions", []) if str(item).strip()],
                *measure_names,
                *intersection_names,
                *ratio_names,
            ]
        )
    )
    rankings = analysis.get("ranking", [])
    rankings = [dict(item) for item in rankings if isinstance(item, dict)] if isinstance(rankings, list) else []
    # Ranking is analyst-owned. Restore a requested limit even when the model
    # emitted an empty ranking list, and discard model-invented ranking when the
    # request did not contain one.
    ranking_hint = shape_hints.get("ranking") if isinstance(shape_hints.get("ranking"), dict) else {}
    if ranking_hint:
        ranking_hint = shape_hints["ranking"]
        ranking_field = ratio_names[-1] if ratio_names else (measure_names[-1] if measure_names else "")
        if ranking_field:
            rankings = [
                {
                    "field": ranking_field,
                    "direction": ranking_hint.get("direction", "desc"),
                    "limit": ranking_hint.get("limit", 20),
                }
            ]
    elif shape_hints.get("dimensions_exact") and not shape_hints.get("dimensions"):
        rankings = []
    for ranking in rankings:
        field_name = str(ranking.get("field", "")).strip()
        if field_name not in result_fields:
            field_name = (
                _closest_derived_name(field_name, result_fields)
                or (ratio_names[-1] if ratio_names else "")
                or (measure_names[-1] if measure_names else "")
            )
        ranking["field"] = field_name
        ranking["direction"] = (
            str(ranking.get("direction", "desc")).strip().casefold()
            if str(ranking.get("direction", "desc")).strip().casefold() in {"asc", "desc"}
            else "desc"
        )
        try:
            limit = int(ranking.get("limit", 10))
        except (TypeError, ValueError):
            limit = 10
        ranking["limit"] = min(max(limit, 1), MAX_ANALYTICAL_ROWS)
    analysis["ranking"] = rankings

    output_fields = analysis.get("output_fields", [])
    output_fields = [str(item).strip() for item in output_fields if str(item).strip()] if isinstance(output_fields, list) else []
    normalized_outputs: list[str] = []
    for field_name in output_fields:
        if field_name in result_fields:
            normalized_outputs.append(field_name)
            continue
        replacement = _closest_derived_name(field_name, result_fields)
        if not replacement and re.search(r"pct|percent|share|ratio|rate", field_name, re.I) and len(ratio_names) == 1:
            replacement = ratio_names[0]
        if not replacement and re.search(r"distinct|unique|cardinal", field_name, re.I):
            dc_names = [
                str(item.get("name", "")).strip()
                for item in measures
                if item.get("function") == "dc" and str(item.get("name", "")).strip()
            ]
            if len(dc_names) == 1:
                replacement = dc_names[0]
        if replacement:
            normalized_outputs.append(replacement)
    output_candidates = list(result_fields)
    if isinstance(analysis.get("time_bin"), dict):
        time_alias = str(analysis["time_bin"].get("alias", "")).strip()
        if time_alias:
            output_candidates.append(time_alias)
    for hint_name in shape_hints.get("output_fields", []):
        replacement = _closest_derived_name(hint_name, output_candidates)
        if replacement:
            normalized_outputs.append(replacement)
    if not normalized_outputs:
        normalized_outputs.extend(
            str(item).strip()
            for item in analysis.get("dimensions", [])
            if str(item).strip()
        )
        normalized_outputs.extend(_derived_names(analysis))
    analysis["output_fields"] = list(dict.fromkeys(normalized_outputs))
    # Concrete output and ordering declarations are analyst authority. Keep
    # unsupported identifiers intact so capability/contract validation declines
    # rather than silently replacing or dropping a requested key.
    from analyst_requirements import build_analyst_requirement_contract, parse_analyst_requirement_contract, _required_ordering
    owned_contract = parse_analyst_requirement_contract(requirement_contract or build_analyst_requirement_contract(question))
    if owned_contract is not None:
        captures = {item.output.casefold(): item.output for item in owned_contract.derivations if item.kind == "rex"}
        if owned_contract.ranking and owned_contract.dimensions and all(field in captures for field in owned_contract.dimensions):
            analysis["dimensions"] = [captures[field] for field in owned_contract.dimensions]
            analysis["output_fields"] = list(owned_contract.output_projection or owned_contract.required_outputs)
            event_counts = [item for item in measures if item["function"] == "count" and not item.get("field") and not item.get("condition")]
            requested_counts = [item for item in owned_contract.measures if item.function == "count" and not item.field]
            if len(event_counts) == len(requested_counts) == 1:
                event_counts[0]["name"] = requested_counts[0].name
        primary, ties = _required_ordering(owned_contract)
        if primary is not None or ties:
            owned_limit = dict(owned_contract.ranking).get("limit")
            fallback_limit = (plan.get("execution") or {}).get("row_limit", 100)
            first = primary or ((str(rankings[0].get("field", "")), str(rankings[0].get("direction", "desc"))) if rankings else None)
            numeric_keys = {item.value for item in owned_contract.required_literals if item.kind == "required_numeric_sort" and item.required}
            lexical_keys = {item.value for item in owned_contract.required_literals if item.kind == "required_lexical_sort" and item.required}
            if first is not None:
                analysis["ranking"] = [
                    {"field": field, "direction": direction,
                     "comparison": "num" if field in numeric_keys else "str" if field in lexical_keys else "auto",
                     "limit": owned_limit or fallback_limit}
                    for field, direction in [first, *ties]
                ]
    plan["analysis"] = analysis

    execution = plan.get("execution", {})
    if isinstance(execution, dict):
        # The question owns the time contract. Explicit ranges and all-time
        # phrases are preserved; otherwise every typed plan receives the same
        # bounded default as the legacy/tool path.
        from analyst_requirements import parse_analyst_requirement_contract

        parsed_requirement = parse_analyst_requirement_contract(
            requirement_contract
        )
        if parsed_requirement is not None:
            inferred_earliest = parsed_requirement.time.earliest
            inferred_latest = parsed_requirement.time.latest
        else:
            inferred_earliest, inferred_latest = infer_time_window(question)
        execution["earliest"] = inferred_earliest
        execution["latest"] = inferred_latest
        try:
            row_limit = int(execution.get("row_limit", 100))
        except (TypeError, ValueError):
            row_limit = 100
        execution["row_limit"] = min(max(row_limit, 1), MAX_ANALYTICAL_ROWS)
        plan["execution"] = execution
    return plan


def analytical_planner_mode() -> str:
    """Return the safe rollout mode; unknown values retain legacy behavior."""
    mode = str(os.getenv("AGTSMITH_ANALYTICAL_PLANNER_MODE", "prefer")).strip().lower()
    return mode if mode in ANALYTICAL_PLANNER_MODES else "observe"


def validate_planner_analytical_plan(
    question: str,
    raw_plan: Any,
    *,
    enforce_dataset_locks: bool = False,
    requirement_contract: Any = None,
) -> dict[str, Any]:
    """Validate the semantic/pre-binding plan produced by the planner.

    Required semantic predicates may still be represented by ``semantic_role``
    here.  A validation-only projection supplies that role as a synthetic field
    slot to the compiler-ready schema validator; the returned plan retains the
    explicit placeholder so only Phase 3 verified binding can resolve it.
    """
    required_measure_authority = _required_concrete_measure_authority(
        question,
        requirement_contract,
    )
    authority_ambiguities = _ambiguous_concrete_measure_authority(
        raw_plan,
        required_measure_authority,
    )
    normalized = normalize_analytical_plan_candidate(
        question,
        raw_plan,
        enforce_dataset_locks=enforce_dataset_locks,
        requirement_contract=requirement_contract,
    )
    authority_corrections = _measure_authority_corrections(
        question,
        requirement_contract,
        raw_plan,
        normalized,
    )
    normalized = _canonicalize_planner_semantic_placeholders(
        normalized,
        requirement_contract=requirement_contract,
        question=question,
    )
    parsed = parse_analytical_plan(normalized)
    validation_projection = _planner_validation_projection(normalized)
    valid, errors = validate_analytical_plan_contract(
        question,
        validation_projection,
        requirement_contract=requirement_contract,
    )
    output_bindings = _planner_output_binding_diagnostics(raw_plan, normalized, requirement_contract)
    if (output_bindings.get("declared_matches_requested")
            and output_bindings.get("unbound_declared_outputs")
            and "EXACT_OUTPUT_SCHEMA_MISMATCH" in errors):
        # Requested spelling can be correct while the dimension/measure slots
        # produce different names. Do not ask the model to change correct names.
        errors = ["PLAN_OUTPUT_BINDING_INCONSISTENCY" if item == "EXACT_OUTPUT_SCHEMA_MISMATCH" else item for item in errors]
    operator_source = _candidate_plan_dict(raw_plan) or {}
    operator_corrections = _canonicalize_predicate_operators(operator_source)
    if authority_ambiguities:
        errors = list(dict.fromkeys([*errors, *authority_ambiguities]))
        valid = False
    return {
        "present": raw_plan is not None,
        "valid": valid,
        "errors": errors,
        "dataset_locks": extract_explicit_dataset_locks(question),
        "analyst_requirement_contract": (
            requirement_contract.to_dict()
            if hasattr(requirement_contract, "to_dict")
            else requirement_contract
        ),
        "plan": parsed.to_dict() if parsed is not None else None,
        "authority_corrections": authority_corrections,
        "output_binding_diagnostics": output_bindings,
        "predicate_operator_corrections": operator_corrections,
    }


def _required_contract_predicates(question: str, requirement_contract: Any) -> list[dict[str, Any]]:
    from analyst_requirements import (
        build_analyst_requirement_contract,
        parse_analyst_requirement_contract,
    )

    contract = parse_analyst_requirement_contract(
        requirement_contract or build_analyst_requirement_contract(question)
    )
    if contract is None:
        return []
    return [
        {
            "semantic_role": item.semantic_role,
            "operator": item.operator,
            "value": item.value,
            "source": item.source,
            "required": item.required,
        }
        for item in contract.predicates
        if item.required
    ]


def _required_contract_predicate_groups(
    question: str,
    requirement_contract: Any,
) -> list[dict[str, Any]]:
    from analyst_requirements import (
        build_analyst_requirement_contract,
        parse_analyst_requirement_contract,
    )

    contract = parse_analyst_requirement_contract(
        requirement_contract or build_analyst_requirement_contract(question)
    )
    if contract is None:
        return []
    return [
        {
            "operator": group.operator,
            "members": [
                {
                    "semantic_role": member.semantic_role,
                    "operator": member.operator,
                    "value": deepcopy(member.value),
                    "source": member.source,
                    "required": member.required,
                }
                for member in group.members
                if member.required
            ],
        }
        for group in contract.predicate_groups
        if group.required
    ]


def _canonicalize_planner_semantic_placeholders(
    raw_plan: Any,
    *,
    requirement_contract: Any,
    question: str,
) -> Any:
    """Canonicalize only analyst-required predicates into explicit role slots."""
    from question_intelligence import canonical_semantic_role

    plan = _candidate_plan_dict(raw_plan)
    if plan is None:
        return raw_plan
    required = _required_contract_predicates(question, requirement_contract)
    required_groups = _required_contract_predicate_groups(question, requirement_contract)
    grouped_required = [
        member
        for group in required_groups
        for member in group.get("members", [])
        if isinstance(member, dict)
    ]
    required_by_signature = {
        (
            canonical_semantic_role(item.get("semantic_role", "")),
            str(item.get("operator", "")).strip().casefold(),
            str(item.get("value", "")).strip().casefold(),
        ): str(item.get("semantic_role", "")).strip()
        for item in [*required, *grouped_required]
        if str(item.get("semantic_role", "")).strip()
    }
    group_signatures = {
        (
            canonical_semantic_role(item.get("semantic_role", "")),
            str(item.get("operator", "")).strip().casefold(),
            json.dumps(item.get("value"), sort_keys=True, separators=(",", ":")).casefold(),
        )
        for item in grouped_required
    }

    def placeholder(predicate: Any) -> dict[str, Any] | None:
        if not isinstance(predicate, dict):
            return None
        item = deepcopy(predicate)
        field_name = str(item.get("field", "")).strip()
        role_name = str(item.get("semantic_role", "")).strip()
        signature_role = canonical_semantic_role(role_name or field_name)
        signature = (
            signature_role.casefold(),
            str(item.get("operator", "")).strip().casefold(),
            str(item.get("value", "")).strip().casefold(),
        )
        canonical_role = required_by_signature.get(signature, "")
        if not canonical_role:
            return item
        item.pop("field", None)
        item["semantic_role"] = canonical_role
        return item

    def is_group_member(predicate: dict[str, Any]) -> bool:
        role = canonical_semantic_role(
            predicate.get("semantic_role") or predicate.get("field") or ""
        )
        signature = (
            role.casefold(),
            str(predicate.get("operator", "")).strip().casefold(),
            json.dumps(
                predicate.get("value"), sort_keys=True, separators=(",", ":")
            ).casefold(),
        )
        return signature in group_signatures

    datasets = plan.get("datasets", [])
    datasets = datasets if isinstance(datasets, list) else []
    seen: set[tuple[str, str, str]] = set()
    for branch in datasets:
        if not isinstance(branch, dict):
            continue
        filters: list[dict[str, Any]] = []
        for raw_filter in branch.get("filters", []):
            item = placeholder(raw_filter)
            if item is None:
                continue
            if required_groups and is_group_member(item):
                continue
            role = str(item.get("semantic_role", "")).strip().casefold()
            key = (role, str(item.get("operator", "")).casefold(), str(item.get("value", "")).casefold())
            if role and key in seen:
                continue
            filters.append(item)
            if role:
                seen.add(key)
        branch["filters"] = filters

    analysis = plan.get("analysis", {})
    if isinstance(analysis, dict):
        retained: list[dict[str, Any]] = []
        for raw_predicate in analysis.get("pre_aggregation_predicates", []):
            item = placeholder(raw_predicate)
            if item is None:
                continue
            if required_groups and is_group_member(item):
                continue
            role = str(item.get("semantic_role", "")).strip().casefold()
            key = (role, str(item.get("operator", "")).casefold(), str(item.get("value", "")).casefold())
            if role and key in seen:
                continue
            retained.append(item)
            if role:
                seen.add(key)
        analysis["pre_aggregation_predicates"] = retained
        if required_groups:
            analysis["pre_aggregation_predicate_groups"] = deepcopy(required_groups)
            from spl_query_schema import BOOLEAN_ANALYTICAL_PLAN_VERSION

            plan["version"] = BOOLEAN_ANALYTICAL_PLAN_VERSION
        plan["analysis"] = analysis
    plan["datasets"] = datasets
    return plan


def _planner_validation_projection(raw_plan: Any) -> Any:
    """Project role slots to schema-valid identifiers without authorizing them."""
    plan = _candidate_plan_dict(raw_plan)
    if plan is None:
        return raw_plan

    def project(predicate: Any) -> Any:
        if not isinstance(predicate, dict):
            return predicate
        item = deepcopy(predicate)
        if not str(item.get("field", "")).strip():
            role = str(item.get("semantic_role", "")).strip()
            if role:
                item["field"] = role
        return item

    for branch in plan.get("datasets", []):
        if isinstance(branch, dict) and isinstance(branch.get("filters"), list):
            branch["filters"] = [project(item) for item in branch["filters"]]
    analysis = plan.get("analysis", {})
    if isinstance(analysis, dict):
        for key in ("pre_aggregation_predicates", "post_aggregation_predicates"):
            if isinstance(analysis.get(key), list):
                analysis[key] = [project(item) for item in analysis[key]]
        if isinstance(analysis.get("pre_aggregation_predicate_groups"), list):
            for group in analysis["pre_aggregation_predicate_groups"]:
                if isinstance(group, dict) and isinstance(group.get("members"), list):
                    group["members"] = [project(item) for item in group["members"]]
        measures = analysis.get("measures", [])
        if isinstance(measures, list):
            for measure in measures:
                if isinstance(measure, dict) and isinstance(measure.get("condition"), dict):
                    measure["condition"] = project(measure["condition"])
    return plan


def _indexes_from_binding(field_bind: dict[str, Any]) -> list[str]:
    explicit = field_bind.get("indexes")
    if isinstance(explicit, list):
        values = [
            str(item).strip()
            for item in explicit
            if str(item).strip() and "*" not in str(item)
        ]
        if values:
            return list(dict.fromkeys(values))
    expression = str(field_bind.get("index_expr", ""))
    matches = re.findall(
        r'index\s*=\s*(?:"([^"]+)"|\'([^\']+)\'|([A-Za-z0-9_.:-]+))',
        expression,
        flags=re.IGNORECASE,
    )
    return list(
        dict.fromkeys(
            next((part for part in match if part), "").strip()
            for match in matches
            if any(match)
        )
    )


def _profile_aliases_for_field(field_name: str) -> tuple[str, ...]:
    """Resolve one plan field without crossing ambiguous role boundaries."""
    name = str(field_name or "").strip()
    lowered = name.casefold()
    if lowered in {"dest", "dest_ip", "destip", "destinationip", "destination_ip"}:
        return ROLE_GROUP_ALIASES["dest_ip"]
    if lowered in {"host", "hostname", "computer", "dvc", "device"}:
        return ("host", "hostname", "computer", "dvc", "device")
    return ROLE_GROUP_ALIASES.get(name, (name,))


def _bound_requirement_contract(question: str, supplied: Any):
    """Consume ingest authority once; malformed supplied state cannot reparse."""
    import hashlib
    from analyst_requirements import build_analyst_requirement_contract, parse_analyst_requirement_contract
    contract = (build_analyst_requirement_contract(question) if supplied is None
                else parse_analyst_requirement_contract(supplied))
    if (contract is None or contract.population_authority.question_sha256 !=
            hashlib.sha256(question.encode()).hexdigest()):
        raise AnalyticalPlanCompileError('requirement_contract_question_mismatch')
    return contract


def bind_analytical_plan(
    question: str,
    raw_plan: Any,
    *,
    field_bind: dict[str, Any] | None = None,
    field_strategy: dict[str, Any] | None = None,
    requirement_contract: Any = None,
) -> AnalyticalPlan:
    """Bind unresolved dataset/field slots without changing explicit question locks."""
    contract = _bound_requirement_contract(question, requirement_contract)
    parsed = parse_analytical_plan(normalize_analytical_plan_candidate(
        question, raw_plan, requirement_contract=contract))
    if parsed is None:
        raise AnalyticalPlanCompileError("analytical_plan_missing_or_malformed")
    plan = deepcopy(parsed)
    binding = field_bind if isinstance(field_bind, dict) else {}
    locks = extract_explicit_dataset_locks(question)
    locked_indexes = locks["indexes"]
    locked_sourcetypes = locks["sourcetypes"]
    bound_indexes = _indexes_from_binding(binding)
    bound_sourcetype = str(binding.get("sourcetype", "")).strip()
    candidate_domains = [
        {
            "index": str(item.get("index", "")).strip(),
            "sourcetype": str(item.get("sourcetype", "")).strip(),
        }
        for item in binding.get("candidate_domains", [])
        if isinstance(item, dict)
        and str(item.get("index", "")).strip()
        and str(item.get("sourcetype", "")).strip()
    ]

    if locked_indexes:
        target_indexes = locked_indexes
    else:
        target_indexes = bound_indexes
    if len(locked_sourcetypes) == 1:
        target_sourcetype = locked_sourcetypes[0]
    elif len(locked_sourcetypes) > 1:
        # Multi-branch locks are already paired in the typed plan. Never collapse
        # them to the first sourcetype while binding unresolved environment slots.
        target_sourcetype = ""
    else:
        target_sourcetype = bound_sourcetype

    rebound: list[DatasetBranch] = []
    for position, branch in enumerate(plan.datasets):
        unresolved_index = (
            branch.index in {"", "*"}
            or "*" in branch.index
        )
        if (
            unresolved_index
            and not locked_indexes
            and candidate_domains
        ):
            domain = next(
                (
                    item
                    for item in candidate_domains
                    if branch.sourcetype
                    and item["sourcetype"].casefold()
                    == branch.sourcetype.casefold()
                ),
                candidate_domains[min(position, len(candidate_domains) - 1)],
            )
            rebound.append(
                DatasetBranch(
                    index=domain["index"],
                    sourcetype=domain["sourcetype"],
                    platform=branch.platform,
                    filters=deepcopy(branch.filters),
                )
            )
            continue
        indexes = target_indexes if unresolved_index and target_indexes else [branch.index]
        for index_name in indexes:
            rebound.append(
                DatasetBranch(
                    index=index_name,
                    sourcetype=branch.sourcetype or target_sourcetype,
                    platform=branch.platform,
                    filters=deepcopy(branch.filters),
                )
            )
    plan.datasets = normalize_dataset_branches(rebound)
    strategy = deepcopy(field_strategy) if isinstance(field_strategy, dict) else {}
    profile_native_fields = [
        str(item).strip()
        for item in binding.get("profile_native_fields", [])
        if str(item).strip()
    ]
    if profile_native_fields:
        roles = strategy.get("roles", {})
        roles = deepcopy(roles) if isinstance(roles, dict) else {}
        profile_by_lower = {
            field_name.casefold(): field_name
            for field_name in profile_native_fields
        }
        referenced = set(plan.dimensions)
        for measure in plan.measures:
            if str(measure.get("field", "")).strip():
                referenced.add(str(measure.get("field", "")).strip())
            condition = measure.get("condition")
            if isinstance(condition, dict) and str(condition.get("field", "")).strip():
                referenced.add(str(condition.get("field", "")).strip())
        for intersection in plan.intersections:
            referenced.update(
                str(item).strip()
                for item in intersection.get("fields", [])
                if str(item).strip()
            )
        for branch in plan.datasets:
            for predicate in branch.filters:
                if str(predicate.get("field", "")).strip():
                    referenced.add(str(predicate.get("field", "")).strip())
        for role_name in referenced:
            aliases = _profile_aliases_for_field(role_name)
            if str(role_name).casefold() in {"method", "http_method", "verb"}:
                # Phase 3: profile names are candidates, never authoritative
                # HTTP-method bindings without scoped live value evidence.
                continue
            trusted = [
                profile_by_lower[alias.casefold()]
                for alias in aliases
                if alias.casefold() in profile_by_lower
            ]
            if not trusted:
                continue
            existing = roles.get(role_name, {})
            existing = deepcopy(existing) if isinstance(existing, dict) else {}
            existing["trusted_fields"] = list(dict.fromkeys(trusted))
            existing["classification"] = (
                "native" if len(trusted) == 1 else "alias_coalesce"
            )
            roles[role_name] = existing
        strategy["roles"] = roles
        strategy["trusted_fields"] = list(
            dict.fromkeys(
                [
                    *[
                        str(item)
                        for item in strategy.get("trusted_fields", [])
                        if str(item).strip()
                    ],
                    *profile_native_fields,
                ]
            )
        )
    literal_fields = {measure.field for measure in contract.measures
                      if measure.field_is_literal and measure.field}
    plan = apply_analytical_field_bindings(plan, strategy, literal_fields=literal_fields)
    valid, errors = validate_analytical_plan_contract(
        question,
        plan,
        field_strategy=strategy,
        requirement_contract=contract,
    )
    if not valid:
        raise AnalyticalPlanCompileError(";".join(errors))
    return plan


def compile_bound_analytical_plan(
    question: str,
    raw_plan: Any,
    *,
    intent: str = "",
    field_bind: dict[str, Any] | None = None,
    field_strategy: dict[str, Any] | None = None,
    require_supported: bool = False,
    requirement_contract: Any = None,
) -> dict[str, Any]:
    """Bind and compile one validated plan into bounded read-only tool arguments."""
    contract = _bound_requirement_contract(question, requirement_contract)
    plan = bind_analytical_plan(
        question,
        raw_plan,
        field_bind=field_bind,
        field_strategy=field_strategy,
        requirement_contract=contract,
    )
    from spl_field_strategy import verified_normalization_outputs

    from intent_scope import (
        authoritative_index_inventory_plan,
        authoritative_scalar_plan,
        reconcile_dataset_scope,
    )
    reconciled, scope_changes = reconcile_dataset_scope(
        contract, plan.to_dict(),
    )
    scalar_plan = authoritative_scalar_plan(contract, field_strategy=field_strategy)
    if scalar_plan is not None:
        scope_changes.append({'authority': 'REQUIREMENT_DERIVED',
                              'reason': 'preserve_scalar_measure_and_population_after_binding'})
        reconciled = scalar_plan
        if contract.coverage_request:
            from coverage_runtime import resolve_coverage
            proof = resolve_coverage(contract, field_strategy=field_strategy)['proof']
            scope_changes[-1].update(authority=proof.get('authority', 'COVERAGE_CERTIFICATE'),
                reason='preserve_verified_population_after_binding', coverage_authority=proof)
    else:
        inventory_plan = authoritative_index_inventory_plan(contract)
        if inventory_plan is not None:
            scope_changes.append({'authority': 'REQUIREMENT_DERIVED',
                                  'reason': 'preserve_ranked_non_internal_index_inventory'})
            reconciled = inventory_plan
    plan = parse_analytical_plan(reconciled)

    candidate = analytical_plan_to_tool_args(
        plan,
        intent=intent,
        require_supported=require_supported,
        verified_normalization_outputs=verified_normalization_outputs(field_strategy),
    )
    candidate["source"] = "analytical_plan_compiler"
    candidate["scope_reconciliation"] = scope_changes
    candidate["reason"] = "validated_bound_analytical_plan"
    candidate["analytical_planner_mode"] = analytical_planner_mode()
    return candidate
