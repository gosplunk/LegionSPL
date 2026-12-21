#!/usr/bin/env python3
"""Offline public oracle runner for bounded cross-role Boolean V1."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

from analyst_requirements import (
    build_analyst_requirement_contract,
    evaluate_candidate_requirements,
)
from spl_plan_compiler import compile_analytical_plan
from spl_plan_migration import validate_planner_analytical_plan


ROOT = Path(__file__).resolve().parents[1]
ORACLES = ROOT / "benchmarks" / "boolean_v1_oracles.json"


def _plan(predicates: list[dict]) -> dict:
    return {
        "version": "1.1",
        "datasets": [
            {
                "index": "synthetic",
                "sourcetype": "synthetic:boolean",
                "filters": [],
            }
        ],
        "normalizations": [],
        "analysis": {
            "dimensions": [],
            "measures": [{"function": "count", "name": "events"}],
            "pre_aggregation_predicates": predicates,
            "post_aggregation_predicates": [],
            "time_bin": None,
            "ratios": [],
            "intersections": [],
            "ranking": [],
            "output_fields": ["events"],
            "unresolved_requirements": [],
        },
        "execution": {
            "earliest": "-7d",
            "latest": "now",
            "row_limit": 100,
            "materialization": "bounded",
        },
    }


def _predicate_payload(predicate: object) -> dict:
    return {
        "semantic_role": str(getattr(predicate, "semantic_role")),
        "operator": str(getattr(predicate, "operator")),
        "value": deepcopy(getattr(predicate, "value")),
    }


def _run_case(case: dict) -> tuple[bool, str]:
    question = str(case["question"])
    contract = build_analyst_requirement_contract(question)
    unsupported = any(
        item.kind == "unsupported_boolean_expression"
        for item in contract.required_literals
    )
    if bool(case.get("expected_unsupported")):
        if not unsupported:
            return False, "unsupported_not_reported"
        if contract.predicates or contract.predicate_groups:
            return False, "unsupported_predicate_leakage"
        non_boolean_literals = [
            item for item in contract.required_literals
            if item.kind != "unsupported_boolean_expression"
        ]
        if non_boolean_literals:
            return False, "unsupported_literal_leakage"
        if "expected_domain_hints" in case and list(contract.domain_hints) != list(
            case["expected_domain_hints"]
        ):
            return False, f"domain_hint_mismatch:{list(contract.domain_hints)!r}"
        if "expected_indexes" in case and list(contract.dataset_locks.indexes) != list(
            case["expected_indexes"]
        ):
            return False, f"index_mismatch:{list(contract.dataset_locks.indexes)!r}"
        expected_time = case.get("expected_time")
        if isinstance(expected_time, dict) and (
            contract.time.earliest != expected_time.get("earliest")
            or contract.time.latest != expected_time.get("latest")
        ):
            return False, f"time_mismatch:{contract.time!r}"
        if "expected_measures" in case and [
            item.function for item in contract.measures
        ] != list(case["expected_measures"]):
            return False, f"measure_mismatch:{contract.measures!r}"
        if "expected_outputs" in case and list(contract.required_outputs) != list(
            case["expected_outputs"]
        ):
            return False, f"output_mismatch:{list(contract.required_outputs)!r}"
        return True, "ok"
    if unsupported:
        return False, "unexpected_unsupported"

    expected_groups = [list(item) for item in case.get("expected_groups", [])]
    actual_groups = [
        [member.semantic_role for member in group.members]
        for group in contract.predicate_groups
    ]
    if actual_groups != expected_groups:
        return False, f"group_mismatch:{actual_groups!r}"
    expected_top = list(case.get("expected_top_roles", []))
    actual_top = [item.semantic_role for item in contract.predicates]
    if expected_top and actual_top != expected_top:
        return False, f"top_role_mismatch:{actual_top!r}"
    expected_flat = case.get("expected_flat")
    if expected_flat is not None:
        actual_flat = [
            {
                "semantic_role": item.semantic_role,
                "operator": item.operator,
                "value": item.value,
            }
            for item in contract.predicates
        ]
        if actual_flat != expected_flat:
            return False, f"flat_mismatch:{actual_flat!r}"
        return True, "ok"

    predicates = [_predicate_payload(item) for item in contract.predicates]
    predicates.extend(
        _predicate_payload(member)
        for group in contract.predicate_groups
        for member in group.members
    )
    status = validate_planner_analytical_plan(
        question,
        _plan(predicates),
        requirement_contract=contract,
    )
    if not status.get("valid"):
        return False, "plan_invalid:" + ";".join(status.get("errors", []))
    bound = deepcopy(status["plan"])
    for predicate in bound["analysis"].get("pre_aggregation_predicates", []):
        if "semantic_role" in predicate:
            predicate["field"] = predicate.pop("semantic_role")
    for group in bound["analysis"].get("pre_aggregation_predicate_groups", []):
        for predicate in group.get("members", []):
            predicate["field"] = predicate.pop("semantic_role")
    query = compile_analytical_plan(bound)
    report = evaluate_candidate_requirements(
        contract,
        {"query": query},
        analytical_plan=bound,
        allow_unverified_semantic_aliases=True,
    )
    if not report.get("passed"):
        return False, "compiled_requirement_failure:" + ";".join(report.get("failures", []))
    mutated = query.replace(" OR ", " AND ", 1)
    mutation_report = evaluate_candidate_requirements(
        contract,
        {"query": mutated},
        analytical_plan=bound,
        allow_unverified_semantic_aliases=True,
    )
    if mutation_report.get("passed"):
        return False, "or_to_and_mutation_retained"
    return True, "ok"


def main() -> int:
    payload = json.loads(ORACLES.read_text(encoding="utf-8"))
    failures: list[str] = []
    cases = payload.get("cases", [])
    for case in cases:
        ok, reason = _run_case(case)
        label = str(case.get("id", "unknown"))
        print(f"{'PASS' if ok else 'FAIL'} {label}: {reason}")
        if not ok:
            failures.append(f"{label}:{reason}")
    print(f"Boolean V1 oracles: {len(cases) - len(failures)}/{len(cases)}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
