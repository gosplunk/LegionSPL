#!/usr/bin/env python3
"""Offline public oracles for deterministic ISO single-day time boundaries."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from analyst_requirements import (
    build_analyst_requirement_contract,
    validate_plan_requirements,
)
from spl_plan_compiler import analytical_plan_to_tool_args
from spl_plan_migration import validate_planner_analytical_plan


ROOT = Path(__file__).resolve().parents[1]
ORACLES = ROOT / "benchmarks" / "single_day_absolute_v1_oracles.json"


def _base_plan() -> dict[str, Any]:
    return {
        "version": "1.0",
        "datasets": [{"index": "main", "sourcetype": "synthetic:events", "filters": []}],
        "normalizations": [],
        "analysis": {
            "dimensions": [],
            "measures": [{"name": "events", "function": "count"}],
            "pre_aggregation_predicates": [],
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


def evaluate_case(case: dict[str, Any]) -> dict[str, Any]:
    question = str(case["question"])
    contract = build_analyst_requirement_contract(question)
    unsupported = [
        item.value
        for item in contract.required_literals
        if item.required and item.kind == "unsupported_time_expression"
    ]
    expected = str(case["expected"])
    findings: list[str] = []
    if expected == "unsupported":
        if unsupported != [str(case["reason"])]:
            findings.append(f"unsupported_reason_mismatch:{unsupported!r}")
        report = validate_plan_requirements(contract, _base_plan())
        if "TIME_EXPRESSION_UNSUPPORTED" not in report.get("failures", []):
            findings.append("unsupported_time_not_blocked")
    else:
        if unsupported:
            findings.append(f"unexpected_unsupported_time:{unsupported!r}")
        expected_source = "default" if expected == "default" else "analyst_text"
        if contract.time.source != expected_source:
            findings.append(f"time_source_mismatch:{contract.time.source}")
        for key in ("earliest", "latest"):
            actual = getattr(contract.time, key)
            wanted = str(case[key])
            if actual != wanted:
                findings.append(f"{key}_mismatch:{actual}:{wanted}")
        expected_roles = {str(item) for item in case.get("roles", [])}
        actual_roles = {item.semantic_role for item in contract.predicates}
        if not expected_roles.issubset(actual_roles):
            findings.append(f"missing_roles:{sorted(expected_roles - actual_roles)!r}")
        if "predicate_group_count" in case and len(contract.predicate_groups) != int(case["predicate_group_count"]):
            findings.append(
                f"predicate_group_count_mismatch:{len(contract.predicate_groups)}:{case['predicate_group_count']}"
            )
        if not expected_roles and "predicate_group_count" not in case:
            status = validate_planner_analytical_plan(
                question,
                _base_plan(),
                requirement_contract=contract,
            )
            if not status.get("valid"):
                findings.append("plan_invalid:" + ";".join(status.get("errors", [])))
            else:
                args = analytical_plan_to_tool_args(
                    status["plan"],
                    require_supported=True,
                )["tool_args"]
                for key in ("earliest", "latest"):
                    actual = args[f"{key}_time"]
                    wanted = str(case[key])
                    if actual != wanted:
                        findings.append(f"tool_{key}_mismatch:{actual}:{wanted}")
    return {"id": str(case["id"]), "passed": not findings, "findings": findings}


def main() -> int:
    cases = json.loads(ORACLES.read_text(encoding="utf-8"))
    results = [evaluate_case(case) for case in cases]
    passed = sum(item["passed"] for item in results)
    print(f"Single-Day Absolute V1 oracles: {passed}/{len(results)} passed")
    for result in results:
        if not result["passed"]:
            print(f"FAIL {result['id']}: {';'.join(result['findings'])}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
