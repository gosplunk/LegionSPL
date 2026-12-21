#!/usr/bin/env python3
"""Public offline oracles for Explicit Scalar Aggregate Requirement V1."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from analyst_requirements import (
    _unsupported_requirement_failures,
    build_analyst_requirement_contract,
    validate_plan_requirements,
)
from spl_plan_compiler import (
    DETERMINISTIC_PLAN_UNSUPPORTED,
    assess_analytical_plan_capability,
)


ROOT = Path(__file__).resolve().parents[1]
ORACLES = ROOT / "benchmarks" / "scalar_aggregate_requirement_v1_oracles.json"


def _plan(
    function: str,
    field: str,
    dimensions: list[str],
    predicates: list[dict[str, Any]],
) -> dict[str, Any]:
    name = f"{field}_{function}"
    return {
        "version": "1.1",
        "datasets": [{"index": "main", "sourcetype": "synthetic:events", "filters": []}],
        "normalizations": [],
        "analysis": {
            "dimensions": dimensions,
            "measures": [{"name": name, "function": function, "field": field}],
            "pre_aggregation_predicates": predicates,
            "pre_aggregation_predicate_groups": [],
            "post_aggregation_predicates": [],
            "time_bin": None,
            "ratios": [],
            "intersections": [],
            "ranking": [],
            "output_fields": [*dimensions, name],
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
    contract = build_analyst_requirement_contract(str(case["question"]))
    findings: list[str] = []
    expected_unsupported = str(case.get("unsupported", ""))
    if case.get("no_measures") and contract.measures:
        findings.append(f"unexpected_measures:{[(item.function, item.field) for item in contract.measures]!r}")
    if case.get("no_function") and any(
        item.function == case["no_function"] for item in contract.measures
    ):
        findings.append(f"unexpected_function:{case['no_function']}")
    if "earliest" in case and contract.time.earliest != case["earliest"]:
        findings.append(f"earliest_mismatch:{contract.time.earliest}:{case['earliest']}")
    if "function" in case:
        signature = [(item.function, item.field) for item in contract.measures]
        expected = [(str(case["function"]), str(case["field"]))]
        if signature != expected:
            findings.append(f"measure_mismatch:{signature!r}:{expected!r}")
        dimensions = list(contract.dimensions)
        if dimensions != list(case.get("dimensions", [])):
            findings.append(f"dimensions_mismatch:{dimensions!r}:{case.get('dimensions', [])!r}")
        predicates = [
            {
                "field": item.semantic_role,
                "operator": item.operator,
                "value": item.value,
            }
            for item in contract.predicates
        ]
        plan = _plan(
            str(case["function"]),
            str(case["field"]),
            list(case.get("dimensions", [])),
            predicates,
        )
        if not expected_unsupported:
            plan_report = validate_plan_requirements(contract, plan)
            if not plan_report["passed"]:
                findings.append("plan_authority:" + ",".join(plan_report["failures"]))
        capability = assess_analytical_plan_capability(plan)
        if capability.status != DETERMINISTIC_PLAN_UNSUPPORTED:
            findings.append(f"capability_mismatch:{capability.status}")
        if capability.reason_code != "MEASURE_FUNCTION_WRITER_REQUIRED":
            findings.append(f"capability_reason_mismatch:{capability.reason_code}")
    actual_unsupported = _unsupported_requirement_failures(contract)
    if expected_unsupported and expected_unsupported not in actual_unsupported:
        findings.append(f"unsupported_missing:{expected_unsupported}:{actual_unsupported!r}")
    return {"id": str(case["id"]), "passed": not findings, "findings": findings}


def main() -> int:
    cases = json.loads(ORACLES.read_text(encoding="utf-8"))
    results = [evaluate_case(case) for case in cases]
    passed = sum(item["passed"] for item in results)
    print(f"Scalar Aggregate Requirement V1 oracles: {passed}/{len(results)} passed")
    for result in results:
        if not result["passed"]:
            print(f"FAIL {result['id']}: {';'.join(result['findings'])}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
