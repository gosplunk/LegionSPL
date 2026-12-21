#!/usr/bin/env python3
"""Public offline oracles for Explicit Output Projection / Dimension Capture V1."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from analyst_requirements import build_analyst_requirement_contract, validate_plan_requirements
from spl_plan_compiler import DETERMINISTIC_PLAN_SUPPORTED, assess_analytical_plan_capability


ROOT = Path(__file__).resolve().parents[1]
ORACLES = ROOT / "benchmarks" / "output_projection_requirement_v1_oracles.json"


def _plan(outputs: list[str], predicates: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "version": "1.1",
        "datasets": [{"index": "main", "sourcetype": "synthetic:events", "filters": []}],
        "normalizations": [],
        "analysis": {
            "dimensions": [], "measures": [],
            "pre_aggregation_predicates": predicates or [],
            "pre_aggregation_predicate_groups": [],
            "post_aggregation_predicates": [], "time_bin": None,
            "ratios": [], "intersections": [], "ranking": [],
            "output_fields": outputs, "unresolved_requirements": [],
        },
        "execution": {"earliest": "-7d", "latest": "now", "row_limit": 100, "materialization": "bounded"},
    }


def evaluate_case(case: dict[str, Any]) -> dict[str, Any]:
    contract = build_analyst_requirement_contract(str(case["question"]))
    findings: list[str] = []
    outputs = list(case.get("outputs", []))
    if list(contract.required_outputs) != outputs:
        findings.append(f"outputs:{list(contract.required_outputs)!r}:{outputs!r}")
    if contract.dimensions:
        findings.append(f"unexpected_dimensions:{list(contract.dimensions)!r}")
    if contract.measures:
        findings.append(f"unexpected_measures:{[item.function for item in contract.measures]!r}")
    if "earliest" in case and contract.time.earliest != case["earliest"]:
        findings.append(f"earliest:{contract.time.earliest}:{case['earliest']}")
    if "latest" in case and contract.time.latest != case["latest"]:
        findings.append(f"latest:{contract.time.latest}:{case['latest']}")
    if case.get("predicate_group") and not any(
        group.operator == case["predicate_group"] for group in contract.predicate_groups
    ):
        findings.append("missing_predicate_group")
    expected_predicates = [tuple(item) for item in case.get("predicates", [])]
    actual_predicates = [(item.semantic_role, item.operator, item.value) for item in contract.predicates]
    if expected_predicates and actual_predicates != expected_predicates:
        findings.append(f"predicates:{actual_predicates!r}:{expected_predicates!r}")
    if outputs and "earliest" not in case and not case.get("predicate_group"):
        predicates = [
            {"field": item.semantic_role, "operator": item.operator, "value": item.value}
            for item in contract.predicates
        ]
        plan = _plan(outputs, predicates)
        report = validate_plan_requirements(contract, plan, allow_unverified_semantic_aliases=True)
        if not report["passed"]:
            findings.append("plan_authority:" + ",".join(report["failures"]))
        capability = assess_analytical_plan_capability(plan)
        if capability.status != DETERMINISTIC_PLAN_SUPPORTED or capability.families != ("output_table",):
            findings.append(f"capability:{capability.status}:{capability.families!r}")
    return {"id": str(case["id"]), "passed": not findings, "findings": findings}


def main() -> int:
    results = [evaluate_case(case) for case in json.loads(ORACLES.read_text(encoding="utf-8"))]
    passed = sum(item["passed"] for item in results)
    print(f"Output Projection Requirement V1 oracles: {passed}/{len(results)} passed")
    for result in results:
        if not result["passed"]:
            print(f"FAIL {result['id']}: {';'.join(result['findings'])}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
