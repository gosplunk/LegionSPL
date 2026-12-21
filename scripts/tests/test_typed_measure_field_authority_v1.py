#!/usr/bin/env python3
"""Focused regressions for analyst-owned sum/avg measure fields."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from analyst_requirements import (  # noqa: E402
    build_analyst_requirement_contract,
    validate_plan_requirements,
)
from spl_plan_compiler import analytical_plan_to_tool_args  # noqa: E402
from spl_plan_migration import normalize_analytical_plan_candidate  # noqa: E402
from spl_semantic_coverage import evaluate_semantic_coverage  # noqa: E402


def _plan(function: str, field: str, *, name: str = "measure_value") -> dict:
    return {
        "version": "1.0",
        "datasets": [{"index": "main", "sourcetype": "metrics", "filters": []}],
        "normalizations": [],
        "analysis": {
            "dimensions": ["dest_ip"],
            "measures": [{"name": name, "function": function, "field": field}],
            "post_aggregation_predicates": [],
            "time_bin": None,
            "ratios": [],
            "intersections": [],
            "ranking": [],
            "output_fields": ["dest_ip", name],
            "unresolved_requirements": [],
        },
        "execution": {
            "earliest": "-7d",
            "latest": "now",
            "row_limit": 100,
            "materialization": "bounded",
        },
    }


def _coverage(question: str, plan: dict) -> dict:
    return evaluate_semantic_coverage(
        question=question,
        analytical_plan=plan,
        query_args=analytical_plan_to_tool_args(plan)["tool_args"],
        requirement_contract=build_analyst_requirement_contract(question),
    )


class TypedMeasureFieldAuthorityV1Tests(unittest.TestCase):
    def test_sum_and_avg_fields_are_immutable_contract_state(self) -> None:
        cases = (
            ("Sum bytes by destination IP.", "sum", "bytes"),
            ("Sum of bytes by destination IP.", "sum", "bytes"),
            ("Average duration by destination IP.", "avg", "duration"),
            ("avg(duration) by destination IP.", "avg", "duration"),
        )
        for question, function, field in cases:
            with self.subTest(question=question):
                measure = build_analyst_requirement_contract(question).measures[0]
                self.assertEqual((measure.function, measure.field), (function, field))

    def test_clause_boundary_preserves_field_before_exclusion(self) -> None:
        contract = build_analyst_requirement_contract(
            "Sum bytes excluding users SYSTEM and svc_backup."
        )
        self.assertEqual((contract.measures[0].function, contract.measures[0].field), ("sum", "bytes"))
        self.assertEqual(contract.predicates[0].operator, "not_in")

    def test_wrong_field_and_wrong_function_are_rejected(self) -> None:
        sum_contract = build_analyst_requirement_contract("Sum bytes by destination IP.")
        wrong_field = _plan("sum", "duration")
        self.assertIn(
            "REQUIRED_MEASURE_MISSING:sum:bytes",
            validate_plan_requirements(sum_contract, wrong_field)["failures"],
        )
        self.assertIn("measure:sum:bytes", _coverage("Sum bytes by destination IP.", wrong_field)["recoverable_gaps"])

        wrong_function = _plan("avg", "bytes")
        self.assertIn(
            "REQUIRED_MEASURE_MISSING:sum:bytes",
            validate_plan_requirements(sum_contract, wrong_function)["failures"],
        )
        self.assertIn("measure:sum:bytes", _coverage("Sum bytes by destination IP.", wrong_function)["recoverable_gaps"])

        avg_wrong_field = _plan("avg", "bytes")
        self.assertIn(
            "measure:avg:duration",
            _coverage("Average duration by destination IP.", avg_wrong_field)["recoverable_gaps"],
        )

    def test_correct_field_is_alias_independent(self) -> None:
        for name in ("total_bytes", "bytes_sum"):
            report = _coverage("Sum bytes by destination IP.", _plan("sum", "bytes", name=name))
            self.assertTrue(report["passed"], report["hard_failures"])

    def test_fieldless_wildcard_does_not_accept_an_arbitrary_field(self) -> None:
        report = _coverage("Show the sum.", _plan("sum", "duration"))
        self.assertFalse(report["passed"])
        self.assertIn("measure:sum:*", report["recoverable_gaps"])

    def test_planner_normalization_restores_explicit_measure_field(self) -> None:
        candidate = _plan("sum", "duration")
        normalized = normalize_analytical_plan_candidate(
            "Sum bytes by destination IP.", candidate
        )
        measures = normalized["analysis"]["measures"]
        self.assertTrue(
            any(item.get("function") == "sum" and item.get("field") == "bytes" for item in measures)
        )

    def test_count_dc_and_scalar_aggregates_preserve_authoritative_measure(self) -> None:
        count = build_analyst_requirement_contract("Count events by destination IP.")
        distinct = build_analyst_requirement_contract("Count distinct users by destination IP.")
        minimum = build_analyst_requirement_contract("Return min of duration by destination IP.")
        self.assertEqual((count.measures[0].function, count.measures[0].field), ("count", ""))
        self.assertEqual(
            [(item.function, item.field) for item in distinct.measures],
            [("dc", "user")],
        )
        self.assertEqual((minimum.measures[0].function, minimum.measures[0].field), ("min", "duration"))


if __name__ == "__main__":
    unittest.main()
