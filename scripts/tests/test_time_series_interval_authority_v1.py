#!/usr/bin/env python3
"""Focused regressions for explicit analyst-owned time-series intervals."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from analyst_requirements import (  # noqa: E402
    build_analyst_requirement_contract,
    evaluate_candidate_requirements,
    validate_plan_requirements,
)
from question_intelligence import infer_analytical_shape_hints  # noqa: E402
from spl_plan_compiler import analytical_plan_to_tool_args  # noqa: E402
from spl_semantic_coverage import build_coverage_spec  # noqa: E402


def _time_series_plan(span: str) -> dict:
    return {
        "version": "1.0",
        "datasets": [{"index": "web", "sourcetype": "access_combined", "filters": []}],
        "normalizations": [],
        "analysis": {
            "dimensions": [],
            "measures": [{"name": "events", "function": "count"}],
            "post_aggregation_predicates": [],
            "time_bin": {"field": "_time", "span": span, "alias": "bucket"},
            "ratios": [],
            "intersections": [],
            "ranking": [],
            "output_fields": ["bucket", "events"],
            "unresolved_requirements": [],
        },
        "execution": {"earliest": "-7d", "latest": "now", "row_limit": 100, "materialization": "bounded"},
    }


class TimeSeriesIntervalAuthorityV1Tests(unittest.TestCase):
    def test_explicit_minute_interval_is_contract_authority_distinct_from_window(self) -> None:
        contract = build_analyst_requirement_contract(
            "Count events over the last 24 hours in 15-minute intervals."
        )
        self.assertEqual(contract.time.earliest, "-24h")
        self.assertEqual(contract.time.latest, "now")
        self.assertEqual(contract.time.time_bin, "15m")
        self.assertEqual(contract.measures[0].function, "count")

    def test_supported_minute_forms_and_default_span_are_distinct(self) -> None:
        self.assertEqual(infer_analytical_shape_hints("Count events in 1-minute interval.")["time_bin"], "1m")
        self.assertEqual(infer_analytical_shape_hints("Count events in 5-minute intervals.")["time_bin"], "5m")
        self.assertEqual(infer_analytical_shape_hints("Count events in 30-minute intervals.")["time_bin"], "30m")
        self.assertEqual(build_analyst_requirement_contract("Count events over time.").time.time_bin, "1h")

    def test_non_interval_durations_do_not_create_a_bin(self) -> None:
        for question in (
            "Count events in the last 15 minutes.",
            "Find a 15-minute search window.",
            "Find a 15-minute timeout.",
            "Find a 15-minute session duration.",
        ):
            self.assertEqual(infer_analytical_shape_hints(question)["time_bin"], "", question)

    def test_invalid_explicit_interval_fails_closed(self) -> None:
        contract = build_analyst_requirement_contract("Count events in 0-minute intervals.")
        self.assertTrue(
            any(
                item.kind == "unsupported_time_expression"
                and item.value == "invalid_time_series_interval"
                for item in contract.required_literals
            )
        )

    def test_plan_and_candidate_query_reject_wrong_explicit_span(self) -> None:
        question = "Count events in 15-minute intervals."
        contract = build_analyst_requirement_contract(question)
        wrong_plan = _time_series_plan("1h")
        self.assertIn(
            "REQUIRED_TIME_BIN_MISMATCH:15m",
            validate_plan_requirements(contract, wrong_plan)["failures"],
        )
        correct_plan = _time_series_plan("15m")
        self.assertTrue(validate_plan_requirements(contract, correct_plan)["passed"])
        wrong_query = analytical_plan_to_tool_args(wrong_plan)["tool_args"]
        report = evaluate_candidate_requirements(contract, wrong_query, analytical_plan=wrong_plan)
        self.assertIn("REQUIRED_TIME_BIN_MISMATCH:15m", report["failures"])

    def test_exact_scalar_shape_allows_only_declared_time_bin_dimension(self) -> None:
        contract = build_analyst_requirement_contract(
            "Count events in index=web over time over the last hour."
        )
        plan = _time_series_plan("1h")
        plan["execution"]["earliest"] = "-1h"
        self.assertTrue(validate_plan_requirements(contract, plan)["passed"])
        args = analytical_plan_to_tool_args(plan)["tool_args"]
        self.assertTrue(
            evaluate_candidate_requirements(contract, args, analytical_plan=plan)["passed"]
        )
        extra_group = dict(args)
        extra_group["query"] = (
            "search index=web sourcetype=access_combined "
            "| bin _time span=1h | stats count AS events by _time host"
        )
        report = evaluate_candidate_requirements(
            contract, extra_group, analytical_plan=plan
        )
        self.assertIn("UNAUTHORIZED_DIMENSION:host", report["failures"])

    def test_time_series_count_is_not_a_scalar_cardinality_shape(self) -> None:
        question = "Show event counts in 15-minute intervals."
        spec = build_coverage_spec(
            question,
            _time_series_plan("15m"),
            requirement_contract=build_analyst_requirement_contract(question),
        )
        self.assertIn("time_bin:15m", spec.shapes)
        self.assertNotIn("cardinality", spec.shapes)


if __name__ == "__main__":
    unittest.main()
