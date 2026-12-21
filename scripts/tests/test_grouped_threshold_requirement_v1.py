#!/usr/bin/env python3
"""Focused regressions for explicit grouped event-count thresholds."""

from __future__ import annotations

import sys
import unittest
from copy import deepcopy
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from analyst_requirements import (  # noqa: E402
    build_analyst_requirement_contract,
    evaluate_candidate_requirements,
    validate_plan_requirements,
)
from spl_plan_compiler import analytical_plan_to_tool_args  # noqa: E402
from spl_semantic_coverage import evaluate_semantic_coverage  # noqa: E402


QUESTION = "Users with more than 5 events."


def _plan(*, dimensions: list[str] | None = None, measure: dict | None = None,
          thresholds: list[dict] | None = None) -> dict:
    dimensions = ["user"] if dimensions is None else dimensions
    measure = {"name": "events", "function": "count"} if measure is None else measure
    thresholds = [{"field": "events", "operator": "gt", "value": 5}] if thresholds is None else thresholds
    return {
        "version": "1.0",
        "datasets": [{"index": "main", "sourcetype": "events", "filters": []}],
        "normalizations": [],
        "analysis": {
            "dimensions": dimensions,
            "measures": [measure],
            "pre_aggregation_predicates": [],
            "post_aggregation_predicates": thresholds,
            "time_bin": None,
            "ratios": [],
            "intersections": [],
            "ranking": [],
            "output_fields": [*dimensions, str(measure.get("name", "events"))],
            "unresolved_requirements": [],
        },
        "execution": {
            "earliest": "-7d",
            "latest": "now",
            "row_limit": 100,
            "materialization": "bounded",
        },
    }


class GroupedThresholdRequirementV1Tests(unittest.TestCase):
    def test_explicit_users_with_more_than_events_is_authoritative(self) -> None:
        contract = build_analyst_requirement_contract(QUESTION)
        self.assertEqual([(item.function, item.name, item.field) for item in contract.measures], [("count", "events", "")])
        self.assertEqual(contract.dimensions, ("user",))
        self.assertTrue(contract.dimensions_exact)
        self.assertEqual([dict(item) for item in contract.thresholds], [{
            "measure_function": "count", "operator": "gt", "post_aggregation": True, "value": 5,
        }])
        self.assertEqual(contract.predicates, ())

    def test_only_the_bounded_quantified_grammar_triggers(self) -> None:
        for question in (
            "More than 5 users logged in.",
            "Show 5 users.",
            "Top 5 users.",
            "Users alice and bob have events.",
            "Minimum 5 users.",
            "Users with more than abc events.",
            "Users with more than 0 events.",
        ):
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertFalse(any(dict(item).get("post_aggregation") for item in contract.thresholds))
                self.assertFalse(any(item.function == "count" and item.name == "events" for item in contract.measures))

    def test_plan_requires_exact_count_dimension_and_threshold(self) -> None:
        contract = build_analyst_requirement_contract(QUESTION)
        self.assertTrue(validate_plan_requirements(contract, _plan())["passed"])
        mutations = (
            (_plan(thresholds=[{"field": "events", "operator": "gte", "value": 5}]), "REQUIRED_POST_AGGREGATION_THRESHOLD_MISSING:count:gt:5"),
            (_plan(thresholds=[{"field": "events", "operator": "gt", "value": 4}]), "REQUIRED_POST_AGGREGATION_THRESHOLD_MISSING:count:gt:5"),
            (_plan(thresholds=[{"field": "events", "operator": "lt", "value": 5}]), "REQUIRED_POST_AGGREGATION_THRESHOLD_MISSING:count:gt:5"),
            (_plan(thresholds=[]), "REQUIRED_POST_AGGREGATION_THRESHOLD_MISSING:count:gt:5"),
            (_plan(dimensions=[]), "REQUIRED_DIMENSION_MISSING:user"),
            (_plan(dimensions=["user", "host"]), "UNAUTHORIZED_DIMENSION:host"),
            (_plan(measure={"name": "events", "function": "dc", "field": "user"}), "REQUIRED_MEASURE_MISSING:count"),
        )
        for plan, expected in mutations:
            with self.subTest(expected=expected):
                self.assertIn(expected, validate_plan_requirements(contract, plan)["failures"])

    def test_compiler_and_final_query_keep_threshold_after_aggregation(self) -> None:
        contract = build_analyst_requirement_contract(QUESTION)
        plan = _plan()
        query_args = analytical_plan_to_tool_args(plan)["tool_args"]
        query = query_args["query"]
        self.assertIn("stats count as events by user | where events>5", query)
        self.assertTrue(evaluate_candidate_requirements(contract, query_args, analytical_plan=plan)["passed"])
        for actual, expected in (("events>=5", "gte"), ("events>4", "value"), ("events<5", "lt")):
            with self.subTest(actual=actual):
                mutated_args = deepcopy(query_args)
                mutated_args["query"] = query.replace("events>5", actual)
                self.assertFalse(evaluate_candidate_requirements(contract, mutated_args, analytical_plan=plan)["passed"])

    def test_count_alias_is_not_analyst_owned_threshold_identity(self) -> None:
        contract = build_analyst_requirement_contract(QUESTION)
        plan = _plan(
            measure={"name": "total", "function": "count"},
            thresholds=[{"field": "total", "operator": "gt", "value": 5}],
        )
        self.assertTrue(validate_plan_requirements(contract, plan)["passed"])
        self.assertTrue(
            evaluate_candidate_requirements(
                contract,
                analytical_plan_to_tool_args(plan)["tool_args"],
                analytical_plan=plan,
            )["passed"]
        )

    def test_semantic_coverage_rejects_extra_grouping_and_wrong_threshold(self) -> None:
        contract = build_analyst_requirement_contract(QUESTION)
        extra_grouping = _plan(dimensions=["user", "host"])
        coverage = evaluate_semantic_coverage(
            question=QUESTION,
            analytical_plan=extra_grouping,
            query_args=analytical_plan_to_tool_args(extra_grouping)["tool_args"],
            requirement_contract=contract,
        )
        self.assertIn("UNAUTHORIZED_DIMENSION:host", coverage["recoverable_gaps"])
        wrong_threshold = _plan(thresholds=[{"field": "events", "operator": "gte", "value": 5}])
        coverage = evaluate_semantic_coverage(
            question=QUESTION,
            analytical_plan=wrong_threshold,
            query_args=analytical_plan_to_tool_args(wrong_threshold)["tool_args"],
            requirement_contract=contract,
        )
        self.assertIn("REQUIRED_POST_AGGREGATION_THRESHOLD_MISSING:count:gt:5", coverage["recoverable_gaps"])


if __name__ == "__main__":
    unittest.main()
