#!/usr/bin/env python3
"""Focused regressions for deterministic grouping-clause boundaries."""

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
from spl_semantic_coverage import evaluate_semantic_coverage  # noqa: E402


def _plan(dimensions: list[str]) -> dict:
    return {
        "version": "1.0",
        "datasets": [{"index": "main", "sourcetype": "metrics", "filters": []}],
        "normalizations": [],
        "analysis": {
            "dimensions": dimensions,
            "measures": [{"name": "total_bytes", "function": "sum", "field": "bytes"}],
            "post_aggregation_predicates": [],
            "time_bin": None,
            "ratios": [],
            "intersections": [],
            "ranking": [],
            "output_fields": [*dimensions, "total_bytes"],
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


class GroupingClauseBoundaryV1Tests(unittest.TestCase):
    def test_filter_and_exclusion_clauses_do_not_add_user_dimensions(self) -> None:
        cases = (
            ("Sum bytes by destination IP for users alice and bob.", "in", ["alice", "bob"]),
            ("Sum bytes by destination IP excluding users SYSTEM and svc_backup.", "not_in", ["SYSTEM", "svc_backup"]),
        )
        for question, operator, values in cases:
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertEqual(contract.dimensions, ("dest_ip",))
                predicate = next(item for item in contract.predicates if item.semantic_role == "user")
                self.assertEqual((predicate.operator, predicate.value), (operator, values))

    def test_explicit_multi_dimension_grouping_remains_complete(self) -> None:
        cases = (
            ("Sum bytes by destination IP and user.", ("dest_ip", "user")),
            ("Sum bytes by user and source IP.", ("user", "src_ip")),
            ("Count by source IP, destination IP, and user.", ("src_ip", "dest_ip", "user")),
        )
        for question, dimensions in cases:
            with self.subTest(question=question):
                self.assertEqual(build_analyst_requirement_contract(question).dimensions, dimensions)

    def test_explicit_grouping_can_coexist_with_a_filter_on_the_same_role(self) -> None:
        contract = build_analyst_requirement_contract("Count events for user alice by user.")
        self.assertEqual(contract.dimensions, ("user",))
        self.assertEqual(
            [(item.semantic_role, item.operator, item.value) for item in contract.predicates],
            [("user", "eq", "alice")],
        )

    def test_time_and_semantic_filter_clauses_terminate_grouping(self) -> None:
        today = build_analyst_requirement_contract("Count by user today.")
        self.assertEqual(today.dimensions, ("user",))
        self.assertEqual(today.time.source, "analyst_text")
        source = build_analyst_requirement_contract("Count by user from source IP 10.0.0.5.")
        self.assertEqual(source.dimensions, ("user",))
        self.assertIn(("src_ip", "eq", "10.0.0.5"), [(item.semantic_role, item.operator, item.value) for item in source.predicates])

    def test_extra_and_missing_dimensions_are_not_semantically_equivalent(self) -> None:
        question = "Sum bytes by destination IP for user alice."
        contract = build_analyst_requirement_contract(question)
        extra_plan = _plan(["dest_ip", "user"])
        self.assertIn("UNAUTHORIZED_DIMENSION:user", validate_plan_requirements(contract, extra_plan)["failures"])
        self.assertIn("UNAUTHORIZED_DIMENSION:user", _coverage(question, extra_plan)["recoverable_gaps"])

        missing_plan = _plan([])
        self.assertIn("REQUIRED_DIMENSION_MISSING:dest_ip", validate_plan_requirements(contract, missing_plan)["failures"])
        self.assertIn("dimension:dest_ip", _coverage(question, missing_plan)["recoverable_gaps"])


if __name__ == "__main__":
    unittest.main()
