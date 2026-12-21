#!/usr/bin/env python3
"""Focused regressions for Explicit Output Projection / Dimension Capture V1."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from analyst_requirements import build_analyst_requirement_contract, validate_plan_requirements  # noqa: E402
from public_adversarial_challenge_schema import (  # noqa: E402
    ADJUDICATION_R2_SHA256,
    CORPUS_SHA256,
    ERRATA_R1_SHA256,
    load_adjudication_chain,
    load_challenge_corpus,
    sha256_file,
)
from run_public_adversarial_spl_challenge import (  # noqa: E402
    DEFAULT_BASELINE,
    DEFAULT_CORPUS,
    DEFAULT_ERRATA_R1,
    DEFAULT_ERRATA_R2,
)
from spl_plan_migration import validate_planner_analytical_plan  # noqa: E402
from spl_plan_compiler import (  # noqa: E402
    DETERMINISTIC_PLAN_SUPPORTED,
    assess_analytical_plan_capability,
    compile_supported_analytical_plan,
)
from spl_semantic_coverage import evaluate_semantic_coverage  # noqa: E402


def _plan(outputs: list[str], predicates: list[dict] | None = None) -> dict:
    return {
        "version": "1.1",
        "datasets": [{"index": "main", "sourcetype": "synthetic:events", "filters": []}],
        "normalizations": [],
        "analysis": {
            "dimensions": [], "measures": [],
            "pre_aggregation_predicates": predicates or [], "pre_aggregation_predicate_groups": [],
            "post_aggregation_predicates": [], "time_bin": None, "ratios": [],
            "intersections": [], "ranking": [], "output_fields": outputs,
            "unresolved_requirements": [],
        },
        "execution": {"earliest": "-7d", "latest": "now", "row_limit": 100, "materialization": "bounded"},
    }


class OutputProjectionRequirementV1Tests(unittest.TestCase):
    def test_projection_is_ordered_output_not_grouping_or_measure(self) -> None:
        contract = build_analyst_requirement_contract(
            "Show user and source IP for traffic from source IP 10.0.0.5."
        )
        self.assertEqual(contract.required_outputs, ("user", "src_ip"))
        self.assertEqual(contract.dimensions, ())
        self.assertEqual(contract.measures, ())
        self.assertEqual(
            [(item.semantic_role, item.value) for item in contract.predicates],
            [("src_ip", "10.0.0.5")],
        )
        plan = _plan(["user", "src_ip"], [{"field": "src_ip", "operator": "eq", "value": "10.0.0.5"}])
        capability = assess_analytical_plan_capability(plan)
        self.assertEqual(capability.status, DETERMINISTIC_PLAN_SUPPORTED)
        self.assertEqual(capability.families, ("output_table",))
        query, _ = compile_supported_analytical_plan(plan)
        self.assertIn("fields user src_ip", query)
        self.assertNotIn("| stats", query)

    def test_where_and_for_separate_outputs_from_predicates(self) -> None:
        cases = (
            ("Show user and source IP where user=jsmith.", [("user", "jsmith")]),
            ("Show user and source IP for HTTP status 404.", [("http_status", 404)]),
            ("Show user and source IP for source port 53124.", [("src_port", 53124)]),
        )
        for question, predicates in cases:
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertEqual(contract.required_outputs, ("user", "src_ip"))
                self.assertEqual(contract.dimensions, ())
                self.assertEqual([(item.semantic_role, item.value) for item in contract.predicates], predicates)

    def test_authority_and_semantic_validation_reject_missing_or_wrong_outputs(self) -> None:
        contract = build_analyst_requirement_contract("Show user and source IP.")
        correct = _plan(["user", "src_ip"])
        self.assertTrue(validate_plan_requirements(contract, correct, allow_unverified_semantic_aliases=True)["passed"])
        missing = validate_plan_requirements(
            contract, _plan(["user"]), allow_unverified_semantic_aliases=True
        )
        self.assertIn("REQUIRED_OUTPUT_MISSING:src_ip", missing["failures"])
        wrong = validate_plan_requirements(
            contract, _plan(["user", "dest_ip"]), allow_unverified_semantic_aliases=True
        )
        self.assertIn("REQUIRED_OUTPUT_MISSING:src_ip", wrong["failures"])
        query, _ = compile_supported_analytical_plan(correct)
        coverage = evaluate_semantic_coverage(
            question="Show user and source IP.", analytical_plan=correct,
            query_args={"query": query, "earliest_time": "-7d", "latest_time": "now", "row_limit": 100},
            requirement_contract=contract,
        )
        self.assertTrue(coverage["passed"], coverage["hard_failures"])

    def test_planner_cannot_silently_drop_explicit_projection(self) -> None:
        question = "Show user and source IP."
        contract = build_analyst_requirement_contract(question)
        result = validate_planner_analytical_plan(
            question, _plan([]), requirement_contract=contract
        )
        self.assertFalse(result["valid"])
        self.assertIn("REQUIRED_OUTPUT_MISSING:user", result["errors"])
        self.assertIn("REQUIRED_OUTPUT_MISSING:src_ip", result["errors"])

    def test_false_positives_do_not_create_projections(self) -> None:
        for question in (
            "Show me what happened.", "Show details for this event.", "Return the result.",
            "Display failed events.", "Show whether user alice logged in.",
            'message="show user and source IP"', 'Search for "show user".',
        ):
            with self.subTest(question=question):
                self.assertEqual(build_analyst_requirement_contract(question).required_outputs, ())

    def test_target_challenge_cases_capture_outputs_but_preserve_independent_defects(self) -> None:
        corpus = load_challenge_corpus(DEFAULT_CORPUS)
        _revision_1, revision_2, _metadata = load_adjudication_chain(
            corpus, DEFAULT_ERRATA_R1, DEFAULT_ERRATA_R2
        )
        cases = {case["id"]: case for case in revision_2.cases}
        for case_id in (f"challenge-{number:03d}" for number in range(95, 101)):
            with self.subTest(case_id=case_id):
                contract = build_analyst_requirement_contract(cases[case_id]["question"])
                self.assertEqual(contract.required_outputs, ("user", "src_ip"))
                self.assertEqual(contract.dimensions, ())
        self.assertIn("process_path", {item.semantic_role for item in build_analyst_requirement_contract(cases["challenge-097"]["question"]).predicates})
        self.assertNotIn(
            "with",
            [
                str(value)
                for item in build_analyst_requirement_contract(cases["challenge-099"]["question"]).predicates
                for value in (item.value if isinstance(item.value, list) else [item.value])
            ],
        )

    def test_frozen_challenge_artifacts_are_unchanged(self) -> None:
        self.assertEqual(sha256_file(DEFAULT_CORPUS), CORPUS_SHA256)
        self.assertEqual(sha256_file(DEFAULT_ERRATA_R1), ERRATA_R1_SHA256)
        self.assertEqual(sha256_file(DEFAULT_ERRATA_R2), ADJUDICATION_R2_SHA256)
        self.assertEqual(sha256_file(DEFAULT_BASELINE), "e7ddd64920cd5d99f1ff7efb3a67a9f4cd93919c5a842d251b51836e111e92b7")


if __name__ == "__main__":
    unittest.main()
