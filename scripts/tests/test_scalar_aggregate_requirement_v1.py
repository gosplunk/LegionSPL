#!/usr/bin/env python3
"""Focused regressions for Explicit Scalar Aggregate Requirement Capture V1."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from analyst_requirements import (  # noqa: E402
    _unsupported_requirement_failures,
    build_analyst_requirement_contract,
    compact_contract,
    evaluate_candidate_requirements,
    validate_plan_requirements,
)
from public_adversarial_challenge_schema import (  # noqa: E402
    assert_frozen_baseline,
    load_and_apply_reviewed_errata,
    load_challenge_corpus,
    sha256_file,
)
from run_public_adversarial_spl_challenge import (  # noqa: E402
    DEFAULT_BASELINE,
    DEFAULT_CORPUS,
    DEFAULT_ERRATA,
)
from spl_plan_compiler import (  # noqa: E402
    DETERMINISTIC_PLAN_UNSUPPORTED,
    assess_analytical_plan_capability,
)
from spl_plan_migration import validate_planner_analytical_plan  # noqa: E402
from spl_writer_prompt import build_writer_user_payload  # noqa: E402


def _plan(function: str, field: str, dimensions: tuple[str, ...] = ("user",)) -> dict:
    name = f"{field}_{function}"
    return {
        "version": "1.1",
        "datasets": [{"index": "main", "sourcetype": "synthetic:events", "filters": []}],
        "normalizations": [],
        "analysis": {
            "dimensions": list(dimensions),
            "measures": [{"name": name, "function": function, "field": field}],
            "pre_aggregation_predicates": [],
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


class ScalarAggregateRequirementV1Tests(unittest.TestCase):
    def test_explicit_function_field_and_dimension_grammar(self) -> None:
        cases = (
            ("Return values of user by host.", "values", "user", ("host",)),
            ("Return list of process_name by user.", "list", "process_name", ("user",)),
            ("Return min of duration by user.", "min", "duration", ("user",)),
            ("Return minimum of duration by user.", "min", "duration", ("user",)),
            ("Minimum duration by host.", "min", "duration", ("host",)),
            ("Return max of duration by user.", "max", "duration", ("user",)),
            ("Return maximum of duration by user.", "max", "duration", ("user",)),
            ("Maximum queue depth by host.", "max", "queue_depth", ("host",)),
            ("Return earliest of _time by user.", "earliest", "_time", ("user",)),
            ("Return latest of _time by user.", "latest", "_time", ("user",)),
            ("Return first of process_name by user.", "first", "process_name", ("user",)),
            ("First value of status by host.", "first", "status", ("host",)),
            ("Return last of process_name by user.", "last", "process_name", ("user",)),
            ("Last value of process_name by host.", "last", "process_name", ("host",)),
            ("List cloud operation names by user.", "list", "cloud_operation", ("user",)),
            (
                "Extract the registered application identifier and list its values.",
                "values",
                "application_id",
                (),
            ),
        )
        for question, function, field, dimensions in cases:
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertEqual(
                    [(item.function, item.field) for item in contract.measures],
                    [(function, field)],
                )
                self.assertEqual(contract.dimensions, dimensions)
                self.assertEqual(len(contract.dimensions), len(set(contract.dimensions)))

    def test_filter_language_does_not_invent_grouping(self) -> None:
        contract = build_analyst_requirement_contract(
            "Return values of process_name for user alice."
        )
        self.assertEqual([(item.function, item.field) for item in contract.measures], [("values", "process_name")])
        self.assertEqual(contract.dimensions, ())
        self.assertEqual(
            [(item.semantic_role, item.operator, item.value) for item in contract.predicates],
            [("user", "eq", "alice")],
        )

    def test_common_english_false_positives_do_not_create_measures(self) -> None:
        questions = (
            "last process seen",
            "last user",
            "first event",
            "first 10 events",
            "minimum 5 events",
            "maximum 10 hosts",
            "list the indexes",
            "list available users",
            "value of status",
            "values are missing",
        )
        for question in questions:
            with self.subTest(question=question):
                self.assertEqual(build_analyst_requirement_contract(question).measures, ())

    def test_relative_time_wins_over_last_aggregate_word(self) -> None:
        for question, earliest in (
            ("Count events in the last 24 hours.", "-24h"),
            ("Count events in the last 7 days.", "-7d"),
            ("Return values of user last week.", "-1w"),
        ):
            contract = build_analyst_requirement_contract(question)
            self.assertEqual(contract.time.earliest, earliest)
            self.assertTrue(all(item.function != "last" for item in contract.measures))

    def test_unsupported_boolean_remains_authoritative(self) -> None:
        cases = (
            (
                "Return values of user where (user=alice OR (src_ip=10.0.0.5 AND process=powershell.exe)).",
                "BOOLEAN_EXPRESSION_UNSUPPORTED",
            ),
        )
        for question, reason in cases:
            contract = build_analyst_requirement_contract(question)
            self.assertEqual([(item.function, item.field) for item in contract.measures], [("values", "user")])
            self.assertIn(reason, _unsupported_requirement_failures(contract))

    def test_all_new_functions_remain_writer_required(self) -> None:
        for function in (
            "values", "list", "min", "max", "earliest", "latest", "first", "last",
        ):
            with self.subTest(function=function):
                decision = assess_analytical_plan_capability(_plan(function, "duration"))
                self.assertEqual(decision.status, DETERMINISTIC_PLAN_UNSUPPORTED)
                self.assertEqual(decision.reason_code, "MEASURE_FUNCTION_WRITER_REQUIRED")

    def test_plan_authority_distinguishes_function_and_field(self) -> None:
        contract = build_analyst_requirement_contract("Return min of duration by user.")
        self.assertTrue(validate_plan_requirements(contract, _plan("min", "duration"))["passed"])
        for function, field in (("max", "duration"), ("avg", "duration"), ("min", "queue_depth")):
            report = validate_plan_requirements(contract, _plan(function, field))
            self.assertFalse(report["passed"])
            self.assertIn("REQUIRED_MEASURE_MISSING:min:duration", report["failures"])

    def test_contract_restores_measure_omitted_by_planner(self) -> None:
        question = "Return min of duration by user."
        contract = build_analyst_requirement_contract(question)
        planner_plan = _plan("min", "duration")
        planner_plan["analysis"]["measures"] = []
        planner_plan["analysis"]["output_fields"] = ["user"]
        result = validate_planner_analytical_plan(
            question,
            planner_plan,
            requirement_contract=contract,
        )
        self.assertTrue(result["valid"], result["errors"])
        self.assertEqual(
            result["plan"]["analysis"]["measures"],
            [{"name": "duration_min", "function": "min", "field": "duration"}],
        )

    def test_final_spl_authority_distinguishes_min_max_first_last_and_values_list(self) -> None:
        cases = (
            ("Return min of duration by user.", "min", "max", "duration"),
            ("Return first of process_name by user.", "first", "last", "process_name"),
            ("Return values of user by host.", "values", "list", "user"),
        )
        for question, required_function, wrong_function, field in cases:
            contract = build_analyst_requirement_contract(question)
            dimension = contract.dimensions[0]
            correct_plan = _plan(required_function, field, (dimension,))
            correct = evaluate_candidate_requirements(
                contract,
                {
                    "query": f"search index=main | stats {required_function}({field}) as result by {dimension}",
                    "earliest_time": "-7d",
                    "latest_time": "now",
                    "row_limit": 100,
                },
                analytical_plan=correct_plan,
                allow_unverified_semantic_aliases=True,
            )
            self.assertTrue(correct["passed"], correct["failures"])
            wrong = evaluate_candidate_requirements(
                contract,
                {
                    "query": f"search index=main | stats {wrong_function}({field}) as result by {dimension}",
                    "earliest_time": "-7d",
                    "latest_time": "now",
                    "row_limit": 100,
                },
                analytical_plan=_plan(wrong_function, field, (dimension,)),
                allow_unverified_semantic_aliases=True,
            )
            self.assertFalse(wrong["passed"])
            self.assertIn(
                f"REQUIRED_MEASURE_MISSING:{required_function}:{field}",
                wrong["failures"],
            )

    def test_writer_packet_receives_typed_measure_without_prose_injection(self) -> None:
        contract = build_analyst_requirement_contract("Return min of duration by user.")
        payload = build_writer_user_payload(
            question="Return min of duration by user.",
            planner_output={"intent": "", "analytical_plan": _plan("min", "duration")},
            analyst_requirement_contract=contract.to_dict(),
            compact=True,
        )
        self.assertEqual(
            payload["analyst_requirement_contract"]["measures"],
            [{
                "function": "min",
                "name": "duration_min",
                "field": "duration",
                "source": "analyst_text",
                "required": True,
            }],
        )
        self.assertEqual(payload["analyst_requirement_contract"], compact_contract(contract))

    def test_target_public_challenge_cases_capture_intended_measures(self) -> None:
        expected = {
            "challenge-101": ("values", "user"),
            "challenge-102": ("list", "process_name"),
            "challenge-103": ("min", "duration"),
            "challenge-104": ("max", "duration"),
            "challenge-105": ("earliest", "_time"),
            "challenge-106": ("latest", "_time"),
            "challenge-107": ("first", "process_name"),
            "challenge-108": ("last", "process_name"),
            "challenge-109": ("values", "dns_query"),
            "challenge-110": ("list", "cloud_operation"),
            "challenge-116": ("values", "application_id"),
        }
        corpus = load_challenge_corpus(DEFAULT_CORPUS)
        adjudicated, _ = load_and_apply_reviewed_errata(corpus, DEFAULT_ERRATA)
        cases = {case["id"]: case for case in adjudicated.cases}
        for case_id, signature in expected.items():
            with self.subTest(case_id=case_id):
                contract = build_analyst_requirement_contract(cases[case_id]["question"])
                self.assertEqual(
                    [(item.function, item.field) for item in contract.measures],
                    [signature],
                )

    def test_frozen_benchmark_artifacts_retain_reviewed_hashes(self) -> None:
        self.assertEqual(
            assert_frozen_baseline(DEFAULT_BASELINE),
            "e7ddd64920cd5d99f1ff7efb3a67a9f4cd93919c5a842d251b51836e111e92b7",
        )
        self.assertEqual(
            sha256_file(DEFAULT_ERRATA),
            "5dbd70773887de07157a8410fd28253e7efae22b501b7c05782214ffe9d9abd9",
        )
        self.assertEqual(
            sha256_file(DEFAULT_CORPUS),
            "077c594db2024c89e8e6d477861684c56e4b9eb9c3d7521d6c66de25a79897fe",
        )


if __name__ == "__main__":
    unittest.main()
