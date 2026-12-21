#!/usr/bin/env python3
"""Regressions for authoritative unresolved parallel dataset count comparison."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import langgraph_multi_model_soc as mm  # noqa: E402
from analyst_requirements import (  # noqa: E402
    MULTI_DATASET_SCOPE_UNRESOLVED,
    _unsupported_requirement_failures,
    build_analyst_requirement_contract,
    compact_contract,
    evaluate_candidate_requirements,
    parse_analyst_requirement_contract,
    validate_plan_requirements,
)


QUESTION = "Compare event counts across two independent datasets."
REASON = MULTI_DATASET_SCOPE_UNRESOLVED


def _merged_dataset_plan() -> dict:
    return {
        "version": "1.0",
        "datasets": [{"index": "left_or_right", "sourcetype": "guessed", "filters": []}],
        "normalizations": [],
        "analysis": {
            "dimensions": [],
            "measures": [{"name": "total_count", "function": "count", "field": ""}],
            "pre_aggregation_predicates": [],
            "pre_aggregation_predicate_groups": [],
            "post_aggregation_predicates": [],
            "time_bin": None,
            "ratios": [],
            "intersections": [],
            "ranking": [],
            "output_fields": [],
            "unresolved_requirements": [],
        },
        "execution": {
            "earliest": "-7d",
            "latest": "now",
            "row_limit": 100,
            "materialization": "bounded",
        },
    }


def _writer_state() -> dict:
    contract = build_analyst_requirement_contract(QUESTION)
    plan = _merged_dataset_plan()
    return {
        "question": QUESTION,
        "supported": True,
        "review_profile": "operational",
        "analyst_requirement_contract": contract.to_dict(),
        "planner_output": {
            "intent": "generic_analytics",
            "confidence": 0.8,
            "analytical_plan": plan,
            "analytical_plan_status": {
                "valid": False,
                "errors": [REASON],
                "repair_attempted": False,
                "dataset_locks": {},
            },
        },
        "field_bind_output": {},
        "field_strategy_output": {},
        "field_discovery_output": {"skipped": True},
        "domain_knowledge_output": {},
    }


class ParallelDatasetCountComparisonV1Tests(unittest.TestCase):
    def test_parallel_comparison_intent_is_typed_and_round_trips(self) -> None:
        contract = build_analyst_requirement_contract(QUESTION)
        self.assertEqual(len(contract.multi_dataset_intents), 1)
        intent = contract.multi_dataset_intents[0]
        self.assertEqual(intent.kind, "parallel_aggregate_comparison")
        self.assertEqual(intent.branch_count, 2)
        self.assertEqual(intent.branch_identity_status, "unresolved")
        self.assertEqual(intent.branch_measures, ("count", "count"))
        self.assertEqual(intent.semantic_role, "")
        self.assertEqual(intent.derived_operation, "none")
        self.assertEqual(intent.output_mode, "paired_counts")
        self.assertEqual(intent.reason, REASON)
        self.assertEqual([item.function for item in contract.measures], ["count"])
        self.assertEqual(contract.required_outputs, ())
        self.assertEqual(contract.predicates, ())
        self.assertEqual(_unsupported_requirement_failures(contract), [REASON])
        self.assertEqual(parse_analyst_requirement_contract(contract.to_dict()), contract)
        self.assertEqual(
            compact_contract(contract)["multi_dataset_intents"],
            contract.to_dict()["multi_dataset_intents"],
        )

    def test_operation_branch_and_derived_mutations_are_invalid(self) -> None:
        payload = build_analyst_requirement_contract(QUESTION).to_dict()
        mutations = (
            ("intersection", "kind", "set_intersection"),
            ("union", "kind", "set_union"),
            ("one_branch", "branch_count", 1),
            ("three_branches", "branch_count", 3),
            ("resolved_without_scopes", "branch_identity_status", "resolved"),
            ("values", "branch_measures", ["values", "values"]),
            ("difference", "derived_operation", "difference"),
            ("ratio", "derived_operation", "ratio"),
            ("percentage", "derived_operation", "percentage"),
            ("intersection_output", "output_mode", "set_membership"),
        )
        for name, key, value in mutations:
            with self.subTest(name=name):
                mutated = copy.deepcopy(payload)
                mutated["multi_dataset_intents"][0][key] = value
                self.assertIsNone(parse_analyst_requirement_contract(mutated))

    def test_combined_count_intersection_and_derived_queries_remain_blocked(self) -> None:
        contract = build_analyst_requirement_contract(QUESTION)
        plan = _merged_dataset_plan()
        report = validate_plan_requirements(contract, plan)
        self.assertFalse(report["passed"])
        self.assertIn(REASON, report["failures"])
        for query in (
            "search index=left OR index=right | stats count AS total_count",
            "search index=left OR index=right | stats values(user)",
            "search index=left OR index=right | stats count AS count_a | eval difference=count_a-0",
            "search index=left OR index=right | stats count AS count_a | eval ratio=count_a/1",
        ):
            with self.subTest(query=query):
                candidate = evaluate_candidate_requirements(
                    contract,
                    {"query": query, "earliest_time": "-7d", "latest_time": "now", "row_limit": 100},
                    analytical_plan=plan,
                    allow_unverified_semantic_aliases=True,
                )
                self.assertFalse(candidate["passed"])
                self.assertIn(REASON, candidate["failures"])

    def test_scope_gate_prevents_model_repair_and_execution(self) -> None:
        state = _writer_state()
        with patch.object(mm, "_call_ollama_json", side_effect=AssertionError("model must not run")) as model_call:
            processed = mm._process_planner_analytical_plan(
                QUESTION,
                {"analytical_plan": _merged_dataset_plan()},
                planner_model="unused",
                requirement_contract=state["analyst_requirement_contract"],
            )
            writer = mm.writer_node(state)
        model_call.assert_not_called()
        self.assertFalse(processed["analytical_plan_status"]["repair_attempted"])
        self.assertIn(REASON, processed["analytical_plan_status"]["errors"])
        self.assertFalse(writer["supported"])
        self.assertEqual(
            writer["validation_reason"],
            "semantic_clarification_required",
        )
        execution = writer["planner_output"]["analytical_plan_execution"]
        self.assertEqual(
            execution["semantic_disposition"]["disposition"],
            "clarification_required",
        )
        self.assertEqual(execution["compiler_route_selected"], "clarification")
        self.assertFalse(execution["writer_path_used"])

        state["final_plan"] = {
            "selected_tool": "splunk_run_query",
            "intent": "generic_analytics",
            "tool_args": {"query": "search index=guessed | stats count", "earliest_time": "-7d", "latest_time": "now", "row_limit": 100},
        }
        with patch.object(mm, "attempt_query_repair_once", side_effect=AssertionError("repair must not run")) as repair:
            validated = mm.validate_final_plan_node(state)
        repair.assert_not_called()
        self.assertFalse(validated["validation_ok"])
        self.assertEqual(
            validated["validation_reason"],
            "semantic_clarification_required",
        )
        self.assertEqual(
            validated["semantic_disposition_output"]["disposition"],
            "clarification_required",
        )
        self.assertFalse(validated["query_repair"]["eligible"])
        self.assertFalse(validated["query_repair"]["attempted"])

        state.update({"validation_ok": False, "validation_reason": REASON})
        with patch.object(mm, "run_splunk_query_args", side_effect=AssertionError("Splunk must not run")) as splunk:
            output = mm.run_tool_node(state)
        splunk.assert_not_called()
        self.assertEqual(output["splunk_data"], {})

    def test_intersection_and_false_positive_grammar_are_preserved(self) -> None:
        intersection = build_analyst_requirement_contract(
            "Find users present in both authentication datasets."
        )
        self.assertEqual(intersection.multi_dataset_intents[0].kind, "set_intersection")
        for question in (
            "Count events across two datasets.",
            "Search two datasets.",
            "Show events from two datasets.",
            "Compare two users.",
            "Compare event counts by user.",
            'message="Compare event counts across two independent datasets"',
        ):
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertFalse(any(item.kind == "parallel_aggregate_comparison" for item in contract.multi_dataset_intents))


if __name__ == "__main__":
    unittest.main()
