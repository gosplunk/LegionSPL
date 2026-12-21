#!/usr/bin/env python3
"""Regressions for authoritative unresolved dataset-intersection intent."""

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


QUESTION = "Find users present in both authentication datasets."
REASON = MULTI_DATASET_SCOPE_UNRESOLVED


def _single_dataset_plan() -> dict:
    return {
        "version": "1.0",
        "datasets": [
            {"index": "guessed", "sourcetype": "guessed:authentication", "filters": []}
        ],
        "normalizations": [],
        "analysis": {
            "dimensions": [],
            "measures": [{"name": "users", "function": "values", "field": "user"}],
            "pre_aggregation_predicates": [],
            "pre_aggregation_predicate_groups": [],
            "post_aggregation_predicates": [],
            "time_bin": None,
            "ratios": [],
            "intersections": [],
            "ranking": [],
            "output_fields": ["user"],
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
    plan = _single_dataset_plan()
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


class DatasetIntersectionRequirementV1Tests(unittest.TestCase):
    def test_intersection_intent_is_typed_and_round_trips(self) -> None:
        contract = build_analyst_requirement_contract(QUESTION)
        self.assertEqual(len(contract.multi_dataset_intents), 1)
        intent = contract.multi_dataset_intents[0]
        self.assertEqual(intent.kind, "set_intersection")
        self.assertEqual(intent.semantic_role, "user")
        self.assertEqual(intent.branch_count, 2)
        self.assertEqual(intent.branch_identity_status, "unresolved")
        self.assertEqual(intent.branch_measures, ("values", "values"))
        self.assertEqual(intent.derived_operation, "intersection")
        self.assertEqual(intent.output_mode, "set_membership")
        self.assertEqual(intent.reason, REASON)
        self.assertEqual(contract.required_outputs, ("user",))
        self.assertEqual(contract.predicates, ())
        self.assertEqual(contract.measures, ())
        self.assertEqual(_unsupported_requirement_failures(contract), [REASON])
        self.assertEqual(parse_analyst_requirement_contract(contract.to_dict()), contract)
        self.assertEqual(
            compact_contract(contract)["multi_dataset_intents"],
            contract.to_dict()["multi_dataset_intents"],
        )

    def test_mutated_operation_or_branch_authority_is_invalid(self) -> None:
        payload = build_analyst_requirement_contract(QUESTION).to_dict()
        mutations = (
            ("union", "kind", "set_union"),
            ("one_branch", "branch_count", 1),
            ("three_branches", "branch_count", 3),
            ("resolved_without_scopes", "branch_identity_status", "resolved"),
            ("wrong_role", "semantic_role", "host"),
            ("count", "branch_measures", ["count", "count"]),
            ("join", "derived_operation", "join"),
        )
        for name, key, value in mutations:
            with self.subTest(name=name):
                mutated = copy.deepcopy(payload)
                mutated["multi_dataset_intents"][0][key] = value
                self.assertIsNone(parse_analyst_requirement_contract(mutated))

    def test_any_plan_or_flat_union_query_remains_blocked(self) -> None:
        contract = build_analyst_requirement_contract(QUESTION)
        plan = _single_dataset_plan()
        plan_report = validate_plan_requirements(contract, plan)
        self.assertFalse(plan_report["passed"])
        self.assertIn(REASON, plan_report["failures"])
        candidate_report = evaluate_candidate_requirements(
            contract,
            {
                "query": "search index=left OR index=right | stats values(user)",
                "earliest_time": "-7d",
                "latest_time": "now",
                "row_limit": 100,
            },
            analytical_plan=plan,
            allow_unverified_semantic_aliases=True,
        )
        self.assertFalse(candidate_report["passed"])
        self.assertIn(REASON, candidate_report["failures"])

    def test_scope_gate_prevents_binding_discovery_and_strategy(self) -> None:
        state = _writer_state()
        with patch(
            "spl_field_binding.bind_fields_for_plan",
            side_effect=AssertionError("binding must not run"),
        ) as binding:
            bound = mm.field_bind_node(state)
        binding.assert_not_called()
        self.assertEqual(bound["field_bind_output"]["reason"], REASON)
        state.update(bound)
        with patch(
            "spl_field_discovery.discover_fields_for_plan",
            side_effect=AssertionError("discovery must not run"),
        ) as discovery:
            discovered = mm.field_discovery_node(state)
        discovery.assert_not_called()
        self.assertTrue(discovered["field_discovery_output"]["skipped"])
        state.update(discovered)
        with patch(
            "spl_field_strategy.resolve_field_strategy",
            side_effect=AssertionError("strategy must not run"),
        ) as strategy:
            resolved = mm.field_strategy_node(state)
        strategy.assert_not_called()
        self.assertEqual(resolved["field_strategy_output"]["roles"], {})
        self.assertEqual(resolved["field_strategy_output"]["reason"], REASON)

    def test_planner_repair_writer_and_query_repair_are_ineligible(self) -> None:
        contract = build_analyst_requirement_contract(QUESTION).to_dict()
        with patch.object(
            mm,
            "_call_ollama_json",
            side_effect=AssertionError("model must not run"),
        ) as model_call:
            processed = mm._process_planner_analytical_plan(
                QUESTION,
                {"analytical_plan": _single_dataset_plan()},
                planner_model="unused",
                requirement_contract=contract,
            )
            writer = mm.writer_node(_writer_state())
        model_call.assert_not_called()
        self.assertFalse(processed["analytical_plan_status"]["repair_attempted"])
        self.assertIn(REASON, processed["analytical_plan_status"]["errors"])
        self.assertFalse(writer["supported"])
        self.assertEqual(
            writer["validation_reason"],
            "semantic_clarification_required",
        )
        self.assertEqual(
            writer["semantic_disposition_output"]["disposition"],
            "clarification_required",
        )
        execution = writer["planner_output"]["analytical_plan_execution"]
        self.assertTrue(execution["terminal_failure"])
        self.assertEqual(execution["compiler_route_selected"], "clarification")
        self.assertFalse(execution["writer_path_used"])

        state = _writer_state()
        state["final_plan"] = {
            "selected_tool": "splunk_run_query",
            "intent": "generic_analytics",
            "tool_args": {
                "query": "search index=guessed | stats values(user)",
                "earliest_time": "-7d",
                "latest_time": "now",
                "row_limit": 100,
            },
        }
        with patch.object(
            mm,
            "attempt_query_repair_once",
            side_effect=AssertionError("query repair must not run"),
        ) as repair:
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

    def test_execution_gate_makes_zero_splunk_calls(self) -> None:
        state = _writer_state()
        state.update({"validation_ok": False, "validation_reason": REASON})
        with patch.object(
            mm,
            "run_splunk_query_args",
            side_effect=AssertionError("Splunk must not run"),
        ) as splunk:
            output = mm.run_tool_node(state)
        splunk.assert_not_called()
        self.assertEqual(output["splunk_data"], {})

    def test_false_positive_phrases_and_case_115_are_unchanged(self) -> None:
        questions = (
            "Search both datasets.",
            "Count events in both datasets.",
            "Show users from both datasets.",
            "Users in either dataset.",
            "Combine both datasets.",
            "Append both datasets.",
            'message="users present in both authentication datasets"',
        )
        for question in questions:
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertEqual(contract.multi_dataset_intents, ())
                self.assertNotIn(REASON, _unsupported_requirement_failures(contract))

    def test_parallel_count_comparison_does_not_become_intersection(self) -> None:
        contract = build_analyst_requirement_contract(
            "Compare event counts across two independent datasets."
        )
        self.assertEqual(len(contract.multi_dataset_intents), 1)
        self.assertEqual(
            contract.multi_dataset_intents[0].kind,
            "parallel_aggregate_comparison",
        )


if __name__ == "__main__":
    unittest.main()
