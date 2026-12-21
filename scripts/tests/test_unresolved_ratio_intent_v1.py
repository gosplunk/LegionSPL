#!/usr/bin/env python3
"""Regressions for authoritative unresolved percentage intent."""

from __future__ import annotations

import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import langgraph_multi_model_soc as mm  # noqa: E402
from analyst_requirements import (  # noqa: E402
    _unsupported_requirement_failures,
    build_analyst_requirement_contract,
    compact_contract,
    evaluate_candidate_requirements,
    parse_analyst_requirement_contract,
    validate_plan_requirements,
)


REASON = "RATIO_NUMERATOR_SEMANTICS_UNRESOLVED"


def _grouped_count_plan() -> dict:
    return {
        "version": "1.0",
        "datasets": [
            {"index": "main", "sourcetype": "synthetic:events", "filters": []}
        ],
        "normalizations": [],
        "analysis": {
            "dimensions": ["user"],
            "measures": [{"name": "total_events", "function": "count"}],
            "pre_aggregation_predicates": [],
            "pre_aggregation_predicate_groups": [],
            "post_aggregation_predicates": [],
            "time_bin": None,
            "ratios": [],
            "intersections": [],
            "ranking": [],
            "output_fields": ["user", "total_events"],
            "unresolved_requirements": [],
        },
        "execution": {
            "earliest": "-7d",
            "latest": "now",
            "row_limit": 100,
            "materialization": "bounded",
        },
    }


def _writer_state(question: str) -> dict:
    contract = build_analyst_requirement_contract(question)
    plan = _grouped_count_plan()
    return {
        "question": question,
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
        "field_bind_output": {
            "indexes": ["main"],
            "index_expr": "index=main",
            "sourcetype": "synthetic:events",
        },
        "field_strategy_output": {"roles": {}, "trusted_fields": ["user"]},
        "field_discovery_output": {"skipped": True},
        "domain_knowledge_output": {},
    }


class UnresolvedRatioIntentV1Tests(unittest.TestCase):
    def test_generic_failed_event_percentage_is_authoritative(self) -> None:
        for question, subset in (
            ("Percentage of failed events by user.", "failed_events"),
            ("Show the percentage of failed events by user.", "failed_events"),
            ("Failure percentage by user.", "failure"),
        ):
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertEqual(len(contract.ratio_intents), 1)
                intent = contract.ratio_intents[0]
                self.assertEqual(intent.kind, "percentage")
                self.assertEqual(intent.numerator_subset, subset)
                self.assertEqual(intent.numerator_status, "unresolved")
                self.assertEqual(intent.reason, REASON)
                self.assertEqual(intent.scale, 100)
                self.assertIn(REASON, _unsupported_requirement_failures(contract))
                self.assertEqual(
                    compact_contract(contract)["ratio_intents"],
                    contract.to_dict()["ratio_intents"],
                )
                self.assertEqual(
                    parse_analyst_requirement_contract(contract.to_dict()),
                    contract,
                )

    def test_known_subset_phrases_are_not_misclassified_as_generic_failure(self) -> None:
        questions = (
            "Percentage of failed authentication attempts by user.",
            "Percentage of POST requests by host.",
            "What percentage of responses were 5xx?",
        )
        for question in questions:
            with self.subTest(question=question):
                self.assertEqual(
                    build_analyst_requirement_contract(question).ratio_intents,
                    (),
                )

    def test_quoted_assigned_and_incidental_text_are_not_ratio_intent(self) -> None:
        questions = (
            'status="Percentage of failed events by user."',
            'field="failure percentage"',
            "keyword percentage of failed events",
            "The report discusses percentage of failed events.",
        )
        for question in questions:
            with self.subTest(question=question):
                self.assertEqual(
                    build_analyst_requirement_contract(question).ratio_intents,
                    (),
                )

    def test_grouped_count_cannot_satisfy_unresolved_percentage_contract(self) -> None:
        question = "Percentage of failed events by user."
        contract = build_analyst_requirement_contract(question)
        plan = _grouped_count_plan()
        plan_report = validate_plan_requirements(contract, plan)
        self.assertFalse(plan_report["passed"])
        self.assertIn(REASON, plan_report["failures"])
        candidate_report = evaluate_candidate_requirements(
            contract,
            {
                "query": "search index=main | stats count AS total_events BY user",
                "earliest_time": "-7d",
                "latest_time": "now",
                "row_limit": 100,
            },
            analytical_plan=plan,
            allow_unverified_semantic_aliases=True,
        )
        self.assertFalse(candidate_report["passed"])
        self.assertIn(REASON, candidate_report["failures"])

    def test_structured_planner_repair_is_not_called(self) -> None:
        question = "Percentage of failed events by user."
        contract = build_analyst_requirement_contract(question).to_dict()
        with patch.object(
            mm,
            "_call_ollama_json",
            side_effect=AssertionError("structured repair must not run"),
        ) as model_call:
            output = mm._process_planner_analytical_plan(
                question,
                {"analytical_plan": _grouped_count_plan()},
                planner_model="unused",
                requirement_contract=contract,
            )
        model_call.assert_not_called()
        status = output["analytical_plan_status"]
        self.assertFalse(status["valid"])
        self.assertFalse(status["repair_attempted"])
        self.assertIn(REASON, status["errors"])

    def test_writer_is_not_called_and_terminal_reason_is_preserved(self) -> None:
        state = _writer_state("Percentage of failed events by user.")
        with (
            patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer"}),
            patch.object(
                mm,
                "_call_ollama_json",
                side_effect=AssertionError("writer must not run"),
            ) as model_call,
        ):
            output = mm.writer_node(state)
        model_call.assert_not_called()
        self.assertFalse(output["supported"])
        self.assertEqual(output["validation_reason"], "semantic_clarification_required")
        self.assertEqual(
            output["semantic_disposition_output"]["disposition"],
            "clarification_required",
        )
        self.assertTrue(output["semantic_clarification"]["prompt"])
        execution = output["planner_output"]["analytical_plan_execution"]
        self.assertTrue(execution["terminal_failure"])
        self.assertEqual(execution["compiler_route_selected"], "clarification")
        self.assertFalse(execution["writer_path_used"])

    def test_real_graph_resolves_intent_before_any_model_or_source_work(self) -> None:
        from investigation_discovery import discovery_enabled
        for question, reason in (
            ('Percentage of failed events by user.', REASON),
            ('Find users present in both authentication datasets.', 'MULTI_DATASET_SCOPE_UNRESOLVED'),
            ('Compare event counts across two independent datasets.', 'MULTI_DATASET_SCOPE_UNRESOLVED'),
        ):
            with self.subTest(question=question), patch.object(mm,'_call_ollama_json',
                    side_effect=AssertionError('Unresolved intent must not call any model')) as model, \
                    patch.object(mm,'run_splunk_query_args',side_effect=AssertionError('No search authorized')) as search, \
                    patch('minimal_question_to_answer.run_splunk_query_args',side_effect=AssertionError('No discovery authorized')) as probe:
                state=mm.build_graph().invoke({'question':question,'write_artifact':False}, {'recursion_limit':30})
                self.assertFalse(discovery_enabled(state))
                self.assertEqual(state['validation_reason'],'semantic_clarification_required')
                self.assertEqual(state['semantic_clarification']['reasons'],[reason])
                self.assertTrue(state['semantic_clarification']['question'])
                self.assertEqual(state['output']['execution_status'],'not_executed')
                self.assertFalse(state.get('discovery_state'))
                self.assertFalse(state.get('planner_output'))
                self.assertFalse(state.get('writer_output'))
                model.assert_not_called();search.assert_not_called();probe.assert_not_called()

    def test_final_validation_blocks_before_query_repair(self) -> None:
        question = "Percentage of failed events by user."
        state = _writer_state(question)
        state["final_plan"] = {
            "selected_tool": "splunk_run_query",
            "intent": "generic_analytics",
            "tool_args": {
                "query": "search index=main | stats count AS total_events BY user",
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
            output = mm.validate_final_plan_node(state)
        repair.assert_not_called()
        self.assertFalse(output["supported"])
        self.assertFalse(output["validation_ok"])
        self.assertEqual(
            output["validation_reason"],
            "semantic_clarification_required",
        )
        self.assertEqual(
            output["semantic_disposition_output"]["disposition"],
            "clarification_required",
        )
        self.assertFalse(output["query_repair"]["eligible"])
        self.assertFalse(output["query_repair"]["attempted"])

    def test_public_challenge_087_through_094_all_capture_unresolved_intent(self) -> None:
        payload = json.loads(
            (ROOT / "benchmarks" / "public_adversarial_spl_challenge_v1.json").read_text(
                encoding="utf-8"
            )
        )
        cases = {case["id"]: case for case in payload["cases"]}
        for value in range(87, 95):
            case_id = f"challenge-{value:03d}"
            with self.subTest(case_id=case_id):
                contract = build_analyst_requirement_contract(cases[case_id]["question"])
                self.assertEqual(len(contract.ratio_intents), 1)
                self.assertEqual(contract.ratio_intents[0].reason, REASON)
                if value == 93:
                    self.assertTrue(
                        any(item.semantic_role == "user" for item in contract.predicates)
                    )
                if value == 94:
                    self.assertEqual(contract.dimensions, ("user",))


if __name__ == "__main__":
    unittest.main()
