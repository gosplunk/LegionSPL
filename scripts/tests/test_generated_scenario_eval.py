#!/usr/bin/env python3
"""Tests for train/dev-only rollout scenario evaluation."""

from __future__ import annotations

import json
import copy
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from run_generated_scenario_eval import (  # noqa: E402
    DEFAULT_SCENARIO_DIR,
    _aggregate,
    _compatible_added_literal_dimensions,
    _load_scenarios,
    _legacy_output_projection_default,
    _run_bounded,
    _run_bounded_many,
    _static_result,
    _scenario_expectation_findings,
    _timeout_result,
    run_evaluation,
)
from minimal_question_to_answer import MCPRequestTimeout, _run_mcp_tool  # noqa: E402


class GeneratedScenarioEvalTests(unittest.TestCase):
    def test_legacy_snapshot_missing_projection_keeps_only_empty_default(self) -> None:
        original = {"version": "1.0", "required_outputs": ["host", "events"], "required_literals": []}
        normalized = _legacy_output_projection_default(original)
        self.assertEqual(normalized, {**original, "output_projection": []})
        self.assertNotIn("output_projection", original)
        unknown_version = {**original, "version": "future"}
        self.assertEqual(_legacy_output_projection_default(unknown_version), unknown_version)
        for projection in ([], ["host", "events"], ["HOST", "events"], ["events", "host"]):
            current = {**original, "output_projection": projection}
            self.assertEqual(_legacy_output_projection_default(current), current)
            self.assertEqual(normalized == current, projection == [])
        changed = {**normalized, "required_outputs": ["other", "events"]}
        self.assertNotEqual(normalized, changed)

    def test_legacy_projection_compatibility_cannot_hide_current_requirements(self) -> None:
        from analyst_requirements import build_analyst_requirement_contract
        scenario = _load_scenarios(DEFAULT_SCENARIO_DIR / "train.json", "train")[0]
        current = build_analyst_requirement_contract(scenario["question"]).to_dict()
        self.assertEqual(current["output_projection"], [])
        self.assertNotIn("requirement_contract_snapshot_mismatch", _scenario_expectation_findings(scenario))
        for projection in (["host", "events"], ["HOST", "events"], ["events", "host"]):
            changed = {**current, "output_projection": projection}
            with self.subTest(projection=projection), mock.patch(
                "analyst_requirements.build_analyst_requirement_contract",
                return_value=mock.Mock(to_dict=lambda: changed),
            ):
                self.assertIn("requirement_contract_snapshot_mismatch", _scenario_expectation_findings(scenario))
        altered = copy.deepcopy(scenario)
        altered["analyst_requirement_contract"]["required_outputs"] = ["wrong_field"]
        self.assertIn("requirement_contract_snapshot_mismatch", _scenario_expectation_findings(altered))

    def test_serialized_snapshot_additions_require_new_candidate_proof(self) -> None:
        from analyst_requirements import build_analyst_requirement_contract
        from spl_plan_compiler import compile_analytical_plan
        question = 'In index=fixture count events for each accountId.'
        current = build_analyst_requirement_contract(question).to_dict()
        stored = copy.deepcopy(current)
        stored['required_literals'] = []
        plan = {
            'version': '1.0', 'datasets': [{'index': 'fixture'}],
            'normalizations': [],
            'analysis': {'dimensions': ['accountId'], 'measures': [{'function': 'count', 'name': 'events'}],
                         'output_fields': ['accountId', 'events']},
            'execution': {'earliest': '-7d', 'latest': 'now', 'row_limit': 100, 'materialization': 'bounded'},
        }
        scenario = {'question': question, 'reference_plan': plan, 'reference_spl': compile_analytical_plan(plan)}
        self.assertTrue(_compatible_added_literal_dimensions(scenario, stored, current))
        for replacement in ('otherField', 'accountID', ''):
            wrong = {**scenario, 'reference_spl': scenario['reference_spl'].replace('accountId', replacement)}
            with self.subTest(replacement=replacement):
                self.assertFalse(_compatible_added_literal_dimensions(wrong, stored, current))
        for key, value in (('dimensions', ['different']), ('required_outputs', ['different'])):
            changed = {**current, key: value}
            self.assertFalse(_compatible_added_literal_dimensions(scenario, stored, changed))
        for replacement in ({'value': 'accountId', 'kind': 'literal_dimension', 'source': 'model', 'required': True},
                            {'value': 'accountId', 'kind': 'literal_dimension', 'source': 'analyst_text', 'required': False},
                            {'value': 'accountId', 'kind': 'exact_output_field', 'source': 'analyst_text', 'required': True}):
            self.assertFalse(_compatible_added_literal_dimensions(scenario, stored, {**current, 'required_literals': [replacement]}))
        old_with_required = {**stored, 'required_literals': [{'value': 'old', 'kind': 'exact_output_field', 'source': 'analyst_text', 'required': True}]}
        self.assertFalse(_compatible_added_literal_dimensions(scenario, old_with_required, current))

    def test_bounded_worker_terminates_hung_operation(self) -> None:
        started = time.monotonic()
        result = _run_bounded(lambda: time.sleep(2.0), 0.1)
        self.assertEqual(result["status"], "timeout")
        self.assertLess(time.monotonic() - started, 1.5)

    def test_bounded_many_runs_isolated_jobs_concurrently(self) -> None:
        started = time.monotonic()
        results = _run_bounded_many(
            [
                ("one", lambda: (time.sleep(0.2), "one")[1]),
                ("two", lambda: (time.sleep(0.2), "two")[1]),
            ],
            timeout_seconds=1.0,
            max_concurrency=2,
        )
        self.assertLess(time.monotonic() - started, 0.65)
        self.assertEqual(results["one"]["status"], "ok")
        self.assertEqual(results["one"]["value"], "one")
        self.assertEqual(results["two"]["status"], "ok")
        self.assertEqual(results["two"]["value"], "two")

    def test_bounded_many_cancels_only_expired_job(self) -> None:
        results = _run_bounded_many(
            [
                ("slow", lambda: time.sleep(2.0)),
                ("fast", lambda: "fast"),
            ],
            timeout_seconds=0.1,
            max_concurrency=2,
        )
        self.assertEqual(results["slow"]["status"], "timeout")
        self.assertEqual(results["slow"]["scope"], "case")
        self.assertEqual(results["fast"]["status"], "ok")
        self.assertEqual(results["fast"]["value"], "fast")
        self.assertLess(results["slow"]["elapsed_seconds"], 0.75)

    def test_run_deadline_records_actual_wait_not_full_budget(self) -> None:
        started = time.monotonic()
        results = _run_bounded_many(
            [("not_started", lambda: "never")],
            timeout_seconds=10.0,
            max_concurrency=1,
            run_deadline=started - 0.1,
            run_started=started - 0.2,
        )
        self.assertEqual(results["not_started"]["status"], "timeout")
        self.assertEqual(results["not_started"]["scope"], "run")
        self.assertEqual(results["not_started"]["elapsed_seconds"], 0.0)
        self.assertEqual(results["not_started"]["timeout_seconds"], 0.0)
        self.assertGreaterEqual(results["not_started"]["run_elapsed_seconds"], 0.2)

    def test_timeout_result_records_context_without_scores(self) -> None:
        scenario = {
            "id": "dev-timeout",
            "group_id": "group",
            "family": "linux_auth_failures",
            "mutation": "base",
            "domain": {"platform": "linux"},
        }
        result = _timeout_result(
            scenario,
            stage="live_pipeline",
            scope="case",
            timeout_seconds=12.0,
            elapsed_seconds=12.1,
        )
        self.assertFalse(result["passed"])
        self.assertEqual(result["failure_class"], "mcp_reliability")
        self.assertEqual(result["timeout"]["case_id"], "dev-timeout")
        self.assertEqual(result["timeout"]["platform"], "linux")
        self.assertEqual(result["timeout"]["stage"], "live_pipeline")
        self.assertIsNone(result["equivalence"]["equivalence_score"])
        self.assertFalse(result["equivalence"]["evidence_available"])

    def test_mcp_retries_share_one_total_timeout_budget(self) -> None:
        with mock.patch(
            "minimal_question_to_answer.mcp_call",
            side_effect=httpx.ReadTimeout("simulated slow MCP call"),
        ) as mcp_call:
            with self.assertRaises(MCPRequestTimeout):
                _run_mcp_tool(
                    "splunk_run_query",
                    {},
                    max_attempts=3,
                    retry_backoff_seconds=0.01,
                    timeout_seconds=0.1,
                )
        self.assertLessEqual(mcp_call.call_count, 3)

    def test_live_run_records_reference_timeout_case(self) -> None:
        scenario = {
            "id": "dev-reference-timeout",
            "group_id": "group",
            "family": "linux_auth_failures",
            "mutation": "base",
            "domain": {"platform": "linux"},
        }
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch(
                "run_generated_scenario_eval._load_scenarios",
                return_value=[scenario],
            ), mock.patch(
                "run_generated_scenario_eval._reference_rows",
                side_effect=lambda _scenario: time.sleep(2.0),
            ):
                report = run_evaluation(
                    split="dev",
                    execution="live",
                    mode="observe",
                    out_root=Path(tmp),
                    case_timeout_seconds=0.1,
                    run_timeout_seconds=0.5,
                    min_evidence_cases=1,
                    min_evidence_platforms=1,
                    min_evidence_per_platform=1,
                )
        self.assertEqual(report["summary"]["case_count"], 1)
        self.assertEqual(report["summary"]["failure_classes"], {"mcp_reliability": 1})
        self.assertEqual(report["results"][0]["timeout"]["stage"], "reference_preflight")
        self.assertIsNone(report["results"][0]["equivalence"]["equivalence_score"])

    def test_protected_splits_cannot_be_loaded(self) -> None:
        with self.assertRaisesRegex(ValueError, "train_or_dev_only"):
            _load_scenarios(DEFAULT_SCENARIO_DIR / "holdout.json", "holdout")

    def test_legacy_scenario_schema_requires_explicit_migration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "train.json"
            path.write_text(
                json.dumps({"schema_version": 1, "split": "train", "scenarios": []}),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "scenario_schema_migration_required"):
                _load_scenarios(path, "train")

    def test_checked_in_train_and_dev_reference_plans_pass_static_gate(self) -> None:
        for split in ("train", "dev"):
            scenarios = _load_scenarios(DEFAULT_SCENARIO_DIR / f"{split}.json", split)
            results = [_static_result(scenario) for scenario in scenarios]
            summary = _aggregate(
                results,
                split=split,
                execution="static",
                mode="observe",
            )
            with self.subTest(split=split):
                self.assertTrue(summary["gate_passed"])
                self.assertEqual(summary["routing_accuracy_pct"], 100.0)
                self.assertEqual(summary["semantic_coverage_pct"], 100.0)
                self.assertEqual(summary["mutation_retention_pct"], 100.0)
                self.assertEqual(summary["minimum_platform_pass_rate_pct"], 100.0)

    def test_mutation_retention_requires_explicit_delta_success(self) -> None:
        rows = [
            {
                "passed": True,
                "platform": "web",
                "mutation": "paraphrase",
                "mutation_expectation_passed": False,
                "dataset_routing_ok": True,
                "semantic_coverage_passed": True,
                "failure_class": "none",
                "findings": [],
            },
            {
                "passed": True,
                "platform": "web",
                "mutation": "time_shift",
                "mutation_expectation_passed": True,
                "dataset_routing_ok": True,
                "semantic_coverage_passed": True,
                "failure_class": "none",
                "findings": [],
            },
        ]
        summary = _aggregate(rows, split="dev", execution="static", mode="observe")
        self.assertEqual(summary["mutation_retention_pct"], 50.0)

    def test_phase4_reporting_metrics_do_not_participate_in_static_gates(self) -> None:
        result = {
            "passed": True,
            "platform": "web",
            "mutation": "base",
            "dataset_routing_ok": True,
            "semantic_coverage_passed": True,
            "failure_class": "none",
            "findings": [],
        }
        before = _aggregate([result], split="dev", execution="static", mode="observe")
        with_phase4 = _aggregate(
            [
                {
                    **result,
                    "phase4_validation": {
                        "version": "2.0",
                        "parser_available": False,
                        "parser_passed": False,
                        "parser_status": "SPL_PARSE_UNAVAILABLE",
                        "result_passed": False,
                        "repair_attempted": False,
                        "repair_applied": False,
                        "blocked": True,
                        "zero_status": "ZERO_UNCLASSIFIED",
                    },
                }
            ],
            split="dev",
            execution="static",
            mode="observe",
        )
        self.assertEqual(before["gates"], with_phase4["gates"])
        self.assertTrue(before["gate_passed"])
        self.assertTrue(with_phase4["gate_passed"])

    def test_both_empty_live_results_are_not_equivalence_evidence(self) -> None:
        summary = _aggregate(
            [
                {
                    "passed": False,
                    "platform": "web",
                    "mutation": "base",
                    "dataset_routing_ok": True,
                    "semantic_coverage_passed": True,
                    "failure_class": "result_equivalence",
                    "findings": ["equivalence_evidence_unavailable:both_results_empty"],
                    "equivalence": {
                        "equivalence_score": 1.0,
                        "evidence_available": False,
                    },
                }
            ],
            split="dev",
            execution="live",
            mode="observe",
        )
        self.assertIsNone(summary["equivalence_average"])
        self.assertEqual(summary["equivalence_evidence_count"], 0)
        self.assertEqual(summary["equivalence_evidence_pct"], 0.0)
        self.assertFalse(summary["gates"]["equivalence_evidence_at_least_95"])
        self.assertFalse(summary["gates"]["equivalence_at_least_75"])
        self.assertFalse(summary["gate_passed"])


if __name__ == "__main__":
    unittest.main()
