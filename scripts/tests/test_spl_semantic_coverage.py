#!/usr/bin/env python3
"""Focused unit and negative tests for deterministic semantic coverage."""

from __future__ import annotations

import re
import sys
import unittest
from copy import deepcopy
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from spl_plan_compiler import analytical_plan_to_tool_args  # noqa: E402
from analyst_requirements import build_analyst_requirement_contract  # noqa: E402
from spl_semantic_coverage import (  # noqa: E402
    _spl_has_predicate,
    _spl_output_fields,
    _spl_shapes,
    build_coverage_spec,
    evaluate_semantic_coverage,
)


def _plan() -> dict:
    return {
        "version": "1.0",
        "datasets": [
            {
                "index": "locked",
                "sourcetype": "access_combined",
                "filters": [{"field": "status", "operator": "gte", "value": 500}],
            }
        ],
        "normalizations": [
            {
                "output": "src_ip",
                "kind": "coalesce",
                "fields": ["clientip", "src"],
            }
        ],
        "analysis": {
            "dimensions": ["src_ip"],
            "measures": [{"name": "events", "function": "count"}],
            "post_aggregation_predicates": [],
            "time_bin": {"field": "_time", "span": "10m", "alias": "bucket"},
            "ratios": [],
            "intersections": [],
            "ranking": [{"field": "events", "direction": "desc", "limit": 5}],
            "output_fields": ["bucket", "src_ip", "events"],
        },
        "execution": {
            "earliest": "-24h",
            "latest": "now",
            "row_limit": 20,
            "materialization": "bounded",
        },
    }


QUESTION = (
    "In index=locked sourcetype=access_combined show top 5 counts by client IP "
    "where status>=500 every 10 minutes"
)


class SemanticCoverageTests(unittest.TestCase):
    def test_legacy_stats_ranking_spacing_and_implicit_count_are_recognized(self) -> None:
        query = "| stats count by user | sort - count | head 10"

        self.assertEqual(_spl_output_fields(query), {"count", "user"})
        self.assertTrue(
            {"ranking", "ranking:desc", "ranking:desc:10"}.issubset(
                _spl_shapes(query, _spl_output_fields(query))
            )
        )

    def test_process_path_comparison_decodes_only_spl_serialization_escapes(self) -> None:
        signature = r"process_path:eq:c:\windows\system32\cmd.exe"
        aliases = {"executable_path_custom": "process_path"}

        self.assertTrue(
            _spl_has_predicate(
                r'| where process_path="C:\\Windows\\System32\\cmd.exe"',
                signature,
                aliases,
            )
        )
        self.assertTrue(
            _spl_has_predicate(
                r'| where executable_path_custom="C:\\Windows\\System32\\cmd.exe"',
                signature,
                aliases,
            )
        )
        self.assertFalse(
            _spl_has_predicate(
                r'| where process_path="C:\\Windows\\System32\\powershell.exe"',
                signature,
                aliases,
            )
        )
        self.assertFalse(_spl_has_predicate('| where process_path="cmd.exe"', signature, aliases))
        self.assertFalse(
            _spl_has_predicate(
                r'| where ParentImage="C:\\Windows\\System32\\cmd.exe"',
                signature,
                aliases,
            )
        )
        self.assertFalse(
            _spl_has_predicate(
                r'| where TargetFilename="C:\\Windows\\System32\\cmd.exe"',
                signature,
                aliases,
            )
        )
        self.assertFalse(
            _spl_has_predicate(
                r'| where process_name="C:\\Windows\\System32\\cmd.exe"',
                signature,
                aliases,
            )
        )
        self.assertFalse(
            _spl_has_predicate(
                '| where process_path="C:/Windows/System32/cmd.exe"',
                signature,
                aliases,
            )
        )

    def test_terminal_period_on_explicit_process_assignment_does_not_add_filter(self) -> None:
        question = (
            "Count events where user=alice OR src_ip=10.0.0.5 OR "
            "process=powershell.exe."
        )
        plan = {
            "version": "1.2",
            "datasets": [
                {
                    "index": "challenge_sysmon_endpoint",
                    "sourcetype": "challenge:sysmon_endpoint",
                    "platform": "sysmon_endpoint",
                    "filters": [],
                }
            ],
            "normalizations": [],
            "analysis": {
                "dimensions": [],
                "measures": [{"name": "events", "function": "count"}],
                "pre_aggregation_predicates": [],
                "pre_aggregation_predicate_groups": [
                    {
                        "operator": "or",
                        "members": [
                            {"field": "user", "operator": "eq", "value": "alice"},
                            {"field": "src_ip", "operator": "eq", "value": "10.0.0.5"},
                            {
                                "field": "process_name",
                                "operator": "eq",
                                "value": "powershell.exe",
                            },
                        ],
                    }
                ],
                "post_aggregation_predicates": [],
                "time_bin": None,
                "ratios": [],
                "intersections": [],
                "ranking": [],
                "output_fields": ["events"],
                "unresolved_requirements": [],
            },
            "execution": {
                "earliest": "-7d",
                "latest": "now",
                "row_limit": 100,
                "materialization": "bounded",
            },
        }
        report = evaluate_semantic_coverage(
            question=question,
            analytical_plan=plan,
            query_args=analytical_plan_to_tool_args(plan)["tool_args"],
            requirement_contract=build_analyst_requirement_contract(question),
        )
        self.assertTrue(report["passed"], report["hard_failures"])

    def test_negative_set_coverage_requires_polarity_and_every_member(self) -> None:
        contract = build_analyst_requirement_contract("exclude users alice or bob")
        plan = deepcopy(_plan())
        plan["datasets"][0]["filters"] = [
            {"field": "user", "operator": "not_in", "value": ["bob", "alice"]}
        ]
        plan["analysis"]["dimensions"] = []
        plan["analysis"]["time_bin"] = None
        plan["analysis"]["ranking"] = []
        plan["analysis"]["output_fields"] = ["events"]
        compiled = analytical_plan_to_tool_args(plan)["tool_args"]
        passed = evaluate_semantic_coverage(
            question="exclude users alice or bob",
            analytical_plan=plan,
            query_args=compiled,
            requirement_contract=contract,
        )
        self.assertTrue(passed["passed"], passed["hard_failures"])

        wrong_query = dict(compiled)
        wrong_query["query"] = wrong_query["query"].replace(
            'NOT (user IN ("bob","alice"))',
            'user IN ("bob")',
        )
        rejected = evaluate_semantic_coverage(
            question="exclude users alice or bob",
            analytical_plan=plan,
            query_args=wrong_query,
            requirement_contract=contract,
        )
        self.assertFalse(rejected["passed"])
        self.assertTrue(
            any(
                "not_in" in item or "REQUIRED_PREDICATE_MISSING" in item
                for item in rejected["validation_failures"]
            ),
            rejected["validation_failures"],
        )

    def test_extracts_deterministic_question_and_plan_contract(self) -> None:
        spec = build_coverage_spec(QUESTION, _plan())
        self.assertEqual(spec.explicit_indexes, ("locked",))
        self.assertEqual(spec.explicit_sourcetypes, ("access_combined",))
        self.assertIn("status:gte:500", spec.question_filters)
        self.assertIn("src_ip", spec.question_dimensions)
        self.assertIn("count:*", spec.question_measures)
        self.assertIn("time_bin:10m", spec.question_shapes)
        self.assertIn("ranking:desc:5", spec.question_shapes)

    def test_compiled_plan_scores_plan_spl_and_output_schema(self) -> None:
        args = analytical_plan_to_tool_args(_plan())["tool_args"]
        report = evaluate_semantic_coverage(
            question=QUESTION,
            analytical_plan=_plan(),
            query_args=args,
            safety_ok=True,
        )
        self.assertTrue(report["passed"], report["hard_failures"])
        self.assertEqual(report["plan"]["score"], 1.0)
        self.assertEqual(report["spl"]["score"], 1.0)
        self.assertEqual(report["output_schema"]["score"], 1.0)
        self.assertEqual(report["live_evidence"]["status"], "pending_candidate_probe")

    def test_query_arg_row_limit_satisfies_ranking_limit_without_head_command(self) -> None:
        args = analytical_plan_to_tool_args(_plan())["tool_args"]
        args["query"] = re.sub(
            r"\s*\|\s*head\s+5\b",
            "",
            args["query"],
            flags=re.IGNORECASE,
        )
        args["row_limit"] = 5

        report = evaluate_semantic_coverage(
            question=QUESTION,
            analytical_plan=_plan(),
            query_args=args,
            safety_ok=True,
        )

        self.assertTrue(report["passed"], report["hard_failures"])

    def test_canonicalizes_bound_native_measure_aliases_in_spl(self) -> None:
        plan = {
            "version": "1.0",
            "datasets": [{"index": "main", "sourcetype": "netstat"}],
            "normalizations": [
                {"output": "dest", "kind": "native", "fields": ["dest"]}
            ],
            "analysis": {
                "dimensions": ["src_ip"],
                "measures": [
                    {"name": "events", "function": "count"},
                    {"name": "dest_values", "function": "values", "field": "dest"},
                ],
                "intersections": [],
                "output_fields": ["src_ip", "events", "dest_values"],
            },
            "execution": {
                "earliest": "-7d",
                "latest": "now",
                "row_limit": 100,
                "materialization": "bounded",
            },
        }
        report = evaluate_semantic_coverage(
            question=(
                "For index main sourcetype netstat, group by src and collect "
                "dest values during the last 7 days."
            ),
            analytical_plan=plan,
            query_args={
                "query": (
                    'search (index="main" sourcetype="netstat") | '
                    "stats count as events values(dest) as dest_values by src_ip"
                ),
                "earliest_time": "-7d",
                "latest_time": "now",
                "row_limit": 100,
            },
        )
        self.assertNotIn("measure:values:dest_ip", report["hard_failures"])

    def test_fieldless_contract_measure_is_function_existential(self) -> None:
        plan = deepcopy(_plan())
        plan["analysis"]["dimensions"] = ["src_ip"]
        plan["analysis"]["time_bin"] = None
        plan["analysis"]["ranking"] = []
        plan["analysis"]["measures"] = [
            {"name": "host_values", "function": "values", "field": "host"}
        ]
        plan["analysis"]["output_fields"] = ["src_ip", "host_values"]
        report = evaluate_semantic_coverage(
            question="Show collected host values.",
            analytical_plan=plan,
            query_args=analytical_plan_to_tool_args(plan)["tool_args"],
        )
        self.assertTrue(report["passed"], report["hard_failures"])
        self.assertNotIn("measure:values:*", report["hard_failures"])

    def test_part_to_whole_compiler_shape_is_a_comparison(self) -> None:
        plan = deepcopy(_plan())
        plan["analysis"]["dimensions"] = ["src_ip"]
        plan["analysis"]["time_bin"] = None
        plan["analysis"]["ranking"] = []
        plan["analysis"]["measures"] = [
            {"name": "total_events", "function": "count"},
            {
                "name": "selected_events",
                "function": "count",
                "condition": {"field": "status", "operator": "eq", "value": 500},
            },
        ]
        plan["analysis"]["ratios"] = [
            {
                "name": "selected_pct",
                "numerator": "selected_events",
                "denominator": "total_events",
                "scale": 100,
                "zero_policy": "zero",
            }
        ]
        plan["analysis"]["output_fields"] = [
            "src_ip",
            "total_events",
            "selected_events",
            "selected_pct",
        ]
        report = evaluate_semantic_coverage(
            question="Compare status=500 events with all events by source IP and show the percentage.",
            analytical_plan=plan,
            query_args=analytical_plan_to_tool_args(plan)["tool_args"],
        )
        self.assertTrue(report["passed"], report["hard_failures"])
        self.assertIn("comparison", report["spl"]["hard_failures"] or report["spec"]["shapes"])

    def test_partitions_immutable_scope_from_recoverable_shape_omissions(self) -> None:
        broken_plan = deepcopy(_plan())
        broken_plan["datasets"][0]["index"] = "other"
        broken_plan["datasets"][0]["filters"] = []
        broken_plan["analysis"]["dimensions"] = []
        broken_plan["analysis"]["measures"] = [{"name": "users", "function": "dc", "field": "user"}]
        broken_plan["analysis"]["time_bin"] = None
        broken_plan["analysis"]["ranking"] = []
        broken_plan["analysis"]["output_fields"] = ["users"]
        report = evaluate_semantic_coverage(
            question=QUESTION,
            analytical_plan=broken_plan,
            query_args=analytical_plan_to_tool_args(broken_plan)["tool_args"],
        )
        failures = report["hard_failures"]
        self.assertTrue(any(item.startswith("dataset:explicit_index_lock_violation") for item in failures))
        recoverable = report["recoverable_gaps"]
        self.assertIn("filter:status:gte:500", recoverable)
        self.assertIn("dimension:src_ip", recoverable)
        self.assertIn("measure:count:*", recoverable)
        self.assertIn("shape:time_bin", recoverable)
        self.assertIn("shape:ranking", recoverable)
        self.assertFalse(report["repair_feedback"]["raw_spl_repair_allowed"])

    def test_compiled_spl_shape_loss_is_recoverable_not_a_safety_failure(self) -> None:
        query_args = {
            "query": (
                'search index="locked" sourcetype="access_combined" status>=500 '
                "| stats count as events | fields events | head 5"
            ),
            "earliest_time": "-24h",
            "latest_time": "now",
            "row_limit": 20,
        }
        report = evaluate_semantic_coverage(
            question=QUESTION,
            analytical_plan=_plan(),
            query_args=query_args,
        )
        self.assertFalse(report["passed"])
        self.assertEqual(report["hard_failures"], [])
        self.assertIn("dimension:src_ip", report["recoverable_gaps"])
        self.assertIn("shape:time_bin", report["recoverable_gaps"])
        self.assertIn("output_field:bucket", report["recoverable_gaps"])
        self.assertIn("output_field:src_ip", report["recoverable_gaps"])
        self.assertEqual(
            report["semantic_disposition"]["disposition"],
            "bounded_recovery",
        )

    def test_accepts_conditional_aggregate_measures(self) -> None:
        plan = deepcopy(_plan())
        plan["analysis"]["dimensions"] = ["src_ip"]
        plan["analysis"]["time_bin"] = None
        plan["analysis"]["ranking"] = []
        plan["analysis"]["measures"] = [
            {
                "name": "server_errors",
                "function": "count",
                "condition": {"field": "status", "operator": "gte", "value": 500},
            },
            {
                "name": "error_bytes",
                "function": "sum",
                "field": "bytes",
                "condition": {"field": "status", "operator": "gte", "value": 500},
            },
        ]
        plan["analysis"]["output_fields"] = ["src_ip", "server_errors", "error_bytes"]
        question = (
            "Show conditional counts and total bytes by source IP in "
            "index=locked sourcetype=access_combined where status>=500"
        )
        args = analytical_plan_to_tool_args(plan)["tool_args"]
        report = evaluate_semantic_coverage(
            question=question,
            analytical_plan=plan,
            query_args=args,
        )
        self.assertTrue(report["passed"], report["hard_failures"])
        self.assertEqual(report["spl"]["missing"]["measures"], [])

    def test_reuses_apache_dimension_adapter_and_marks_unresolved_fields(self) -> None:
        plan = _plan()
        plan["analysis"]["dimensions"] = ["src_ip", "status"]
        plan["analysis"]["output_fields"] = ["bucket", "src_ip", "status", "events"]
        plan["normalizations"] = []
        args = analytical_plan_to_tool_args(plan)["tool_args"]
        report = evaluate_semantic_coverage(
            question=(
                "In index=locked sourcetype=access_combined show top 5 counts by "
                "client IP and status where status>=500 every 10 minutes"
            ),
            analytical_plan=plan,
            query_args=args,
            field_strategy={
                "roles": {
                    "src_ip": {
                        "trusted_fields": [],
                        "classification": "unresolved",
                    }
                }
            },
        )
        self.assertTrue(report["spl"]["apache_dimension_adapter"]["ok"])
        self.assertIn("unsupported_field:src_ip", report["recoverable_gaps"])

    def test_accepts_profile_candidate_field_evidence_without_live_trust(self) -> None:
        plan = _plan()
        plan["normalizations"] = []
        args = analytical_plan_to_tool_args(plan)["tool_args"]
        report = evaluate_semantic_coverage(
            question=QUESTION,
            analytical_plan=plan,
            query_args=args,
            field_strategy={
                "roles": {
                    "src_ip": {
                        "trusted_fields": [],
                        "candidate_fields": ["clientip"],
                        "classification": "native",
                    }
                }
            },
        )
        self.assertNotIn("unsupported_field:src_ip", report["hard_failures"])

    def test_conflicting_sourcetype_and_platform_are_hard_failures(self) -> None:
        plan = _plan()
        plan["datasets"][0]["platform"] = "web"
        report = evaluate_semantic_coverage(
            question=QUESTION,
            analytical_plan=plan,
            query_args={
                "query": (
                    'search index="locked" sourcetype="stream:http" platform="windows" status>=500 '
                    "| bin _time span=10m | eval bucket=_time "
                    "| stats count as events by bucket src_ip | sort 0 -events "
                    "| fields bucket src_ip events | head 5"
                ),
                "earliest_time": "-24h",
                "latest_time": "now",
                "row_limit": 20,
            },
        )
        self.assertTrue(
            any(item.startswith("dataset:sourcetype_scope_mismatch") for item in report["hard_failures"])
        )
        self.assertTrue(
            any(item.startswith("dataset:conflicting_platform") for item in report["hard_failures"])
        )


if __name__ == "__main__":
    unittest.main()
