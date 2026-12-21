#!/usr/bin/env python3
"""Unit tests for constrained SPL write plan schema."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from spl_query_schema import (  # noqa: E402
    ALLOWED_TIME_VALUES,
    ANALYTICAL_PLAN_VERSION,
    AnalyticalPlan,
    WritePlan,
    infer_write_plan_from_query,
    materialize_write_plan,
    parse_analytical_plan,
    parse_write_plan,
    validate_analytical_plan,
    validate_write_plan,
    write_plan_to_tool_args,
)
from question_intelligence import infer_time_window_details


class SplQuerySchemaTests(unittest.TestCase):
    def test_enterprise_resolver_emits_schema_valid_bounds(self) -> None:
        for question in (
            "events in the last three days",
            "events two weeks ago",
            "events in February 2025",
            "events from 2025-02-01T10:00:00-05:00 to 2025-02-01T12:00:00-05:00",
        ):
            with self.subTest(question=question):
                inferred = infer_time_window_details(question)
                self.assertTrue(inferred.supported, inferred.reason)
                self.assertRegex(inferred.earliest, ALLOWED_TIME_VALUES)
                self.assertRegex(inferred.latest, ALLOWED_TIME_VALUES)

    def test_materialize_stats_by(self) -> None:
        plan = WritePlan(
            index_expr="index=main",
            sourcetype="access_combined",
            filters=['status>=400'],
            aggregation="count",
            group_by=["clientip"],
            head_limit=10,
        )
        query = materialize_write_plan(plan)
        self.assertTrue(query.startswith("search index=main"))
        self.assertIn('sourcetype="access_combined"', query)
        self.assertIn("stats count as count by clientip", query)

    def test_parse_write_plan_from_dict(self) -> None:
        plan = parse_write_plan({"write_plan": {"index_expr": "index=botsv3", "aggregation": "count"}})
        self.assertIsNotNone(plan)
        assert plan is not None
        self.assertEqual(plan.index_expr, "index=botsv3")

    def test_validate_blocks_disallowed_aggregation(self) -> None:
        plan = WritePlan(index_expr="index=main", aggregation="join")
        ok, reason = validate_write_plan(plan)
        self.assertFalse(ok)
        self.assertIn("aggregation_not_allowed", reason)

    def test_infer_and_roundtrip(self) -> None:
        query = 'search index=wineventlog sourcetype="XmlWinEventLog:Security" EventCode=4625 | stats count by user'
        inferred = infer_write_plan_from_query(query, {"earliest_time": "-24h", "latest_time": "now", "row_limit": 50})
        rebuilt = materialize_write_plan(inferred)
        self.assertIn("index=wineventlog", rebuilt)
        self.assertIn("EventCode=4625", rebuilt)

    def test_write_plan_to_tool_args(self) -> None:
        plan = WritePlan(index_expr="index=main", aggregation="count")
        payload = write_plan_to_tool_args(plan, intent="top_sources")
        self.assertEqual(payload["selected_tool"], "splunk_run_query")
        self.assertIn("search index=main", payload["tool_args"]["query"])

    def test_analytical_plan_versioned_roundtrip(self) -> None:
        raw = {
            "version": ANALYTICAL_PLAN_VERSION,
            "datasets": [{"index": "main", "sourcetype": "access_combined"}],
            "semantics": {
                "domains": ["web", "authentication"],
                "activities": ["auth_failure"],
                "qualifiers": [{"kind": "asset", "value": "apache_server"}],
                "relationships": [
                    {
                        "kind": "host_intersection",
                        "left": "authentication",
                        "right": "web",
                    }
                ],
                "assumptions": [
                    "Apache server means a host that emits Apache access logs."
                ],
                "confidence": 0.88,
            },
            "analysis": {
                "dimensions": ["status"],
                "measures": [{"name": "events", "function": "count"}],
                "output_fields": ["status", "events"],
            },
            "execution": {
                "earliest": "-24h",
                "latest": "now",
                "row_limit": 50,
                "materialization": "bounded",
            },
        }
        plan = parse_analytical_plan({"analytical_plan": raw})
        self.assertIsInstance(plan, AnalyticalPlan)
        assert plan is not None
        valid, errors = validate_analytical_plan(plan)
        self.assertTrue(valid, errors)
        self.assertEqual(plan.to_dict()["version"], ANALYTICAL_PLAN_VERSION)
        self.assertEqual(
            plan.to_dict()["semantics"]["relationships"][0]["kind"],
            "host_intersection",
        )
        self.assertEqual(plan.semantics.confidence, 0.88)

    def test_analytical_plan_rejects_unbounded_semantic_metadata(self) -> None:
        plan = AnalyticalPlan.from_dict(
            {
                "version": ANALYTICAL_PLAN_VERSION,
                "datasets": [{"index": "main"}],
                "semantics": {
                    "domains": ["not a safe domain"],
                    "assumptions": ["x" * 300],
                    "confidence": 2,
                },
                "analysis": {
                    "measures": [{"name": "events", "function": "count"}],
                    "output_fields": ["events"],
                },
                "execution": {
                    "earliest": "-24h",
                    "latest": "now",
                    "row_limit": 50,
                    "materialization": "bounded",
                },
            }
        )
        valid, errors = validate_analytical_plan(plan)
        self.assertFalse(valid)
        self.assertIn("semantic_domain_invalid", errors)
        self.assertIn("semantic_assumption_invalid", errors)
        self.assertIn("semantic_confidence_invalid", errors)

    def test_analytical_plan_rejects_unbounded_or_unknown_operations(self) -> None:
        plan = AnalyticalPlan.from_dict(
            {
                "version": ANALYTICAL_PLAN_VERSION,
                "datasets": [{"index": "main"}],
                "analysis": {
                    "measures": [{"name": "bad", "function": "transaction"}],
                },
                "execution": {
                    "earliest": "alltime",
                    "latest": "now",
                    "row_limit": 1000,
                },
            }
        )
        valid, errors = validate_analytical_plan(plan)
        self.assertFalse(valid)
        self.assertIn("measure_function_not_allowed:transaction", errors)
        self.assertIn("earliest_time_invalid", errors)
        self.assertIn("row_limit_out_of_range", errors)

    def test_analytical_plan_accepts_valid_absolute_date_bounds(self) -> None:
        plan = AnalyticalPlan.from_dict(
            {
                "version": ANALYTICAL_PLAN_VERSION,
                "datasets": [{"index": "main"}],
                "analysis": {
                    "measures": [{"name": "events", "function": "count"}],
                    "output_fields": ["events"],
                },
                "execution": {
                    "earliest": "2026-08-01",
                    "latest": "2026-08-03",
                    "row_limit": 100,
                },
            }
        )
        valid, errors = validate_analytical_plan(plan)
        self.assertTrue(valid, errors)

    def test_analytical_plan_accepts_native_week_snap_bounds(self) -> None:
        for earliest in ("@w", "@w0", "-7d@w0"):
            with self.subTest(earliest=earliest):
                plan = AnalyticalPlan.from_dict(
                    {
                        "version": ANALYTICAL_PLAN_VERSION,
                        "datasets": [{"index": "main"}],
                        "analysis": {
                            "measures": [{"name": "events", "function": "count"}],
                            "output_fields": ["events"],
                        },
                        "execution": {
                            "earliest": earliest,
                            "latest": "now",
                            "row_limit": 100,
                        },
                    }
                )
                valid, errors = validate_analytical_plan(plan)
                self.assertTrue(valid, errors)
        for earliest in ("@w7", "@w00", "@w-1"):
            with self.subTest(earliest=earliest):
                plan.execution.earliest = earliest
                valid, errors = validate_analytical_plan(plan)
                self.assertFalse(valid)
                self.assertIn("earliest_time_invalid", errors)

    def test_analytical_plan_rejects_invalid_or_reversed_absolute_dates(self) -> None:
        for earliest, latest, expected in (
            ("2026-02-30", "now", "earliest_time_invalid"),
            ("2026-08-03", "2026-08-01", "time_range_invalid"),
            ("2026-08-01", "2026-08-01", "time_range_invalid"),
        ):
            with self.subTest(earliest=earliest, latest=latest):
                plan = AnalyticalPlan.from_dict(
                    {
                        "version": ANALYTICAL_PLAN_VERSION,
                        "datasets": [{"index": "main"}],
                        "analysis": {
                            "measures": [{"name": "events", "function": "count"}],
                            "output_fields": ["events"],
                        },
                        "execution": {
                            "earliest": earliest,
                            "latest": latest,
                            "row_limit": 100,
                        },
                    }
                )
                valid, errors = validate_analytical_plan(plan)
                self.assertFalse(valid)
                self.assertIn(expected, errors)

    def test_analytical_plan_accepts_strict_utc_ranges_and_rejects_invalid_forms(self) -> None:
        def plan_for(earliest: str, latest: str) -> AnalyticalPlan:
            return AnalyticalPlan.from_dict(
                {
                    "version": ANALYTICAL_PLAN_VERSION,
                    "datasets": [{"index": "main"}],
                    "analysis": {
                        "measures": [{"name": "events", "function": "count"}],
                        "output_fields": ["events"],
                    },
                    "execution": {
                        "earliest": earliest,
                        "latest": latest,
                        "row_limit": 100,
                    },
                }
            )

        valid, errors = validate_analytical_plan(
            plan_for("2026-08-01T12:00:00Z", "2026-08-01T13:00:00Z")
        )
        self.assertTrue(valid, errors)
        for earliest, latest, expected in (
            ("2026-08-01T12:00:00-04:00", "now", "earliest_time_invalid"),
            ("2026-08-01T12:00:00Z", "2026-08-01T12:00:00Z", "time_range_invalid"),
        ):
            with self.subTest(earliest=earliest, latest=latest):
                valid, errors = validate_analytical_plan(plan_for(earliest, latest))
                self.assertFalse(valid)
                self.assertIn(expected, errors)


if __name__ == "__main__":
    unittest.main()
def test_analytical_whole_second_epoch_bounds_match_supported_request_transport():
    from spl_query_schema import AnalyticalPlan, validate_analytical_plan
    for earliest, latest, expected in (
        ('1792756800', '1792760400', True),
        ('1792756800.0', '1792760400.0', True),
        ('1792760400', '1792756800', False),
        ('1792756800', '1792756800', False),
        ('1792756800.5', '1792760400', False),
        ('9' * 400, 'now', False),
    ):
        plan = AnalyticalPlan.from_dict({'version': '1.3', 'datasets': [{'index': 'fixture'}],
            'analysis': {'measures': [{'function': 'count', 'name': 'events'}], 'output_fields': ['events']},
            'execution': {'earliest': earliest, 'latest': latest, 'row_limit': 100, 'materialization': 'bounded'}})
        valid, errors = validate_analytical_plan(plan)
        assert valid is expected, (earliest, latest, errors)
