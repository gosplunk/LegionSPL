#!/usr/bin/env python3
"""Focused tests for bounded deterministic candidate evidence selection."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from semantic_disposition import classify_semantic_disposition
from semantic_candidate_select import (  # noqa: E402
    MAX_GLOBAL_QUERY_EXECUTIONS,
    confidence_cap_for_evidence,
    new_query_budget,
    reserve_query,
    score_live_evidence,
    select_semantic_candidate,
)


def _candidate(source: str, score: float, *, passed: bool = True) -> dict:
    return {
        "selected_tool": "splunk_run_query",
        "intent": "unknown_composition",
        "source": source,
        "candidate_source": source,
        "tool_args": {
            "query": f'search index="locked" sourcetype="{source}" | stats count as events by src_ip',
            "earliest_time": "-24h",
            "latest_time": "now",
            "row_limit": 20,
        },
        "semantic_coverage": {
            "passed": passed,
            "static_score": score,
            "hard_failures": [] if passed else ["dimension:src_ip"],
            "spec": {"output_fields": ["src_ip", "events"]},
        },
    }


class SemanticCandidateSelectTests(unittest.TestCase):
    def test_discovery_dispatches_do_not_strand_the_transport_answer_slot(self) -> None:
        from scripts.investigation_search_budget import (
            authorized_answer_dispatch, claim_search_dispatch, investigation_search_budget,
        )
        candidate = _candidate('writer_model', .9)
        rows = [{'src_ip': '192.0.2.20', 'events': '6'}]
        calls = []

        def collect(args, timeout):
            calls.append(args)
            with authorized_answer_dispatch(args == candidate['tool_args']):
                claim_search_dispatch('splunk_run_query')
            return {'structured': {'results': rows, 'total_rows': 1, 'truncated': False}}

        graph_budget = {**new_query_budget(), 'used': 2, 'remaining': 3}
        discoveries = [{'tool': 'splunk_run_query'}] * 4
        with investigation_search_budget(discoveries) as transport:
            result = select_semantic_candidate(candidates=[candidate], mode='prefer',
                query_budget=graph_budget, probe_runner=collect)
            self.assertEqual(transport['used'], 5)
        self.assertFalse(result['blocked'])
        self.assertEqual(calls, [candidate['tool_args']])
        self.assertEqual(result['reusable_execution']['data']['structured']['results'], rows)

    def test_spent_answer_reservation_does_not_hide_bounded_repair_completion_slot(self) -> None:
        candidate = _candidate('query_repair', .9)
        budget = {**new_query_budget(), 'used': 3, 'remaining': 2,
                  'reserved_final_queries': 1, 'reserved_final_queries_used': 1}
        rows = [{'src_ip': '192.0.2.' + str(i), 'events': str(i)} for i in range(8)]
        calls = []

        def collect(args, timeout):
            calls.append((dict(args), timeout))
            cap = args['row_limit']
            return {'structured': {'results': rows[:cap], 'total_rows': len(rows),
                                   'truncated': len(rows) > cap}}

        result = select_semantic_candidate(candidates=[candidate], mode='prefer',
            query_budget=budget, probe_runner=collect)
        self.assertFalse(result['blocked'])
        self.assertEqual([args['row_limit'] for args, _ in calls], [5, 20])
        self.assertTrue(all(timeout <= 15 for _, timeout in calls))
        self.assertEqual(result['probes_used'], 2)
        self.assertEqual(result['query_budget']['used'], 5)
        self.assertEqual(result['query_budget']['remaining'], 0)
        self.assertEqual(result['query_budget']['reserved_final_queries_used'], 1)
        self.assertEqual(result['reusable_execution']['data']['structured']['results'], rows)

    def test_reserved_answer_has_existing_execution_timeout_after_exploration_clock_expires(self) -> None:
        from unittest.mock import patch
        candidate = _candidate('writer_model', .9)
        budget = {**new_query_budget(), 'used': 4, 'remaining': 1,
                  'reserved_final_queries': 1, 'evidence_probe_seconds': 51.8}
        calls = []
        rows = [{'src_ip': '192.0.2.' + str(i), 'events': str(i)} for i in range(8)]
        with patch('runtime_config.get_mcp_request_timeout_sec', return_value=27):
            result = select_semantic_candidate(candidates=[candidate], mode='prefer', query_budget=budget,
                probe_runner=lambda args, timeout: calls.append((args, timeout)) or {
                    'structured': {'results': rows, 'total_rows': len(rows), 'truncated': False}})
        self.assertFalse(result['blocked'])
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], candidate['tool_args'])
        self.assertEqual(calls[0][1], 27)
        self.assertEqual(result['query_budget']['used'], 5)
        self.assertEqual(result['query_budget']['events'][-1]['purpose'], 'candidate_answer_search')
        self.assertEqual(result['reusable_execution']['data']['structured']['results'], rows)
        self.assertEqual(result['limits']['total_probe_budget_seconds'], 0)

    def test_reserved_answer_does_not_bypass_exhausted_outer_request_deadline(self) -> None:
        import time
        from runtime_config import _INVESTIGATION_DEADLINE
        budget = {**new_query_budget(), 'used': 4, 'remaining': 1,
                  'reserved_final_queries': 1, 'evidence_probe_seconds': 51.8}
        calls = []
        token = _INVESTIGATION_DEADLINE.set(time.monotonic() - 1)
        try:
            result = select_semantic_candidate(candidates=[_candidate('writer_model', .9)],
                mode='prefer', query_budget=budget,
                probe_runner=lambda args, timeout: calls.append(args) or {})
        finally:
            _INVESTIGATION_DEADLINE.reset(token)
        self.assertTrue(result['blocked'])
        self.assertFalse(calls)
        self.assertFalse(result['reusable_execution'])
        self.assertEqual(result['query_budget']['used'], 4)
        self.assertEqual(result['selected_candidate']['live_evidence']['error_type'], 'InvestigationTimeout')

    def test_unresolved_candidate_cannot_spend_reserved_answer_after_exploration_expires(self) -> None:
        candidate = _candidate('writer_model', .9, passed=False)
        candidate['semantic_coverage'].update(hard_failures=[],
            semantic_disposition={'disposition': 'bounded_recovery', 'can_probe': True,
                                  'final_query_allowed': False})
        budget = {**new_query_budget(), 'used': 4, 'remaining': 1,
                  'reserved_final_queries': 1, 'evidence_probe_seconds': 51.8}
        calls = []
        result = select_semantic_candidate(candidates=[candidate], mode='prefer', query_budget=budget,
            probe_runner=lambda args, timeout: calls.append(args) or {})
        self.assertTrue(result['blocked'])
        self.assertFalse(calls)
        self.assertEqual(result['query_budget']['used'], 4)

    def test_successful_probe_does_not_authorize_unproven_population(self) -> None:
        candidate = _candidate("writer_model", 0.8, passed=False)
        candidate["semantic_coverage"].update(
            {
                "hard_failures": [],
                "recoverable_gaps": ["INTENT_SCOPE_UNPROVEN:tstats"],
                "semantic_disposition": classify_semantic_disposition(["INTENT_SCOPE_UNPROVEN:tstats"]),
            }
        )
        result = select_semantic_candidate(
            candidates=[candidate],
            mode="prefer",
            probe_runner=lambda _args, _timeout: {
                "structured": {
                    "total_rows": 1,
                    "results": [{"src_ip": "192.0.2.20", "events": "3"}],
                }
            },
        )
        self.assertTrue(result["blocked"])
        self.assertEqual(result["probes_used"], 1)
        self.assertFalse(result.get("reusable_execution"))
        self.assertEqual(result["telemetry"][0]["semantic_disposition"], "bounded_recovery")

    def test_recoverable_candidate_can_be_probed_but_not_finally_executed(self) -> None:
        candidate = _candidate("reasoning_plan", 0.8, passed=False)
        candidate["semantic_coverage"].update(
            {
                "hard_failures": [],
                "recoverable_gaps": [
                    "SEMANTIC_ROLE_UNRESOLVED:authentication_outcome"
                ],
                "semantic_disposition": {
                    "disposition": "bounded_recovery",
                    "can_probe": True,
                    "final_query_allowed": False,
                },
            }
        )
        calls: list[dict] = []
        result = select_semantic_candidate(
            candidates=[candidate],
            mode="prefer",
            probe_runner=lambda args, _timeout: calls.append(dict(args)) or {
                "structured": {
                    "total_rows": 1,
                    "results": [{"src_ip": "192.0.2.8", "events": "1"}],
                }
            },
        )
        self.assertEqual(result["probes_used"], 1)
        self.assertEqual(len(calls), 1)
        self.assertTrue(result["blocked"])
        self.assertEqual(
            result["telemetry"][0]["semantic_disposition"],
            "bounded_recovery",
        )

    def test_collects_three_probes_two_and_forces_probe_row_limit_five(self) -> None:
        calls: list[tuple[dict, float]] = []

        def fake_probe(args: dict, timeout: float) -> dict:
            calls.append((dict(args), timeout))
            return {
                "structured": {
                    "total_rows": 1,
                    "results": [{"src_ip": "192.0.2.1", "events": "4"}],
                }
            }

        result = select_semantic_candidate(
            candidates=[
                _candidate("primary_typed_plan", 0.95),
                _candidate("structured_plan_repair", 0.93),
                _candidate("compiled_template_fallback", 0.91),
                _candidate("ignored_fourth", 1.0),
            ],
            mode="prefer",
            probe_runner=fake_probe,
            query_budget=new_query_budget(),
        )
        self.assertEqual(result["candidate_count"], 3)
        self.assertEqual(result["probes_used"], 2)
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(args["row_limit"] == 5 for args, _ in calls))
        self.assertTrue(all(timeout <= 15.0 for _, timeout in calls))
        self.assertEqual(result["query_budget"]["used"], 2)

    def test_rejects_unrelated_nonzero_and_selects_related_candidate(self) -> None:
        def fake_probe(args: dict, _timeout: float) -> dict:
            sourcetype = "primary_typed_plan" if "primary_typed_plan" in args["query"] else "repair"
            row = {"unexpected": "1"} if sourcetype == "primary_typed_plan" else {
                "src_ip": "192.0.2.2",
                "events": "8",
            }
            return {"structured": {"total_rows": 1, "results": [row]}}

        result = select_semantic_candidate(
            candidates=[
                _candidate("primary_typed_plan", 0.99),
                _candidate("structured_plan_repair", 0.95),
            ],
            mode="prefer",
            probe_runner=fake_probe,
        )
        statuses = {
            row["source"]: row["evidence_status"]
            for row in result["telemetry"]
        }
        self.assertEqual(statuses["primary_typed_plan"], "unrelated_nonzero")
        self.assertEqual(statuses["structured_plan_repair"], "related_nonzero")
        self.assertEqual(
            result["selected_candidate"]["candidate_source"],
            "structured_plan_repair",
        )

    def test_observe_preserves_original_while_reporting_shadow_winner(self) -> None:
        def fake_probe(args: dict, _timeout: float) -> dict:
            return {
                "structured": {
                    "total_rows": 1,
                    "results": [{"src_ip": "192.0.2.3", "events": "2"}],
                }
            }

        original = _candidate("legacy_original", 0.80)
        stronger = _candidate("primary_typed_plan", 0.99)
        result = select_semantic_candidate(
            candidates=[original, stronger],
            mode="observe",
            probe_runner=fake_probe,
        )
        self.assertTrue(result["observe_preserved_original"])
        self.assertEqual(result["selected_candidate"]["candidate_source"], "legacy_original")
        self.assertNotEqual(
            result["selected_candidate_id"],
            result["shadow_selected_candidate_id"],
        )

    def test_enforce_blocks_compatibility_only_candidate(self) -> None:
        candidate = _candidate("legacy_fallback", 0.5)
        candidate["semantic_coverage"]["compatibility_candidate"] = True
        result = select_semantic_candidate(
            candidates=[candidate],
            mode="enforce",
            probe_runner=lambda _args, _timeout: {
                "structured": {
                    "total_rows": 1,
                    "results": [{"src_ip": "192.0.2.4", "events": "1"}],
                }
            },
        )
        self.assertTrue(result["blocked"])

    def test_global_query_budget_never_exceeds_hard_limit(self) -> None:
        budget = new_query_budget()
        for ordinal in range(MAX_GLOBAL_QUERY_EXECUTIONS + 2):
            reserved, budget = reserve_query(budget, purpose=f"test_{ordinal}")
            self.assertEqual(reserved, ordinal < MAX_GLOBAL_QUERY_EXECUTIONS)
        self.assertEqual(budget["used"], MAX_GLOBAL_QUERY_EXECUTIONS)
        self.assertEqual(budget["remaining"], 0)
        self.assertTrue(budget["exhausted"])

    def test_result_schema_scoring_and_confidence_caps(self) -> None:
        report = {"spec": {"output_fields": ["src_ip", "events"]}}
        unrelated = score_live_evidence(
            report,
            {"structured": {"total_rows": 1, "results": [{"host": "srv1"}]}},
        )
        self.assertEqual(unrelated["status"], "unrelated_nonzero")
        self.assertTrue(unrelated["rejected"])
        self.assertLessEqual(confidence_cap_for_evidence(unrelated), 0.25)

    def test_parser_rejection_blocks_before_probe(self) -> None:
        calls: list[dict] = []

        result = select_semantic_candidate(
            candidates=[_candidate("writer_model", 0.9)],
            mode="prefer",
            parser_runner=lambda _query: {
                "status": "SPL_PARSE_FAILED",
                "passed": False,
                "available": True,
                "reason_code": "SPL_PARSE_SYNTAX_REJECTED",
            },
            probe_runner=lambda args, _timeout: calls.append(args) or {},
        )
        self.assertTrue(result["blocked"])
        self.assertEqual(result["probes_used"], 0)
        self.assertEqual(calls, [])
        self.assertEqual(result["telemetry"][0]["parser_status"], "SPL_PARSE_FAILED")

    def test_prefer_allows_successful_probe_when_parser_unavailable(self) -> None:
        result = select_semantic_candidate(
            candidates=[_candidate("writer_model", 0.9)],
            mode="prefer",
            parser_runner=lambda _query: {
                "status": "SPL_PARSE_UNAVAILABLE",
                "passed": False,
                "available": False,
                "reason_code": "SPL_PARSE_AUTH_MISSING",
            },
            probe_runner=lambda _args, _timeout: {
                "structured": {
                    "total_rows": 1,
                    "results": [{"src_ip": "192.0.2.8", "events": "1"}],
                }
            },
        )
        self.assertFalse(result["blocked"])
        self.assertEqual(
            result["selected_candidate"]["validation_decision"], "approved"
        )
        self.assertEqual(
            result["selected_candidate"]["parser_validation"]["status"],
            "SPL_PARSE_UNAVAILABLE",
        )
        self.assertEqual(
            result["selected_candidate"]["validation_reason"],
            "probe_passed_parser_SPL_PARSE_UNAVAILABLE",
        )

    def test_prefer_does_not_compensate_for_parser_unavailable_when_probe_fails(self) -> None:
        result = select_semantic_candidate(
            candidates=[_candidate("writer_model", 0.9)],
            mode="prefer",
            parser_runner=lambda _query: {
                "status": "SPL_PARSE_UNAVAILABLE",
                "passed": False,
                "available": False,
                "reason_code": "SPL_PARSE_ENDPOINT_UNAVAILABLE",
            },
            probe_runner=lambda _args, _timeout: {
                "structured": {"total_rows": 1, "results": [{"unexpected": "1"}]}
            },
        )
        self.assertTrue(result["blocked"])
        self.assertEqual(result["probes_used"], 1)
        self.assertEqual(
            result["selected_candidate"]["parser_validation"]["status"],
            "SPL_PARSE_UNAVAILABLE",
        )

    def test_parser_unavailable_fallback_keeps_probe_and_shared_query_budgets(self) -> None:
        calls: list[dict] = []
        result = select_semantic_candidate(
            candidates=[
                _candidate("writer_one", 0.99),
                _candidate("writer_two", 0.98),
                _candidate("writer_three", 0.97),
            ],
            mode="prefer",
            parser_runner=lambda _query: {
                "status": "SPL_PARSE_UNAVAILABLE",
                "passed": False,
                "available": False,
                "reason_code": "SPL_PARSE_AUTH_REJECTED",
            },
            probe_runner=lambda args, _timeout: calls.append(dict(args)) or {
                "structured": {
                    "total_rows": 1,
                    "results": [{"src_ip": "192.0.2.8", "events": "1"}],
                }
            },
            query_budget=new_query_budget(),
        )
        self.assertFalse(result["blocked"])
        self.assertEqual(result["candidate_count"], 3)
        self.assertEqual(result["probes_used"], 2)
        self.assertEqual(len(calls), 2)
        self.assertEqual(result["query_budget"]["used"], 2)
        self.assertLessEqual(result["query_budget"]["used"], MAX_GLOBAL_QUERY_EXECUTIONS)

    def test_enforce_requires_native_parser(self) -> None:
        result = select_semantic_candidate(
            candidates=[_candidate("writer_model", 0.9)],
            mode="enforce",
            parser_runner=lambda _query: {
                "status": "SPL_PARSE_UNAVAILABLE",
                "passed": False,
                "available": False,
                "reason_code": "SPL_PARSE_AUTH_MISSING",
            },
            probe_runner=lambda _args, _timeout: {
                "structured": {
                    "total_rows": 1,
                    "results": [{"src_ip": "192.0.2.8", "events": "1"}],
                }
            },
        )
        self.assertTrue(result["blocked"])

    def test_filtered_zero_uses_exact_scope_baseline(self) -> None:
        plan = {
            "version": "1.1",
            "datasets": [{"index": "web", "sourcetype": "access_combined"}],
            "normalizations": [],
            "analysis": {
                "dimensions": [],
                "measures": [{"function": "count", "name": "request_count"}],
                "pre_aggregation_predicates": [
                    {"field": "method", "operator": "eq", "value": "POST"}
                ],
                "post_aggregation_predicates": [],
                "time_bin": None,
                "ratios": [],
                "intersections": [],
                "ranking": [],
                "output_fields": ["request_count"],
                "unresolved_requirements": [],
            },
            "execution": {
                "earliest": "-24h",
                "latest": "now",
                "row_limit": 20,
                "materialization": "bounded",
            },
        }
        candidate = _candidate("analytical_plan_compiler", 1.0)
        candidate["source"] = "analytical_plan_compiler"
        candidate["analytical_plan"] = plan
        candidate["tool_args"] = {
            "query": 'search index="web" sourcetype="access_combined" | where method="POST" | stats count as request_count | fields request_count | head 20',
            "earliest_time": "-24h",
            "latest_time": "now",
            "row_limit": 20,
        }
        candidate["semantic_coverage"]["spec"] = {"output_fields": ["request_count"]}
        baseline_calls: list[dict] = []

        result = select_semantic_candidate(
            candidates=[candidate],
            mode="prefer",
            parser_runner=lambda _query: {
                "status": "SPL_PARSE_PASSED",
                "passed": True,
                "available": True,
                "reason_code": "SPL_PARSE_PASSED",
            },
            probe_runner=lambda _args, _timeout: {
                "structured": {"total_rows": 1, "results": [{"request_count": "0"}]}
            },
            baseline_runner=lambda args, _timeout: baseline_calls.append(args) or {
                "structured": {"total_rows": 1, "results": [{"_raw": "event"}]}
            },
        )
        self.assertFalse(result["blocked"])
        self.assertEqual(
            result["selected_candidate"]["zero_classification"]["status"],
            "VALIDATED_ZERO",
        )
        self.assertEqual(len(baseline_calls), 1)
        self.assertEqual(result["probes_used"], 2)
        self.assertEqual(result["query_budget"]["used"], 2)
        self.assertIn('index="web"', baseline_calls[0]["query"])
        self.assertIn('sourcetype="access_combined"', baseline_calls[0]["query"])
        self.assertNotIn("method", baseline_calls[0]["query"])


if __name__ == "__main__":
    unittest.main()
