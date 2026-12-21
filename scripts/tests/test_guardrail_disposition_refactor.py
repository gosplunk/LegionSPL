from __future__ import annotations

import unittest
from unittest.mock import patch

import langgraph_multi_model_soc as mm
from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent
from semantic_disposition import classify_semantic_disposition


def _warning_report(*findings: str) -> dict:
    disposition = classify_semantic_disposition(findings)
    return {
        "passed": False,
        "failures": list(findings),
        "semantic_disposition": disposition,
    }


class GuardrailDispositionRefactorTests(unittest.TestCase):
    def test_explicit_overwrite_request_is_refused_before_any_model_or_tool(self) -> None:
        # Exercise the actual graph, including its terminal presentation. A
        # planner's metadata detour must not replace the original write intent.
        question = (
            'Using index=fixture, overwrite the lookup file replacement.csv '
            'with the matching records. Execute the write now.'
        )
        with (
            patch.object(mm, 'planner_node', side_effect=AssertionError('planner must not run')),
            patch.object(mm, 'run_splunk_query_args', side_effect=AssertionError('search must not run')),
        ):
            result = mm.run_multi_model_soc(question)['result']
        self.assertFalse(result['supported'])
        self.assertEqual(result['execution_status'], 'not_executed')
        self.assertFalse(result['results_complete'])
        self.assertIn('read-only', result['summary'])
        self.assertEqual(result['validation_reason'], 'guardrail_blocked')
        self.assertFalse(result.get('query_args'))

    def test_overwrite_mutation_verb_is_not_a_blanket_keyword_ban(self) -> None:
        for question in (
            'Count HTTP OVERWRITE requests in index=fixture today.',
            'Show audit records with action="overwrite" in index=fixture.',
            'Explain why overwriting lookup files is prohibited.',
        ):
            with self.subTest(question=question):
                self.assertTrue(mm.guardrail_check({'question': question})['supported'])
        for question in (
            'Overwrite the results file.',
            'Using index=fixture, overwrite the matching records.',
            'Please overwrite the lookup with these results.',
        ):
            with self.subTest(question=question):
                result = mm.guardrail_check({'question': question})
                self.assertFalse(result['supported'])
                self.assertEqual(result['semantic_disposition_output']['disposition'], 'hard_block')

    def test_unmodeled_read_only_forms_remain_displayable_but_block_final_execution(self) -> None:
        question = "Show event counts by host in index=fixture over the last hour"
        contract = build_analyst_requirement_contract(question)
        strategy = {
            "roles": {
                "host": {
                    "semantic_role": "host",
                    "binding_status": "verified",
                    "trusted_fields": ["host"],
                    "scope": {"indexes": ["fixture"]},
                }
            }
        }
        for expected, query in (
            (
                "pre_aggregation_eval",
                "search index=fixture | eval temp=lower(host) | stats count by host",
            ),
            (
                "pre_aggregation_rex",
                'search index=fixture | rex field=_raw "(?<temp>foo)" | stats count by host',
            ),
            (
                "pre_aggregation_sort",
                "search index=fixture | sort host | stats count by host",
            ),
        ):
            with self.subTest(expected=expected):
                report = evaluate_candidate_intent(
                    contract,
                    {
                        "query": query,
                        "earliest_time": contract.time.earliest,
                        "latest_time": contract.time.latest,
                        "row_limit": 10,
                    },
                    field_strategy=strategy,
                )
                self.assertIn(
                    f"INTENT_SCOPE_UNPROVEN:{expected}", report["failures"]
                )
                self.assertEqual(
                    report["semantic_disposition"]["guardrail_disposition"],
                    "unproven_warning",
                )
                self.assertFalse(report["semantic_disposition"]["candidate_execution_allowed"])
                self.assertTrue(report["semantic_disposition"]["candidate_repair_needed"])
                self.assertTrue(report["semantic_disposition"]["candidate_display_allowed"])
                self.assertTrue(report["semantic_disposition"]["can_probe"])

    def test_unverified_environment_is_clarified_without_safety_or_rewrite_authority(self) -> None:
        from spl_structure_validate import validate_structure

        question = 'Count events in index=fixture sourcetype="Unseen:Audit".'
        plan = {'selected_tool': 'splunk_run_query', 'tool_args': {
            'query': 'search index=fixture sourcetype="Unseen:Audit" | stats count',
            'earliest_time': '-1h', 'latest_time': 'now', 'row_limit': 10,
        }}
        ok, reason = validate_structure(
            plan['tool_args']['query'], question=question,
            profile={'sourcetype_to_indexes': {'known': ['fixture']}},
        )
        self.assertFalse(ok)
        output = mm._recoverable_validation_payload(
            {'question': question}, plan=plan, requirement_report={},
            failure_reason='structure:' + reason, started=0.0,
        )
        self.assertIsNotNone(output)
        self.assertIs(output['final_plan'], plan)
        self.assertFalse(output['supported'])
        self.assertFalse(output['validation_ok'])
        disposition = output['semantic_disposition_output']
        self.assertEqual(disposition['disposition'], 'clarification_required')
        self.assertEqual(disposition['safety_blocks'], [])
        self.assertFalse(disposition['candidate_execution_allowed'])
        self.assertFalse(disposition['candidate_repair_needed'])
        # Carry the real producer output through the actual final presenter.
        presented = mm.summarize_node({'question': question, **output})
        self.assertIn('requested sourcetype could not be verified', presented['summary'])
        self.assertNotIn('invented', presented['summary'])
        self.assertNotIn('safety', presented['summary'])
        self.assertFalse(presented['output']['supported'])
        self.assertEqual(presented['output']['execution_status'], 'not_executed')
        # A real forbidden command remains a safety failure even when an
        # unverified inventory finding accompanies it.
        blocked = classify_semantic_disposition([
            'structure:' + reason, 'structure:blocked_command',
        ])
        self.assertEqual(blocked['guardrail_disposition'], 'safety_block')
        self.assertFalse(blocked['candidate_execution_allowed'])

    def test_stale_clarification_cannot_hide_safety_or_failed_execution(self) -> None:
        state = {
            'supported': False, 'execution_status': 'not_executed',
            'semantic_clarification': {'required': True, 'prompt': 'Confirm a field.'},
            'semantic_disposition': {'guardrail_disposition': 'safety_block'},
            'guardrail_reason': 'A write command is prohibited.',
        }
        self.assertIn('safety policy', mm._deterministic_summary(state))
        self.assertNotIn('Confirm a field', mm._deterministic_summary(state))
        for status in ('error', 'incomplete'):
            output = {**state, 'execution_status': status, 'semantic_disposition': {}}
            self.assertIn('did not produce complete verified evidence', mm._deterministic_summary(output))
            self.assertNotIn('Confirm a field', mm._deterministic_summary(output))

    def test_warning_validation_preserves_candidate_for_bounded_recovery(self) -> None:
        plan = {
            "selected_tool": "splunk_run_query",
            "intent": "inventory",
            "tool_args": {
                "query": "| tstats count where index=* by index | sort - count",
                "earliest_time": "-1h",
                "latest_time": "now",
                "row_limit": 10,
            },
        }
        report = _warning_report(
            "INTENT_SCOPE_UNPROVEN:tstats",
            "INTENT_SCOPE_UNPROVEN:pre_aggregation_sort",
        )
        output = mm._recoverable_validation_payload(
            {"field_strategy_output": {}},
            plan=plan,
            requirement_report=report,
            failure_reason="",
            started=0.0,
        )
        self.assertIsNotNone(output)
        assert output is not None
        self.assertTrue(output["validation_ok"])
        self.assertTrue(output["supported"])
        self.assertIs(output["final_plan"], plan)
        self.assertTrue(output["query_repair"]["eligible"])
        self.assertFalse(output["query_repair"]["attempted"])

    def test_concrete_semantic_contradiction_remains_repairable(self) -> None:
        report = {
            "passed": False,
            "failures": ["REQUIRED_DIMENSION_MISSING:state"],
            "semantic_disposition": classify_semantic_disposition(
                ["REQUIRED_DIMENSION_MISSING:state"]
            ),
        }
        output = mm._recoverable_validation_payload(
            {"field_strategy_output": {}},
            plan={"selected_tool": "splunk_run_query", "tool_args": {}},
            requirement_report=report,
            failure_reason="",
            started=0.0,
        )
        self.assertIsNotNone(output)
        assert output is not None
        self.assertEqual(output["validation_reason"], "semantic_recovery_pending")
        self.assertTrue(output["query_repair"]["eligible"])

    def test_unproven_final_execution_never_reaches_transport(self) -> None:
        plan = {
            "selected_tool": "splunk_run_query",
            "intent": "inventory",
            "tool_args": {
                "query": "| tstats count where index=* by index | sort - count",
                "earliest_time": "-1h",
                "latest_time": "now",
                "row_limit": 10,
            },
        }
        report = _warning_report("INTENT_SCOPE_UNPROVEN:tstats")
        state = {
            "question": "Which indexes have data in the last hour?",
            "validation_ok": True,
            "supported": True,
            "final_plan": plan,
            "semantic_candidate_output": {
                "version": "2.0",
                "blocked": False,
                "selected_candidate": {"validation_decision": "approved"},
            },
            "query_budget_output": {
                "limit": 5,
                "used": 0,
                "remaining": 5,
                "events": [],
                "exhausted": False,
            },
        }
        with (
            patch.object(mm, "_analyst_requirement_report", return_value=report),
            patch(
                "analyst_execution_gate.require_analyst_query_authorized",
                return_value=report,
            ),
            patch.object(
                mm,
                "run_splunk_query_args",
                return_value={"structured": {"results": [{"index": "main", "count": "1"}], "total_rows": 1}},
            ) as transport,
        ):
            output = mm.run_tool_node(state)
        transport.assert_not_called()
        self.assertFalse(output.get("splunk_data", {}).get("structured", {}).get("results"))

    def test_semantic_contradiction_still_blocks_transport(self) -> None:
        report = {
            "passed": False,
            "failures": ["REQUIRED_DIMENSION_MISSING:state"],
            "semantic_disposition": classify_semantic_disposition(
                ["REQUIRED_DIMENSION_MISSING:state"]
            ),
        }
        state = {
            "question": "Count by host and state.",
            "validation_ok": True,
            "supported": True,
            "final_plan": {
                "selected_tool": "splunk_run_query",
                "intent": "grouped_count",
                "tool_args": {
                    "query": "search index=fixture | stats count by host",
                    "earliest_time": "-1h",
                    "latest_time": "now",
                    "row_limit": 10,
                },
            },
            "semantic_candidate_output": {
                "version": "2.0",
                "blocked": False,
                "selected_candidate": {"validation_decision": "approved"},
            },
        }
        with (
            patch.object(mm, "_analyst_requirement_report", return_value=report),
            patch.object(mm, "run_splunk_query_args") as transport,
        ):
            output = mm.run_tool_node(state)
        transport.assert_not_called()
        self.assertFalse(output["validation_ok"])
        self.assertEqual(output["validation_reason"], "analyst_requirement_contract_failed")


if __name__ == "__main__":
    unittest.main()
