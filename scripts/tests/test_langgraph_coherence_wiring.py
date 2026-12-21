#!/usr/bin/env python3
"""Unit tests for LangGraph platform coherence validation wiring."""

from __future__ import annotations

import sys
from pathlib import Path
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import langgraph_multi_model_soc as mm


class LangGraphCoherenceWiringTests(unittest.TestCase):
    def test_incoherent_auth_remains_blocked_without_broadening_population(self) -> None:
        state = {
            "supported": True,
            "question": "Show failed logon activity in the last 24 hours",
            "final_plan": {
                "selected_tool": "splunk_run_query",
                "intent": "failed_login_activity",
                "tool_args": {
                    "query": "search index=botsv3 sourcetype=linux_secure EventCode=4625 | stats count by host",
                    "earliest_time": "-24h",
                    "latest_time": "now",
                    "row_limit": 10,
                },
                "confidence": 0.9,
            },
        }
        # A canonical cross-platform template cannot authorize changing the
        # candidate's Linux population into a Linux-plus-Windows population.
        # Keep the invalid proposal diagnostic while blocking execution.
        original_query = state['final_plan']['tool_args']['query']
        with patch.object(mm, 'run_splunk_query_args', side_effect=AssertionError('unexpected backend call')) as backend, \
             patch.object(mm, '_call_ollama_json', side_effect=AssertionError('unexpected model call')) as model, \
             patch.object(mm, 'call_ollama_json', side_effect=AssertionError('unexpected model call')) as direct_model, \
             patch.object(mm, 'attempt_query_repair_once', return_value={'ok': False, 'reason': 'no_generated_repair'}) as repair:
            out = mm.validate_final_plan_node(state)
            self.assertFalse(out.get("validation_ok", False), out)
            # Natural authentication recognition now reaches the shared semantic
            # evidence gate before repair. This fixture supplies no discovery
            # proof, so it must clarify without guessing a wider population.
            self.assertEqual(out.get('validation_reason'), 'semantic_clarification_required')
            query = str(out.get("final_plan", {}).get("tool_args", {}).get("query", ""))
            self.assertIn(query, ('', original_query))
            self.assertEqual(state['final_plan']['tool_args']['query'], original_query)
            ok, reason = mm.validate_platform_sourcetype_coherence(original_query, "failed_login_activity")
            self.assertFalse(ok)
            self.assertEqual(reason, 'coherence_linux_secure_with_windows_4625')
            execution = mm.run_tool_node({**state, **out})
            self.assertEqual(execution['splunk_data'], {})
            backend.assert_not_called()
            model.assert_not_called()
            direct_model.assert_not_called()
            repair.assert_not_called()

    def test_env_constraints_not_doubled_for_template_fallback(self) -> None:
        plan = mm._default_plan_from_template("Show failed logon activity in the last 24 hours")
        args = plan.get("tool_args", {})
        self.assertTrue(args.get("_env_constraints_applied"))
        query_once = str(args.get("query", ""))
        normalized = mm._normalize_candidate(plan, "Show failed logon activity in the last 24 hours", fallback_reason="test")
        normalized_args = normalized.get("tool_args", {})
        self.assertEqual(str(normalized_args.get("query", "")), query_once)

    def test_missing_writer_query_remains_a_visible_generation_failure(self) -> None:
        question = "Show failed Splunk logins in the last 24 hours."
        normalized = mm._normalize_candidate(
            {
                "selected_tool": "splunk_run_query",
                "intent": "internal_auth_failures",
                "tool_args": {
                    "earliest_time": "-24h",
                    "latest_time": "now",
                    "row_limit": 10,
                },
            },
            question,
            fallback_reason="test",
        )
        args = normalized.get("tool_args", {})
        self.assertEqual(normalized.get("intent"), "internal_auth_failures")
        self.assertEqual(normalized.get("source"), "model")
        self.assertEqual(str(args.get("query", "")), "")
        self.assertEqual(mm.validate_query_args(args, question=question), (False, "missing_query"))
        self.assertEqual(args.get("earliest_time"), "-24h")


if __name__ == "__main__":
    unittest.main()
