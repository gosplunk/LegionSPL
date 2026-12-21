#!/usr/bin/env python3
"""Tests for template override modes in LangGraph validation."""

from __future__ import annotations

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import langgraph_multi_model_soc as mm
from analyst_requirements import build_analyst_requirement_contract
from minimal_question_to_answer import _apply_contract_grouping_shape


class TemplateOverrideTests(unittest.TestCase):
    def test_exact_grouping_reshapes_specialized_template_output(self) -> None:
        question = "Show event counts grouped by host in index=fixture."
        contract = build_analyst_requirement_contract(question)
        query = _apply_contract_grouping_shape(
            "search index=fixture | stats count by host user source | sort - count",
            intent="grouped_activity",
            contract=contract.to_dict(),
        )
        self.assertIn("| stats count by host |", query)
        self.assertNotIn("by host user", query)

    def test_scalar_contract_removes_template_grouping(self) -> None:
        question = "Count events in index=fixture and return one number."
        contract = build_analyst_requirement_contract(question)
        query = _apply_contract_grouping_shape(
            "search index=fixture | stats count by host source | sort - count",
            intent="activity_summary",
            contract=contract.to_dict(),
        )
        self.assertIn("| stats count |", query)
        self.assertNotIn(" by ", query)

    def test_specialized_template_requires_contract_compatibility(self) -> None:
        scalar = "How many records are in the _internal index over the past 20 minutes?"
        inventory = "Show the top 6 indexes by record count over the past 20 minutes."
        self.assertFalse(
            mm._template_override_compatible(
                scalar, mm.map_question_to_template(scalar)
            )
        )
        self.assertTrue(
            mm._template_override_compatible(
                inventory, mm.map_question_to_template(inventory)
            )
        )

    def test_template_override_default_is_writer_first(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(mm._template_override_mode(), "never")

    def test_fallback_mode_does_not_bypass_the_writer(self) -> None:
        question = "Show the top 6 indexes by record count over the past 20 minutes."
        template = mm.map_question_to_template(question)
        with mock.patch.dict(os.environ, {"AGTSMITH_TEMPLATE_OVERRIDE": "fallback"}, clear=False):
            self.assertIsNone(mm._writer_bypass_for_template_override(question, template))

    def test_unavailable_writer_does_not_normalize_to_a_template_query(self) -> None:
        normalized = mm._normalize_candidate(
            {"selected_tool": "", "tool_args": {}, "intent": "unknown", "source": "writer_unavailable"},
            "How many events are in index=fixture?",
            fallback_reason="test",
        )
        self.assertEqual(normalized["selected_tool"], "")
        self.assertEqual(normalized["tool_args"], {})

    def test_enforce_alignment_skips_template_when_fallback_mode(self) -> None:
        question = "Show failed login activity in the last 24 hours on my linux systems"
        plan = {
            "selected_tool": "splunk_run_query",
            "intent": "linux_auth_failures",
            "tool_args": {"query": "search index=linux | stats count"},
            "reason": "writer_model",
        }
        with mock.patch.dict(os.environ, {"AGTSMITH_TEMPLATE_OVERRIDE": "fallback"}, clear=False):
            aligned = mm._enforce_question_alignment(question, plan)
        self.assertEqual(aligned.get("reason"), "writer_model")

    def test_enforce_alignment_preserves_complete_candidate_even_in_always_mode(self) -> None:
        question = "Show failed login activity in the last 24 hours on my linux systems"
        plan = {
            "selected_tool": "splunk_run_query",
            "intent": "linux_auth_failures",
            "tool_args": {"query": "search index=linux | stats count"},
            "reason": "writer_model",
        }
        with mock.patch.dict(os.environ, {"AGTSMITH_TEMPLATE_OVERRIDE": "always"}, clear=False):
            aligned = mm._enforce_question_alignment(question, plan)
        self.assertEqual(aligned, plan)


if __name__ == "__main__":
    unittest.main()
