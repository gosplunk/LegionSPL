"""Sourcetype cleanup must preserve dataset identity across native validation."""
from __future__ import annotations

import copy
import json
import os
import socket
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import environment_profile
import langgraph_multi_model_soc as mm
from analyst_requirements import build_analyst_requirement_contract
from spl_query_normalize import drop_invented_sourcetypes


# Case-colliding inventory names are real metadata identities in different
# indexes. A global lowercase-key dictionary must not pick one for both.
PROFILE = {
    "sourcetype_to_indexes": {
        "XmlWinEventLog": ["windows_sysmon"],
        "xmlwineventlog": ["botsv3"],
    },
    "indexes": [
        {"index": "windows_sysmon", "sourcetypes": ["XmlWinEventLog"]},
        {"index": "botsv3", "sourcetypes": ["xmlwineventlog"]},
    ],
}
QUESTION = (
    'Using only index=windows_sysmon, sourcetype="XmlWinEventLog", '
    'count events grouped by Protocol. Return exactly these columns: Protocol count. '
    'Supplied absolute window: from 2026-09-28T14:00:00Z to 2026-09-29T14:00:00Z. '
    'Row limit: 100.'
)
QUERY = ('search index=windows_sysmon sourcetype="XmlWinEventLog" '
         '| stats count by Protocol | table Protocol count')


class NativeSourcetypePreservationTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        temporary = self.stack.enter_context(tempfile.TemporaryDirectory())
        profile_path = Path(temporary) / "profile.json"
        profile_path.write_text(json.dumps(PROFILE), encoding="utf-8")
        self.stack.enter_context(patch.dict(os.environ, {
            "LANGGRAPH_ENABLE_QUERY_REPAIR": "0",
        }))
        self.stack.enter_context(patch.object(socket.socket, "connect", side_effect=AssertionError("network forbidden")))
        self.stack.enter_context(patch.object(mm, "_call_ollama_json", side_effect=AssertionError("generation forbidden")))
        self.stack.enter_context(patch.object(mm, "load_environment_profile", return_value=PROFILE))
        self.stack.enter_context(patch("spl_structure_validate.load_environment_profile", return_value=PROFILE))
        self.stack.enter_context(patch.object(mm, "validate_query_against_environment", side_effect=lambda args: environment_profile.validate_query_against_environment(args, profile_path=profile_path)))
        self.stack.enter_context(patch.object(mm, "_apply_learning_assets", side_effect=lambda question, plan: plan))
        self.contract = build_analyst_requirement_contract(QUESTION).to_dict()

    def plan(self, query=QUERY):
        return {
            "selected_tool": "splunk_run_query", "intent": "search", "source": "writer_model",
            "tool_args": {
                "query": query, "earliest_time": "2026-09-28T14:00:00Z",
                "latest_time": "2026-09-29T14:00:00Z", "row_limit": 100,
            },
        }

    def validate(self, plan):
        return mm.validate_final_plan_node({
            "supported": True, "question": QUESTION,
            "writer_output": copy.deepcopy(plan),
            "analyst_requirement_contract": self.contract,
        })

    def field_policy(self, plan):
        return mm._validate_field_policy_plan(
            copy.deepcopy(plan), question=QUESTION,
            requirement_contract=self.contract,
        )

    def test_writer_literal_and_execution_args_survive_both_native_gates(self):
        plan = self.plan()
        output = self.validate(plan)
        self.assertTrue(output["validation_ok"], output)
        self.assertEqual(output["final_plan"]["tool_args"], plan["tool_args"])
        self.assertEqual(self.field_policy(plan), (True, "field_policy_valid"))

    def test_unrequested_population_still_rejected_by_final_native_gate(self):
        plan = self.plan(QUERY.replace(" | stats", " EventCode=3 | stats"))
        output = self.validate(plan)
        self.assertFalse(output["validation_ok"], output)
        self.assertIn("INTENT_SCOPE_UNAUTHORIZED", output["validation_reason"])

    def test_different_observed_dataset_still_rejected_by_both_native_gates(self):
        plan = self.plan(QUERY.replace("windows_sysmon", "botsv3").replace("XmlWinEventLog", "xmlwineventlog"))
        output = self.validate(plan)
        self.assertFalse(output["validation_ok"], output)
        self.assertFalse(self.field_policy(plan)[0])

    def test_or_cleanup_preserves_case_distinct_observed_members(self):
        query = 'search (sourcetype="XmlWinEventLog" OR sourcetype="xmlwineventlog" OR sourcetype="invented") | stats count'
        output = drop_invented_sourcetypes(query, profile=PROFILE)
        self.assertIn('sourcetype="XmlWinEventLog" OR sourcetype="xmlwineventlog"', output)
        self.assertNotIn("invented", output)


if __name__ == "__main__":
    unittest.main()
