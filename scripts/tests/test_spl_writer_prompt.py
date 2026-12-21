#!/usr/bin/env python3
from __future__ import annotations

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import langgraph_multi_model_soc as mm
from spl_writer_prompt import (
    build_query_planner_system_prompt,
    build_standalone_writer_user_payload,
    build_writer_system_prompt,
    build_writer_user_payload,
    few_shot_examples_for_intent,
)


class SplWriterPromptTests(unittest.TestCase):
    def test_planner_prompt_requires_compositional_semantics_before_intent(self) -> None:
        prompt = build_query_planner_system_prompt()
        self.assertIn('"version":"1.3"', prompt)
        self.assertIn('"semantics"', prompt)
        self.assertIn("domains, activities, asset qualifiers, and relationships", prompt)
        self.assertIn("do not collapse it to the first matching template", prompt)

    def test_few_shots_include_intent_match(self) -> None:
        examples = few_shot_examples_for_intent("apache_404_spike", max_examples=2)
        self.assertTrue(examples)
        self.assertEqual(examples[0]["intent"], "apache_404_spike")
        self.assertIn("tool_args", examples[0])
        self.assertTrue(str(examples[0]["tool_args"].get("query", "")).startswith("search "))

    def test_writer_system_prompt_includes_rules_and_examples(self) -> None:
        prompt = build_writer_system_prompt(intent="apache_404_spike")
        self.assertIn("SPL composition rules", prompt)
        self.assertIn("Few-shot gold examples", prompt)
        self.assertIn("apache_404_spike", prompt)
        self.assertIn("field_strategy supplies scoped facts and bindings beneath the original request", prompt)
        self.assertIn("use trusted native fields first", prompt)
        self.assertIn("coalesce aliases only for requested conceptual roles", prompt)
        self.assertIn("never explicit literal measure inputs", prompt)

    def test_compact_writer_prompt_states_authoritative_generation_contract(self) -> None:
        prompt = build_writer_system_prompt(intent="", max_few_shots=0, compact=True)
        required_rules = (
            "tool_args.query is REQUIRED",
            "non-empty, complete, executable SPL query",
            "Event searches begin with search",
            "immutable analyst requirements",
            "validated typed AnalyticalPlan is advisory",
            "verified environment facts and field bindings",
            "approved environment dataset scope",
            "Produce every required output field",
            "MUST NOT override authoritative state",
            "exact required aggregate function and its input field when one is required",
            "SPL stats count is valid and counts events without a field argument",
            "count(field) counts non-null field occurrences",
            "dc(field) counts distinct values",
            "Fields after BY are already output columns",
            "or reuse a grouping field name as an aggregate alias",
            "values is not list",
            "min is not earliest",
            "max is not latest",
            "first is not earliest",
            "last is not latest",
            "Preserve every required grouping dimension",
            "Use the approved environment dataset scope exactly",
            "Produce every required output field",
            "production-native structured response",
            "no legacy top-level query",
            "Markdown fences",
        )
        for rule in required_rules:
            self.assertIn(rule, prompt)

        benchmark_leaks = (
            "challenge_authentication",
            "challenge_dns",
            "challenge_cloud",
            "challenge_splunk_internal",
            "user_values",
            "_time_latest",
            "process_name_first",
            "challenge-101",
            "challenge-108",
        )
        for leak in benchmark_leaks:
            self.assertNotIn(leak, prompt)

    def test_writer_prompt_does_not_offer_deterministic_query_rewriting(self) -> None:
        prompt = build_writer_system_prompt(intent="", max_few_shots=0, compact=True)
        self.assertNotIn("auto-prefix", prompt.casefold())
        self.assertNotIn("prepend search", prompt.casefold())
        self.assertNotIn("fallback query", prompt.casefold())

    def test_standalone_user_payload_includes_canonical_anchor(self) -> None:
        question = "Show failed SSH login activity in the last 24 hours on my linux systems."
        payload = build_standalone_writer_user_payload(question, intent="linux_auth_failures")
        self.assertIn("canonical_anchor_query", payload)
        self.assertIn("index=linux", str(payload["canonical_anchor_query"]))

    def test_writer_bypass_for_template_override_modes(self) -> None:
        question = "Show failed SSH login activity in the last 24 hours on my linux systems."
        mapped = mm.map_question_to_template(question)
        with mock.patch.dict(os.environ, {"AGTSMITH_TEMPLATE_OVERRIDE": "never"}, clear=False):
            self.assertIsNone(mm._writer_bypass_for_template_override(question, mapped))
        with mock.patch.dict(os.environ, {"AGTSMITH_TEMPLATE_OVERRIDE": "fallback"}, clear=False):
            self.assertIsNone(mm._writer_bypass_for_template_override(question, mapped))
        with mock.patch.dict(os.environ, {"AGTSMITH_TEMPLATE_OVERRIDE": "always"}, clear=False):
            bypass = mm._writer_bypass_for_template_override(question, mapped)
            self.assertIsNotNone(bypass)
            self.assertEqual(bypass.get("source"), "writer_template_bypass")

    def test_writer_bypass_preserves_first_seen_intent_and_shape(self) -> None:
        for question in (
            "Show new sudo behavior over the last day.",
            "Show first observed root sessions today.",
        ):
            with self.subTest(question=question):
                mapped = mm.map_question_to_template(question)
                with mock.patch.dict(os.environ, {"AGTSMITH_TEMPLATE_OVERRIDE": "always"}, clear=False):
                    bypass = mm._writer_bypass_for_template_override(question, mapped)
                self.assertIsNotNone(bypass)
                self.assertEqual(bypass.get("intent"), "linux_privilege_escalation_first_seen")
                query = str((bypass.get("tool_args") or {}).get("query", "")).lower()
                self.assertIn("earliest(_time)", query)
                self.assertIn("first_seen", query)
                self.assertNotIn("| table _time", query)

    def test_privilege_activity_template_preserves_complete_evidence_fields(
        self,
    ) -> None:
        question = "Show sudo activity on linux in the last 24 hours."
        mapped = mm.map_question_to_template(question)
        with mock.patch.dict(os.environ, {"AGTSMITH_TEMPLATE_OVERRIDE": "always"}, clear=False):
            bypass = mm._writer_bypass_for_template_override(question, mapped)
        self.assertIsNotNone(bypass)
        query = str((bypass.get("tool_args") or {}).get("query", ""))
        self.assertIn("pkexec_actor", query)
        self.assertIn('fillnull value="unknown" actor target_user command', query)
        self.assertIn("process_name=case(", query)

    def test_writer_bypass_covers_internal_auth_failures(self) -> None:
        for question in (
            "Show failed Splunk logins in the last 24 hours.",
            "Show _audit auth failures in the last 24 hours.",
        ):
            with self.subTest(question=question):
                mapped = mm.map_question_to_template(question)
                with mock.patch.dict(os.environ, {"AGTSMITH_TEMPLATE_OVERRIDE": "always"}, clear=False):
                    bypass = mm._writer_bypass_for_template_override(question, mapped)
                self.assertIsNotNone(bypass)
                self.assertEqual(bypass.get("intent"), "internal_auth_failures")
                args = bypass.get("tool_args") or {}
                self.assertIn("index=_audit", str(args.get("query", "")))
                self.assertEqual(args.get("earliest_time"), "-24h")

    def test_writer_bypass_keeps_credential_json_extraction(self) -> None:
        question = "Show Windows credential access activity in the last 30 days and preserve the evidence rows."
        mapped = mm.map_question_to_template(question)
        with mock.patch.dict(os.environ, {"AGTSMITH_TEMPLATE_OVERRIDE": "always"}, clear=False):
            bypass = mm._writer_bypass_for_template_override(question, mapped)
        self.assertIsNotNone(bypass)
        query = str((bypass.get("tool_args") or {}).get("query", "")).lower()
        self.assertIn("| spath input=_raw", query)
        self.assertIn("subjectusername", query)
        self.assertIn("targetname", query)

    def test_writer_bypass_requires_complete_sysmon_network_evidence(self) -> None:
        question = (
            "Show Windows Sysmon network connections in the last 30 days with "
            "process image, source IP, destination IP, destination port, and protocol."
        )
        mapped = mm.map_question_to_template(question)
        with mock.patch.dict(os.environ, {"AGTSMITH_TEMPLATE_OVERRIDE": "always"}, clear=False):
            bypass = mm._writer_bypass_for_template_override(question, mapped)
        self.assertIsNotNone(bypass)
        query = str((bypass.get("tool_args") or {}).get("query", "")).lower()
        self.assertIn("| spath input=_raw", query)
        self.assertIn(
            "| search image=* sourceip=* destinationip=* destinationport=* protocol=*",
            query,
        )

    def test_writer_payload_includes_domain_oracle(self) -> None:
        payload = build_writer_user_payload(
            question="how many indexes do I have?",
            planner_output={"intent": "top_indexes", "selected_tool": "splunk_run_query", "tool_args": {}},
            domain_knowledge_output={
                "matched": True,
                "pattern_id": "index_count_cardinality",
                "preferred_tool": "splunk_get_indexes",
                "query": "search index=* NOT index=_* | stats dc(index) as index_count",
                "explanation": "Count distinct indexes.",
                "anti_patterns": [r"\|\s*stats\s+count\s*$"],
                "context": "SPL domain oracle",
            },
        )
        self.assertIn("domain_knowledge", payload)
        self.assertEqual(payload["domain_knowledge"]["pattern_id"], "index_count_cardinality")
        self.assertIn("dc(index)", payload["domain_knowledge"]["canonical_query"])

    def test_writer_payload_exposes_only_bounded_strategy_contract(self) -> None:
        payload = build_writer_user_payload(
            question="Show top Apache client IPs",
            planner_output={"intent": "apache_access_top_ips"},
            field_strategy_output={
                "intent": "apache_access_top_ips",
                "indexes": ["linux"],
                "sourcetype": "access_combined",
                "trusted_fields": ["clientip", "status", "method"],
                "trusted_role_mappings": {"src_ip": ["clientip"]},
                "trusted_coalesce_hints": {"src_ip": "clientip"},
                "roles": {"src_ip": {"classification": "native", "evidence": [{"sample": "secret"}]}},
                "forbid_unnecessary_extraction": True,
                "evidence": [{"sample": "must_not_leak"}],
            },
        )
        strategy = payload["field_strategy"]
        self.assertEqual(strategy["trusted_native_fields"], ["clientip", "status", "method"])
        self.assertTrue(strategy["forbid_unnecessary_extraction"])
        self.assertNotIn("evidence", strategy)
        self.assertNotIn("sample", str(strategy))


if __name__ == "__main__":
    unittest.main()
