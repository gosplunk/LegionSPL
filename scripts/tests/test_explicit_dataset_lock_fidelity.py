import unittest

from analyst_requirements import build_analyst_requirement_contract, evaluate_candidate_requirements
from spl_field_binding import constrain_query_to_explicit_dataset_locks
from spl_writer_prompt import build_writer_user_payload, build_repair_system_prompt
from langgraph_multi_model_soc import (
    _contract_candidate_compatible,
    _enforce_question_alignment,
    _select_contract_compatible_replacement,
    _validate_field_policy_plan,
)
from intent_scope import evaluate_intent_scope


class ExplicitDatasetLockFidelityTests(unittest.TestCase):
    def contract(self, question):
        return build_analyst_requirement_contract(question).to_dict()

    def test_single_index_extra_index_is_clamped_and_rejected_before_clamp(self):
        c = self.contract("Count events in index=foo")
        bad = {"query": "search (index=foo OR index=bar) | stats count"}
        self.assertFalse(evaluate_candidate_requirements(c, bad).get("passed"))
        self.assertEqual(
            constrain_query_to_explicit_dataset_locks(bad["query"], c),
            "search index=\"foo\" | stats count",
        )

    def test_exact_index_sourcetype_passes_and_extra_index_fails(self):
        c = self.contract("Count events in index=foo sourcetype=alpha")
        good = {"query": "search index=foo sourcetype=alpha | stats count"}
        bad = {"query": "search (index=foo OR index=bar) sourcetype=alpha | stats count"}
        self.assertTrue(evaluate_candidate_requirements(c, good).get("passed"))
        self.assertFalse(evaluate_candidate_requirements(c, bad).get("passed"))

    def test_explicit_multiple_indexes_are_preserved(self):
        c = self.contract("Compare events in index=foo and index=bar")
        query = constrain_query_to_explicit_dataset_locks(
            "search (index=foo OR index=bar OR index=baz) | stats count", c
        )
        self.assertIn("index=\"foo\" OR index=\"bar\"", query)
        self.assertNotIn("baz", query)

    def test_environment_hint_cannot_grant_population_authority(self):
        c = self.contract("Count events in index=foo")
        query = constrain_query_to_explicit_dataset_locks(
            "search index=bar | stats count", c
        )
        self.assertEqual(query, "search index=\"foo\" | stats count")

    def test_repair_shape_restores_exact_lock(self):
        c = self.contract("Count events in index=foo sourcetype=alpha")
        repaired = constrain_query_to_explicit_dataset_locks(
            "search (index=foo OR index=bar) sourcetype=alpha | stats count", c
        )
        self.assertEqual(repaired, "search index=\"foo\" sourcetype=\"alpha\" | stats count")

    def test_writer_payload_exposes_structured_requirements(self):
        c = self.contract("Calculate average metric by host in index=foo")
        payload = build_writer_user_payload(
            question="Calculate average metric by host in index=foo",
            planner_output={"intent": "analytical_grouped"},
            analyst_requirement_contract=c,
            compact=True,
        )
        req = payload["authoritative_requirements"]
        self.assertEqual(req["grouping_requirements"], [{"kind": "semantic_role", "semantic_role": "host"}])
        self.assertTrue(any(m.get("function") == "avg" for m in req["measures"]))
        self.assertTrue(req["source_field_presence_does_not_imply_grouping"])
        self.assertEqual(req["derived_dimensions"], [])

    def test_repair_prompt_obligations_are_explicit(self):
        prompt = build_repair_system_prompt(intent="analytical_grouped", compact=True)
        self.assertIn("EXPLICIT DATASET LOCKS ARE AUTHORITATIVE", prompt)

    def test_incompatible_template_is_not_reintroduced_by_alignment(self):
        question = "Calculate average metric by host in index=foo sourcetype=access_combined"
        plan = {
            "selected_tool": "splunk_run_query",
            "intent": "apache_access_top_ips",
            "tool_args": {"query": "search index=foo sourcetype=access_combined | stats avg(metric) by host"},
        }
        aligned = _enforce_question_alignment(question, plan)
        self.assertIn("avg(metric) by host", aligned["tool_args"]["query"])

    def test_incompatible_anchor_omitted_but_facts_remain(self):
        c = self.contract("Calculate average metric by host in index=foo")
        payload = build_writer_user_payload(
            question="Calculate average metric by host in index=foo",
            planner_output={"intent": "analytical_grouped"},
            canonical_template_query="",
            resolved_domain_hints={"indexes": ["foo"], "fields": ["metric", "host"]},
            analyst_requirement_contract=c,
            compact=True,
        )
        self.assertNotIn("canonical_template_query", payload)
        self.assertEqual(payload["resolved_domain_hints"]["fields"], ["metric", "host"])

    def test_bounded_derived_case_is_proven(self):
        q = "In index=foo, classify status into 2xx, 3xx, 4xx, and 5xx families and show event counts by host and status family."
        c = self.contract(q)
        args = {"query": 'search index=foo | eval state=case(status>=200 AND status<300,"2xx", status>=300 AND status<400,"3xx", status>=400 AND status<500,"4xx", status>=500 AND status<600,"5xx") | stats count by host state', "earliest_time": "-15m", "latest_time": "now"}
        result = evaluate_intent_scope(c, args, field_strategy={})
        self.assertFalse(any("pre_aggregation_eval" in f for f in result["failures"]))

    def test_arbitrary_eval_remains_unproven(self):
        q = "Count events by host in index=foo"
        c = self.contract(q)
        result = evaluate_intent_scope(c, {"query": "search index=foo | eval arbitrary=code+1 | stats count by host", "earliest_time":"-7d", "latest_time":"now"})
        self.assertTrue(any("pre_aggregation_eval" in f for f in result["failures"]))

    def test_contract_firewall_does_not_prove_partial_classification_from_grouping(self):
        q = "In index=foo, classify status into 2xx, 3xx, 4xx, and 5xx families and show event counts by host and status family."
        state = {"analyst_requirement_contract": self.contract(q)}
        writer = {"tool_args": {"query": 'search index=foo | eval state=case(status>=200,"2xx") | stats count as events by host state', "earliest_time":"-7d", "latest_time":"now"}}
        replacement = {"tool_args": {"query": "search index=foo | stats count as events by clientip status method", "earliest_time":"-7d", "latest_time":"now"}}
        # The old substring fallback accepted this incomplete case expression.
        # Matching group names cannot prove the missing 3xx/4xx/5xx branches.
        self.assertFalse(_contract_candidate_compatible(state, writer))
        self.assertFalse(_contract_candidate_compatible(state, replacement))
        selected, replaced = _select_contract_compatible_replacement(state, writer, replacement)
        self.assertFalse(replaced)
        self.assertIs(selected, writer)

    def test_contract_firewall_rejects_unparseable_replacement(self):
        q = "Count events by host in index=foo"
        state = {"analyst_requirement_contract": self.contract(q)}
        current = {"tool_args": {"query":"search index=foo | stats count by host", "earliest_time":"-7d", "latest_time":"now"}}
        replacement = {"tool_args": {"query":"not spl", "earliest_time":"-7d", "latest_time":"now"}}
        selected, replaced = _select_contract_compatible_replacement(state, current, replacement)
        self.assertFalse(replaced)
        self.assertIs(selected, current)

    def test_authoritative_contract_suppresses_conflicting_legacy_group(self):
        q = "In index=linux sourcetype=access_combined, count events by host over the last 15 minutes."
        c = self.contract(q)
        plan = {"selected_tool": "splunk_run_query", "intent": "apache_access_top_ips", "tool_args": {"query": "search index=linux sourcetype=access_combined | stats count by host", "earliest_time":"-15m", "latest_time":"now", "row_limit":10}}
        ok, reason = _validate_field_policy_plan(plan, question=q, requirement_contract=c)
        self.assertTrue(ok, reason)


if __name__ == "__main__":
    unittest.main()
