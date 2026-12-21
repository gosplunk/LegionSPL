"""Fresh synthetic adversarial diagnostics; no benchmark or holdout inputs."""
from __future__ import annotations

import unittest
from unittest.mock import patch

from query_policy import validate_query_args
from spl_candidate_validation import (
    ResultValidationSpec, build_result_validation_spec, classify_zero_result,
    validate_result_evidence, validate_spl_with_parser,
)


def args(query):
    return dict(query=query, earliest_time="-1h", latest_time="now", row_limit=10)


class ForensicPolicyTests(unittest.TestCase):
    def test_block_command_spacing_variants(self):
        for command in ("outputlookup", "collect", "delete", "rest", "script"):
            for whitespace in ("", " ", "  ", "\t", "\n"):
                with self.subTest(command=command, whitespace=repr(whitespace)):
                    self.assertFalse(validate_query_args(args(f"search index=demo |{whitespace}{command} target"))[0])

    def test_block_other_write_and_indirect_commands(self):
        for command in ("outputcsv", "sendalert", "mcollect", "meventcollect", "tscollect", "map", "runshell"):
            with self.subTest(command=command):
                self.assertFalse(validate_query_args(args(f"search index=demo | {command} target"))[0])

    def test_quoted_pipeline_text_is_data(self):
        self.assertTrue(validate_query_args(args('search index=demo message="| outputlookup" | stats count'))[0])

    def test_structure_uses_same_command_boundary(self):
        from spl_structure_validate import validate_structure
        self.assertTrue(validate_structure('search index=demo message="| outputlookup" | stats count', profile={})[0])
        self.assertFalse(validate_structure('search index=demo |outputlookup fixture.csv', profile={})[0])

    def test_nested_subsearch_cannot_write(self):
        self.assertFalse(validate_query_args(args('search index=demo | append [|outputlookup target]'))[0])

    def test_escaped_quote_cannot_hide_following_command(self):
        self.assertFalse(validate_query_args(args(r'search index=demo term=\" | outputlookup fixture.csv'))[0])

    def test_read_only_pipeline_remains_valid(self):
        self.assertTrue(validate_query_args(args('search index=demo | stats dc(user) by host | sort - dc(user) | head 5'))[0])


class ForensicResultTests(unittest.TestCase):
    def test_grouped_empty_requires_dataset_probe(self):
        plan = {"version": "1.1", "datasets": [{"index": "demo", "sourcetype": "fixture"}],
                "analysis": {"dimensions": ["user"], "measures": [{"function": "count", "name": "n"}], "output_fields": ["user", "n"]},
                "execution": {"earliest": "-1h", "latest": "now", "row_limit": 10}}
        spec = build_result_validation_spec(plan)
        report = validate_result_evidence(spec, {"structured": {"results": []}})
        self.assertTrue(report["passed"])
        self.assertFalse(classify_zero_result(report, has_predicates=spec.has_predicates)["accepted"])

    def test_post_aggregate_filter_may_legitimately_remove_scalar_row(self):
        plan = {"version": "1.1", "datasets": [{"index": "demo", "sourcetype": "fixture"}],
                "analysis": {"measures": [{"function": "count", "name": "n"}], "output_fields": ["n"],
                             "post_aggregation_predicates": [{"field": "n", "operator": "gt", "value": 9}]},
                "execution": {"earliest": "-1h", "latest": "now", "row_limit": 10}}
        spec = build_result_validation_spec(plan)
        report = validate_result_evidence(spec, {"structured": {"results": []}})
        self.assertTrue(report["passed"])
        self.assertTrue(spec.has_predicates)

    def test_post_aggregate_filter_retained_zero_still_needs_probe(self):
        plan = {"version": "1.1", "datasets": [{"index": "demo", "sourcetype": "fixture"}],
                "analysis": {"measures": [{"function": "count", "name": "n"}], "output_fields": ["n"],
                             "post_aggregation_predicates": [{"field": "n", "operator": "lt", "value": 9}]},
                "execution": {"earliest": "-1h", "latest": "now", "row_limit": 10}}
        spec = build_result_validation_spec(plan)
        report = validate_result_evidence(spec, {"structured": {"results": [{"n": "0"}]}})
        self.assertTrue(report["passed"])
        self.assertTrue(report["zero_answer"])
        self.assertFalse(classify_zero_result(report, has_predicates=spec.has_predicates)["accepted"])

    def test_malformed_envelopes_are_not_empty_results(self):
        for data in ({}, {"structured": {}}, {"structured": {"results": "failed"}},
                     {"structured": {"results": ["bad"]}},
                     {"structured": {"results": [], "total_rows": -1}},
                     {"structured": {"results": [], "total_rows": 2}},
                     {"structured": {"results": [], "total_rows": "0"}},
                     {"structured": {"results": [], "total_rows": False}},
                     {"result": {"isError": True}, "structured": {"results": []}},
                     {"raw_result": {"isError": True}, "structured": {"results": []}},
                     {"structured": {"isError": True, "results": []}}):
            with self.subTest(data=data):
                self.assertFalse(validate_result_evidence(ResultValidationSpec(), data)["passed"])

    def test_explicit_empty_grouped_result_remains_valid(self):
        self.assertTrue(validate_result_evidence(ResultValidationSpec(dimensions=("host",)), {"structured": {"results": [], "total_rows": 0}})["passed"])

    def test_legacy_candidate_also_rejects_missing_evidence(self):
        from semantic_candidate_select import score_live_evidence
        self.assertFalse(score_live_evidence({}, {})["accepted"])

    def test_required_measure_must_exist_in_each_row(self):
        spec = ResultValidationSpec(required_fields=("host", "n"), dimensions=("host",), numeric_fields=("n",))
        self.assertFalse(validate_result_evidence(spec, {"structured": {"results": [{"host": "a", "n": "1"}, {"host": "b"}]}})["passed"])

    def test_null_aggregate_does_not_imply_no_events(self):
        for function, value in (("sum", "0"), ("avg", ""), ("dc", "0")):
            plan = {"version": "1.1", "datasets": [{"index": "demo", "sourcetype": "fixture"}],
                    "normalizations": [], "analysis": {"dimensions": [], "measures": [{"function": function, "field": "amount", "name": "n"}], "output_fields": ["n"]},
                    "execution": {"earliest": "-1h", "latest": "now", "row_limit": 10}}
            with self.subTest(function=function):
                spec = build_result_validation_spec(plan)
                report = validate_result_evidence(spec, {"structured": {"results": [{"n": value}]}})
                self.assertTrue(report["passed"])
                self.assertFalse(report["zero_answer"], "zero/null measure is not evidence of absent events")

    def test_failed_baseline_does_not_prove_absent_events(self):
        for data in ({}, {"structured": {}}, {"result": {"isError": True}, "structured": {"results": []}}):
            with self.subTest(data=data):
                report = classify_zero_result({"zero_answer": True}, has_predicates=True, baseline_data=data)
                self.assertFalse(report["accepted"])

    def test_count_cannot_be_negative_or_fractional(self):
        plan = {"version": "1.1", "datasets": [{"index": "demo", "sourcetype": "fixture"}],
                "analysis": {"measures": [{"function": "count", "name": "n"}], "output_fields": ["n"]},
                "execution": {"earliest": "-1h", "latest": "now", "row_limit": 10}}
        for value in ("-1", "1.5"):
            with self.subTest(value=value):
                self.assertFalse(validate_result_evidence(build_result_validation_spec(plan), {"structured": {"results": [{"n": value}]}})["passed"])


class ForensicParserTests(unittest.TestCase):
    def test_empty_or_malformed_commands_do_not_prove_parse(self):
        for commands in ([], [{}], [None], ["search"], [{"command": ""}], [{"command": "search"}, {}]):
            with self.subTest(commands=commands), patch("spl_candidate_validation._parser_auth_headers", return_value=({"Authorization": "fixture"}, "fixture")), patch("spl_candidate_validation.httpx.Client") as client:
                response = client.return_value.__enter__.return_value.post.return_value
                response.status_code = 200
                response.json.return_value = {"commands": commands}
                self.assertFalse(validate_spl_with_parser("search index=demo | stats count")["passed"])


class ForensicMCPTests(unittest.TestCase):
    def test_tool_error_is_not_successful_query_evidence(self):
        from minimal_question_to_answer import _run_mcp_tool
        for result in ({"isError": True, "content": [{"text": "private event detail"}]}, None):
            with self.subTest(result=result), patch("minimal_question_to_answer._mcp_headers", return_value={}), patch("minimal_question_to_answer.httpx.Client"), patch("minimal_question_to_answer.mcp_call", side_effect=[(200, {}), (200, {"result": result})]):
                with self.assertRaises(RuntimeError) as raised:
                    _run_mcp_tool("splunk_run_query", args("search index=demo"), max_attempts=1)
                self.assertNotIn("private event detail", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
