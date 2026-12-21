#!/usr/bin/env python3
"""Phase 4 parser and bounded-result validation regressions."""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from spl_candidate_validation import (  # noqa: E402
    NO_DATA_IN_SCOPE,
    RESULT_AGGREGATE_ROW_MISSING,
    RESULT_FILTERED_COUNT_EXCEEDS_TOTAL,
    RESULT_NUMERIC_INVALID,
    RESULT_PERCENTAGE_OUT_OF_RANGE,
    RESULT_SCHEMA_MISSING_FIELD,
    RESULT_TOP_N_EXCEEDED,
    SPL_PARSE_FAILED,
    SPL_PARSE_PASSED,
    SPL_PARSE_UNAVAILABLE,
    VALIDATED_ZERO,
    ZERO_UNCLASSIFIED,
    build_result_validation_spec,
    classify_zero_result,
    validate_result_evidence,
    validate_spl_with_parser,
)
import langgraph_multi_model_soc as mm  # noqa: E402


def _plan(**analysis_overrides: object) -> dict:
    analysis = {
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
    }
    analysis.update(analysis_overrides)
    return {
        "version": "1.1",
        "datasets": [{"index": "web", "sourcetype": "access_combined"}],
        "normalizations": [],
        "analysis": analysis,
        "execution": {
            "earliest": "-24h",
            "latest": "now",
            "row_limit": 100,
            "materialization": "bounded",
        },
    }


class _Response:
    def __init__(self, status: int, payload: object) -> None:
        self.status_code = status
        self._payload = payload

    def json(self) -> object:
        return self._payload


class _Client:
    response = _Response(200, {"commands": [{"command": "search"}, {"command": "stats"}]})
    calls: list[dict] = []

    def __init__(self, **kwargs: object) -> None:
        self.kwargs = kwargs

    def __enter__(self) -> "_Client":
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def post(self, url: str, **kwargs: object) -> _Response:
        self.calls.append({"url": url, **kwargs, "client": self.kwargs})
        return self.response


class _TransportFailingClient(_Client):
    def post(self, _url: str, **_kwargs: object) -> _Response:
        import httpx

        raise httpx.ConnectError("simulated parser transport failure")


class _TimeoutClient(_Client):
    def post(self, _url: str, **_kwargs: object) -> _Response:
        import httpx

        raise httpx.ReadTimeout("simulated parser timeout")


class SplunkParserValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        _Client.calls = []
        _Client.response = _Response(
            200, {"commands": [{"command": "search"}, {"command": "stats"}]}
        )

    @mock.patch("spl_candidate_validation.httpx.Client", _Client)
    @mock.patch("spl_candidate_validation.get_splunk_base_url", return_value="https://splunk.test:8089")
    def test_parser_posts_v2_parse_only_with_basic_auth(self, _base: mock.Mock) -> None:
        with mock.patch.dict(
            os.environ,
            {"SPLUNK_USER": "analyst", "SPLUNK_PASS": "secret", "SPLUNK_LAB_BEARER_TOKEN": "ignored"},
            clear=False,
        ):
            report = validate_spl_with_parser("search index=web | stats count")
        self.assertEqual(report["status"], SPL_PARSE_PASSED)
        self.assertEqual(report["commands"], ["search", "stats"])
        call = _Client.calls[0]
        self.assertTrue(call["url"].endswith("/services/search/v2/parser"))
        self.assertEqual(call["data"]["parse_only"], "true")
        self.assertEqual(call["data"]["enable_lookups"], "false")
        self.assertTrue(call["headers"]["Authorization"].startswith("Basic "))
        self.assertLessEqual(float(call["client"]["timeout"]), 5.0)

    @mock.patch("spl_candidate_validation.httpx.Client", _Client)
    @mock.patch("spl_candidate_validation.get_splunk_base_url", return_value="https://splunk.test:8089")
    def test_parser_uses_dedicated_rest_bearer_without_basic_credentials(self, _base: mock.Mock) -> None:
        secrets = {
            "SPLUNK_USER": "",
            "SPLUNK_PASS": "",
            "SPLUNK_PASSWORD": "",
            "SPLUNK_REST_BEARER_TOKEN": "token-value",
        }
        with mock.patch(
            "spl_candidate_validation.get_runtime_secret",
            side_effect=lambda name, default="": secrets.get(name, default),
        ):
            report = validate_spl_with_parser("search index=web")
        self.assertEqual(report["status"], SPL_PARSE_PASSED)
        self.assertEqual(_Client.calls[0]["headers"]["Authorization"], "Bearer token-value")
        self.assertNotIn("token-value", str(report))

    @mock.patch("spl_candidate_validation.httpx.Client", _Client)
    @mock.patch("spl_candidate_validation.get_splunk_base_url", return_value="https://splunk.test:8089")
    def test_parser_rejection_is_structured_and_redacted(self, _base: mock.Mock) -> None:
        _Client.response = _Response(
            400,
            {
                "messages": [
                    {"type": "ERROR", "text": "syntax near stats token=super-secret"}
                ]
            },
        )
        with mock.patch.dict(
            os.environ,
            {"SPLUNK_USER": "analyst", "SPLUNK_PASS": "secret"},
            clear=False,
        ):
            report = validate_spl_with_parser("search index=web | stats (")
        self.assertEqual(report["status"], SPL_PARSE_FAILED)
        self.assertNotIn("super-secret", str(report))

    def test_mcp_only_credential_never_dispatches_direct_rest_parser(self) -> None:
        with mock.patch("spl_candidate_validation.get_runtime_secret", side_effect=lambda key, default="": "mcp-only-fixture" if key == "SPLUNK_LAB_BEARER_TOKEN" else default), mock.patch("spl_candidate_validation.httpx.Client") as client:
            report = validate_spl_with_parser("search index=web")
        self.assertEqual(report["reason_code"], "SPL_PARSE_AUTH_MISSING")
        self.assertFalse(report["available"])
        client.assert_not_called()

    @mock.patch("spl_candidate_validation.httpx.Client", _Client)
    def test_explicit_rest_token_reaches_only_parser_and_never_follows_redirect(self) -> None:
        values = {"SPLUNK_REST_BEARER_TOKEN": "rest-fixture", "SPLUNK_LAB_BEARER_TOKEN": "mcp-fixture"}
        with mock.patch("spl_candidate_validation.get_runtime_secret", side_effect=lambda key, default="": values.get(key, default)):
            report = validate_spl_with_parser("search index=web")
        self.assertTrue(report["passed"])
        self.assertEqual(_Client.calls[0]["headers"]["Authorization"], "Bearer rest-fixture")
        self.assertFalse(_Client.calls[0]["client"]["follow_redirects"])
        self.assertTrue(_Client.calls[0]["url"].endswith("/services/search/v2/parser"))

    def test_cancelled_or_expired_request_never_starts_optional_parser(self) -> None:
        from scripts.investigation_context import InvestigationCancelled
        from runtime_config import InvestigationTimeout
        for error in (InvestigationCancelled("cancelled"), InvestigationTimeout("expired")):
            with self.subTest(error=type(error).__name__), mock.patch("spl_candidate_validation.bound_investigation_timeout", side_effect=error), mock.patch("spl_candidate_validation.httpx.Client") as client:
                with self.assertRaises(type(error)):
                    validate_spl_with_parser("search index=web")
                client.assert_not_called()

    @mock.patch("spl_candidate_validation.httpx.Client", _Client)
    def test_parser_uses_remaining_deadline_and_propagates_cancel_after_call(self) -> None:
        from scripts.investigation_context import InvestigationCancelled
        with mock.patch("spl_candidate_validation.get_runtime_secret", side_effect=lambda key, default="": "rest-fixture" if key == "SPLUNK_REST_BEARER_TOKEN" else default), mock.patch("spl_candidate_validation.bound_investigation_timeout", side_effect=[0.025, InvestigationCancelled("cancelled")]):
            with self.assertRaises(InvestigationCancelled):
                validate_spl_with_parser("search index=web")
        self.assertEqual(len(_Client.calls), 1)
        self.assertEqual(_Client.calls[0]["client"]["timeout"], 0.025)

    def test_parser_missing_auth_is_unavailable_not_passed(self) -> None:
        with mock.patch(
            "spl_candidate_validation.get_runtime_secret",
            return_value="",
        ):
            report = validate_spl_with_parser("search index=web")
        self.assertEqual(report["status"], SPL_PARSE_UNAVAILABLE)
        self.assertFalse(report["passed"])

    @mock.patch("spl_candidate_validation.httpx.Client", _Client)
    @mock.patch("spl_candidate_validation.get_splunk_base_url", return_value="https://splunk.test:8089")
    def test_parser_404_is_endpoint_unavailable_not_passed(self, _base: mock.Mock) -> None:
        _Client.response = _Response(404, {"messages": [{"type": "ERROR", "text": "not found"}]})
        with mock.patch.dict(os.environ, {"SPLUNK_USER": "analyst", "SPLUNK_PASS": "secret"}, clear=False):
            report = validate_spl_with_parser("search index=web")
        self.assertEqual(report["status"], SPL_PARSE_UNAVAILABLE)
        self.assertFalse(report["passed"])
        self.assertEqual(report["reason_code"], "SPL_PARSE_ENDPOINT_UNAVAILABLE")
        self.assertEqual(report["availability_detail"], "http_404")

    @mock.patch("spl_candidate_validation.httpx.Client", _Client)
    @mock.patch("spl_candidate_validation.get_splunk_base_url", return_value="https://splunk.test:8089")
    def test_parser_auth_rejection_is_distinct_from_endpoint_unavailable(self, _base: mock.Mock) -> None:
        for status in (401, 403):
            with self.subTest(status=status):
                _Client.response = _Response(status, {"messages": [{"type": "ERROR", "text": "forbidden"}]})
                with mock.patch.dict(os.environ, {"SPLUNK_USER": "analyst", "SPLUNK_PASS": "secret"}, clear=False):
                    report = validate_spl_with_parser("search index=web")
                self.assertEqual(report["status"], SPL_PARSE_UNAVAILABLE)
                self.assertFalse(report["passed"])
                self.assertEqual(report["reason_code"], "SPL_PARSE_AUTH_REJECTED")
                self.assertEqual(report["availability_detail"], f"http_{status}")

    @mock.patch("spl_candidate_validation.httpx.Client", _TransportFailingClient)
    @mock.patch("spl_candidate_validation.get_splunk_base_url", return_value="https://splunk.test:8089")
    def test_parser_transport_failure_is_unavailable_not_passed(self, _base: mock.Mock) -> None:
        with mock.patch.dict(os.environ, {"SPLUNK_USER": "analyst", "SPLUNK_PASS": "secret"}, clear=False):
            report = validate_spl_with_parser("search index=web")
        self.assertEqual(report["status"], SPL_PARSE_UNAVAILABLE)
        self.assertFalse(report["passed"])
        self.assertTrue(report["reason_code"].startswith("SPL_PARSE_TRANSPORT:"))

    @mock.patch("spl_candidate_validation.httpx.Client", _TimeoutClient)
    @mock.patch("spl_candidate_validation.get_splunk_base_url", return_value="https://splunk.test:8089")
    def test_parser_timeout_is_unavailable_not_passed(self, _base: mock.Mock) -> None:
        with mock.patch.dict(os.environ, {"SPLUNK_USER": "analyst", "SPLUNK_PASS": "secret"}, clear=False):
            report = validate_spl_with_parser("search index=web")
        self.assertEqual(report["status"], SPL_PARSE_UNAVAILABLE)
        self.assertFalse(report["passed"])
        self.assertEqual(report["reason_code"], "SPL_PARSE_TIMEOUT")


class ResultValidationTests(unittest.TestCase):
    def test_valid_count_schema_and_zero_value(self) -> None:
        spec = build_result_validation_spec(_plan())
        report = validate_result_evidence(
            spec,
            {"structured": {"total_rows": 1, "results": [{"request_count": "0"}]}},
        )
        self.assertTrue(report["passed"])
        self.assertTrue(report["zero_answer"])

    def test_ungrouped_count_missing_aggregate_row_is_defect(self) -> None:
        report = validate_result_evidence(
            build_result_validation_spec(_plan()),
            {"structured": {"total_rows": 0, "results": []}},
        )
        self.assertIn(RESULT_AGGREGATE_ROW_MISSING, report["reason_codes"])

    def test_missing_group_dimension_and_alias_fail(self) -> None:
        spec = build_result_validation_spec(
            _plan(dimensions=["host"], output_fields=["host", "request_count"])
        )
        report = validate_result_evidence(
            spec,
            {"structured": {"total_rows": 1, "results": [{"request_count": "4"}]}},
        )
        self.assertIn(RESULT_SCHEMA_MISSING_FIELD, report["reason_codes"])

    def test_numeric_output_must_be_numeric(self) -> None:
        report = validate_result_evidence(
            build_result_validation_spec(_plan()),
            {"structured": {"total_rows": 1, "results": [{"request_count": "many"}]}},
        )
        self.assertIn(RESULT_NUMERIC_INVALID, report["reason_codes"])

    def test_empty_average_may_be_null(self) -> None:
        spec = build_result_validation_spec(
            _plan(
                measures=[{"function": "avg", "field": "bytes", "name": "average_bytes"}],
                output_fields=["average_bytes"],
            )
        )
        report = validate_result_evidence(
            spec,
            {"structured": {"total_rows": 1, "results": [{"average_bytes": ""}]}},
        )
        self.assertTrue(report["passed"])

    def test_top_n_limit_is_enforced(self) -> None:
        spec = build_result_validation_spec(
            _plan(
                dimensions=["host"],
                ranking=[{"field": "request_count", "direction": "desc", "limit": 10}],
                output_fields=["host", "request_count"],
            )
        )
        rows = [{"host": f"h{i}", "request_count": str(i)} for i in range(11)]
        report = validate_result_evidence(
            spec, {"structured": {"total_rows": 11, "results": rows}}
        )
        self.assertIn(RESULT_TOP_N_EXCEEDED, report["reason_codes"])

    def test_typed_percentage_and_subset_count_invariants(self) -> None:
        spec = build_result_validation_spec(
            _plan(
                measures=[
                    {
                        "function": "count",
                        "name": "post_count",
                        "condition": {"field": "method", "operator": "eq", "value": "POST"},
                    },
                    {"function": "count", "name": "total_count"},
                ],
                ratios=[
                    {
                        "name": "post_percentage",
                        "numerator": "post_count",
                        "denominator": "total_count",
                        "scale": 100,
                        "zero_policy": "zero",
                    }
                ],
                output_fields=["post_count", "total_count", "post_percentage"],
            )
        )
        report = validate_result_evidence(
            spec,
            {
                "structured": {
                    "total_rows": 1,
                    "results": [
                        {"post_count": "6", "total_count": "5", "post_percentage": "120"}
                    ],
                }
            },
        )
        self.assertIn(RESULT_PERCENTAGE_OUT_OF_RANGE, report["reason_codes"])
        self.assertIn(RESULT_FILTERED_COUNT_EXCEEDS_TOTAL, report["reason_codes"])

    def test_ungrouped_aggregate_never_accepts_multiple_rows(self) -> None:
        from spl_candidate_validation import ResultValidationSpec, RESULT_AGGREGATE_ROW_COUNT_INVALID
        for post_filtered in (False, True):
            with self.subTest(post_filtered=post_filtered):
                spec = ResultValidationSpec(required_fields=('events',), numeric_fields=('events',),
                    event_count_fields=('events',), ungrouped_aggregate=True,
                    aggregate_row_may_be_filtered=post_filtered)
                report = validate_result_evidence(spec, {'structured': {
                    'results':[{'events':2},{'events':999}], 'total_rows':2, 'truncated':False}})
                self.assertFalse(report['passed'])
                self.assertIn(RESULT_AGGREGATE_ROW_COUNT_INVALID, report['reason_codes'])
        grouped = ResultValidationSpec(required_fields=('host','events'), dimensions=('host',),
            numeric_fields=('events',), event_count_fields=('events',), ungrouped_aggregate=False)
        self.assertTrue(validate_result_evidence(grouped, {'structured': {'results':[
            {'host':'a','events':2}, {'host':'b','events':999}], 'total_rows':2,
            'truncated':False}})['passed'])

    def test_zero_classification(self) -> None:
        result = {"zero_answer": True}
        valid = classify_zero_result(
            result,
            has_predicates=True,
            baseline_data={"structured": {"total_rows": 1, "results": [{"_raw": "x"}]}},
        )
        empty = classify_zero_result(
            result,
            has_predicates=True,
            baseline_data={"structured": {"total_rows": 0, "results": []}},
        )
        unknown = classify_zero_result(result, has_predicates=True)
        self.assertEqual(valid["status"], VALIDATED_ZERO)
        self.assertEqual(empty["status"], NO_DATA_IN_SCOPE)
        self.assertEqual(unknown["status"], ZERO_UNCLASSIFIED)


from analyst_requirements import build_analyst_requirement_contract


class LangGraphPhase4IntegrationTests(unittest.TestCase):
    def _candidate(self, source: str) -> dict:
        plan = _plan()
        return {
            "selected_tool": "splunk_run_query",
            "intent": "apache_access_count",
            "source": source,
            "candidate_source": source,
            "tool_args": {
                "query": 'search index="web" sourcetype="access_combined" method="POST" | stats count as request_count | fields request_count | head 100',
                "earliest_time": "-24h",
                "latest_time": "now",
                "row_limit": 100,
            },
            "analytical_plan": plan,
            "semantic_coverage": {
                "passed": True,
                "static_score": 1.0,
                "hard_failures": [],
                "spec": {"output_fields": ["request_count"]},
            },
        }

    def test_approved_candidate_cannot_add_unrequested_sourcetype(self) -> None:
        question = "Count events in index=web"
        candidate = self._candidate("writer_model")
        state = {"question": question, "validation_ok": True,
                 "analyst_requirement_contract": build_analyst_requirement_contract(question).to_dict(),
                 "final_plan": candidate}
        with mock.patch.object(mm, "run_splunk_query_args") as execute:
            result = mm.run_tool_node(state)
        execute.assert_not_called()
        self.assertFalse(result["validation_ok"])
        self.assertIn("INTENT_SCOPE_", str(result))

    def test_compiler_parser_failure_blocks_without_writer_repair(self) -> None:
        candidate = self._candidate("analytical_plan_compiler")
        state = {
            "question": "Count events with method=POST in index=web sourcetype=access_combined?",
            "supported": True,
            "validation_ok": True,
            "validation_reason": "semantic_coverage_passed",
            "field_strategy_output": {"roles": {"method": {
                "semantic_role": "http_method", "binding_status": "verified",
                "binding_kind": "native", "trusted_fields": ["method"],
                "evidence_level": "live_verified",
                "normalization": {"output": "method", "kind": "native", "fields": ["method"]},
            }}, "trusted_fields": ["method"]},
            "analyst_requirement_contract": build_analyst_requirement_contract("Count events with method=POST in index=web sourcetype=access_combined?").to_dict(),
        }
        with (
            mock.patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer"}),
            mock.patch.object(mm, "_collect_semantic_candidates", return_value=[candidate]),
            mock.patch(
                "spl_candidate_validation.validate_spl_with_parser",
                return_value={
                    "status": "SPL_PARSE_FAILED",
                    "passed": False,
                    "available": True,
                    "reason_code": "SPL_PARSE_SYNTAX_REJECTED",
                },
            ),
            mock.patch.object(mm, "run_splunk_query_args") as query,
            mock.patch.object(mm, "attempt_query_repair_once") as repair,
        ):
            output = mm.semantic_candidate_select_node(state)
        query.assert_not_called()
        repair.assert_not_called()
        self.assertFalse(output["validation_ok"])
        self.assertEqual(output["validation_reason"], "SUPPORTED_COMPILER_VALIDATION_FAILED")
        self.assertFalse(output["semantic_candidate_output"]["repair"]["eligible"])

    def test_writer_parser_failure_receives_exactly_one_repair_and_revalidation(self) -> None:
        # The static SPL validator is downstream of the writer and relabels the
        # candidate; that provenance must remain eligible for the one repair.
        candidate = self._candidate("analyst_spl_validator_model")
        repaired_args = dict(candidate["tool_args"])
        # Exercise an actual producer-to-consumer change; the old identity
        # repair hid a closure that still authorized only pre-repair arguments.
        candidate["tool_args"]["query"] = repaired_args["query"].replace("stats count as", "stats count( as")
        self.assertNotEqual(candidate["tool_args"]["query"], repaired_args["query"])
        parser_results = [
            {
                "status": "SPL_PARSE_FAILED",
                "passed": False,
                "available": True,
                "reason_code": "SPL_PARSE_SYNTAX_REJECTED",
            },
            {
                "status": "SPL_PARSE_PASSED",
                "passed": True,
                "available": True,
                "reason_code": "SPL_PARSE_PASSED",
            },
        ]
        state = {
            "question": "Count events with method=POST in index=web sourcetype=access_combined?",
            "supported": True,
            "validation_ok": True,
            "validation_reason": "semantic_coverage_passed",
            "field_strategy_output": {"roles": {"method": {
                "semantic_role": "http_method", "binding_status": "verified",
                "binding_kind": "native", "trusted_fields": ["method"],
                "evidence_level": "live_verified",
                "normalization": {"output": "method", "kind": "native", "fields": ["method"]},
            }}, "trusted_fields": ["method"]},
            "analyst_requirement_contract": build_analyst_requirement_contract("Count events with method=POST in index=web sourcetype=access_combined?").to_dict(),
            "planner_output": {"analytical_plan": candidate["analytical_plan"]},
        }

        def rescore(_state: dict, repaired: dict, **_kwargs: object) -> dict:
            repaired["semantic_coverage"] = candidate["semantic_coverage"]
            repaired["analytical_plan"] = candidate["analytical_plan"]
            return repaired

        with (
            mock.patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer"}),
            mock.patch.object(mm, "_collect_semantic_candidates", return_value=[candidate]),
            mock.patch(
                "spl_candidate_validation.validate_spl_with_parser",
                side_effect=parser_results,
            ),
            mock.patch.object(
                mm,
                "run_splunk_query_args",
                return_value={
                    "structured": {
                        "total_rows": 1,
                        "results": [{"request_count": "3"}],
                    }
                },
            ) as query,
            mock.patch.object(
                mm,
                "attempt_query_repair_once",
                return_value={
                    "ok": True,
                    "attempted": True,
                    "args": repaired_args,
                    "source": "model_repair",
                    "repair_reason": "fixed_syntax",
                },
            ) as repair,
            mock.patch.object(mm, "_score_candidate_for_selection", side_effect=rescore),
        ):
            output = mm.semantic_candidate_select_node(state)
        repair.assert_called_once()
        query.assert_called_once()
        self.assertEqual(query.call_args.args[0]["query"], repaired_args["query"])
        self.assertEqual(query.call_args.args[0]["earliest_time"], state["analyst_requirement_contract"]["time"]["earliest"])
        self.assertTrue(output["validation_ok"])
        self.assertTrue(output["semantic_candidate_output"]["repair"]["applied"])
        self.assertEqual(output["query_repair"]["phase4_attempts_used"], 1)
        self.assertEqual(output["final_plan"]["source"], "phase4_repair")

    def test_execution_gate_rejects_unapproved_phase4_candidate(self) -> None:
        state = {
            "validation_ok": True,
            "supported": True,
            "question": "Count events with method=POST in index=web sourcetype=access_combined?",
            "final_plan": self._candidate("writer_model"),
            "semantic_candidate_output": {
                "version": "2.0",
                "blocked": False,
                "selected_candidate": {"validation_decision": "not_validated"},
            },
        }
        with mock.patch.object(mm, "run_splunk_query_args") as execute:
            output = mm.run_tool_node(state)
        execute.assert_not_called()
        self.assertEqual(output["validation_reason"], "PHASE4_EXECUTION_GATE_NOT_APPROVED")

    def test_approved_probe_has_one_normal_execution_and_no_post_execution_retry(self) -> None:
        candidate = self._candidate("writer_model")
        state = {
            "question": "Count events with method=POST in index=web sourcetype=access_combined?",
            "supported": True,
            "validation_ok": True,
            "validation_reason": "semantic_coverage_passed",
            "field_strategy_output": {"roles": {"method": {
                "semantic_role": "http_method", "binding_status": "verified",
                "binding_kind": "native", "trusted_fields": ["method"],
                "evidence_level": "live_verified",
                "normalization": {"output": "method", "kind": "native", "fields": ["method"]},
            }}, "trusted_fields": ["method"]},
            "analyst_requirement_contract": build_analyst_requirement_contract("Count events with method=POST in index=web sourcetype=access_combined?").to_dict(),
            "semantic_coverage_output": candidate["semantic_coverage"],
        }
        successful_result = {
            "structured": {
                "total_rows": 1,
                "results": [{"request_count": "3"}],
            }
        }
        with (
            mock.patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer"}),
            mock.patch.object(mm, "_collect_semantic_candidates", return_value=[candidate]),
            mock.patch(
                "spl_candidate_validation.validate_spl_with_parser",
                return_value={
                    "status": "SPL_PARSE_PASSED",
                    "passed": True,
                    "available": True,
                    "reason_code": "SPL_PARSE_PASSED",
                },
            ),
            mock.patch.object(
                mm,
                "run_splunk_query_args",
                side_effect=[successful_result, successful_result],
            ) as query,
        ):
            selected = mm.semantic_candidate_select_node(state)
            executed = mm.run_tool_node({**state, **selected})
            post = mm.post_execution_node({**state, **selected, **executed})
        self.assertTrue(selected["validation_ok"])
        self.assertEqual(query.call_count, 2)  # one bounded probe, one normal execution
        self.assertTrue(post["post_execution_output"]["skipped"])
        self.assertFalse(post["post_execution_output"]["retry_applied"])
        self.assertEqual(post["query_budget_output"]["used"], 2)


if __name__ == "__main__":
    unittest.main()
