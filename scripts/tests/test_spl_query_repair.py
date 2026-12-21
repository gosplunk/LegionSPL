#!/usr/bin/env python3
"""Unit tests for one-pass SPL repair helper."""

from __future__ import annotations

import sys
import os
from pathlib import Path
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from spl_query_repair import _validate_query, attempt_query_repair_once
from analyst_requirements import build_analyst_requirement_contract


class SplQueryRepairTests(unittest.TestCase):
    def test_approved_typed_plan_supersedes_stale_fixed_intent_grouping(self) -> None:
        args = {
            "query": 'search index="linux" sourcetype="access_combined" method="POST" | stats count as request_count by host',
            "earliest_time": "-7d",
            "latest_time": "now",
            "row_limit": 50,
        }
        plan = {
            "version": "1.1",
            "datasets": [{"index": "linux", "sourcetype": "access_combined", "filters": []}],
            "analysis": {
                "dimensions": ["host"],
                "measures": [{"name": "request_count", "function": "count"}],
                "output_fields": ["host", "request_count"],
            },
            "execution": {"earliest": "-7d", "latest": "now", "row_limit": 50},
        }
        with (
            mock.patch("spl_query_repair.validate_query_args", return_value=(True, "ok")),
            mock.patch("spl_query_repair.validate_query_against_environment", return_value=(True, "ok")),
            mock.patch("spl_query_repair.validate_query_for_intent", return_value=(False, "intent_contract_missing_group_3")),
            mock.patch("spl_query_repair.validate_platform_sourcetype_coherence", return_value=(True, "ok")),
            mock.patch("spl_query_repair.validate_intent_platform_scope", return_value=(True, "ok")),
            mock.patch("analyst_requirements.evaluate_candidate_requirements", return_value={"passed": True, "failures": []}),
            mock.patch("spl_semantic_coverage.evaluate_semantic_coverage", return_value={"passed": True, "hard_failures": []}),
        ):
            typed_ok, typed_reason = _validate_query(
                args,
                question="Count POST requests by host.",
                intent="apache_access_top_ips",
                requirement_contract=build_analyst_requirement_contract("Count POST requests by host."),
                analytical_plan=plan,
            )
            legacy_ok, legacy_reason = _validate_query(
                args,
                question="Count POST requests by host.",
                intent="apache_access_top_ips",
                requirement_contract=build_analyst_requirement_contract("Count POST requests by host."),
            )
        self.assertTrue(typed_ok, typed_reason)
        self.assertEqual(typed_reason, "query_valid_against_approved_analytical_plan")
        self.assertFalse(legacy_ok)
        self.assertEqual(legacy_reason, "intent:intent_contract_missing_group_3")

    def test_approved_plan_rejects_repair_that_keeps_missing_output_alias(self) -> None:
        args = {
            "query": 'search index="linux" | stats count by host',
            "earliest_time": "-7d",
            "latest_time": "now",
            "row_limit": 50,
        }
        plan = {
            "version": "1.1",
            "datasets": [{"index": "linux", "sourcetype": "", "filters": []}],
            "normalizations": [],
            "analysis": {
                "dimensions": ["host"],
                "measures": [{"name": "request_count", "function": "count"}],
                "pre_aggregation_predicates": [], "post_aggregation_predicates": [],
                "time_bin": None, "ratios": [], "intersections": [], "ranking": [],
                "output_fields": ["host", "request_count"], "unresolved_requirements": [],
            },
            "execution": {"earliest": "-7d", "latest": "now", "row_limit": 50, "materialization": "bounded"},
        }
        with (
            mock.patch("spl_query_repair.validate_query_against_environment", return_value=(True, "ok")),
            mock.patch("spl_query_repair.validate_query_for_intent", return_value=(True, "ok")),
            mock.patch("spl_query_repair.validate_platform_sourcetype_coherence", return_value=(True, "ok")),
            mock.patch("spl_query_repair.validate_intent_platform_scope", return_value=(True, "ok")),
        ):
            ok, reason = _validate_query(
                args,
                question="Count events by host.",
                intent="phase5_synthetic_repair",
                analytical_plan=plan,
            )
        self.assertFalse(ok)
        self.assertEqual(reason, "analytical_plan:output_field:request_count")
    @mock.patch("spl_query_repair.httpx.Client")
    def test_fallback_to_template_when_model_call_fails(self, client_cls: mock.Mock) -> None:
        client = client_cls.return_value.__enter__.return_value
        client.post.side_effect = RuntimeError("simulated_network_error")

        out = attempt_query_repair_once(
            # Keep this legacy fallback test free of an evidence-backed
            # semantic predicate. An unconditional template is not a valid
            # fallback for an explicit authentication outcome requirement.
            question="Show Linux process activity in the last 24 hours",
            failed_query_args={
                "query": 'search index=linux sourcetype="XmlWinEventLog" | stats count',
                "earliest_time": "-24h",
                "latest_time": "now",
                "row_limit": 10,
            },
            failure_reason="environment_sourcetype_not_in_index:XmlWinEventLog",
            model="fake-model",
            timeout=0.1,
        )
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["source"], "template_fallback_repair")
        self.assertIn("query", out["args"])
        self.assertTrue(str(out["args"]["query"]).startswith("search "))

    @mock.patch("spl_query_repair.call_ollama_json", side_effect=RuntimeError("offline"))
    def test_template_fallback_cannot_replace_requested_authentication_records_with_count(
        self, model_call: mock.Mock
    ) -> None:
        out = attempt_query_repair_once(
            question="Show failed login activity in the last 24 hours",
            failed_query_args={
                "query": 'search index=linux sourcetype="XmlWinEventLog" | stats count',
                "earliest_time": "-24h",
                "latest_time": "now",
                "row_limit": 10,
            },
            failure_reason="environment_sourcetype_not_in_index:XmlWinEventLog",
            model="fake-model",
            timeout=0.1,
        )
        model_call.assert_called_once()
        self.assertFalse(out["ok"], out)
        self.assertIn("REQUIRED_RESULT_SHAPE_MISMATCH:records", out["validation_reason"])
        self.assertEqual(out["source"], "repair_failed")
        self.assertIn('sourcetype="XmlWinEventLog"', out['args']['query'])

    @mock.patch("spl_query_repair.call_ollama_json", side_effect=RuntimeError("offline"))
    def test_phase4_repair_failure_does_not_use_template_fallback(
        self, model_call: mock.Mock
    ) -> None:
        out = attempt_query_repair_once(
            question="How many POST requests are in index=web?",
            failed_query_args={
                "query": 'search index="web" method="POST" | stats (',
                "earliest_time": "-7d",
                "latest_time": "now",
                "row_limit": 10,
            },
            failure_reason="phase4:SPL_PARSE_FAILED",
            model="fake-model",
            correction_category="parser_repair",
            allow_template_fallback=False,
        )
        model_call.assert_called_once()
        self.assertFalse(out["ok"])
        self.assertTrue(out["attempted"])
        self.assertEqual(out["source"], "repair_failed")
        self.assertNotEqual(out["model"], "deterministic_template_fallback")

    @mock.patch("spl_query_repair._validate_query", return_value=(True, "query_valid"))
    @mock.patch("spl_query_repair.call_ollama_json")
    def test_phase4_repair_payload_is_bounded_to_approved_semantics(
        self, model_call: mock.Mock, _validate: mock.Mock
    ) -> None:
        model_call.return_value = {
            "query": 'search index="web" method="POST" | stats count as request_count',
            "earliest_time": "-7d",
            "latest_time": "now",
            "row_limit": 10,
        }
        plan = {
            "version": "1.1",
            "datasets": [{"index": "web", "sourcetype": "access_combined"}],
            "analysis": {"output_fields": ["request_count"]},
        }
        out = attempt_query_repair_once(
            question="How many POST requests are in index=web?",
            failed_query_args={
                "query": 'search index="web" method="POST" | stats (',
                "earliest_time": "-7d",
                "latest_time": "now",
                "row_limit": 10,
            },
            failure_reason="phase4:SPL_PARSE_FAILED",
            model="fake-model",
            analytical_plan=plan,
            semantic_bindings={
                "method": {
                    "semantic_role": "http_method",
                    "binding_status": "verified",
                    "trusted_fields": ["method"],
                }
            },
            validation_errors={"parser": {"reason_code": "SPL_PARSE_SYNTAX_REJECTED"}},
            expected_output_schema=["request_count"],
            correction_category="parser_repair",
            allow_template_fallback=False,
        )
        self.assertTrue(out["ok"])
        payload = model_call.call_args.kwargs["user_payload"]
        self.assertEqual(payload["approved_analytical_plan"], plan)
        self.assertEqual(payload["required_output_schema"], ["request_count"])
        self.assertFalse(payload["correction_boundary"]["may_change_dataset_scope"])
        self.assertFalse(payload["correction_boundary"]["may_invent_field_bindings"])
        self.assertEqual(payload["correction_boundary"]["attempt_limit"], 1)

    def test_phase4_repair_cannot_drop_post_or_invent_method_binding(self) -> None:
        contract = build_analyst_requirement_contract(
            "How many POST requests are in index=web?"
        )
        strategy = {
            "roles": {
                "method": {
                    "semantic_role": "http_method",
                    "binding_status": "verified",
                    "binding_kind": "native",
                    "trusted_fields": ["method"],
                    "normalization": {
                        "output": "method",
                        "kind": "native",
                        "fields": ["method"],
                    },
                    "evidence_level": "live_verified",
                }
            }
        }
        responses = [
            {
                "query": 'search index="web" | stats count as request_count',
                "earliest_time": "-7d",
                "latest_time": "now",
                "row_limit": 10,
            },
            {
                "query": 'search index="web" invented_method="POST" | stats count as request_count',
                "earliest_time": "-7d",
                "latest_time": "now",
                "row_limit": 10,
            },
        ]
        with (
            mock.patch("spl_query_repair.call_ollama_json", side_effect=responses),
            mock.patch("spl_query_repair.validate_query_against_environment", return_value=(True, "ok")),
            mock.patch("spl_query_repair.validate_query_for_intent", return_value=(True, "ok")),
            mock.patch("spl_query_repair.validate_platform_sourcetype_coherence", return_value=(True, "ok")),
            mock.patch("spl_query_repair.validate_intent_platform_scope", return_value=(True, "ok")),
            mock.patch.dict(os.environ, {}, clear=False),
        ):
            dropped = attempt_query_repair_once(
                question="How many POST requests are in index=web?",
                failed_query_args={
                    "query": 'search index="web" method="POST" | stats (',
                    "earliest_time": "-7d",
                    "latest_time": "now",
                    "row_limit": 10,
                },
                failure_reason="phase4:SPL_PARSE_FAILED",
                model="fake-model",
                requirement_contract=contract,
                field_strategy=strategy,
                correction_category="parser_repair",
                allow_template_fallback=False,
            )
            invented = attempt_query_repair_once(
                question="How many POST requests are in index=web?",
                failed_query_args={
                    "query": 'search index="web" method="POST" | stats (',
                    "earliest_time": "-7d",
                    "latest_time": "now",
                    "row_limit": 10,
                },
                failure_reason="phase4:SPL_PARSE_FAILED",
                model="fake-model",
                requirement_contract=contract,
                field_strategy=strategy,
                correction_category="parser_repair",
                allow_template_fallback=False,
            )
        self.assertFalse(dropped["ok"])
        self.assertIn("REQUIRED_PREDICATE_MISSING", dropped["repair_reason"])
        self.assertFalse(invented["ok"])
        self.assertIn("REQUIRED_PREDICATE_MISSING", invented["repair_reason"])


if __name__ == "__main__":
    unittest.main()


class RepairMachineFinalContractTests(unittest.TestCase):
    def test_repair_request_uses_strict_flat_output_schema_and_safe_failure_kind(self):
        from scripts.role_output_contracts import REPAIR_RESPONSE_SCHEMA
        failure = ValueError('private provider detail')
        failure.inference_failure_kind = 'reasoning_only_exhaustion'
        with mock.patch('spl_query_repair.build_role_rag_context', return_value=''), mock.patch(
            'spl_query_repair.call_ollama_json', side_effect=failure) as model:
            result = attempt_query_repair_once(question='Count events in index=fixture over the last hour',
                failed_query_args={'query':'search index=fixture | stats count', 'earliest_time':'-1h',
                    'latest_time':'now', 'row_limit':1}, failure_reason='synthetic static validation',
                model='fixture-model', allow_template_fallback=False)
        self.assertEqual(model.call_args.kwargs['response_schema'], REPAIR_RESPONSE_SCHEMA)
        self.assertEqual(model.call_args.kwargs['call_role'], 'repair')
        self.assertEqual(result['failure_kind'], 'reasoning_only_exhaustion')
        self.assertNotIn('private', result['failure_kind'])
