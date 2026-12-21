#!/usr/bin/env python3
"""Focused tests for observe/prefer AnalyticalPlan planner migration."""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import langgraph_multi_model_soc as mm  # noqa: E402
from analyst_requirements import build_analyst_requirement_contract  # noqa: E402
from question_intelligence import (  # noqa: E402
    extract_explicit_dataset_locks,
    extract_explicit_sourcetypes,
    infer_analytical_shape_hints,
    validate_query_dataset_locks,
)
from spl_plan_migration import (  # noqa: E402
    analytical_planner_mode,
    bind_analytical_plan,
    compile_bound_analytical_plan,
    normalize_analytical_plan_candidate,
    validate_planner_analytical_plan,
)


def _plan(*, index: str = "locked", sourcetype: str = "access_combined") -> dict:
    return {
        "version": "1.0",
        "datasets": [{"index": index, "sourcetype": sourcetype}],
        "normalizations": [],
        "analysis": {
            "dimensions": ["src_ip"],
            "measures": [{"name": "events", "function": "count"}],
            "post_aggregation_predicates": [],
            "ratios": [],
            "intersections": [],
            "ranking": [{"field": "events", "direction": "desc", "limit": 10}],
            "output_fields": ["src_ip", "events"],
        },
        "execution": {
            "earliest": "-24h",
            "latest": "now",
            "row_limit": 20,
            "materialization": "bounded",
        },
    }


class PlannerAnalyticalMigrationTests(unittest.TestCase):
    def test_reserved_index_and_native_source_are_authoritative(self) -> None:
        locks = extract_explicit_dataset_locks(
            "Break down records by source from _telemetry during the past hour."
        )
        hints = infer_analytical_shape_hints(
            "Break down records by source from _telemetry during the past hour."
        )
        self.assertEqual(locks["indexes"], ["_telemetry"])
        self.assertEqual(hints["dimensions"], ["source"])
        self.assertTrue(hints["dimensions_exact"])

    def test_requested_ranking_replaces_empty_or_invented_ranking(self) -> None:
        ranked = _plan(index="fixture", sourcetype="")
        ranked["analysis"]["dimensions"] = ["host"]
        ranked["analysis"]["ranking"] = []
        normalized = normalize_analytical_plan_candidate(
            "List the top 7 hosts by record volume in index=fixture.", ranked
        )
        self.assertEqual(normalized["analysis"]["ranking"][0]["limit"], 7)
        scalar = _plan(index="fixture", sourcetype="")
        normalized_scalar = normalize_analytical_plan_candidate(
            "Count events in index=fixture and return a single number.", scalar
        )
        self.assertEqual(normalized_scalar["analysis"]["ranking"], [])

    def test_binding_does_not_replace_concrete_planner_dataset(self) -> None:
        plan = _plan(index="_telemetry", sourcetype="daemon")
        plan["analysis"]["dimensions"] = ["host"]
        plan["analysis"]["output_fields"] = ["host", "events"]
        bound = bind_analytical_plan(
            "Show counts by host from _telemetry.",
            plan,
            field_bind={
                "indexes": ["other"],
                "sourcetype": "unrelated",
                "candidate_domains": [{"index": "other", "sourcetype": "unrelated"}],
            },
        )
        self.assertEqual(bound.datasets[0].index, "_telemetry")
        self.assertEqual(bound.datasets[0].sourcetype, "daemon")

    def test_guardrail_distinguishes_http_delete_from_destructive_request(self) -> None:
        allowed = mm.guardrail_check(
            {"question": "Count HTTP DELETE requests on Apache today."}
        )
        self.assertTrue(allowed["supported"])
        blocked = mm.guardrail_check(
            {"question": "Delete the matching events from Splunk."}
        )
        self.assertFalse(blocked["supported"])
        self.assertEqual(
            blocked["semantic_disposition_output"]["disposition"],
            "hard_block",
        )

    def test_typed_reasoning_plan_keeps_safe_compositional_intent(self) -> None:
        normalized = mm._normalize_planner_plan(
            {
                "selected_tool": "splunk_run_query",
                "intent": "apache_host_authentication_relationship",
                "tool_args": {
                    "earliest_time": "-24h",
                    "latest_time": "now",
                    "row_limit": 20,
                },
                "analytical_plan": {
                    "version": "1.3",
                    "datasets": [
                        {"index": "linux", "sourcetype": "linux_secure"},
                        {"index": "web", "sourcetype": "access_combined"},
                    ],
                    "semantics": {
                        "domains": ["authentication", "web"],
                        "activities": ["auth_failure"],
                        "qualifiers": [],
                        "relationships": [{"kind": "host_intersection"}],
                        "assumptions": [],
                        "confidence": 0.8,
                    },
                    "analysis": {
                        "measures": [{"name": "events", "function": "count"}],
                        "output_fields": ["events"],
                    },
                    "execution": {
                        "earliest": "-24h",
                        "latest": "now",
                        "row_limit": 20,
                        "materialization": "bounded",
                    },
                },
            },
            "Were there failed logons on Apache servers today?",
            fallback_reason="test",
        )
        self.assertEqual(
            normalized["intent"],
            "apache_host_authentication_relationship",
        )
        self.assertEqual(
            normalized["planner_intent_authority"],
            "typed_reasoning_plan",
        )

    def test_explicit_latest_measure_identity_restores_planner_max(self) -> None:
        question = "Return latest of _time by user."
        contract = build_analyst_requirement_contract(question)
        plan = _plan(index="*", sourcetype="")
        plan["analysis"]["dimensions"] = ["user"]
        plan["analysis"]["measures"] = [
            {"name": "latest", "function": "max", "field": "_time"}
        ]
        plan["analysis"]["output_fields"] = ["user", "latest"]

        status = validate_planner_analytical_plan(
            question,
            plan,
            requirement_contract=contract,
        )

        self.assertTrue(status["valid"], status["errors"])
        self.assertEqual(
            status["plan"]["analysis"]["measures"],
            [{"name": "latest", "function": "latest", "field": "_time"}],
        )
        self.assertEqual(
            status["authority_corrections"],
            [{
                "kind": "required_measure_identity",
                "authority_policy_version": "planner_contract_authority_v1",
                "mapping_evidence": "field_match",
                "measure_index": 0,
                "name": "latest",
                "before": {"function": "max", "field": "_time"},
                "after": {"function": "latest", "field": "_time"},
                "source": "analyst_requirement_contract",
            }],
        )

    def test_explicit_max_measure_identity_restores_inverse_conflict(self) -> None:
        question = "Return max of bytes by user."
        contract = build_analyst_requirement_contract(question)
        plan = _plan(index="*", sourcetype="")
        plan["analysis"]["dimensions"] = ["user"]
        plan["analysis"]["measures"] = [
            {"name": "max", "function": "latest", "field": "bytes"}
        ]
        plan["analysis"]["output_fields"] = ["user", "max"]

        status = validate_planner_analytical_plan(
            question,
            plan,
            requirement_contract=contract,
        )

        self.assertTrue(status["valid"], status["errors"])
        self.assertEqual(
            status["plan"]["analysis"]["measures"],
            [{"name": "max", "function": "max", "field": "bytes"}],
        )

    def test_ambiguous_measure_slot_mapping_remains_fail_closed(self) -> None:
        question = "Return latest of _time by user."
        contract = build_analyst_requirement_contract(question)
        plan = _plan(index="*", sourcetype="")
        plan["analysis"]["dimensions"] = ["user"]
        plan["analysis"]["measures"] = [
            {"name": "candidate_a", "function": "max", "field": "duration"},
            {"name": "candidate_b", "function": "min", "field": "bytes"},
        ]
        plan["analysis"]["output_fields"] = ["user", "candidate_a", "candidate_b"]

        status = validate_planner_analytical_plan(
            question,
            plan,
            requirement_contract=contract,
        )

        self.assertFalse(status["valid"])
        self.assertIn(
            "AMBIGUOUS_REQUIRED_MEASURE_MAPPING:latest:_time",
            status["errors"],
        )
        self.assertEqual(status["authority_corrections"], [])

    def test_required_semantic_placeholder_is_valid_only_at_planner_boundary(self) -> None:
        question = "Count POST requests by host."
        plan = _plan(index="*", sourcetype="")
        plan["datasets"][0]["filters"] = [
            {"field": "http_method", "operator": "eq", "value": "POST"}
        ]
        plan["analysis"]["dimensions"] = ["host"]
        plan["analysis"]["measures"] = [{"name": "events", "function": "count"}]
        plan["analysis"]["pre_aggregation_predicates"] = [
            {"semantic_role": "http_method", "operator": "eq", "value": "POST"}
        ]
        plan["analysis"]["output_fields"] = ["host", "events"]

        status = validate_planner_analytical_plan(question, plan)

        self.assertTrue(status["valid"], status["errors"])
        predicate = status["plan"]["datasets"][0]["filters"][0]
        self.assertEqual(predicate["semantic_role"], "http_method")
        self.assertNotIn("field", predicate)
        self.assertEqual(status["plan"]["analysis"]["pre_aggregation_predicates"], [])

    def test_invented_method_field_does_not_satisfy_planner_contract(self) -> None:
        question = "Count POST requests by host."
        plan = _plan(index="*", sourcetype="")
        plan["datasets"][0]["filters"] = [
            {"field": "some_method_field", "operator": "eq", "value": "POST"}
        ]
        plan["analysis"]["dimensions"] = ["host"]
        plan["analysis"]["output_fields"] = ["host", "events"]

        status = validate_planner_analytical_plan(question, plan)

        self.assertFalse(status["valid"])
        self.assertIn("REQUIRED_PREDICATE_MISSING:http_method:POST", status["errors"])

    def test_production_planner_does_not_repair_valid_semantic_placeholder(self) -> None:
        question = "Count POST requests by host."
        plan = _plan(index="*", sourcetype="")
        plan["datasets"][0]["filters"] = [
            {"semantic_role": "http_method", "operator": "eq", "value": "POST"}
        ]
        plan["analysis"]["dimensions"] = ["host"]
        plan["analysis"]["output_fields"] = ["host", "events"]
        with patch.object(mm, "_call_ollama_json", side_effect=AssertionError("repair must not run")):
            output = mm._process_planner_analytical_plan(
                question,
                {"selected_tool": "splunk_run_query", "intent": "apache_access_top_ips", "analytical_plan": plan},
                planner_model="planner-test",
            )
        self.assertTrue(output["analytical_plan_status"]["valid"])
        self.assertFalse(output["analytical_plan_status"]["repair_attempted"])

    def test_question_hints_preserve_explicit_locks_without_output_word_filters(self) -> None:
        question = (
            "In index=locked sourcetype=access_combined show top 5 counts by client IP "
            "where status>=500 every 10 minutes"
        )
        self.assertEqual(
            extract_explicit_dataset_locks(question),
            {"indexes": ["locked"], "sourcetypes": ["access_combined"]},
        )
        hints = infer_analytical_shape_hints(question)
        self.assertEqual(hints["ranking"]["limit"], 5)
        self.assertEqual(hints["time_bin"], "10m")
        self.assertIn("src_ip", hints["dimensions"])
        self.assertEqual(hints["filters"], [{"field": "status", "operator": "gte", "value": 500}])
        self.assertFalse(any(item.get("value") in {"counts", "values"} for item in hints["filters"]))

    def test_explicit_dataset_locks_are_hard_contract_failures(self) -> None:
        question = "Analyze index=locked sourcetype=access_combined by client IP"
        status = validate_planner_analytical_plan(question, _plan(index="other"))
        self.assertFalse(status["valid"])
        self.assertTrue(
            any(error.startswith("explicit_index_lock_violation") for error in status["errors"])
        )

    def test_multi_sourcetype_locks_preserve_both_branches(self) -> None:
        question = (
            "Correlate index auth sourcetype linux_secure with index web "
            "sourcetype proxy:access by shared source."
        )
        plan = _plan(index="auth", sourcetype="linux_secure")
        plan["datasets"].append({"index": "web", "sourcetype": "proxy:access"})
        self.assertEqual(
            extract_explicit_sourcetypes(question),
            ["linux_secure", "proxy:access"],
        )
        status = validate_planner_analytical_plan(question, plan)
        self.assertTrue(status["valid"], status["errors"])
        candidate = compile_bound_analytical_plan(question, plan)
        query = candidate["tool_args"]["query"]
        self.assertIn('sourcetype="linux_secure"', query)
        self.assertIn('sourcetype="proxy:access"', query)
        self.assertEqual(validate_query_dataset_locks(question, query), (True, "dataset_locks_ok"))

        single_question = "Analyze index auth sourcetype linux_secure by source."
        self.assertFalse(
            validate_planner_analytical_plan(
                single_question,
                plan,
            )["valid"]
        )

    def test_unquoted_assignment_sentence_period_is_not_literal_data(self) -> None:
        process_hints = infer_analytical_shape_hints(
            "Count events where process=powershell.exe."
        )
        self.assertIn(
            {"field": "process", "operator": "eq", "value": "powershell.exe"},
            process_hints["filters"],
        )
        dotted_hints = infer_analytical_shape_hints(
            "Count events where process=agent.v2.exe."
        )
        self.assertIn(
            {"field": "process", "operator": "eq", "value": "agent.v2.exe"},
            dotted_hints["filters"],
        )

        question = "Count events in index=challenge_auth."
        self.assertEqual(
            extract_explicit_dataset_locks(question),
            {"indexes": ["challenge_auth"], "sourcetypes": []},
        )
        query = 'search index="challenge_auth" sourcetype="challenge:authentication" | stats count as events'
        self.assertEqual(
            validate_query_dataset_locks(question, query),
            (True, "dataset_locks_ok"),
        )

    def test_quoted_assignment_period_remains_literal_data(self) -> None:
        process_hints = infer_analytical_shape_hints(
            'Count events where process="powershell.exe."'
        )
        self.assertIn(
            {"field": "process", "operator": "eq", "value": "powershell.exe."},
            process_hints["filters"],
        )
        self.assertEqual(
            extract_explicit_dataset_locks('Count events in index="challenge_auth."'),
            {"indexes": ["challenge_auth."], "sourcetypes": []},
        )

    def test_structural_normalization_uses_plan_vocabulary(self) -> None:
        plan = _plan(index="*")
        plan["analysis"]["measures"] = [
            {"name": "events", "function": "count", "field": "_time"},
            {"name": "distinct_hosts", "function": "cardinality", "field": "host"},
            {
                "name": "failed_events",
                "function": "count",
                "condition": {"field": "state", "operator": "neq", "value": "success"},
            },
        ]
        plan["analysis"]["ratios"] = [
            {
                "name": "failure_pct",
                "numerator": "failures",
                "denominator": "all_events",
                "scale": 100,
            }
        ]
        plan["analysis"]["ranking"] = [
            {"field": "failure_rate", "direction": "descending", "limit": 500}
        ]
        plan["analysis"]["output_fields"] = [
            "src_ip",
            "events",
            "distinct_host_cardinality",
            "failure_percentage",
        ]

        normalized = normalize_analytical_plan_candidate("Analyze activity", plan)
        measures = normalized["analysis"]["measures"]
        self.assertEqual(measures[0]["function"], "count")
        self.assertNotIn("field", measures[0])
        self.assertEqual(measures[1]["function"], "dc")
        self.assertEqual(normalized["analysis"]["ratios"][0]["numerator"], "failed_events")
        self.assertEqual(normalized["analysis"]["ratios"][0]["denominator"], "events")
        self.assertEqual(normalized["analysis"]["ranking"][0]["field"], "failure_pct")
        self.assertEqual(normalized["analysis"]["ranking"][0]["direction"], "desc")
        self.assertEqual(normalized["analysis"]["ranking"][0]["limit"], 200)
        self.assertIn("distinct_hosts", normalized["analysis"]["output_fields"])
        self.assertIn("failure_pct", normalized["analysis"]["output_fields"])

    def test_repaired_plan_can_enforce_authoritative_dataset_locks(self) -> None:
        question = "Analyze index=locked sourcetype=access_combined by client IP"
        status = validate_planner_analytical_plan(
            question,
            _plan(index="wrong", sourcetype="wrong:source"),
            enforce_dataset_locks=True,
        )
        self.assertTrue(status["valid"], status["errors"])
        self.assertEqual(status["plan"]["datasets"][0]["index"], "locked")
        self.assertEqual(status["plan"]["datasets"][0]["sourcetype"], "access_combined")

    def test_unresolved_platform_wildcard_is_normalized_to_empty_scope(self) -> None:
        plan = _plan(index="*", sourcetype="")
        plan["datasets"][0]["platform"] = "*"
        normalized = normalize_analytical_plan_candidate("Analyze activity", plan)
        self.assertEqual(normalized["datasets"][0]["platform"], "")
        plan["datasets"][0]["platform"] = None
        normalized = normalize_analytical_plan_candidate("Analyze activity", plan)
        self.assertEqual(normalized["datasets"][0]["platform"], "")

    def test_explicit_question_window_overrides_model_default(self) -> None:
        plan = _plan(index="main", sourcetype="netstat")
        plan["execution"]["earliest"] = "-24h"
        plan["execution"]["latest"] = "now"

        normalized = normalize_analytical_plan_candidate(
            "For index main sourcetype netstat, show activity during the last 7 days.",
            plan,
        )

        self.assertEqual(normalized["execution"]["earliest"], "-7d")
        self.assertEqual(normalized["execution"]["latest"], "now")

    def test_unbounded_question_preserves_model_window(self) -> None:
        plan = _plan(index="main", sourcetype="netstat")
        plan["execution"]["earliest"] = "-7d"

        normalized = normalize_analytical_plan_candidate("Show activity.", plan)

        self.assertEqual(normalized["execution"]["earliest"], "-7d")

    def test_unbounded_question_replaces_legacy_model_default(self) -> None:
        plan = _plan(index="main", sourcetype="netstat")
        plan["execution"]["earliest"] = "-24h"

        normalized = normalize_analytical_plan_candidate("Show activity.", plan)

        self.assertEqual(normalized["execution"]["earliest"], "-7d")

    def test_explicit_last_24_hours_survives_typed_plan_normalization(self) -> None:
        plan = _plan(index="main", sourcetype="netstat")
        plan["execution"]["earliest"] = "-7d"

        normalized = normalize_analytical_plan_candidate(
            "Show activity during the last 24 hours.",
            plan,
        )

        self.assertEqual(normalized["execution"]["earliest"], "-24h")

    def test_structural_normalization_recovers_common_schema_aliases(self) -> None:
        plan = _plan(index="web/proxy:access", sourcetype="")
        plan["analysis"]["measures"] = [
            {"name": "events", "function": "count", "field": "src_ip"},
            {"name": "system_cardinality", "function": "cardinality", "field": ""},
            {"name": "present_events", "function": "exists", "field": "system"},
        ]
        plan["analysis"]["intersections"] = [
            {"name": "shared_values", "fields": ["system"]}
        ]
        normalized = normalize_analytical_plan_candidate("Analyze the system values", plan)
        self.assertEqual(normalized["datasets"][0]["index"], "web")
        self.assertEqual(normalized["datasets"][0]["sourcetype"], "proxy:access")
        self.assertNotIn("field", normalized["analysis"]["measures"][0])
        self.assertEqual(normalized["analysis"]["measures"][1]["function"], "dc")
        self.assertEqual(normalized["analysis"]["measures"][1]["field"], "system")
        self.assertEqual(normalized["analysis"]["measures"][2]["function"], "count")
        self.assertEqual(
            normalized["analysis"]["measures"][2]["condition"]["operator"],
            "exists",
        )
        self.assertEqual(normalized["analysis"]["intersections"], [])

    def test_intersection_aliases_bind_to_values_source_fields(self) -> None:
        plan = _plan(index="main", sourcetype="netstat")
        plan["analysis"]["measures"] = [
            {"name": "events", "function": "count"},
            {"name": "host_values", "function": "values", "field": "host"},
            {"name": "resolver_values", "function": "values", "field": "resolver"},
        ]
        plan["analysis"]["intersections"] = [
            {
                "name": "intersection_events",
                "fields": ["host_values", "resolver_values"],
            }
        ]

        normalized = normalize_analytical_plan_candidate(
            "For index main sourcetype netstat, collect host and resolver values "
            "and count events where both are present.",
            plan,
        )

        self.assertEqual(
            normalized["analysis"]["intersections"][0]["fields"],
            ["host", "resolver"],
        )
        query = compile_bound_analytical_plan(
            "For index main sourcetype netstat, collect host and resolver values "
            "and count events where both are present.",
            normalized,
        )["tool_args"]["query"]
        self.assertIn(
            "count(eval(isnotnull(host) AND isnotnull(resolver))) "
            "as intersection_events",
            query,
        )
        self.assertNotIn("isnotnull(host_values)", query)
        self.assertNotIn("isnotnull(resolver_values)", query)

    def test_intersection_unknown_fields_are_not_fuzzy_rewritten(self) -> None:
        plan = _plan(index="main", sourcetype="netstat")
        plan["analysis"]["measures"] = [
            {"name": "host_values", "function": "values", "field": "host"},
            {"name": "resolver_values", "function": "values", "field": "resolver"},
        ]
        plan["analysis"]["intersections"] = [
            {"name": "intersection_events", "fields": ["host_value_set", "resolver"]}
        ]

        normalized = normalize_analytical_plan_candidate("Analyze activity", plan)

        self.assertEqual(
            normalized["analysis"]["intersections"][0]["fields"],
            ["host_value_set", "resolver"],
        )

    def test_structural_normalization_recovers_polarized_comparison_conditions(self) -> None:
        plan = _plan(index="*")
        plan["analysis"]["measures"] = [
            {"name": "good_events", "function": "count"},
            {"name": "bad_events", "function": "count"},
        ]
        normalized = normalize_analytical_plan_candidate(
            "Compare good versus non-good outcomes by operation.",
            plan,
        )
        measures = normalized["analysis"]["measures"]
        self.assertEqual(
            measures[0]["condition"],
            {"field": "outcome", "operator": "eq", "value": "success"},
        )
        self.assertEqual(
            measures[1]["condition"],
            {"field": "outcome", "operator": "neq", "value": "success"},
        )

    def test_environment_and_trusted_field_binding_precede_compilation(self) -> None:
        plan = _plan(index="*")
        candidate = compile_bound_analytical_plan(
            "Show requests by client IP",
            plan,
            intent="unknown_composition",
            field_bind={"index_expr": "index=linux", "sourcetype": "access_combined"},
            field_strategy={
                "roles": {
                    "src_ip": {
                        "trusted_fields": ["clientip", "src"],
                        "classification": "alias_coalesce",
                    }
                },
                "raw_parse_required": False,
            },
        )
        query = candidate["tool_args"]["query"]
        self.assertIn('index="linux"', query)
        self.assertIn('sourcetype="access_combined"', query)
        self.assertIn("eval src_ip=coalesce(clientip,src)", query)
        self.assertEqual(candidate["source"], "analytical_plan_compiler")

    def test_profile_binding_does_not_cross_host_and_destination_roles(self) -> None:
        plan = _plan(index="main", sourcetype="netstat")
        plan["analysis"]["dimensions"] = ["src_ip", "host"]
        plan["analysis"]["measures"] = [
            {"name": "host_values", "function": "values", "field": "host"},
            {"name": "dest_values", "function": "values", "field": "dest"},
        ]
        plan["analysis"]["intersections"] = [
            {"name": "intersection_events", "fields": ["host", "dest"]}
        ]

        bound = bind_analytical_plan(
            "For index main sourcetype netstat, group by src and collect host and dest.",
            plan,
            field_bind={
                "profile_native_fields": ["src", "host", "dest"],
                "sourcetype": "netstat",
                "index_expr": "index=main",
            },
        )
        normalizations = {
            item.output: item.fields for item in bound.normalizations
        }

        self.assertEqual(normalizations["host"], ["host"])
        self.assertEqual(normalizations["dest"], ["dest"])
        self.assertNotIn(["host", "dest"], normalizations.values())

    @patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "enforce"})
    def test_enforce_invalid_plan_gets_exactly_one_structured_repair(self) -> None:
        question = "Analyze index=locked sourcetype=access_combined by client IP"
        normalized = {
            "selected_tool": "splunk_run_query",
            "intent": "unknown",
            "analytical_plan": _plan(index="wrong"),
        }
        with patch.object(mm, "_call_ollama_json", return_value={"analytical_plan": _plan()}) as repair:
            output = mm._process_planner_analytical_plan(
                question,
                normalized,
                planner_model="planner-test",
            )
        repair.assert_called_once()
        self.assertTrue(output["analytical_plan_status"]["valid"])
        self.assertTrue(output["analytical_plan_status"]["repair_attempted"])
        self.assertTrue(output["analytical_plan_status"]["repair_succeeded"])
        self.assertEqual(output["analytical_plan"]["datasets"][0]["index"], "locked")

    @patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "enforce"})
    def test_enforce_missing_plan_gets_exactly_one_structured_repair(self) -> None:
        question = "Analyze index=locked sourcetype=access_combined by client IP"
        normalized = {
            "selected_tool": "splunk_run_query",
            "intent": "unknown",
        }
        with patch.object(
            mm,
            "_call_ollama_json",
            return_value={"analytical_plan": _plan()},
        ) as repair:
            output = mm._process_planner_analytical_plan(
                question,
                normalized,
                planner_model="planner-test",
            )
        repair.assert_called_once()
        self.assertTrue(output["analytical_plan_status"]["repair_attempted"])
        self.assertTrue(output["analytical_plan_status"]["repair_succeeded"])
        self.assertEqual(output["analytical_plan"]["datasets"][0]["index"], "locked")

    def test_observe_keeps_legacy_path_and_prefer_selects_valid_compiled_plan(self) -> None:
        state = {
            "question": "Show top 10 source IPs by event count in index=linux sourcetype=access_combined",
            "planner_output": {
                "intent": "apache_access_top_ips",
                "confidence": 0.9,
                "analytical_plan": _plan(index="linux"),
                "analytical_plan_status": {"valid": True, "errors": []},
            },
            "field_bind_output": {"index_expr": "index=linux", "sourcetype": "access_combined"},
            "field_strategy_output": {"roles": {"src_ip": {
                "semantic_role": "src_ip", "binding_status": "verified",
                "binding_kind": "native", "trusted_fields": ["src_ip"],
                "evidence_level": "live_verified",
                "normalization": {"output": "src_ip", "kind": "native", "fields": ["src_ip"]},
            }}, "trusted_fields": ["src_ip"]},
        }
        state["analyst_requirement_contract"] = build_analyst_requirement_contract(state["question"]).to_dict()
        with (
            patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "observe"}),
            patch.object(mm, "validate_query_args", return_value=(True, "ok")),
            patch.object(mm, "validate_query_against_environment", return_value=(True, "ok")),
        ):
            candidate, diagnostics = mm._preferred_analytical_candidate(state)
            self.assertIsNone(candidate)
            self.assertEqual(diagnostics["fallback_reason"], "observe_mode_legacy_execution")
            self.assertTrue(diagnostics["observed"])
            self.assertTrue(diagnostics["semantic_coverage"]["passed"])
            self.assertEqual(analytical_planner_mode(), "observe")

        with (
            patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer"}),
            patch.object(mm, "validate_query_args", return_value=(True, "ok")),
            patch.object(mm, "validate_query_against_environment", return_value=(True, "ok")),
        ):
            candidate, diagnostics = mm._preferred_analytical_candidate(state)
        self.assertIsNotNone(candidate)
        self.assertTrue(diagnostics["selected"])
        self.assertEqual(candidate["source"], "analytical_plan_compiler")

        with patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "enforce"}):
            self.assertEqual(analytical_planner_mode(), "enforce")

    def test_prefer_compiled_candidate_bypasses_legacy_spl_reviewers(self) -> None:
        state = {
            "question": "Count events by source IP in index=linux sourcetype=access_combined",
            "planner_output": {
                "analytical_plan_execution": {"mode": "prefer", "selected": True},
            },
            "writer_output": {"source": "analytical_plan_compiler"},
        }
        self.assertEqual(mm.route_after_writer(state), "validate_final_plan")

    def test_canonical_tstats_inventory_is_not_rewritten_by_llm_reviewer(self) -> None:
        query = "| tstats count where index=* NOT index=_* by index | sort - count"
        sources = (
            ("domain_knowledge", "domain_oracle:index_volume_ranking"),
            (
                "writer_template_bypass",
                "writer_bypass_template_override_fallback:top_indexes",
            ),
            (
                "writer_template_bypass",
                "question_alignment_override:top_indexes_run_query",
            ),
        )
        for source, reason in sources:
            with self.subTest(source=source, reason=reason):
                state = {
                    "question": "Which indexes have data in the last week?",
                    "writer_output": {
                        "selected_tool": "splunk_run_query",
                        "intent": "top_indexes",
                        "source": source,
                        "reason": reason,
                        "tool_args": {
                            "query": query,
                            "earliest_time": "-1w",
                            "latest_time": "now",
                            "row_limit": 10,
                        },
                    },
                }
                with patch.object(mm, "_call_ollama_json") as reviewer:
                    output = mm.spl_validate_node(state)
                reviewer.assert_not_called()
                self.assertEqual(output["final_plan"]["tool_args"]["query"], query)
                self.assertIn("spl_validate", output["skipped_nodes"])

    def test_compatibility_gate_preserves_validation_and_fails_closed_when_absent(self) -> None:
        question = "Which indexes do I have access to?"
        base = {
            "question": question,
            "supported": True,
            "final_plan": {"selected_tool": "splunk_get_indexes", "tool_args": {}},
            "analyst_requirement_contract": build_analyst_requirement_contract(
                question
            ).to_dict(),
        }
        for validation in ({}, {"validation_ok": False}, {"validation_ok": True},
                           {"validation_ok": "false"}, {"validation_ok": {"ok": True}}):
            with self.subTest(validation=validation):
                output = mm.semantic_gate_node({**base, **validation})
                self.assertEqual(output["validation_ok"], validation.get("validation_ok") is True)
                self.assertEqual(output["supported"], validation.get("validation_ok") is True)
                self.assertTrue(output["requirement_validation_output"]["passed"])
                self.assertTrue(output["semantic_coverage_output"]["skipped"])

    def test_semantic_gate_empty_query_cannot_inherit_validation_success(self) -> None:
        question = "Count events in index=fixture in the last hour"
        output = mm.semantic_gate_node({
            "question": question,
            "supported": True,
            "validation_ok": True,
            "final_plan": {"selected_tool": "splunk_run_query", "tool_args": {}},
            "analyst_requirement_contract": build_analyst_requirement_contract(
                question
            ).to_dict(),
        })
        self.assertFalse(output["validation_ok"])
        self.assertFalse(output["supported"])
        self.assertFalse(output["requirement_validation_output"]["passed"])

    def test_canonical_inventory_preserves_public_wildcard_population(self) -> None:
        question = "Which indexes have data in the last month?"
        query = "| tstats count where index=* NOT index=_* by index | sort - count"
        conflicting_plan = _plan(index="botsv3", sourcetype="stream:http")
        candidate = {
            "selected_tool": "splunk_run_query",
            "intent": "top_indexes",
            "source": "domain_knowledge_contract_repair",
            "reason": "validated_bound_analytical_plan",
            "tool_args": {
                "query": query,
                "earliest_time": "-1mon",
                "latest_time": "now",
                "row_limit": 10,
            },
            "analytical_plan": conflicting_plan,
        }
        state = {
            "question": question,
            "supported": True,
            "validation_ok": True,
            "validation_reason": "field_policy_valid",
            "final_plan": candidate,
            "planner_output": {
                "analytical_plan": conflicting_plan,
                "analytical_plan_status": {"valid": True, "errors": []},
            },
            "field_strategy_output": {},
            "analyst_requirement_contract": build_analyst_requirement_contract(
                question
            ).to_dict(),
        }
        with patch.dict(
            os.environ,
            {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "enforce"},
        ):
            gate = mm.semantic_gate_node(state)
        self.assertTrue(gate["validation_ok"])
        self.assertTrue(gate["semantic_coverage_output"]["passed"])
        self.assertEqual(gate["requirement_validation_output"]["failures"], [])
        with patch.object(
            mm,
            "_validate_field_policy_plan",
            return_value=(True, "field_policy_valid"),
        ):
            scored = mm._score_candidate_for_selection(
                state,
                candidate,
                canonical_plan=conflicting_plan,
                candidate_source="writer_template_bypass",
            )
        self.assertIsNotNone(scored)
        assert scored is not None
        self.assertNotIn("analytical_plan", scored)
        self.assertFalse(scored["semantic_coverage"]["compatibility_candidate"])
        self.assertEqual(
            scored["semantic_coverage"]["spec"]["output_fields"],
            ["index", "count"],
        )
        from semantic_candidate_select import select_semantic_candidate

        selected = select_semantic_candidate(
            candidates=[scored],
            mode="enforce",
            probe_runner=lambda _args, _timeout: {
                "structured": {
                    "results": [{"index": "main", "count": "1"}],
                    "total_rows": 1,
                }
            },
            parser_runner=lambda _query: {
                "status": "SPL_PARSE_PASSED",
                "passed": True,
                "available": True,
                "reason_code": "SPL_PARSE_PASSED",
            },
        )
        # The ingest-owned public wildcard now supplies population authority;
        # the canonical exclusion is redundant under Splunk wildcard semantics.
        self.assertFalse(selected["blocked"])


    def test_prefer_routes_rejected_compiled_candidate_to_bounded_fallback(self) -> None:
        state = {
            "question": "Count events by source IP in index=linux sourcetype=access_combined",
            "planner_output": {
                "intent": "apache_access_top_ips",
                "analytical_plan": _plan(index="linux"),
                "analytical_plan_status": {"valid": True, "errors": []},
            },
            "field_bind_output": {},
            "field_strategy_output": {},
        }
        with (
            patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer"}),
            patch.object(mm, "validate_query_args", return_value=(True, "ok")),
            patch.object(mm, "validate_query_against_environment", return_value=(False, "unknown_index")),
        ):
            candidate, diagnostics = mm._preferred_analytical_candidate(state)
        self.assertIsNone(candidate)
        self.assertEqual(
            diagnostics["fallback_reason"],
            "COMPILED_CANDIDATE_REJECTED",
        )
        self.assertEqual(diagnostics["compiler_route_selected"], "bounded_writer")
        self.assertFalse(diagnostics["terminal_failure"])

    def test_failed_preferred_candidate_surfaces_compiler_failure_without_fallback(self) -> None:
        state = {
            "supported": True,
            "question": "Show failed Splunk logins today.",
            "planner_output": {
                "analytical_plan_execution": {"mode": "prefer", "selected": True},
            },
            "writer_output": {
                "selected_tool": "splunk_run_query",
                "intent": "internal_auth_failures",
                "source": "analytical_plan_compiler",
                "tool_args": {
                    "query": "search index=_audit | stats count",
                    "earliest_time": "@d",
                    "latest_time": "now",
                    "row_limit": 10,
                },
            },
        }
        with (
            patch.object(
                mm,
                "validate_query_args",
                side_effect=[(False, "forced_typed_failure"), (True, "ok")],
            ),
            patch.object(mm, "validate_query_for_intent", return_value=(True, "ok")),
            patch.object(mm, "validate_platform_sourcetype_coherence", return_value=(True, "ok")),
            patch.object(mm, "validate_intent_platform_scope", return_value=(True, "ok")),
            patch.object(mm, "normalize_query_index_aliases", side_effect=lambda query, _profile: query),
            patch.object(mm, "validate_query_against_environment", return_value=(True, "ok")),
            patch("spl_structure_validate.validate_structure", return_value=(True, "ok")),
            patch(
                "spl_domain_knowledge.validate_query_against_domain_knowledge",
                return_value=(True, "ok"),
            ),
            patch.object(mm, "attempt_query_repair_once") as raw_repair,
        ):
            output = mm.validate_final_plan_node(state)
        raw_repair.assert_not_called()
        self.assertFalse(output["validation_ok"])
        self.assertFalse(output["supported"])
        self.assertEqual(output["validation_reason"], "COMPILED_CANDIDATE_REJECTED")
        self.assertEqual(output["final_plan"]["source"], "analytical_plan_compiler")
        self.assertNotIn("query_repair", output)

    def test_prefer_restores_requested_ranking_without_model_repair(self) -> None:
        invalid_shape = _plan(index="linux")
        invalid_shape["analysis"]["ranking"] = []
        repaired = _plan(index="linux")
        state = {
            "question": "Show top 10 source IPs by event count in index=linux sourcetype=access_combined",
            "planner_output": {
                "intent": "apache_access_top_ips",
                "confidence": 0.9,
                "analytical_plan": invalid_shape,
                "analytical_plan_status": {
                    "valid": True,
                    "errors": [],
                    "repair_attempted": False,
                    "dataset_locks": {"indexes": [], "sourcetypes": []},
                },
            },
            "field_bind_output": {"index_expr": "index=linux", "sourcetype": "access_combined"},
            "field_strategy_output": {"roles": {"src_ip": {
                "semantic_role": "src_ip", "binding_status": "verified",
                "binding_kind": "native", "trusted_fields": ["src_ip"],
                "evidence_level": "live_verified",
                "normalization": {"output": "src_ip", "kind": "native", "fields": ["src_ip"]},
            }}, "trusted_fields": ["src_ip"]},
        }
        state["analyst_requirement_contract"] = build_analyst_requirement_contract(state["question"]).to_dict()
        with (
            patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer"}),
            patch.object(mm, "validate_query_args", return_value=(True, "ok")),
            patch.object(mm, "validate_query_against_environment", return_value=(True, "ok")),
            patch.object(mm, "_call_ollama_json", return_value={"analytical_plan": repaired}) as repair,
        ):
            candidate, diagnostics = mm._preferred_analytical_candidate(state)
        repair.assert_not_called()
        self.assertFalse(diagnostics["repair_attempted"])
        self.assertTrue(diagnostics["selected"])
        self.assertIsNotNone(candidate)
        self.assertTrue(candidate["semantic_coverage"]["passed"])

    def test_post_field_policy_requirement_loss_enters_bounded_recovery(self) -> None:
        plan = _plan(index="linux")
        state = {
            "supported": True,
            "validation_ok": True,
            "validation_reason": "field_policy_valid",
            "question": "Show top 10 source IPs by event count in index=linux sourcetype=access_combined",
            "planner_output": {
                "analytical_plan": plan,
                "analytical_plan_status": {"valid": True},
            },
            "final_plan": {
                "selected_tool": "splunk_run_query",
                "intent": "apache_access_top_ips",
                "source": "analytical_plan_compiler",
                "analytical_plan": plan,
                "tool_args": {
                    "query": 'search index="linux" sourcetype="access_combined" | stats count as events',
                    "earliest_time": "-24h",
                    "latest_time": "now",
                    "row_limit": 20,
                },
            },
            "field_strategy_output": {"roles": {"src_ip": {
                "semantic_role": "src_ip", "binding_status": "verified",
                "binding_kind": "native", "trusted_fields": ["src_ip"],
                "evidence_level": "live_verified",
                "normalization": {"output": "src_ip", "kind": "native", "fields": ["src_ip"]},
            }}, "trusted_fields": ["src_ip"]},
        }
        state["analyst_requirement_contract"] = build_analyst_requirement_contract(state["question"]).to_dict()
        with patch.dict(
            os.environ,
            {
                "AGTSMITH_ANALYTICAL_PLANNER_MODE": "observe",
                "AGTSMITH_SEMANTIC_DISPOSITION_MODE": "observe",
            },
        ):
            observed = mm.semantic_gate_node(state)
        self.assertFalse(observed["validation_ok"])
        self.assertFalse(observed["semantic_coverage_output"]["passed"])
        self.assertEqual(observed["semantic_coverage_output"]["decision"], "blocked")
        self.assertEqual(observed["validation_reason"], "analyst_requirement_contract_failed")

        with patch.dict(
            os.environ,
            {
                "AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer",
                "AGTSMITH_SEMANTIC_DISPOSITION_MODE": "prefer",
            },
        ):
            recovering = mm.semantic_gate_node(state)
        self.assertTrue(recovering["validation_ok"])
        self.assertEqual(recovering["validation_reason"], "semantic_recovery_pending")
        self.assertEqual(
            recovering["semantic_disposition_output"]["disposition"],
            "bounded_recovery",
        )

    def test_candidate_selector_repairs_recoverable_semantics_once(self) -> None:
        selected = {
            "selected_tool": "splunk_run_query",
            "intent": "failed_login_activity",
            "source": "writer_model",
            "candidate_source": "writer_model",
            "tool_args": {
                "query": "search index=main | stats count as events",
                "earliest_time": "-24h",
                "latest_time": "now",
                "row_limit": 20,
            },
            "semantic_coverage": {
                "passed": False,
                "hard_failures": [],
                "recoverable_gaps": [
                    "SEMANTIC_ROLE_UNRESOLVED:authentication_outcome"
                ],
                "validation_failures": [
                    "SEMANTIC_ROLE_UNRESOLVED:authentication_outcome"
                ],
                "semantic_disposition": {
                    "disposition": "bounded_recovery",
                    "can_probe": True,
                },
                "spec": {"output_fields": ["events"]},
            },
            "parser_validation": {
                "status": "SPL_PARSE_PASSED",
                "passed": True,
            },
            "live_evidence": {
                "status": "related_nonzero",
                "accepted": True,
            },
        }
        first_result = {
            "blocked": True,
            "selected_candidate": selected,
            "selected_candidate_id": "first",
            "candidate_count": 1,
            "probes_used": 1,
            "query_budget": {"used": 1, "limit": 4},
            "confidence_cap": 0.5,
        }
        repaired_selected = {
            **selected,
            "source": "phase4_repair",
            "candidate_source": "repair",
            "semantic_coverage": {
                "passed": True,
                "hard_failures": [],
                "recoverable_gaps": [],
                "semantic_disposition": {"disposition": "execute"},
            },
            "validation_decision": "approved",
        }
        second_result = {
            "blocked": False,
            "selected_candidate": repaired_selected,
            "selected_candidate_id": "repaired",
            "candidate_count": 1,
            "probes_used": 1,
            "query_budget": {"used": 2, "limit": 4},
            "confidence_cap": 0.9,
        }
        state = {
            "question": "Show failed logins in the last 24 hours.",
            "supported": True,
            "validation_ok": True,
            "validation_reason": "semantic_recovery_pending",
            "final_plan": selected,
            "field_strategy_output": {},
            "analyst_requirement_contract": {},
        }
        with (
            patch.object(mm, "_collect_semantic_candidates", return_value=[selected]),
            patch(
                "semantic_candidate_select.select_semantic_candidate",
                side_effect=[first_result, second_result],
            ),
            patch.object(
                mm,
                "attempt_query_repair_once",
                return_value={
                    "ok": True,
                    "args": {
                        **selected["tool_args"],
                        "query": (
                            'search index=main ("Failed password" OR EventCode=4625) '
                            "| stats count as events"
                        ),
                    },
                },
            ) as repair,
            patch.object(
                mm,
                "_score_candidate_for_selection",
                return_value=repaired_selected,
            ),
        ):
            output = mm.semantic_candidate_select_node(state)
        self.assertTrue(output["validation_ok"])
        self.assertTrue(output["query_repair"]["phase4"]["applied"])
        self.assertEqual(
            repair.call_args.kwargs["correction_category"],
            "semantic_coverage_repair",
        )

    def test_semantic_gate_is_wired_between_field_policy_and_execution(self) -> None:
        graph = mm.describe_multi_model_graph()
        node_ids = {item["id"] for item in graph["active"]["nodes"]}
        edges = {
            (item["from"], item["to"])
            for item in graph["active"]["edges"]
        }
        self.assertIn("semantic_gate", node_ids)
        self.assertIn("semantic_candidate_select", node_ids)
        self.assertIn(("field_policy", "semantic_gate"), edges)
        self.assertIn(("semantic_gate", "semantic_candidate_select"), edges)
        self.assertIn(("semantic_candidate_select", "run_tool"), edges)

    def test_post_execution_does_not_retry_ranked_candidate_after_unrelated_rows(self) -> None:
        plan = {
            "selected_tool": "splunk_run_query",
            "intent": "unknown_composition",
            "source": "analytical_plan_compiler",
            "tool_args": {
                "query": 'search index="locked" | stats count as events by src_ip',
                "earliest_time": "-24h",
                "latest_time": "now",
                "row_limit": 20,
            },
        }
        alternate = {
            **plan,
            "candidate_id": "alternate",
            "candidate_source": "structured_plan_repair",
            "live_evidence": {
                "status": "related_nonzero",
                "accepted": True,
                "rejected": False,
            },
            "semantic_coverage": {
                "passed": True,
                "spec": {"output_fields": ["src_ip", "events"]},
            },
        }
        state = {
            "supported": True,
            "validation_ok": True,
            "validation_reason": "semantic_coverage_passed",
            "question": "Show events by source IP",
            "final_plan": plan,
            "splunk_data": {
                "structured": {
                    "total_rows": 1,
                    "results": [{"unrelated": "value"}],
                }
            },
            "semantic_coverage_output": {
                "passed": True,
                "spec": {"output_fields": ["src_ip", "events"]},
            },
            "semantic_candidate_output": {
                "selected_candidate_id": "primary",
                "ranked_candidates": [alternate],
            },
            "query_budget_output": {
                "version": "1.0",
                "limit": 5,
                "used": 3,
                "remaining": 2,
                "events": [],
                "exhausted": False,
            },
            "confidence_cap": 0.95,
        }
        with (
            patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer"}),
            patch.object(
                mm,
                "run_splunk_query_args",
                return_value={
                    "structured": {
                        "total_rows": 1,
                        "results": [{"src_ip": "192.0.2.9", "events": "7"}],
                    }
                },
            ) as retry,
        ):
            output = mm.post_execution_node(state)
        retry.assert_not_called()
        self.assertFalse(output["validation_ok"])
        self.assertEqual(output["validation_reason"], "post_execution_evidence_rejected:unrelated_nonzero")
        self.assertEqual(
            output["semantic_coverage_output"]["live_evidence"]["status"],
            "unrelated_nonzero",
        )
        self.assertFalse(
            output["semantic_coverage_output"]["post_execution_semantic_retry"]["attempted"]
        )
        self.assertEqual(output["query_budget_output"]["used"], 3)

    def test_post_execution_blocks_unrelated_nonzero_without_valid_alternate(self) -> None:
        state = {
            "supported": True,
            "validation_ok": True,
            "validation_reason": "semantic_coverage_passed",
            "question": "Show events by source IP",
            "final_plan": {
                "selected_tool": "splunk_run_query",
                "intent": "unknown_composition",
                "tool_args": {
                    "query": 'search index="locked" | stats count as events by src_ip',
                    "earliest_time": "-24h",
                    "latest_time": "now",
                    "row_limit": 20,
                },
            },
            "splunk_data": {
                "structured": {
                    "total_rows": 1,
                    "results": [{"unrelated": "value"}],
                }
            },
            "semantic_coverage_output": {
                "passed": True,
                "spec": {"output_fields": ["src_ip", "events"]},
            },
            "semantic_candidate_output": {
                "selected_candidate_id": "primary",
                "ranked_candidates": [],
            },
            "query_budget_output": {
                "version": "1.0",
                "limit": 5,
                "used": 3,
                "remaining": 2,
                "events": [],
                "exhausted": False,
            },
            "confidence_cap": 0.95,
        }
        with patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer"}):
            output = mm.post_execution_node(state)
        self.assertFalse(output["validation_ok"])
        self.assertFalse(output["supported"])
        self.assertIn("unrelated_nonzero", output["validation_reason"])
        self.assertLessEqual(output["confidence_cap"], 0.25)


if __name__ == "__main__":
    unittest.main()
