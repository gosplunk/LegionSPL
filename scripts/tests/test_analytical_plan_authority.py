#!/usr/bin/env python3
"""Phase 2 regressions for authoritative typed-plan SPL compilation."""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import langgraph_multi_model_soc as mm  # noqa: E402
from analyst_requirements import (  # noqa: E402
    build_analyst_requirement_contract,
    validate_plan_requirements,
)
from spl_plan_compiler import (  # noqa: E402
    DETERMINISTIC_PLAN_SUPPORTED,
    DETERMINISTIC_PLAN_UNSUPPORTED,
    AnalyticalPlanCompileError,
    AnalyticalPlanUnsupportedError,
    analytical_plan_to_tool_args,
    assess_analytical_plan_capability,
    compile_supported_analytical_plan,
)
from spl_plan_migration import analytical_planner_mode, validate_planner_analytical_plan  # noqa: E402


POST_QUESTION = "How many POST requests are in my Apache logs?"
MONTHLY_AUTHENTICATION_QUESTION = 'Did I have any failed logins on any of my systems in the last month?'


def _private_authentication_receipts():
    from contextlib import contextmanager
    from tempfile import TemporaryDirectory
    @contextmanager
    def isolated():
        with TemporaryDirectory() as directory, patch.dict(os.environ, {
                'AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH':str(Path(directory)/'semantics.json')}):
            yield
    return isolated()


def _monthly_authentication_oracle(case):
    from calendar import monthrange
    from datetime import datetime
    from scripts.tests.test_investigation_acceptance_oracle import AbsoluteOracle
    from scripts.tests.test_investigation_system_graph_integration import NOW
    class MonthlyOracle(AbsoluteOracle):
        def __init__(self):
            super().__init__(case)
            self.bounds={'earliest_time':'-1mon', 'latest_time':'now'}
            self.args.update(self.bounds)

        def in_window(self,row,args):
            # Independent finite-corpus rolling-month oracle, anchored at the
            # approved fixture clock. The production time contract is untouched.
            year=NOW.year-(NOW.month==1)
            month=NOW.month-1 if NOW.month>1 else 12
            start=NOW.replace(year=year,month=month,day=min(NOW.day,monthrange(year,month)[1]))
            instant=datetime.fromisoformat(row['_time'].replace('Z','+00:00'))
            return start<=instant<NOW

        def model(self,**kwargs):
            response=super().model(**kwargs)
            if kwargs['call_role']=='planner':
                # This is an actual bad advisory proposal, never approval of
                # semantics. Source discovery and every downstream gate run.
                response['analytical_plan']=_plan()
            return response
    return MonthlyOracle()


def _plan(
    *,
    dimensions: tuple[str, ...] = (),
    measures: list[dict] | None = None,
    time_bin: dict | None = None,
    ranking: list[dict] | None = None,
    thresholds: list[dict] | None = None,
    ratios: list[dict] | None = None,
    output_fields: tuple[str, ...] = ("request_count",),
    normalizations: list[dict] | None = None,
) -> dict:
    return {
        "version": "1.0",
        "datasets": [
            {
                "index": "web",
                "sourcetype": "access_combined",
                "filters": [
                    {"field": "method", "operator": "eq", "value": "POST"},
                ],
            }
        ],
        "normalizations": normalizations or [],
        "analysis": {
            "dimensions": list(dimensions),
            "measures": (
                [{"name": "request_count", "function": "count"}]
                if measures is None
                else measures
            ),
            "post_aggregation_predicates": thresholds or [],
            "time_bin": time_bin,
            "ratios": ratios or [],
            "intersections": [],
            "ranking": ranking or [],
            "output_fields": list(output_fields),
            "unresolved_requirements": [],
        },
        "execution": {
            "earliest": "-7d",
            "latest": "now",
            "row_limit": 100,
            "materialization": "bounded",
        },
    }


def _strategy() -> dict:
    return {
        "roles": {
            "method": {
                "semantic_role": "http_method",
                "binding_status": "verified",
                "binding_kind": "native",
                "classification": "native",
                "trusted_fields": ["method"],
                "normalization": {
                    "output": "method",
                    "kind": "native",
                    "fields": ["method"],
                    "source_field": "_raw",
                    "pattern": "",
                    "path": "",
                },
                "observed_values": ["GET", "HEAD"],
                "evidence_level": "live_verified",
            }
        },
        "trusted_fields": ["method", "host", "user", "bytes"],
    }


def _state(plan: dict, *, question: str = POST_QUESTION, authorize_fixture_scope: bool = True) -> dict:
    # Routing tests supply dataset authority explicitly; a field inventory is not
    # evidence that web/access_combined covers every POST request.
    if authorize_fixture_scope and "POST" in question:
        question = question.rstrip(".?") + " in index=web sourcetype=access_combined."
    return {
        "question": question,
        "supported": True,
        "review_profile": "operational",
        "analyst_requirement_contract": build_analyst_requirement_contract(question).to_dict(),
        "planner_output": {
            "selected_tool": "splunk_run_query",
            "intent": "apache_access_top_ips",
            "confidence": 0.91,
            "analytical_plan": plan,
            "analytical_plan_status": {
                "valid": True,
                "errors": [],
                "repair_attempted": False,
                "dataset_locks": {"indexes": [], "sourcetypes": []},
            },
        },
        "field_bind_output": {
            "indexes": ["web"],
            "index_expr": "index=web",
            "sourcetype": "access_combined",
        },
        "field_strategy_output": _strategy(),
        "domain_knowledge_output": {},
    }


class AnalyticalPlanCapabilityTests(unittest.TestCase):
    def test_occurrence_wording_retains_authentication_intent_and_unknown_qualifiers(self) -> None:
        from semantic_coverage_concepts import requested_concept
        for question in (MONTHLY_AUTHENTICATION_QUESTION,
                'Have there been any failed logons on any of my hosts in the past 48 hours?',
                'Show successful logins on any of my computers in the last year.'):
            with self.subTest(question=question):
                request=requested_concept(question)
                self.assertEqual(request.concept_id, 'AUTHENTICATION_ACTIVITY')
                self.assertIn(request.operation, {'show','find'})
        contract=build_analyst_requirement_contract(MONTHLY_AUTHENTICATION_QUESTION)
        self.assertEqual((contract.time.earliest,contract.time.latest),('-1mon','now'))
        self.assertFalse(contract.measures)
        self.assertEqual(dict(contract.coverage_request)['operation'], 'find')
        for qualifier in ('excluding service accounts', 'on tenant alpha', 'except root', 'and successful logins'):
            question=MONTHLY_AUTHENTICATION_QUESTION.rstrip('?')+' '+qualifier
            self.assertIsNone(requested_concept(question))

    def test_exact_top_n_and_distinct_questions_have_unambiguous_shapes(self) -> None:
        top = build_analyst_requirement_contract(
            "Show the top 10 hosts by POST requests."
        )
        self.assertEqual(top.dimensions, ("host",))
        self.assertEqual([item.function for item in top.measures], ["count"])
        distinct = build_analyst_requirement_contract(
            "How many distinct users made POST requests?"
        )
        self.assertEqual([item.function for item in distinct.measures], ["dc"])

    def test_simple_and_grouped_count_are_supported(self) -> None:
        simple = assess_analytical_plan_capability(_plan())
        self.assertEqual(simple.status, DETERMINISTIC_PLAN_SUPPORTED)
        self.assertEqual(simple.families, ("simple_count",))

        grouped = assess_analytical_plan_capability(
            _plan(dimensions=("host",), output_fields=("host", "request_count"))
        )
        self.assertTrue(grouped.supported)
        self.assertIn("grouped_count", grouped.families)

    def test_supported_measure_and_shape_families_are_explicit(self) -> None:
        cases = [
            (
                _plan(
                    measures=[{"name": "unique_users", "function": "dc", "field": "user"}],
                    output_fields=("unique_users",),
                ),
                "distinct_count",
            ),
            (
                _plan(
                    measures=[{"name": "total_bytes", "function": "sum", "field": "bytes"}],
                    output_fields=("total_bytes",),
                ),
                "sum",
            ),
            (
                _plan(
                    measures=[{"name": "average_bytes", "function": "avg", "field": "bytes"}],
                    output_fields=("average_bytes",),
                ),
                "average",
            ),
            (
                _plan(
                    time_bin={"field": "_time", "span": "1h", "alias": "bucket"},
                    output_fields=("bucket", "request_count"),
                ),
                "time_series",
            ),
            (
                _plan(
                    dimensions=("host",),
                    ranking=[{"field": "request_count", "direction": "desc", "limit": 10}],
                    output_fields=("host", "request_count"),
                ),
                "top_n",
            ),
            (
                _plan(
                    dimensions=("host",),
                    thresholds=[{"field": "request_count", "operator": "gt", "value": 5}],
                    output_fields=("host", "request_count"),
                ),
                "numeric_threshold",
            ),
        ]
        for plan, family in cases:
            with self.subTest(family=family):
                decision = assess_analytical_plan_capability(plan)
                self.assertTrue(decision.supported, decision.reasons)
                self.assertIn(family, decision.families)

    def test_percentage_is_typed_and_supported(self) -> None:
        plan = _plan(
            measures=[
                {"name": "all_requests", "function": "count"},
                {
                    "name": "post_requests",
                    "function": "count",
                    "condition": {"field": "method", "operator": "eq", "value": "POST"},
                },
            ],
            ratios=[
                {
                    "name": "post_percentage",
                    "numerator": "post_requests",
                    "denominator": "all_requests",
                    "scale": 100,
                    "zero_policy": "null",
                }
            ],
            output_fields=("post_percentage",),
        )
        decision = assess_analytical_plan_capability(plan)
        self.assertTrue(decision.supported, decision.reasons)
        self.assertIn("conditional_count", decision.families)
        self.assertIn("percentage", decision.families)
        query, _ = compile_supported_analytical_plan(plan)
        self.assertIn("count(eval(method=\"POST\")) as post_requests", query)
        self.assertIn("(post_requests/all_requests)*100", query)

    def test_specialized_or_unreviewed_shapes_are_writer_required(self) -> None:
        values_plan = _plan(
            measures=[{"name": "users", "function": "values", "field": "user"}],
            output_fields=("users",),
        )
        decision = assess_analytical_plan_capability(values_plan)
        self.assertEqual(decision.status, DETERMINISTIC_PLAN_UNSUPPORTED)
        self.assertEqual(decision.reason_code, "MEASURE_FUNCTION_WRITER_REQUIRED")
        with self.assertRaises(AnalyticalPlanUnsupportedError):
            compile_supported_analytical_plan(values_plan)

        rex_plan = _plan(
            normalizations=[
                {
                    "output": "method",
                    "kind": "rex",
                    "fields": ["_raw"],
                    "source_field": "_raw",
                    "pattern": "(?<method>[A-Z]+)",
                }
            ]
        )
        self.assertEqual(
            assess_analytical_plan_capability(rex_plan).reason_code,
            "SPECIALIZED_EXTRACTION_WRITER_REQUIRED",
        )

    def test_authoritative_lane_requires_predeclared_output_schema(self) -> None:
        decision = assess_analytical_plan_capability(_plan(output_fields=()))
        self.assertFalse(decision.supported)
        self.assertIn("AUTHORITATIVE_OUTPUT_SCHEMA_REQUIRED", decision.reasons)

    def test_explicit_output_table_is_supported_without_an_aggregation(self) -> None:
        plan = _plan(measures=[], output_fields=("host", "method"))
        decision = assess_analytical_plan_capability(plan)
        self.assertTrue(decision.supported, decision.reasons)
        self.assertEqual(decision.families, ("output_table",))
        query = analytical_plan_to_tool_args(plan, require_supported=True)["tool_args"]["query"]
        self.assertIn("fields host method", query)


class DeterministicCompilerShapeTests(unittest.TestCase):
    def test_count_grouped_time_series_top_n_and_threshold_ordering(self) -> None:
        simple = analytical_plan_to_tool_args(_plan(), require_supported=True)["tool_args"]["query"]
        self.assertIn('method="POST"', simple)
        self.assertIn("stats count as request_count", simple)
        self.assertIn("fields request_count", simple)

        grouped = analytical_plan_to_tool_args(
            _plan(dimensions=("host",), output_fields=("host", "request_count")),
            require_supported=True,
        )["tool_args"]["query"]
        self.assertIn("stats count as request_count by host", grouped)

        series = analytical_plan_to_tool_args(
            _plan(
                time_bin={"field": "_time", "span": "1h", "alias": "bucket"},
                output_fields=("bucket", "request_count"),
            ),
            require_supported=True,
        )["tool_args"]["query"]
        self.assertLess(series.index("bin _time span=1h"), series.index("stats count"))
        self.assertIn("stats count as request_count by bucket", series)

        top = analytical_plan_to_tool_args(
            _plan(
                dimensions=("host",),
                ranking=[{"field": "request_count", "direction": "desc", "limit": 10}],
                output_fields=("host", "request_count"),
            ),
            require_supported=True,
        )["tool_args"]["query"]
        self.assertIn("sort 0 -request_count", top)
        self.assertTrue(top.endswith("| head 10"))

        threshold = analytical_plan_to_tool_args(
            _plan(
                dimensions=("host",),
                thresholds=[{"field": "request_count", "operator": "gt", "value": 5}],
                output_fields=("host", "request_count"),
            ),
            require_supported=True,
        )["tool_args"]["query"]
        self.assertLess(threshold.index("stats count"), threshold.index("where request_count>5"))

    def test_distinct_sum_average_and_conditional_count_are_compiler_owned(self) -> None:
        plan = _plan(
            measures=[
                {"name": "unique_users", "function": "dc", "field": "user"},
                {"name": "total_bytes", "function": "sum", "field": "bytes"},
                {"name": "average_bytes", "function": "avg", "field": "bytes"},
                {
                    "name": "post_requests",
                    "function": "count",
                    "condition": {"field": "method", "operator": "eq", "value": "POST"},
                },
            ],
            output_fields=("unique_users", "total_bytes", "average_bytes", "post_requests"),
        )
        query = analytical_plan_to_tool_args(plan, require_supported=True)["tool_args"]["query"]
        self.assertIn("dc(user) as unique_users", query)
        self.assertIn("sum(bytes) as total_bytes", query)
        self.assertIn("avg(bytes) as average_bytes", query)
        self.assertIn("count(eval(method=\"POST\")) as post_requests", query)


class AuthoritativeRoutingTests(unittest.TestCase):
    def test_verified_field_does_not_authorize_unrequested_dataset(self) -> None:
        state = _state(_plan(), authorize_fixture_scope=False)
        with patch.object(mm, "_call_ollama_json", return_value={}):
            candidate, diagnostics = mm._preferred_analytical_candidate(state)
        self.assertIsNone(candidate)
        self.assertTrue(any("INTENT_SCOPE_UNAUTHORIZED" in str(item)
                            for item in diagnostics.get("semantic_coverage", {}).get("hard_failures", [])))

    def test_verified_semantic_placeholder_binds_before_capability_and_compilation(self) -> None:
        plan = _plan(dimensions=("host",), output_fields=("host", "request_count"))
        plan["datasets"][0]["filters"] = [
            {"semantic_role": "http_method", "operator": "eq", "value": "POST"}
        ]
        state = _state(plan, question="Count POST requests by host.")
        with (
            patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer"}),
            patch.object(mm, "validate_query_args", return_value=(True, "ok")),
            patch.object(mm, "validate_query_against_environment", return_value=(True, "ok")),
        ):
            candidate, diagnostics = mm._preferred_analytical_candidate(state)
        self.assertIsNotNone(candidate, diagnostics)
        self.assertEqual(diagnostics["compiler_route_selected"], "deterministic_compiler")
        self.assertIn('where method="POST"', candidate["tool_args"]["query"])

    def test_unresolved_semantic_placeholder_uses_deterministic_template_fallback(self) -> None:
        plan = _plan(dimensions=("host",), output_fields=("host", "request_count"))
        plan["datasets"][0]["filters"] = [
            {"semantic_role": "http_method", "operator": "eq", "value": "POST"}
        ]
        state = _state(plan, question="Count POST requests by host.")
        state["field_strategy_output"] = {"roles": {}}
        with patch.dict(
            os.environ,
            {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer", "AGTSMITH_TEMPLATE_OVERRIDE": "fallback"},
        ), patch.object(
            mm,
            "_call_ollama_json",
            return_value={},
        ) as repair:
            candidate, diagnostics = mm._preferred_analytical_candidate(state)
        repair.assert_not_called()
        self.assertEqual(diagnostics["repair_skipped_reason"], "advisory_plan_not_repaired")
        self.assertIsNone(candidate)
        self.assertEqual(
            diagnostics["fallback_reason"],
            "SEMANTIC_BINDING_UNRESOLVED_TEMPLATE_FALLBACK",
        )
        self.assertEqual(diagnostics["errors"], ["SEMANTIC_ROLE_UNRESOLVED:http_method"])
        self.assertEqual(diagnostics["compiler_route_selected"], "bounded_writer")
        self.assertFalse(diagnostics["terminal_failure"])

    def test_prefer_is_default_and_supported_plan_avoids_writer_model(self) -> None:
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AGTSMITH_ANALYTICAL_PLANNER_MODE", None)
            self.assertEqual(analytical_planner_mode(), "prefer")

        state = _state(_plan())
        with (
            patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer"}),
            patch.object(mm, "validate_query_args", return_value=(True, "ok")),
            patch.object(mm, "validate_query_against_environment", return_value=(True, "ok")),
            patch.object(mm, "_call_ollama_json") as writer_model,
        ):
            output = mm.writer_node(state)
        writer_model.assert_not_called()
        self.assertEqual(output["writer_output"]["source"], "analytical_plan_compiler")
        execution = output["planner_output"]["analytical_plan_execution"]
        self.assertEqual(execution["compiler_route_selected"], "deterministic_compiler")
        self.assertEqual(execution["compiled_path_validation_result"], "COMPILED_CANDIDATE_VALID")
        self.assertFalse(execution["writer_path_used"])

    def test_unresolved_semantic_binding_skips_advisory_repair_then_uses_template_fallback(self) -> None:
        state = _state(_plan())
        state["field_strategy_output"] = {
            "roles": {
                "method": {
                    "semantic_role": "http_method",
                    "binding_status": "unresolved",
                    "binding_kind": "",
                    "trusted_fields": [],
                    "reason_codes": ["SEMANTIC_BINDING_VALUE_DOMAIN_MISMATCH"],
                }
            }
        }
        with (
            patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer"}),
            patch.object(mm, "validate_query_args", return_value=(True, "ok")),
            patch.object(mm, "validate_query_against_environment", return_value=(True, "ok")),
            patch.object(mm, "_call_ollama_json") as model_call,
        ):
            candidate, diagnostics = mm._preferred_analytical_candidate(state)
        self.assertIsNone(candidate)
        model_call.assert_not_called()
        self.assertEqual(diagnostics["repair_skipped_reason"], "advisory_plan_not_repaired")
        self.assertFalse(diagnostics["terminal_failure"])
        self.assertEqual(diagnostics["compiler_route_selected"], "bounded_writer")
        self.assertEqual(
            diagnostics["fallback_reason"],
            "COMPILED_CANDIDATE_REJECTED",
        )

    def test_unresolved_binding_recovers_when_template_fallback_is_disabled(self) -> None:
        state = _state(_plan())
        state["field_strategy_output"] = {"roles": {}}
        with patch.dict(
            os.environ,
            {
                "AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer",
                "AGTSMITH_TEMPLATE_OVERRIDE": "never",
            },
        ), patch.object(
            mm,
            "_call_ollama_json",
            return_value={},
        ), patch.object(
            mm,
            "validate_query_args",
            return_value=(True, "ok"),
        ), patch.object(
            mm,
            "validate_query_against_environment",
            return_value=(True, "ok"),
        ):
            candidate, diagnostics = mm._preferred_analytical_candidate(state)

        self.assertIsNone(candidate)
        self.assertFalse(diagnostics["terminal_failure"])
        self.assertEqual(diagnostics["compiler_route_selected"], "bounded_writer")
        self.assertEqual(
            diagnostics["fallback_reason"],
            "COMPILED_CANDIDATE_REJECTED",
        )

    def test_unresolved_authentication_source_defers_writer_without_invented_predicates(self) -> None:
        scenario = _monthly_authentication_oracle('rare_failure_after_initial_sample')
        scenario.sample = [{'_time': '2026-10-23T12:30:00Z', 'decision': 'Z9',
                            '_raw': 'decision=Z9'}]
        with _private_authentication_receipts():
            result = scenario.run(MONTHLY_AUTHENTICATION_QUESTION)
        self.assertFalse(scenario.searches)
        self.assertTrue(scenario.probes)
        self.assertLessEqual(len(scenario.probes),4)
        self.assertEqual([call['call_role'] for call in scenario.calls], ['planner'])
        self.assertTrue(result['validation_reason'].startswith('discovery_incomplete:'))
        self.assertFalse(result['semantic_clarification']['required'])
        self.assertEqual(result['output']['execution_status'], 'not_executed')
        self.assertEqual(result['writer_output'], {})

    def test_failed_login_occurrence_uses_real_source_evidence_after_advisory_gap(self) -> None:
        for case, expected in [('rare_failure_after_initial_sample', ['rare-failure-outside-initial-50']),
                               ('supported_zero', [])]:
            with self.subTest(case=case), _private_authentication_receipts():
                scenario = _monthly_authentication_oracle(case)
                result = scenario.run(MONTHLY_AUTHENTICATION_QUESTION)
                self.assertTrue(scenario.probes)
                self.assertTrue(scenario.searches, result.get('validation_reason'))
                self.assertEqual(scenario.returned_ids, expected)
                self.assertEqual(result['output']['execution_status'], 'complete')
                self.assertFalse(result['output']['coverage_authority']['completeness_proven'])
                self.assertEqual(sum(call['call_role']=='writer' for call in scenario.calls), 1)
                self.assertFalse(any(call['call_role'] in {'planner_repair','query_repair'} for call in scenario.calls))
                self.assertTrue(all(args['earliest_time']=='-1mon' and args['latest_time']=='now'
                                    for args in scenario.probes + scenario.searches))
                self.assertNotIn('stats', result['output']['query_args']['query'])
                self.assertIn('type=USER_AUTH', result['output']['query_args']['query'])

    def test_observe_compares_but_preserves_legacy_route(self) -> None:
        state = _state(_plan())
        with (
            patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "observe"}),
            patch.object(mm, "validate_query_args", return_value=(True, "ok")),
            patch.object(mm, "validate_query_against_environment", return_value=(True, "ok")),
        ):
            candidate, diagnostics = mm._preferred_analytical_candidate(state)
        self.assertIsNone(candidate)
        self.assertTrue(diagnostics["observed"])
        self.assertEqual(diagnostics["compiler_route_selected"], "legacy_observe")

    def test_unsupported_shape_may_use_bounded_writer(self) -> None:
        plan = _plan(
            measures=[{"name": "users", "function": "values", "field": "user"}],
            output_fields=("users",),
        )
        state = _state(plan)
        writer_candidate = {
            "selected_tool": "splunk_run_query",
            "tool_args": {
                "query": 'search index="web" sourcetype="access_combined" method="POST" | stats values(user) as users | fields users | head 100',
                "earliest_time": "-7d",
                "latest_time": "now",
                "row_limit": 100,
            },
            "confidence": 0.8,
            "reason": "specialized_values_aggregation",
        }
        with (
            patch.dict(
                os.environ,
                {
                    "AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer",
                    "AGTSMITH_TEMPLATE_OVERRIDE": "never",
                },
            ),
            patch.object(mm, "retrieve_saved_query_shortcut", return_value={}),
            patch.object(mm, "_call_ollama_json", return_value=writer_candidate) as writer_model,
            patch.object(mm, "_revise_writer_if_invalid", side_effect=lambda _q, item, **kwargs: item),
        ):
            output = mm.writer_node(state)
        writer_model.assert_called_once()
        execution = output["planner_output"]["analytical_plan_execution"]
        self.assertEqual(execution["fallback_reason"], "WRITER_FALLBACK_UNSUPPORTED_SHAPE")
        self.assertTrue(execution["writer_path_used"])

    def test_absolute_time_window_stays_on_deterministic_compiler_path(self) -> None:
        question = "Count POST requests between 2026-08-01 and 2026-08-03."
        status = validate_planner_analytical_plan(
            question,
            _plan(),
            requirement_contract=build_analyst_requirement_contract(question),
        )
        self.assertTrue(status["valid"], status["errors"])
        plan = status["plan"]
        self.assertEqual(plan["execution"]["earliest"], "2026-08-01")
        self.assertEqual(plan["execution"]["latest"], "2026-08-03")
        state = _state(plan, question=question)
        with (
            patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer"}),
            patch.object(mm, "validate_query_args", return_value=(True, "ok")),
            patch.object(mm, "validate_query_against_environment", return_value=(True, "ok")),
            patch.object(mm, "_call_ollama_json") as model_call,
        ):
            candidate, diagnostics = mm._preferred_analytical_candidate(state)
        model_call.assert_not_called()
        self.assertIsNotNone(candidate, diagnostics)
        self.assertEqual(diagnostics["compiler_route_selected"], "deterministic_compiler")
        self.assertEqual(candidate["tool_args"]["earliest_time"], "2026-08-01")
        self.assertEqual(candidate["tool_args"]["latest_time"], "2026-08-03")

    def test_single_day_window_stays_on_deterministic_compiler_path(self) -> None:
        question = "Count POST requests on 2026-08-27."
        status = validate_planner_analytical_plan(
            question,
            _plan(),
            requirement_contract=build_analyst_requirement_contract(question),
        )
        self.assertTrue(status["valid"], status["errors"])
        plan = status["plan"]
        self.assertEqual(plan["execution"]["earliest"], "2026-08-27")
        self.assertEqual(plan["execution"]["latest"], "2026-08-28")
        state = _state(plan, question=question)
        with (
            patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer"}),
            patch.object(mm, "validate_query_args", return_value=(True, "ok")),
            patch.object(mm, "validate_query_against_environment", return_value=(True, "ok")),
            patch.object(mm, "_call_ollama_json") as model_call,
        ):
            candidate, diagnostics = mm._preferred_analytical_candidate(state)
        model_call.assert_not_called()
        self.assertIsNotNone(candidate, diagnostics)
        self.assertEqual(candidate["tool_args"]["earliest_time"], "2026-08-27")
        self.assertEqual(candidate["tool_args"]["latest_time"], "2026-08-28")

    def test_utc_datetime_range_stays_on_deterministic_compiler_path(self) -> None:
        question = (
            "Count POST requests from 2026-08-27T12:00:00Z "
            "to 2026-08-27T13:30:00Z."
        )
        status = validate_planner_analytical_plan(
            question,
            _plan(),
            requirement_contract=build_analyst_requirement_contract(question),
        )
        self.assertTrue(status["valid"], status["errors"])
        plan = status["plan"]
        self.assertEqual(plan["execution"]["earliest"], "2026-08-27T12:00:00Z")
        self.assertEqual(plan["execution"]["latest"], "2026-08-27T13:30:00Z")
        state = _state(plan, question=question)
        with (
            patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer"}),
            patch.object(mm, "validate_query_args", return_value=(True, "ok")),
            patch.object(mm, "validate_query_against_environment", return_value=(True, "ok")),
            patch.object(mm, "_call_ollama_json") as model_call,
        ):
            candidate, diagnostics = mm._preferred_analytical_candidate(state)
        model_call.assert_not_called()
        self.assertIsNotNone(candidate, diagnostics)
        self.assertEqual(candidate["tool_args"]["earliest_time"], "2026-08-27T12:00:00Z")
        self.assertEqual(candidate["tool_args"]["latest_time"], "2026-08-27T13:30:00Z")

    def test_one_sided_utc_datetime_boundaries_stay_on_deterministic_compiler_path(self) -> None:
        cases = (
            ("Count POST requests since 2026-08-27T12:00:00Z.", "2026-08-27T12:00:00Z", "now"),
            ("Count POST requests before 2026-08-27T13:30:00Z.", "0", "2026-08-27T13:30:00Z"),
            ("Count POST requests until 2026-08-27T13:30:00Z.", "0", "2026-08-27T13:30:00Z"),
        )
        for question, earliest, latest in cases:
            with self.subTest(question=question):
                status = validate_planner_analytical_plan(
                    question,
                    _plan(),
                    requirement_contract=build_analyst_requirement_contract(question),
                )
                self.assertTrue(status["valid"], status["errors"])
                state = _state(status["plan"], question=question)
                with (
                    patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer"}),
                    patch.object(mm, "validate_query_args", return_value=(True, "ok")),
                    patch.object(mm, "validate_query_against_environment", return_value=(True, "ok")),
                    patch.object(mm, "_call_ollama_json") as model_call,
                ):
                    candidate, diagnostics = mm._preferred_analytical_candidate(state)
                model_call.assert_not_called()
                self.assertIsNotNone(candidate, diagnostics)
                self.assertEqual(diagnostics["compiler_route_selected"], "deterministic_compiler")
                self.assertEqual(candidate["tool_args"]["earliest_time"], earliest)
                self.assertEqual(candidate["tool_args"]["latest_time"], latest)

    def test_utc_datetime_range_mismatch_cannot_be_rounded_or_defaulted(self) -> None:
        question = (
            "Count POST requests between 2026-08-27T10:00:00Z "
            "and 2026-08-27T14:00:00Z."
        )
        contract = build_analyst_requirement_contract(question)
        for earliest, latest in (
            ("-7d", "now"),
            ("-4h", "now"),
            ("2026-08-27T10:00:00Z", "2026-08-27T15:00:00Z"),
        ):
            with self.subTest(earliest=earliest, latest=latest):
                plan = _plan()
                plan["execution"]["earliest"] = earliest
                plan["execution"]["latest"] = latest
                report = validate_plan_requirements(contract, plan)
                self.assertFalse(report["passed"])
                self.assertIn("REQUIRED_TIME_WINDOW_MISMATCH", report["failures"])

    def test_one_sided_utc_datetime_mismatch_cannot_change_boundary_or_direction(self) -> None:
        for question, substitutions in (
            (
                "Count POST requests since 2026-08-27T10:00:00Z.",
                (("-24h", "now"), ("0", "2026-08-27T10:00:00Z")),
            ),
            (
                "Count POST requests before 2026-08-27T14:00:00Z.",
                (("0", "2026-08-27T15:00:00Z"), ("2026-08-27T14:00:00Z", "now")),
            ),
        ):
            contract = build_analyst_requirement_contract(question)
            for earliest, latest in substitutions:
                with self.subTest(question=question, earliest=earliest, latest=latest):
                    plan = _plan()
                    plan["execution"]["earliest"] = earliest
                    plan["execution"]["latest"] = latest
                    report = validate_plan_requirements(contract, plan)
                    self.assertFalse(report["passed"])
                    self.assertIn("REQUIRED_TIME_WINDOW_MISMATCH", report["failures"])

    def test_single_day_mismatch_cannot_be_defaulted_or_broadened(self) -> None:
        question = "Count POST requests on 2026-08-27."
        contract = build_analyst_requirement_contract(question)
        for earliest, latest in (
            ("-7d", "now"),
            ("-24h", "now"),
            ("2026-08-26", "2026-08-28"),
        ):
            with self.subTest(earliest=earliest, latest=latest):
                plan = _plan()
                plan["execution"]["earliest"] = earliest
                plan["execution"]["latest"] = latest
                report = validate_plan_requirements(contract, plan)
                self.assertFalse(report["passed"])
                self.assertIn("REQUIRED_TIME_WINDOW_MISMATCH", report["failures"])

    def test_single_day_is_a_top_level_boundary_with_boolean_v1(self) -> None:
        question = (
            "Count failed logins on 2026-08-27 AND "
            "(user=alice OR src_ip=10.0.0.5)."
        )
        contract = build_analyst_requirement_contract(question)
        planner_plan = _plan()
        planner_plan["analysis"]["pre_aggregation_predicates"] = [
            {
                "semantic_role": "authentication_outcome",
                "operator": "eq",
                "value": "failure",
            }
        ]
        status = validate_planner_analytical_plan(
            question,
            planner_plan,
            requirement_contract=contract,
        )
        self.assertTrue(status["valid"], status["errors"])
        plan = status["plan"]
        self.assertEqual(plan["execution"]["earliest"], "2026-08-27")
        self.assertEqual(plan["execution"]["latest"], "2026-08-28")
        self.assertEqual(len(plan["analysis"]["pre_aggregation_predicate_groups"]), 1)

    def test_relative_duration_window_overrides_default_on_deterministic_path(self) -> None:
        question = "Count POST requests in the last 2 hours."
        status = validate_planner_analytical_plan(
            question,
            _plan(),
            requirement_contract=build_analyst_requirement_contract(question),
        )
        self.assertTrue(status["valid"], status["errors"])
        plan = status["plan"]
        self.assertEqual(plan["execution"]["earliest"], "-2h")
        self.assertEqual(plan["execution"]["latest"], "now")
        state = _state(plan, question=question)
        with (
            patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer"}),
            patch.object(mm, "validate_query_args", return_value=(True, "ok")),
            patch.object(mm, "validate_query_against_environment", return_value=(True, "ok")),
            patch.object(mm, "_call_ollama_json") as model_call,
        ):
            candidate, diagnostics = mm._preferred_analytical_candidate(state)
        model_call.assert_not_called()
        self.assertIsNotNone(candidate, diagnostics)
        self.assertEqual(diagnostics["compiler_route_selected"], "deterministic_compiler")
        self.assertEqual(candidate["tool_args"]["earliest_time"], "-2h")
        self.assertEqual(candidate["tool_args"]["latest_time"], "now")

    def test_calendar_relative_windows_stay_on_deterministic_compiler_path(self) -> None:
        cases = (
            ("Count POST requests today.", "@d", "now"),
            ("Count POST requests yesterday.", "-1d@d", "@d"),
        )
        for question, earliest, latest in cases:
            with self.subTest(question=question):
                status = validate_planner_analytical_plan(
                    question,
                    _plan(),
                    requirement_contract=build_analyst_requirement_contract(question),
                )
                self.assertTrue(status["valid"], status["errors"])
                plan = status["plan"]
                self.assertEqual(plan["execution"]["earliest"], earliest)
                self.assertEqual(plan["execution"]["latest"], latest)
                state = _state(plan, question=question)
                with (
                    patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer"}),
                    patch.object(mm, "validate_query_args", return_value=(True, "ok")),
                    patch.object(mm, "validate_query_against_environment", return_value=(True, "ok")),
                    patch.object(mm, "_call_ollama_json") as model_call,
                ):
                    candidate, diagnostics = mm._preferred_analytical_candidate(state)
                model_call.assert_not_called()
                self.assertIsNotNone(candidate, diagnostics)
                self.assertEqual(diagnostics["compiler_route_selected"], "deterministic_compiler")
                self.assertEqual(candidate["tool_args"]["earliest_time"], earliest)
                self.assertEqual(candidate["tool_args"]["latest_time"], latest)

    def test_calendar_relative_mismatch_cannot_be_rolling_or_defaulted(self) -> None:
        for question, substitutions in (
            (
                "Count POST requests today.",
                (("-24h", "now"), ("-7d", "now")),
            ),
            (
                "Count POST requests yesterday.",
                (("-24h", "now"), ("-1d", "now"), ("-2d", "-1d")),
            ),
        ):
            contract = build_analyst_requirement_contract(question)
            for earliest, latest in substitutions:
                with self.subTest(question=question, earliest=earliest, latest=latest):
                    plan = _plan()
                    plan["execution"]["earliest"] = earliest
                    plan["execution"]["latest"] = latest
                    report = validate_plan_requirements(contract, plan)
                    self.assertFalse(report["passed"])
                    self.assertIn("REQUIRED_TIME_WINDOW_MISMATCH", report["failures"])

    def test_calendar_relative_is_a_top_level_boundary_with_boolean_v1(self) -> None:
        question = (
            "Count failed logins today AND "
            "(user=alice OR src_ip=10.0.0.5)."
        )
        contract = build_analyst_requirement_contract(question)
        planner_plan = _plan()
        planner_plan["analysis"]["pre_aggregation_predicates"] = [
            {
                "semantic_role": "authentication_outcome",
                "operator": "eq",
                "value": "failure",
            }
        ]
        status = validate_planner_analytical_plan(
            question,
            planner_plan,
            requirement_contract=contract,
        )
        self.assertTrue(status["valid"], status["errors"])
        plan = status["plan"]
        self.assertEqual(plan["execution"]["earliest"], "@d")
        self.assertEqual(plan["execution"]["latest"], "now")
        self.assertEqual(len(plan["analysis"]["pre_aggregation_predicate_groups"]), 1)

    def test_relative_duration_mismatch_cannot_be_defaulted_or_calendar_snapped(self) -> None:
        question = "Count POST requests in the last 24 hours."
        contract = build_analyst_requirement_contract(question)
        plan = _plan()
        for earliest in ("-7d", "@d"):
            with self.subTest(earliest=earliest):
                plan["execution"]["earliest"] = earliest
                report = validate_plan_requirements(contract, plan)
                self.assertFalse(report["passed"])
                self.assertIn("REQUIRED_TIME_WINDOW_MISMATCH", report["failures"])

    def test_relative_duration_is_a_top_level_boundary_with_boolean_v1(self) -> None:
        question = (
            "Count POST requests in the last 2 hours AND "
            "(user=alice OR src_ip=10.0.0.5)."
        )
        contract = build_analyst_requirement_contract(question)
        status = validate_planner_analytical_plan(
            question,
            _plan(),
            requirement_contract=contract,
        )
        self.assertTrue(status["valid"], status["errors"])
        plan = status["plan"]
        self.assertEqual(plan["execution"]["earliest"], "-2h")
        groups = plan["analysis"]["pre_aggregation_predicate_groups"]
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["operator"], "or")
        self.assertEqual(
            {item["semantic_role"] for item in groups[0]["members"]},
            {"user", "src_ip"},
        )

    def test_unsupported_comparative_time_never_calls_writer_or_repair(self) -> None:
        state = _state(_plan(), question="Compare POST requests this week with previous week.")
        with (
            patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer"}),
            patch.object(mm, "_call_ollama_json") as model_call,
        ):
            output = mm.writer_node(state)
        model_call.assert_not_called()
        self.assertFalse(output["supported"])
        execution = output["planner_output"]["analytical_plan_execution"]
        self.assertEqual(execution["fallback_reason"], "TIME_EXPRESSION_UNSUPPORTED")
        self.assertEqual(execution["compiler_route_selected"], "blocked")
        self.assertTrue(execution["terminal_failure"])
        self.assertFalse(execution["writer_path_used"])

    def test_unsupported_comparative_time_skips_structured_plan_repair(self) -> None:
        question = "Compare POST requests this week with previous week."
        contract = build_analyst_requirement_contract(question).to_dict()
        with patch.object(mm, "_call_ollama_json") as model_call:
            output = mm._process_planner_analytical_plan(
                question,
                {"analytical_plan": _plan()},
                planner_model="unused",
                requirement_contract=contract,
            )
        model_call.assert_not_called()
        self.assertFalse(output["analytical_plan_status"]["valid"])
        self.assertFalse(output["analytical_plan_status"]["repair_attempted"])
        self.assertIn(
            "TIME_EXPRESSION_UNSUPPORTED",
            output["analytical_plan_status"]["errors"],
        )

    def test_supported_compiler_failure_is_visible_and_never_calls_writer(self) -> None:
        state = _state(_plan())
        with (
            patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "prefer"}),
            patch(
                "spl_plan_migration.compile_bound_analytical_plan",
                side_effect=AnalyticalPlanCompileError("forced_compiler_regression"),
            ),
            patch.object(mm, "_call_ollama_json") as writer_model,
        ):
            output = mm.writer_node(state)
        writer_model.assert_not_called()
        self.assertFalse(output["supported"])
        self.assertEqual(output["validation_reason"], "SUPPORTED_COMPILER_FAILURE")
        execution = output["planner_output"]["analytical_plan_execution"]
        self.assertTrue(execution["terminal_failure"])
        self.assertFalse(execution["writer_path_used"])
        self.assertEqual(mm.route_after_writer(output), "validate_final_plan")

    def test_enforce_blocks_rejected_compiled_candidate_without_writer_fallback(self) -> None:
        state = _state(_plan())
        with (
            patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "enforce"}),
            patch.object(mm, "validate_query_args", return_value=(True, "ok")),
            patch.object(
                mm,
                "validate_query_against_environment",
                return_value=(False, "forced_environment_rejection"),
            ),
            patch.object(mm, "_call_ollama_json") as writer_model,
        ):
            output = mm.writer_node(state)
        writer_model.assert_not_called()
        self.assertFalse(output["supported"])
        self.assertEqual(output["validation_reason"], "COMPILED_CANDIDATE_REJECTED")
        execution = output["planner_output"]["analytical_plan_execution"]
        self.assertTrue(execution["terminal_failure"])
        self.assertEqual(execution["compiled_path_validation_result"], "rejected")


if __name__ == "__main__":
    unittest.main()
