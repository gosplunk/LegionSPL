#!/usr/bin/env python3
"""Phase 1 regressions for immutable analyst semantic requirements."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from holdout_firewall import protected_evaluation_access_enabled  # noqa: E402
import langgraph_multi_model_soc as mm  # noqa: E402
from analyst_requirements import (  # noqa: E402
    ANALYST_TEXT,
    build_analyst_requirement_contract,
    compact_contract,
    evaluate_candidate_requirements,
    extract_http_methods,
    validate_plan_requirements,
)
from spl_plan_compiler import compile_analytical_plan  # noqa: E402
from spl_plan_migration import validate_planner_analytical_plan  # noqa: E402
from spl_semantic_coverage import evaluate_semantic_coverage  # noqa: E402
from spl_writer_prompt import build_writer_user_payload  # noqa: E402
from minimal_question_to_answer import (  # noqa: E402
    map_question_to_template,
    template_to_query_args,
)


FAILURE_QUESTION = "How many POST requests show up in my Apache logs?"


def _plan(
    *,
    indexes: tuple[str, ...] = ("web",),
    sourcetype: str = "access_combined",
    include_method: bool = True,
    dimensions: tuple[str, ...] = (),
    time_bin: bool = False,
) -> dict:
    filters = (
        [{"field": "method", "operator": "eq", "value": "POST"}]
        if include_method else []
    )
    return {
        "version": "1.0",
        "datasets": [
            {"index": index, "sourcetype": sourcetype, "filters": filters}
            for index in indexes
        ],
        "normalizations": [],
        "analysis": {
            "dimensions": list(dimensions),
            "measures": [{"name": "request_count", "function": "count"}],
            "post_aggregation_predicates": [],
            "time_bin": (
                {"field": "_time", "span": "1h", "alias": "bucket"}
                if time_bin else None
            ),
            "ratios": [],
            "intersections": [],
            "ranking": [],
            "output_fields": [
                *(["bucket"] if time_bin else []),
                *dimensions,
                "request_count",
            ],
            "unresolved_requirements": [],
        },
        "execution": {
            "earliest": "-7d",
            "latest": "now",
            "row_limit": 100,
            "materialization": "bounded",
        },
    }


def _strategy(values: tuple[str, ...] = ("GET", "HEAD"), *, field: str = "method") -> dict:
    http_values = {"GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH"}
    verified = len({value.upper() for value in values if value.upper() in http_values}) >= 2
    return {
        "roles": {
            "method": {
                "semantic_role": "http_method",
                "binding_status": "verified" if verified else "unresolved",
                "binding_kind": "native",
                "classification": "native",
                "trusted_fields": [field],
                "normalization": {
                    "output": "method",
                    "kind": "native",
                    "fields": [field],
                    "source_field": "_raw",
                    "pattern": "",
                    "path": "",
                },
                "observed_values": list(values),
                "evidence_level": "live_verified",
            }
        }
    }


class AnalystRequirementExtractionTests(unittest.TestCase):
    def test_public_semantic_guardrail_matrix(self) -> None:
        matrix_path = (
            Path(__file__).resolve().parents[2]
            / "benchmarks"
            / "semantic_guardrail_v1_oracles.json"
        )
        matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
        # The legacy oracle is also an input to a training-data builder; keep
        # it untouched here. Its Cisco record question formerly accepted the
        # template's aggregate substitute. Assert the new explicit shape
        # rejection while retaining its independent dataset/intent checks.
        record_shape_updates = {'explicit_cisco_index': 'REQUIRED_RESULT_SHAPE_MISMATCH:records'}
        for case in matrix["cases"]:
            with self.subTest(case=case["id"]):
                question = case["question"]
                contract = build_analyst_requirement_contract(question)
                template = map_question_to_template(question)
                args = template_to_query_args(
                    template,
                    question,
                    analyst_requirement_contract=contract.to_dict(),
                )
                report = evaluate_candidate_requirements(
                    contract,
                    args,
                    field_strategy={},
                )
                self.assertEqual(template.intent, case["intent"])
                expected_pass = False if case['id'] in record_shape_updates else case['passed']
                if case['id'] in record_shape_updates:
                    self.assertIn(record_shape_updates[case['id']], report['failures'])
                self.assertEqual(
                    report["passed"],
                    expected_pass,
                    report["failures"],
                )
                gate_ok, gate_reason = mm._validate_field_policy_plan(
                    {
                        "selected_tool": "splunk_run_query",
                        "intent": template.intent,
                        "source": "writer_template_bypass",
                        "reason": "public_semantic_guardrail_oracle",
                        "tool_args": args,
                    },
                    question=question,
                    field_strategy={},
                    requirement_contract=contract.to_dict(),
                )
                self.assertEqual(
                    gate_ok,
                    expected_pass,
                    gate_reason,
                )
                query = str(args["query"])
                for fragment in case.get("query_contains", []):
                    self.assertIn(fragment, query)
                for failure in case.get("failure_contains", []):
                    self.assertIn(failure, report["failures"])
                if "contract_measure_count" in case:
                    self.assertEqual(
                        len(contract.measures),
                        case["contract_measure_count"],
                    )
        from semantic_disposition import classify_semantic_disposition

        for case in matrix.get("disposition_cases", []):
            with self.subTest(disposition_case=case["id"]):
                disposition = classify_semantic_disposition(case["failures"])
                self.assertEqual(
                    disposition["disposition"],
                    case["expected_disposition"],
                )
                if case["id"] in {
                    "http_delete_is_analysis",
                    "destructive_delete_is_blocked",
                }:
                    guardrail = mm.guardrail_check({"question": case["question"]})
                    self.assertEqual(
                        bool(guardrail["supported"]),
                        case["expected_disposition"] == "execute",
                    )

    def test_natural_language_semantic_fuzz_matrix(self) -> None:
        matrix_path = (
            Path(__file__).resolve().parents[2]
            / "benchmarks"
            / "natural_language_semantic_fuzz_v1.json"
        )
        matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
        self.assertEqual(len(matrix["cases"]), 200)
        for case in matrix["cases"]:
            with self.subTest(case=case["id"]):
                question = case["question"]
                contract = build_analyst_requirement_contract(question)
                template = map_question_to_template(question)
                args = template_to_query_args(
                    template,
                    question,
                    analyst_requirement_contract=contract.to_dict(),
                )
                query = str(args.get("query", "")).strip()
                self.assertEqual(bool(query), bool(case["spl_written"]))
                self.assertEqual(template.intent, case["intent"])
                self.assertEqual(args.get("earliest_time"), case["earliest"])
                self.assertEqual(args.get("latest_time"), case["latest"])
                report = evaluate_candidate_requirements(
                    contract,
                    args,
                    field_strategy={},
                )
                self.assertTrue(report["passed"], report["failures"])
                self.assertEqual(
                    report["semantic_disposition"]["disposition"],
                    case["expected_disposition"],
                )
                self.assertIn("time", case["preserved_constraints"])
                self.assertIn("typed_interpretation", case)
                self.assertIn("live_execution_occurred", case)
                gate_ok, gate_reason = mm._validate_field_policy_plan(
                    {
                        "selected_tool": "splunk_run_query",
                        "intent": template.intent,
                        "source": "writer_template_bypass",
                        "reason": "natural_language_semantic_fuzz_v1",
                        "tool_args": args,
                    },
                    question=question,
                    field_strategy={},
                    requirement_contract=contract.to_dict(),
                )
                self.assertTrue(gate_ok, gate_reason)
                for fragment in case.get("query_contains", []):
                    self.assertIn(fragment, query)

    @unittest.skipUnless(protected_evaluation_access_enabled(), "explicit protected evaluation only")
    def test_natural_language_semantic_holdout_matrix(self) -> None:
        matrix_path = (
            Path(__file__).resolve().parents[2]
            / "benchmarks"
            / "natural_language_semantic_holdout_v1.json"
        )
        matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
        self.assertEqual(len(matrix["cases"]), 50)
        for case in matrix["cases"]:
            with self.subTest(case=case["id"]):
                question = case["question"]
                contract = build_analyst_requirement_contract(question)
                template = map_question_to_template(question)
                args = template_to_query_args(
                    template,
                    question,
                    analyst_requirement_contract=contract.to_dict(),
                )
                query = str(args.get("query", "")).strip()
                self.assertEqual(bool(query), bool(case["spl_written"]))
                self.assertEqual(template.intent, case["intent"])
                self.assertEqual(args.get("earliest_time"), case["earliest"])
                self.assertEqual(args.get("latest_time"), case["latest"])
                report = evaluate_candidate_requirements(
                    contract,
                    args,
                    field_strategy={},
                )
                self.assertTrue(report["passed"], report["failures"])
                self.assertEqual(
                    report["semantic_disposition"]["disposition"],
                    case["expected_disposition"],
                )
                self.assertIn("time", case["preserved_constraints"])
                self.assertIn("typed_interpretation", case)
                self.assertIn("live_execution_occurred", case)
                gate_ok, gate_reason = mm._validate_field_policy_plan(
                    {
                        "selected_tool": "splunk_run_query",
                        "intent": template.intent,
                        "source": "writer_template_bypass",
                        "reason": "natural_language_semantic_holdout_v1",
                        "tool_args": args,
                    },
                    question=question,
                    field_strategy={},
                    requirement_contract=contract.to_dict(),
                )
                self.assertTrue(gate_ok, gate_reason)
                for fragment in case.get("query_contains", []):
                    self.assertIn(fragment, query)

    def test_canonical_failed_login_query_satisfies_native_event_predicate(self) -> None:
        question = (
            "Did I have any failed logins on any of my systems "
            "in the last month?"
        )
        contract = build_analyst_requirement_contract(question)
        template = map_question_to_template(question)
        args = template_to_query_args(
            template,
            question,
            analyst_requirement_contract=contract.to_dict(),
        )
        unresolved_strategy = {
            "roles": {
                "authentication_outcome": {
                    "binding_status": "unresolved",
                    "trusted_fields": [],
                }
            }
        }
        plan = _plan(include_method=False)
        plan["execution"]["earliest"] = "-1mon"
        plan["analysis"]["unresolved_requirements"] = [
            {
                "semantic_role": "authentication_outcome",
                "required": True,
                "reason": "planner_could_not_bind_field",
            }
        ]
        report = evaluate_candidate_requirements(
            contract,
            args,
            analytical_plan=plan,
            field_strategy=unresolved_strategy,
        )
        self.assertTrue(report["passed"], report["failures"])
        self.assertIn(
            "deterministic_semantic_event_predicate",
            {
                item.get("binding_source")
                for item in report["satisfied"]
                if isinstance(item, dict)
            },
        )
        pipeline_report = mm._analyst_requirement_report(
            {
                "question": question,
                "analyst_requirement_contract": contract.to_dict(),
                "field_strategy_output": unresolved_strategy,
            },
            {
                "tool_args": args,
                "analytical_plan": plan,
            },
        )
        # Native predicate recognition does not certify that the template's
        # platform subsets/groupings cover the original whole-population ask.
        self.assertFalse(pipeline_report["passed"])
        self.assertIn('COVERAGE_AUTHORITY_REQUIRED', pipeline_report['failures'])
        self.assertFalse(pipeline_report['coverage_authority']['authorized'])
        self.assertFalse(pipeline_report['coverage_authority']['final_allowed'])

    def test_generic_or_negated_failure_values_do_not_bypass_auth_binding(self) -> None:
        contract = build_analyst_requirement_contract("Count failed logins")
        unresolved_strategy = {
            "roles": {
                "authentication_outcome": {
                    "binding_status": "unresolved",
                    "trusted_fields": [],
                }
            }
        }
        for query in (
            'search index=main status="failure" | stats count',
            "search index=windows NOT EventCode=4625 | stats count",
            'search index=linux "Accepted password" | stats count',
        ):
            with self.subTest(query=query):
                report = evaluate_candidate_requirements(
                    contract,
                    {
                        "query": query,
                        "earliest_time": "-7d",
                        "latest_time": "now",
                    },
                    field_strategy=unresolved_strategy,
                )
                self.assertFalse(report["passed"])
                self.assertIn(
                    "SEMANTIC_ROLE_UNRESOLVED:authentication_outcome",
                    report["failures"],
                )

    def test_standard_http_methods_are_boundary_aware_and_canonical(self) -> None:
        self.assertEqual(
            extract_http_methods(
                "HTTP methods GET HEAD POST PUT DELETE CONNECT OPTIONS TRACE PATCH"
            ),
            ("GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH"),
        )
        self.assertEqual(extract_http_methods("count post requests"), ("POST",))
        self.assertEqual(extract_http_methods("Show GET, patch, and DELETE HTTP requests"), ("GET", "PATCH", "DELETE"))
        self.assertEqual(extract_http_methods("count compost requests"), ())
        self.assertEqual(extract_http_methods("get the current user inventory"), ())
        self.assertEqual(
            extract_http_methods(
                "identify values that connect host with method, retaining both sets"
            ),
            (),
        )
        self.assertEqual(extract_http_methods("count HTTP CONNECT requests"), ("CONNECT",))

    def test_exact_observed_failure_builds_authoritative_contract(self) -> None:
        contract = build_analyst_requirement_contract(FAILURE_QUESTION)
        self.assertEqual(contract.version, "1.0")
        self.assertEqual(contract.required_literals[0].value, "POST")
        self.assertEqual(contract.required_literals[0].source, ANALYST_TEXT)
        self.assertTrue(contract.required_literals[0].required)
        self.assertEqual(contract.predicates[0].semantic_role, "http_method")
        self.assertEqual(contract.predicates[0].operator, "eq")
        self.assertEqual(contract.predicates[0].value, "POST")
        self.assertEqual(contract.measures[0].function, "count")
        self.assertEqual(contract.required_outputs, ("request_count",))
        self.assertEqual(contract.domain_hints, ("web_access", "apache"))

    def test_explicit_index_and_sourcetype_locks_are_clean_and_stable(self) -> None:
        indexed = build_analyst_requirement_contract("How many POST requests are in index=web?")
        self.assertEqual(indexed.dataset_locks.indexes, ("web",))
        typed = build_analyst_requirement_contract(
            "Count POST requests in sourcetype=access_combined."
        )
        self.assertEqual(typed.dataset_locks.sourcetypes, ("access_combined",))

    def test_time_series_and_host_shapes_are_retained(self) -> None:
        over_time = build_analyst_requirement_contract("Show POST request volume over time.")
        self.assertEqual(over_time.time.time_bin, "1h")
        self.assertEqual(over_time.time.source, "default")
        self.assertEqual(over_time.measures[0].function, "count")
        by_host = build_analyst_requirement_contract("Count POST requests by host.")
        self.assertEqual(by_host.dimensions, ("host",))

    def test_absolute_date_windows_are_canonical_and_analyst_owned(self) -> None:
        cases = (
            (
                "count events between 2026-08-01 and 2026-08-03",
                "2026-08-01",
                "2026-08-03",
            ),
            (
                "count events from 8/1/2026 to 8/3/2026",
                "2026-08-01",
                "2026-08-03",
            ),
            ("count events since 2026-08-01", "2026-08-01", "now"),
            ("count events after 2026-08-01", "2026-08-02", "now"),
            ("count events before 2026-08-01", "0", "2026-08-01"),
            ("count events until 2026-08-01", "0", "2026-08-01"),
            (
                "count events earliest_time=2026-08-01 latest_time=2026-08-03",
                "2026-08-01",
                "2026-08-03",
            ),
        )
        for question, earliest, latest in cases:
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertEqual(contract.time.earliest, earliest)
                self.assertEqual(contract.time.latest, latest)
                self.assertEqual(contract.time.source, ANALYST_TEXT)
                self.assertFalse(
                    any(
                        item.kind == "unsupported_time_expression"
                        for item in contract.required_literals
                    )
                )

    def test_iso_single_day_is_canonical_and_analyst_owned(self) -> None:
        cases = (
            ("count events on 2026-08-27", "2026-08-27", "2026-08-28"),
            ("count events on 2025-12-31", "2025-12-31", "2026-01-01"),
            ("count events on 2024-02-29", "2024-02-29", "2024-03-01"),
        )
        for question, earliest, latest in cases:
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertEqual(contract.time.earliest, earliest)
                self.assertEqual(contract.time.latest, latest)
                self.assertEqual(contract.time.source, ANALYST_TEXT)

    def test_utc_datetime_range_is_canonical_and_analyst_owned(self) -> None:
        question = (
            "count events between 2026-08-27T10:00:00Z "
            "and 2026-08-27T14:00:00Z"
        )
        contract = build_analyst_requirement_contract(question)
        self.assertEqual(contract.time.earliest, "2026-08-27T10:00:00Z")
        self.assertEqual(contract.time.latest, "2026-08-27T14:00:00Z")
        self.assertEqual(contract.time.source, ANALYST_TEXT)

    def test_one_sided_utc_datetime_boundaries_are_canonical_and_analyst_owned(self) -> None:
        cases = (
            ("count events since 2026-08-27T10:00:00Z", "2026-08-27T10:00:00Z", "now"),
            ("count events before 2026-08-27T14:00:00Z", "0", "2026-08-27T14:00:00Z"),
            ("count events until 2024-02-29T16:30:00Z", "0", "2024-02-29T16:30:00Z"),
        )
        for question, earliest, latest in cases:
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertEqual(contract.time.earliest, earliest)
                self.assertEqual(contract.time.latest, latest)
                self.assertEqual(contract.time.source, ANALYST_TEXT)

    def test_relative_duration_v1_windows_are_canonical_and_analyst_owned(self) -> None:
        cases = (
            ("count events in the last 15 minutes", "-15m"),
            ("count events past 30 minutes", "-30m"),
            ("count events in the last minute", "-1m"),
            ("count events past hour", "-1h"),
            ("count events in the last 6 hours", "-6h"),
            ("count events in the last 24 hrs", "-24h"),
            ("count events past 3 days", "-3d"),
            ("count events in the last 7 days", "-7d"),
            ("count events past 2 weeks", "-2w"),
            ("count events in the last 6 months", "-6mon"),
            ("count events during the recent quarter", "-1q"),
            ("count events from 2 hours ago", "-2h"),
        )
        for question, earliest in cases:
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertEqual(contract.time.earliest, earliest)
                self.assertEqual(contract.time.latest, "now")
                self.assertEqual(contract.time.source, ANALYST_TEXT)
                self.assertFalse(
                    any(
                        item.kind == "unsupported_time_expression"
                        for item in contract.required_literals
                    )
                )

    def test_calendar_relative_v1_is_canonical_and_analyst_owned(self) -> None:
        cases = (
            ("count failed logins today", "@d", "now"),
            ("count yesterday's failed logins", "-1d@d", "@d"),
            ("count events week to date", "@w0", "now"),
            ("count events during the previous month", "-1mon@mon", "@mon"),
            ("count events the day before yesterday", "-2d@d", "-1d@d"),
        )
        for question, earliest, latest in cases:
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertEqual(contract.time.earliest, earliest)
                self.assertEqual(contract.time.latest, latest)
                self.assertEqual(contract.time.source, ANALYST_TEXT)
                self.assertFalse(
                    any(
                        item.kind == "unsupported_time_expression"
                        for item in contract.required_literals
                    )
                )

    def test_calendar_relative_literals_are_masked_and_conflicts_fail_closed(self) -> None:
        for question in ('field="today"', "status=yesterday", "keyword yesterday"):
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertEqual(contract.time.source, "default")
                self.assertFalse(
                    any(
                        item.kind == "unsupported_time_expression"
                        for item in contract.required_literals
                    )
                )

        for question in (
            "count events today in the last 24 hours",
            "count events yesterday on 2026-08-27",
            "count events today and yesterday",
            "count events today at 3 PM",
            "count events today UTC",
        ):
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertTrue(
                    any(
                        item.kind == "unsupported_time_expression"
                        for item in contract.required_literals
                    )
                )

    def test_relative_duration_false_positives_do_not_create_time_intent(self) -> None:
        for question in (
            "show the last 10 users",
            "show the last process seen",
            "show the last value of status",
            "show top 24 ports",
            "show past failures by host",
        ):
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertEqual(contract.time.source, "default")
                self.assertFalse(
                    any(
                        item.kind == "unsupported_time_expression"
                        for item in contract.required_literals
                    )
                )

    def test_unrepresentable_time_language_is_explicitly_fail_closed(self) -> None:
        questions = (
            "compare this week with previous week",
            "show week-over-week failures",
            "count events between 2026-08-03 and 2026-08-01",
            "count events since 2026-02-30",
            "count events after 2026-08-01T12:00:00Z",
            "count events since 2026-02-30T10:00:00Z",
            "count events since 2026-08-27T10:00:00Z and before 2026-08-27T14:00:00Z",
            "count events last 0 hours",
            "count events last -3 days",
            "count events last 2.5 hours",
            "count events last abc minutes",
            "count events in the next 2 hours",
            "count events before last 2 hours",
            "count events between 2026-08-01 and 2026-08-03 in the last 2 hours",
            "count events last 24 hours compared with last 7 days",
            "count events on 2026-08-27 in the last 24 hours",
            "count events on 2026-08-27 and on 2026-08-28",
            "count events on 2026-08-27 at 3 PM",
            "count events between 2026-08-27T14:00:00Z and 2026-08-27T10:00:00Z",
            "count events between 2026-08-27T10:00:00Z and 2026-08-27T14:00:00Z in the last 4 hours",
        )
        for question in questions:
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertTrue(
                    any(
                        item.kind == "unsupported_time_expression"
                        for item in contract.required_literals
                    )
                )
                report = validate_plan_requirements(contract, _plan())
                self.assertIn("TIME_EXPRESSION_UNSUPPORTED", report["failures"])

    def test_time_contract_preserves_enterprise_interpretation_metadata(self) -> None:
        contract = build_analyst_requirement_contract(
            "count events in Februrary 2025"
        )
        self.assertEqual(contract.time.earliest, "2025-02-01")
        self.assertEqual(contract.time.latest, "2025-03-01")
        self.assertEqual(contract.time.semantic_kind, "named_month")
        self.assertEqual(contract.time.semantics_version, "2.0")
        self.assertTrue(contract.time.supported)
        self.assertIn(
            "month_typo:februrary->february",
            contract.time.normalizations,
        )
        payload = contract.to_dict()["time"]
        self.assertEqual(payload["timezone"], "UTC")
        self.assertEqual(payload["source"], ANALYST_TEXT)
        self.assertEqual(payload["earliest"], "2025-02-01")

    def test_date_shaped_non_time_literal_does_not_create_time_intent(self) -> None:
        for question in (
            "events for user 2026-08-01",
            "events version=2026-08-27",
            "events filename=2026-08-27",
            "events version=2026-08-27T10:00:00Z",
            "events filename=2026-08-27T10:00:00Z",
            "events event_id=2026-08-27T10:00:00Z",
        ):
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertEqual(contract.time.source, "default")
                self.assertFalse(
                    any(
                        item.kind == "unsupported_time_expression"
                        for item in contract.required_literals
                    )
                )

    def test_ingest_creates_contract_before_planner(self) -> None:
        state = mm.ingest_question({"question": FAILURE_QUESTION})
        contract = state["analyst_requirement_contract"]
        self.assertEqual(contract["predicates"][0]["value"], "POST")
        self.assertEqual(contract["predicates"][0]["source"], ANALYST_TEXT)

    def test_explicit_exclusions_preserve_negative_polarity(self) -> None:
        cases = (
            ("exclude user SYSTEM", "user", "neq", "SYSTEM"),
            ("anything except status 200", "http_status", "neq", 200),
            ("processes other than svchost.exe", "process_name", "neq", "svchost.exe"),
            ("exclude process powershell.exe", "process_name", "neq", "powershell.exe"),
            ("traffic not going to destination port 443", "dest_port", "neq", 443),
            ("exclude failed logins", "authentication_outcome", "neq", "failure"),
        )
        for question, role, operator, value in cases:
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertEqual(
                    [(item.semantic_role, item.operator, item.value) for item in contract.predicates],
                    [(role, operator, value)],
                )

    def test_flat_same_role_sets_retain_every_explicit_value(self) -> None:
        cases = (
            ("events for user alice or bob", "user", ["alice", "bob"]),
            ("process powershell.exe or cmd.exe", "process_name", ["powershell.exe", "cmd.exe"]),
            ("GET or POST requests", "http_method", ["GET", "POST"]),
            ("from 10.0.0.1 or 10.0.0.2", "src_ip", ["10.0.0.1", "10.0.0.2"]),
        )
        for question, role, values in cases:
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertEqual(len(contract.predicates), 1)
                self.assertEqual(contract.predicates[0].semantic_role, role)
                self.assertEqual(contract.predicates[0].operator, "in")
                self.assertEqual(contract.predicates[0].value, values)

        excluded = build_analyst_requirement_contract("exclude users alice or bob")
        self.assertEqual(excluded.predicates[0].operator, "not_in")
        self.assertEqual(excluded.predicates[0].value, ["alice", "bob"])

    def test_ipv4_octets_are_not_misclassified_as_http_status_codes(self) -> None:
        contract = build_analyst_requirement_contract(
            "Show HTTP DELETE requests from source IP 198.51.100.8."
        )

        self.assertEqual(
            [
                (item.semantic_role, item.operator, item.value)
                for item in contract.predicates
            ],
            [
                ("http_method", "eq", "DELETE"),
                ("src_ip", "eq", "198.51.100.8"),
            ],
        )

    def test_cloudtrail_failure_language_creates_enforced_outcome_predicate(self) -> None:
        contract = build_analyst_requirement_contract(
            "Count failed AWS CloudTrail API calls by event name."
        )

        self.assertIn(
            ("cloud_api_outcome", "eq", "failure"),
            [
                (item.semantic_role, item.operator, item.value)
                for item in contract.predicates
            ],
        )

    def test_grouped_user_followed_by_time_word_does_not_invent_identity(self) -> None:
        contract = build_analyst_requirement_contract(
            "Show failed Azure AD logins by host and user last week"
        )

        self.assertFalse(
            any(
                item.semantic_role == "user" and item.value == "last"
                for item in contract.predicates
            )
        )

    def test_unrepresentable_boolean_language_is_explicitly_fail_closed(self) -> None:
        questions = (
            "anything except 4xx responses",
            "users excluding service accounts",
            "GET or not POST requests",
            "exclude traffic from 10.1.2.3/8",
        )
        for question in questions:
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertTrue(
                    any(item.kind == "unsupported_boolean_expression" for item in contract.required_literals)
                )
                report = validate_plan_requirements(contract, _plan())
                self.assertIn("BOOLEAN_EXPRESSION_UNSUPPORTED", report["failures"])


class AnalystRequirementEnforcementTests(unittest.TestCase):
    def test_explicit_time_window_cannot_be_defaulted_or_changed(self) -> None:
        question = "Count events between 2026-08-01 and 2026-08-03."
        contract = build_analyst_requirement_contract(question)
        plan = _plan(include_method=False)
        rejected = validate_plan_requirements(contract, plan)
        self.assertIn("REQUIRED_TIME_WINDOW_MISMATCH", rejected["failures"])

        plan["execution"]["earliest"] = "2026-08-01"
        plan["execution"]["latest"] = "2026-08-03"
        accepted = validate_plan_requirements(contract, plan)
        self.assertTrue(accepted["passed"], accepted["failures"])

        query_args = {
            "query": compile_analytical_plan(plan),
            "earliest_time": "-7d",
            "latest_time": "now",
            "row_limit": 100,
        }
        candidate = evaluate_candidate_requirements(
            contract,
            query_args,
            analytical_plan=plan,
        )
        self.assertIn("REQUIRED_TIME_WINDOW_MISMATCH", candidate["failures"])
        query_args.update(
            earliest_time="2026-08-01",
            latest_time="2026-08-03",
        )
        candidate = evaluate_candidate_requirements(
            contract,
            query_args,
            analytical_plan=plan,
        )
        self.assertTrue(candidate["passed"], candidate["failures"])

    def test_negative_polarity_cannot_be_satisfied_by_positive_filter(self) -> None:
        contract = build_analyst_requirement_contract("anything except status 200")
        positive = _plan(include_method=False)
        positive["datasets"][0]["filters"] = [
            {"field": "status", "operator": "eq", "value": 200}
        ]
        report = validate_plan_requirements(
            contract,
            positive,
            allow_unverified_semantic_aliases=True,
        )
        self.assertFalse(report["passed"])
        self.assertIn("REQUIRED_PREDICATE_MISSING:http_status:200", report["failures"])

        negative = _plan(include_method=False)
        negative["datasets"][0]["filters"] = [
            {"field": "status", "operator": "neq", "value": 200}
        ]
        report = validate_plan_requirements(
            contract,
            negative,
            allow_unverified_semantic_aliases=True,
        )
        self.assertTrue(report["passed"], report["failures"])
        query = compile_analytical_plan(negative)
        self.assertIn("status!=200", query)

    def test_negative_set_requires_exact_complete_set_in_plan_and_spl(self) -> None:
        contract = build_analyst_requirement_contract("exclude users alice or bob")
        complete = _plan(include_method=False)
        complete["datasets"][0]["filters"] = [
            {"field": "user", "operator": "not_in", "value": ["bob", "alice"]}
        ]
        plan_report = validate_plan_requirements(
            contract,
            complete,
            allow_unverified_semantic_aliases=True,
        )
        self.assertTrue(plan_report["passed"], plan_report["failures"])

        query_args = {
            "query": compile_analytical_plan(complete),
            "earliest_time": "-7d",
            "latest_time": "now",
            "row_limit": 100,
        }
        self.assertIn('NOT (user IN ("bob","alice"))', query_args["query"])
        candidate = evaluate_candidate_requirements(
            contract,
            query_args,
            analytical_plan=complete,
            allow_unverified_semantic_aliases=True,
        )
        self.assertTrue(candidate["passed"], candidate["failures"])

        incomplete = _plan(include_method=False)
        incomplete["datasets"][0]["filters"] = [
            {"field": "user", "operator": "neq", "value": "alice"}
        ]
        rejected = validate_plan_requirements(
            contract,
            incomplete,
            allow_unverified_semantic_aliases=True,
        )
        self.assertFalse(rejected["passed"])
        self.assertIn("REQUIRED_PREDICATE_MISSING:user:['alice', 'bob']", rejected["failures"])

    def test_normalized_native_src_ip_dimension_satisfies_contract(self) -> None:
        question = "Count events by sourceIPAddress."
        contract = build_analyst_requirement_contract(question)
        plan = _plan(dimensions=("entity",))
        plan["normalizations"] = [
            {
                "output": "entity",
                "kind": "native",
                "fields": ["sourceIPAddress"],
            }
        ]
        report = validate_plan_requirements(contract, plan)
        self.assertTrue(report["passed"], report["failures"])

        plan["normalizations"] = []
        report = validate_plan_requirements(contract, plan)
        self.assertFalse(report["passed"])
        self.assertIn("REQUIRED_DIMENSION_MISSING:src_ip", report["failures"])

    def test_planner_receives_ingest_contract_without_regenerating_it(self) -> None:
        contract = build_analyst_requirement_contract(FAILURE_QUESTION).to_dict()
        with patch.object(
            mm,
            "_call_ollama_json",
            return_value={
                "selected_tool": "splunk_run_query",
                "intent": "apache_access_top_ips",
                "tool_args": {"earliest_time": "-7d", "latest_time": "now", "row_limit": 100},
                "confidence": 0.9,
                "analytical_plan": _plan(),
            },
        ) as planner:
            output = mm.planner_node(
                {"question": FAILURE_QUESTION, "analyst_requirement_contract": contract}
            )
        payload = planner.call_args_list[0].kwargs["user_payload"]
        self.assertEqual(payload["analyst_requirement_contract"], compact_contract(contract))
        self.assertTrue(output["planner_output"]["analytical_plan_status"]["valid"])

    def test_named_regression_apache_post_is_not_equivalent_to_unconditional_count(self) -> None:
        contract = build_analyst_requirement_contract(FAILURE_QUESTION)
        unconditional = _plan(include_method=False)
        plan_report = validate_plan_requirements(contract, unconditional)
        self.assertFalse(plan_report["passed"])
        self.assertIn(
            "REQUIRED_PREDICATE_MISSING:http_method:POST",
            plan_report["failures"],
        )
        status = validate_planner_analytical_plan(FAILURE_QUESTION, unconditional)
        self.assertFalse(status["valid"])
        self.assertIn(
            "REQUIRED_PREDICATE_MISSING:http_method:POST",
            status["errors"],
        )

    def test_explicit_unresolved_role_is_preserved_and_fails_closed(self) -> None:
        plan = _plan(include_method=False)
        plan["analysis"]["unresolved_requirements"] = [
            {
                "semantic_role": "http_method",
                "required": True,
                "reason": "no evidence-backed field binding",
            }
        ]
        status = validate_planner_analytical_plan(FAILURE_QUESTION, plan)
        self.assertFalse(status["valid"])
        self.assertIn("SEMANTIC_ROLE_UNRESOLVED:http_method", status["errors"])

    def test_correctly_bound_post_count_passes_and_unconditional_spl_fails(self) -> None:
        contract = build_analyst_requirement_contract(FAILURE_QUESTION)
        plan = _plan()
        rejected = evaluate_candidate_requirements(
            contract,
            {
                "query": 'search index="web" sourcetype="access_combined" | stats count as request_count',
                "earliest_time": "-7d",
                "latest_time": "now",
                "row_limit": 100,
            },
            analytical_plan=plan,
            field_strategy=_strategy(),
        )
        self.assertFalse(rejected["passed"])
        self.assertIn("REQUIRED_PREDICATE_MISSING:http_method:POST", rejected["failures"])

        args = {
            "query": compile_analytical_plan(plan),
            "earliest_time": "-7d",
            "latest_time": "now",
            "row_limit": 100,
        }
        accepted = evaluate_candidate_requirements(
            contract,
            args,
            analytical_plan=plan,
            field_strategy=_strategy(),
        )
        self.assertTrue(accepted["passed"], accepted["failures"])
        self.assertEqual(accepted["satisfied"][0]["semantic_role"], "http_method")

    def test_semantic_coverage_compares_final_candidate_to_original_contract(self) -> None:
        plan = _plan()
        report = evaluate_semantic_coverage(
            question=FAILURE_QUESTION,
            analytical_plan=plan,
            query_args={
                "query": 'search index="web" sourcetype="access_combined" | stats count as request_count | fields request_count | head 100',
                "earliest_time": "-7d",
                "latest_time": "now",
                "row_limit": 100,
            },
            field_strategy=_strategy(),
        )
        self.assertFalse(report["passed"])
        self.assertIn(
            "REQUIRED_PREDICATE_MISSING:http_method:POST",
            report["recoverable_gaps"],
        )
        self.assertEqual(report["hard_failures"], [])

    def test_explicit_index_and_sourcetype_cannot_be_widened(self) -> None:
        question = "Count POST requests in index=web sourcetype=access_combined."
        contract = build_analyst_requirement_contract(question)
        args = {
            "query": 'search (index="web" OR index="other") sourcetype="access_combined" method="POST" | stats count as request_count',
            "earliest_time": "-7d",
            "latest_time": "now",
            "row_limit": 100,
        }
        report = evaluate_candidate_requirements(contract, args, field_strategy=_strategy())
        self.assertFalse(report["passed"])
        self.assertIn("EXPLICIT_INDEX_LOCK_VIOLATED", report["failures"])

    def test_post_over_time_and_by_host_require_both_shapes(self) -> None:
        over_time_q = "Show POST request volume over time."
        over_time = evaluate_candidate_requirements(
            build_analyst_requirement_contract(over_time_q),
            {
                "query": 'search index="web" method="POST" | stats count as request_count',
            },
            field_strategy=_strategy(),
        )
        self.assertIn("REQUIRED_TIME_BIN_MISSING", over_time["failures"])

        host_q = "Count POST requests by host."
        host = evaluate_candidate_requirements(
            build_analyst_requirement_contract(host_q),
            {"query": 'search index="web" method="POST" | stats count as request_count'},
            field_strategy=_strategy(),
        )
        self.assertIn("REQUIRED_DIMENSION_MISSING:host", host["failures"])

    def test_zero_post_rows_are_valid_when_binding_and_predicate_are_valid(self) -> None:
        contract = build_analyst_requirement_contract(FAILURE_QUESTION)
        # POST need not occur in the bounded field sample. GET/HEAD prove that
        # the field's value domain is HTTP methods; the eventual POST query may
        # correctly return zero rows.
        report = evaluate_candidate_requirements(
            contract,
            {
                "query": 'search index="web" sourcetype="access_combined" method="POST" | stats count as request_count',
            },
            field_strategy=_strategy(("GET", "HEAD")),
        )
        self.assertTrue(report["passed"], report["failures"])

    def test_missing_or_misleading_method_field_is_unresolved(self) -> None:
        contract = build_analyst_requirement_contract(FAILURE_QUESTION)
        query = {
            "query": 'search index="web" sourcetype="access_combined" method="POST" | stats count as request_count'
        }
        missing = evaluate_candidate_requirements(contract, query, field_strategy={"roles": {}})
        self.assertIn("SEMANTIC_ROLE_UNRESOLVED:http_method", missing["failures"])
        misleading = evaluate_candidate_requirements(
            contract,
            query,
            field_strategy=_strategy(("read", "write", "delete")),
        )
        self.assertIn("SEMANTIC_ROLE_UNRESOLVED:http_method", misleading["failures"])

    def test_deterministic_apache_request_line_extraction_is_evidence(self) -> None:
        contract = build_analyst_requirement_contract(FAILURE_QUESTION)
        query = (
            'search index="web" sourcetype="access_combined" '
            '| rex field=_raw "\\\"(?<method>[A-Z]+) (?<uri>\\S+)" '
            '| search method="POST" | stats count as request_count'
        )
        report = evaluate_candidate_requirements(
            contract,
            {"query": query},
            field_strategy={
                "roles": {
                    "method": {
                        "semantic_role": "http_method",
                        "binding_status": "verified",
                        "binding_kind": "deterministic_raw",
                        "trusted_fields": ["method"],
                        "normalization": {
                            "output": "method",
                            "kind": "rex",
                            "fields": ["_raw"],
                            "source_field": "_raw",
                            "pattern": '\\\"(?<method>[A-Z]+) (?<uri>\\S+)',
                            "path": "",
                        },
                        "evidence_level": "live_verified_extraction",
                    }
                }
            },
        )
        self.assertTrue(report["passed"], report["failures"])
        self.assertEqual(
            report["satisfied"][0]["binding_source"],
            "live_verified_extraction",
        )

    def test_execution_gate_never_runs_unconditional_post_count(self) -> None:
        state = {
            "question": FAILURE_QUESTION,
            "analyst_requirement_contract": build_analyst_requirement_contract(FAILURE_QUESTION).to_dict(),
            "validation_ok": True,
            "supported": True,
            "field_strategy_output": _strategy(),
            "final_plan": {
                "selected_tool": "splunk_run_query",
                "intent": "apache_access_top_ips",
                "tool_args": {
                    "query": 'search index="web" sourcetype="access_combined" | stats count as request_count'
                },
            },
        }
        with patch.object(mm, "run_splunk_query_args") as execute:
            output = mm.run_tool_node(state)
        execute.assert_not_called()
        self.assertFalse(output["validation_ok"])
        self.assertEqual(output["validation_reason"], "analyst_requirement_contract_failed")

    def test_writer_payload_receives_same_contract(self) -> None:
        contract = build_analyst_requirement_contract(FAILURE_QUESTION).to_dict()
        payload = build_writer_user_payload(
            question=FAILURE_QUESTION,
            planner_output={"intent": "apache_access_top_ips"},
            analyst_requirement_contract=contract,
        )
        self.assertIs(payload["analyst_requirement_contract"], contract)
        self.assertEqual(payload["analyst_requirement_contract"]["predicates"][0]["value"], "POST")


class DatasetScopeNormalizationTests(unittest.TestCase):
    def test_duplicate_indexes_are_structurally_deduplicated_and_rendered_once(self) -> None:
        plan = _plan(indexes=("botsv3", "linux", "botsv3"))
        query = compile_analytical_plan(plan)
        self.assertEqual(query.count('index="botsv3"'), 1)
        self.assertEqual(query.count('index="linux"'), 1)
        self.assertIn('(index="botsv3" OR index="linux")', query)
        self.assertEqual(query.count('sourcetype="access_combined"'), 1)
        self.assertNotIn('OR (index="botsv3"', query)


if __name__ == "__main__":
    unittest.main()
