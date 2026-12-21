#!/usr/bin/env python3
"""Expansion A regressions for evidence-backed HTTP-status binding."""

from __future__ import annotations

from fixture_semantic_probe import complete_semantic_probe_verifier

import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from analyst_requirements import (  # noqa: E402
    build_analyst_requirement_contract,
    evaluate_candidate_requirements,
    extract_http_methods,
    extract_http_status_classes,
    extract_http_status_codes,
)
from spl_field_strategy import (  # noqa: E402
    clear_field_verification_cache,
    _default_semantic_value_verifier,
    evaluate_http_status_evidence,
    resolve_field_strategy,
)
from spl_plan_compiler import AnalyticalPlanCompileError, compile_analytical_plan  # noqa: E402
from spl_plan_migration import compile_bound_analytical_plan  # noqa: E402
from spl_runtime_routing import pre_execution_routing  # noqa: E402
from spl_semantic_coverage import evaluate_semantic_coverage  # noqa: E402


QUESTION = "How many 404 responses are in my Apache logs?"


def _contract(question: str = QUESTION) -> dict:
    return build_analyst_requirement_contract(question).to_dict()


def _evidence(
    *,
    sampled: int = 100,
    populated: int = 100,
    recognized: int = 100,
    distinct: int = 3,
    hits: int = 10,
    values: tuple[str, ...] = ("200", "404", "500"),
) -> dict:
    return {
        "sampled_events": sampled,
        "populated_events": populated,
        "recognized_events": recognized,
        "recognized_distinct": distinct,
        "required_literal_hits": hits,
        "observed_values": list(values),
    }


def _plan(question: str = QUESTION, *, predicates: list[dict] | None = None, dimensions: list[str] | None = None,
          measures: list[dict] | None = None, time_bin: dict | None = None, ranking: list[dict] | None = None,
          ratios: list[dict] | None = None, outputs: list[str] | None = None) -> dict:
    dims = list(dimensions or [])
    stats = list(measures or [{"name": "request_count", "function": "count"}])
    out = outputs or [*dims, *(str(item["name"]) for item in stats)]
    return {
        "version": "1.1",
        "datasets": [{"index": "web", "sourcetype": "access_combined", "filters": predicates or []}],
        "normalizations": [],
        "analysis": {
            "dimensions": dims,
            "measures": stats,
            "pre_aggregation_predicates": [],
            "post_aggregation_predicates": [],
            "time_bin": time_bin,
            "ratios": ratios or [],
            "intersections": [],
            "ranking": ranking or [],
            "output_fields": out,
            "unresolved_requirements": [],
        },
        "execution": {"earliest": "-7d", "latest": "now", "row_limit": 100, "materialization": "bounded"},
    }


def _bound(*, sourcetype: str = "access_combined", role_mappings: dict | None = None) -> dict:
    return {
        "intent": "apache_404_scanning",
        "index_expr": "index=web",
        "sourcetype": sourcetype,
        "role_mappings": role_mappings or {"status": ["status"]},
    }


class HttpStatusRequirementTests(unittest.TestCase):
    def test_explicit_codes_classes_and_sets_are_captured(self) -> None:
        examples = {
            "404 responses": ((404,), ()),
            "Count HTTP 500 responses": ((500,), ()),
            "status code 403": ((403,), ()),
            "4xx responses": ((), ("4xx",)),
            "Show 5xx errors": ((), ("5xx",)),
            "Count 401 or 403 responses": ((401, 403), ()),
            "show me 404s in Apache": ((404,), ()),
            "status=404": ((404,), ()),
            "http_status=404": ((404,), ()),
        }
        for question, expected in examples.items():
            with self.subTest(question=question):
                self.assertEqual(extract_http_status_codes(question), expected[0])
                self.assertEqual(extract_http_status_classes(question), expected[1])

        contract = _contract("Count 401 or 403 responses.")
        self.assertEqual(contract["predicates"], [{
            "semantic_role": "http_status", "operator": "in", "value": [401, 403],
            "source": "analyst_text", "required": True,
        }])
        class_contract = _contract("Show 4xx responses by host.")
        self.assertEqual(
            [(item["operator"], item["value"]) for item in class_contract["predicates"]],
            [("gte", 400), ("lt", 500)],
        )

    def test_operational_numbers_do_not_create_http_status_requirements(self) -> None:
        for question in (
            "top 200 hosts", "last 365 days", "port 443", "head 500 events", "where status>=500",
        ):
            with self.subTest(question=question):
                self.assertEqual(extract_http_status_codes(question), ())
                self.assertEqual(build_analyst_requirement_contract(question).predicates, ())

    def test_status_method_request_phrase_captures_two_independent_http_roles(self) -> None:
        examples = {
            "404 POST requests": ((404,), (), ("POST",)),
            "500 GET requests": ((500,), (), ("GET",)),
            "403 DELETE requests": ((403,), (), ("DELETE",)),
            "201 POST responses.": ((201,), (), ("POST",)),
            "5xx POST requests": ((), ("5xx",), ("POST",)),
        }
        for question, (codes, classes, methods) in examples.items():
            with self.subTest(question=question):
                self.assertEqual(extract_http_status_codes(question), codes)
                self.assertEqual(extract_http_status_classes(question), classes)
                self.assertEqual(extract_http_methods(question), methods)

        contract = _contract(
            "Average duration by user for 404 POST requests from source IP 192.0.2.4 excluding user alice."
        )
        self.assertCountEqual(
            [(item["semantic_role"], item["operator"], item["value"]) for item in contract["predicates"]],
            [
                ("http_method", "eq", "POST"),
                ("http_status", "eq", 404),
                ("src_ip", "eq", "192.0.2.4"),
                ("user", "neq", "alice"),
            ],
        )

    def test_status_method_request_phrase_rejects_non_http_and_quoted_contexts(self) -> None:
        for question in (
            "Top 404 users.",
            "Port 404 traffic.",
            "Process 404.",
            "Show 500 events.",
            "Count job 404.",
            "Head 500 rows.",
            "Limit 404 results.",
            "404 access requests.",
            "404 API quota requests.",
            'message="404 POST requests"',
            'search for "404 POST requests"',
            "600 POST requests.",
            "099 POST requests.",
        ):
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertFalse(
                    any(item.semantic_role == "http_status" for item in contract.predicates),
                    contract.predicates,
                )

        self.assertEqual(extract_http_methods('http_method="POST"'), ("POST",))
        self.assertEqual(extract_http_status_codes('http_status="404"'), (404,))


class HttpStatusEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        clear_field_verification_cache()

    def _resolve(
        self,
        question: str = QUESTION,
        *,
        fields=lambda *_args: {"status", "_raw"},
        values=lambda _request: _evidence(),
        plan: dict | None = None,
        bound: dict | None = None,
        profile: dict | None = None,
        query: str = "search index=web sourcetype=access_combined | stats count by status",
        intent: str = "apache_404_scanning",
    ) -> dict:
        return resolve_field_strategy(
            question,
            {"intent": intent, "canonical_template_query": query, "analytical_plan": plan or _plan(question, predicates=[{"semantic_role": "http_status", "operator": "eq", "value": 404}])},
            field_bind_output=bound or _bound(),
            profile=profile or {},
            verifier=fields,
            semantic_value_verifier=complete_semantic_probe_verifier(values),
            analyst_requirement_contract=_contract(question),
        )

    def test_numeric_domain_requires_scoped_corroboration(self) -> None:
        weak = evaluate_http_status_evidence(_evidence(values=("200", "404", "500")))
        self.assertFalse(weak["verified"])
        self.assertIn("SEMANTIC_BINDING_STATUS_CONTEXT_UNPROVEN", weak["reason_codes"])
        corroborated = evaluate_http_status_evidence(
            _evidence(values=("200", "404", "500")),
            independent_corroboration=("registered_cim_semantic_mapping:http_status:access_combined",),
        )
        self.assertTrue(corroborated["verified"])
        self.assertEqual(corroborated["observed_values"], ["200", "404", "500"])

    def test_single_value_requires_authoritative_corroboration(self) -> None:
        single = _evidence(sampled=20, populated=20, recognized=20, distinct=1, values=("404",))
        self.assertFalse(evaluate_http_status_evidence(single)["verified"])
        self.assertTrue(evaluate_http_status_evidence(
            single, independent_corroboration=("registered_deterministic_raw_extraction",)
        )["verified"])

    def test_bad_or_dirty_numeric_values_fail_purity(self) -> None:
        bad = evaluate_http_status_evidence(_evidence(recognized=0, distinct=0, values=()))
        self.assertFalse(bad["verified"])
        dirty = evaluate_http_status_evidence(
            _evidence(recognized=70, distinct=2, values=("200", "404")),
            independent_corroboration=("registered_cim_semantic_mapping:http_status:access_combined",),
        )
        self.assertFalse(dirty["verified"])
        self.assertIn("SEMANTIC_BINDING_VALUE_DOMAIN_MISMATCH", dirty["reason_codes"])

    def test_default_status_probe_is_bounded_scoped_and_read_only(self) -> None:
        captured: dict = {}

        def fake_run(args, **kwargs):
            captured["args"] = args
            captured["kwargs"] = kwargs
            return {"structured": {"results": []}}

        import minimal_question_to_answer

        original = minimal_question_to_answer.run_splunk_query_args
        minimal_question_to_answer.run_splunk_query_args = fake_run
        try:
            _default_semantic_value_verifier({
                "semantic_role": "http_status",
                "index": "web",
                "sourcetype": "access_combined",
                "expression": "status",
                "required_literals": ["404"],
                "earliest_time": "-24h",
                "latest_time": "now",
            })
        finally:
            minimal_question_to_answer.run_splunk_query_args = original
        query = captured["args"]["query"]
        self.assertIn('search index="web" sourcetype="access_combined"', query)
        self.assertIn("head 200", query)
        self.assertIn("__agtsmith_http_status", query)
        self.assertNotIn("| delete", query.casefold())
        self.assertEqual(captured["args"]["row_limit"], 1)
        self.assertEqual(captured["args"]["earliest_time"], "-24h")

    def test_live_verified_native_and_zero_requested_literal_bind(self) -> None:
        strategy = self._resolve(values=lambda _request: _evidence(hits=0, values=("200", "301", "500")))
        binding = strategy["roles"]["status"]
        self.assertEqual(binding["semantic_role"], "http_status")
        self.assertEqual(binding["binding_status"], "verified")
        self.assertEqual(binding["binding_kind"], "native")
        self.assertEqual(binding["sample_stats"]["required_literal_hits"], 0)

    def test_semantic_transport_completeness_is_required_outside_investigation_discovery(self) -> None:
        for response in (
            {"structured": {"results": [_evidence()], "total_rows": 1, "truncated": True}},
            {"structured": {"results": [_evidence()], "total_rows": 2, "truncated": False}},
            {"structured": {"results": [_evidence()]}},
            {"structured": {"results": [_evidence(), _evidence()], "total_rows": 2, "truncated": False}},
            {"structured": {"results": ["malformed aggregate"], "total_rows": 1, "truncated": False}},
        ):
            with self.subTest(response=response):
                clear_field_verification_cache()
                strategy = self._resolve(values=lambda _request: response)
                self.assertEqual(strategy["roles"]["status"]["binding_status"], "unresolved")

    def test_live_verified_canonical_http_status_field_is_cim_style(self) -> None:
        strategy = self._resolve(
            fields=lambda *_args: {"http_status", "_raw"},
            bound=_bound(role_mappings={"status": ["http_status"]}),
            values=lambda _request: _evidence(values=("200", "404", "500")),
            query="search index=web sourcetype=access_combined | stats count by http_status",
        )
        binding = strategy["roles"]["status"]
        self.assertEqual(binding["binding_status"], "verified")
        self.assertEqual(binding["binding_kind"], "cim")
        self.assertTrue(binding["sample_stats"]["domains"][0]["independent_corroboration"])

    def test_registered_native_aliases_can_verify_scoped_coalesce(self) -> None:
        plan = _plan()
        plan["datasets"].append({
            "index": "web", "sourcetype": "apache:access",
            "filters": [{"semantic_role": "http_status", "operator": "eq", "value": 404}],
        })
        strategy = self._resolve(
            fields=lambda _index, sourcetype, *_args: {"status"} if sourcetype == "access_combined" else {"sc_status"},
            values=lambda _request: _evidence(),
            plan=plan,
            bound={
                "intent": "apache_404_scanning", "index_expr": "index=web",
                "sourcetype": "access_combined",
                "candidate_domains": [
                    {"index": "web", "sourcetype": "access_combined"},
                    {"index": "web", "sourcetype": "apache:access"},
                ],
                "role_mappings": {"status": ["status", "sc_status"]},
            },
        )
        binding = strategy["roles"]["status"]
        self.assertEqual(binding["binding_status"], "verified")
        self.assertEqual(binding["binding_kind"], "coalesce")
        self.assertEqual(binding["trusted_fields"], ["status", "sc_status"])

    def test_single_native_status_without_registered_scope_mapping_stays_unresolved(self) -> None:
        strategy = self._resolve(
            fields=lambda *_args: {"status", "_raw"},
            values=lambda _request: _evidence(sampled=20, populated=20, recognized=20, distinct=1, values=("404",)),
            bound={**_bound(sourcetype="custom:web"), "intent": "custom_http_activity"},
            plan={**_plan(), "datasets": [{"index": "web", "sourcetype": "custom:web", "filters": [{"semantic_role": "http_status", "operator": "eq", "value": 404}]}]},
            query="search index=web sourcetype=custom:web | stats count by status",
            intent="custom_http_activity",
        )
        self.assertEqual(strategy["roles"]["status"]["binding_status"], "unresolved")

    def test_unregistered_raw_extraction_never_becomes_status_evidence(self) -> None:
        strategy = self._resolve(
            fields=lambda *_args: {"_raw"},
            values=lambda request: _evidence(sampled=20, populated=20, recognized=20, distinct=1, values=("404",))
            if request["prelude"].startswith("rex ") else _evidence(recognized=0, distinct=0, values=()),
            bound={**_bound(sourcetype="custom:web"), "intent": "apache_404_scanning"},
            plan={**_plan(), "datasets": [{"index": "web", "sourcetype": "custom:web", "filters": [{"semantic_role": "http_status", "operator": "eq", "value": 404}]}]},
            query='search index=web sourcetype=custom:web | rex field=_raw "(?<status>\\d{3})" | stats count',
            intent="apache_404_scanning",
        )
        binding = strategy["roles"]["status"]
        self.assertEqual(binding["binding_status"], "unresolved")
        self.assertIn("SEMANTIC_BINDING_REGISTERED_EXTRACTION_SCOPE_MISMATCH", binding["reason_codes"])

    def test_registered_structured_and_apache_raw_extractions_are_authoritative(self) -> None:
        structured_question = "Count 404 responses in stream:http."
        structured = self._resolve(
            structured_question,
            fields=lambda *_args: {"_raw"},
            values=lambda request: _evidence() if request["prelude"].startswith("spath ") else _evidence(recognized=0, distinct=0, values=()),
            plan={**_plan(structured_question), "datasets": [{"index": "web", "sourcetype": "stream:http", "filters": [{"semantic_role": "http_status", "operator": "eq", "value": 404}]}]},
            bound={**_bound(sourcetype="stream:http"), "intent": "stream_http_activity"},
            query="search index=web sourcetype=stream:http | spath input=_raw path=status output=status | stats count by status",
            intent="stream_http_activity",
        )
        self.assertEqual(structured["roles"]["status"]["binding_kind"], "structured")

        clear_field_verification_cache()
        raw = self._resolve(
            fields=lambda *_args: {"_raw"},
            values=lambda request: _evidence(sampled=20, populated=20, recognized=20, distinct=1, values=("404",)) if request["prelude"].startswith("rex ") else _evidence(recognized=0, distinct=0, values=()),
        )
        self.assertEqual(raw["roles"]["status"]["binding_kind"], "deterministic_raw")

    def test_cross_sourcetype_and_stale_profile_evidence_do_not_leak(self) -> None:
        plan = _plan()
        plan["datasets"].append({"index": "web", "sourcetype": "custom:web", "filters": [{"semantic_role": "http_status", "operator": "eq", "value": 404}]})
        strategy = self._resolve(
            fields=lambda *_args: {"status", "_raw"},
            values=lambda request: _evidence() if request["sourcetype"] == "access_combined" else _evidence(recognized=0, distinct=0, values=()),
            plan=plan,
            bound={**_bound(), "candidate_domains": [{"index": "web", "sourcetype": "access_combined"}, {"index": "web", "sourcetype": "custom:web"}]},
        )
        self.assertEqual(strategy["roles"]["status"]["binding_status"], "unresolved")

        clear_field_verification_cache()
        profile = {"timestamp_utc": datetime.now(timezone.utc).isoformat(), "index_sourcetype_field_inventory": {"web": {"access_combined": {"timestamp_utc": datetime.now(timezone.utc).isoformat(), "fields": [{"field": "status", "count": 100, "sample_values": ["200", "404"]}]}}}}
        stale = self._resolve(values=lambda _request: _evidence(recognized=0, distinct=0, values=()), profile=profile)
        self.assertEqual(stale["roles"]["status"]["binding_status"], "unresolved")

    def test_explicit_status_scope_locks_and_cache_do_not_widen(self) -> None:
        contract = _contract("Count 404s in index=web sourcetype=access_combined.")
        self.assertEqual(contract["dataset_locks"], {"indexes": ["web"], "sourcetypes": ["access_combined"]})
        self.assertEqual(contract["predicates"][0]["semantic_role"], "http_status")

        calls: list[tuple[str, str]] = []
        def values(request: dict) -> dict:
            calls.append((request["index"], request["sourcetype"]))
            return _evidence()

        self._resolve(values=values)
        clear_field_verification_cache()
        self._resolve(
            values=values,
            bound={**_bound(sourcetype="custom:web"), "intent": "custom_http_activity"},
            plan={**_plan(), "datasets": [{"index": "web", "sourcetype": "custom:web", "filters": [{"semantic_role": "http_status", "operator": "eq", "value": 404}]}]},
            query="search index=web sourcetype=custom:web | stats count by status",
            intent="custom_http_activity",
        )
        self.assertIn(("web", "access_combined"), calls)
        self.assertIn(("web", "custom:web"), calls)


class HttpStatusCompilerAndValidationTests(unittest.TestCase):
    def _strategy(self, *, field: str = "status", kind: str = "native") -> dict:
        normalization = {
            "output": "http_status", "kind": "native", "fields": [field],
            "source_field": "_raw", "pattern": "", "path": "",
        }
        return {"roles": {"status": {
            "semantic_role": "http_status", "binding_status": "verified", "binding_kind": kind,
            "trusted_fields": [field], "normalization": normalization, "evidence_level": "live_verified",
        }}}

    def _compile(self, question: str, predicates: list[dict], **kwargs) -> dict:
        return compile_bound_analytical_plan(
            question,
            _plan(question, predicates=predicates, **kwargs),
            field_strategy=self._strategy(),
            require_supported=True,
        )

    def test_exact_grouped_time_series_top_n_and_range_compile(self) -> None:
        exact = self._compile(QUESTION, [{"semantic_role": "http_status", "operator": "eq", "value": 404}])
        self.assertIn("eval http_status=status", exact["tool_args"]["query"])
        self.assertIn("where http_status=404", exact["tool_args"]["query"])

        grouped = self._compile("Count 404 responses by host.", [{"semantic_role": "http_status", "operator": "eq", "value": 404}], dimensions=["host"])
        self.assertIn("stats count as request_count by host", grouped["tool_args"]["query"])

        series = self._compile("Show 500 responses over time.", [{"semantic_role": "http_status", "operator": "eq", "value": 500}], time_bin={"field": "_time", "span": "1h", "alias": "bucket"}, outputs=["bucket", "request_count"])
        self.assertIn("bin _time span=1h", series["tool_args"]["query"])

        top = self._compile("Top 10 hosts returning 404.", [{"semantic_role": "http_status", "operator": "eq", "value": 404}], dimensions=["host"], ranking=[{"field": "request_count", "direction": "desc", "limit": 10}], outputs=["host", "request_count"])
        self.assertIn("sort 0 -request_count", top["tool_args"]["query"])
        self.assertTrue(top["tool_args"]["query"].endswith("head 10"))

        range_candidate = self._compile("Count 4xx responses.", [{"semantic_role": "http_status", "operator": "gte", "value": 400}, {"semantic_role": "http_status", "operator": "lt", "value": 500}])
        self.assertIn("where http_status>=400", range_candidate["tool_args"]["query"])
        self.assertIn("where http_status<500", range_candidate["tool_args"]["query"])

    def test_multiple_codes_percentage_and_candidate_enforcement(self) -> None:
        multi_question = "Count 401 or 403 responses."
        multi = self._compile(multi_question, [{"semantic_role": "http_status", "operator": "in", "value": [401, 403]}])
        self.assertIn("where http_status IN (401,403)", multi["tool_args"]["query"])
        self.assertTrue(evaluate_candidate_requirements(_contract(multi_question), multi["tool_args"], analytical_plan=multi["analytical_plan"], field_strategy=self._strategy())["passed"])

        percent_question = "What percentage of requests returned 5xx errors?"
        percentage = self._compile(
            percent_question,
            [{"semantic_role": "http_status", "operator": "gte", "value": 500}, {"semantic_role": "http_status", "operator": "lt", "value": 600}],
            measures=[{"name": "total_requests", "function": "count"}, {"name": "error_requests", "function": "count", "condition": {"semantic_role": "http_status", "operator": "gte", "value": 500}}],
            ratios=[{"name": "error_percentage", "numerator": "error_requests", "denominator": "total_requests", "scale": 100, "zero_policy": "null"}],
            outputs=["error_percentage"],
        )
        self.assertIn("error_percentage", percentage["tool_args"]["query"])

        incomplete = {"query": 'search index="web" sourcetype="access_combined" | stats count as request_count'}
        rejected = evaluate_candidate_requirements(_contract(), incomplete, field_strategy=self._strategy())
        self.assertIn("REQUIRED_PREDICATE_MISSING:http_status:404", rejected["failures"])

        class_incomplete = self._compile("Count 404 responses.", [{"semantic_role": "http_status", "operator": "eq", "value": 404}])
        class_report = evaluate_candidate_requirements(_contract("Count 4xx responses."), class_incomplete["tool_args"], analytical_plan=class_incomplete["analytical_plan"], field_strategy=self._strategy())
        self.assertFalse(class_report["passed"])
        self.assertIn("REQUIRED_PREDICATE_MISSING:http_status:400", class_report["failures"])

    def test_unresolved_placeholder_fails_closed_and_verified_zero_is_valid(self) -> None:
        placeholder = _plan(predicates=[{"semantic_role": "http_status", "operator": "eq", "value": 404}])
        with self.assertRaises(AnalyticalPlanCompileError):
            compile_analytical_plan(placeholder)
        with self.assertRaises(AnalyticalPlanCompileError):
            compile_bound_analytical_plan(QUESTION, placeholder, field_strategy={"roles": {}}, require_supported=True)

        candidate = self._compile(QUESTION, [{"semantic_role": "http_status", "operator": "eq", "value": 404}])
        report = evaluate_candidate_requirements(_contract(), candidate["tool_args"], analytical_plan=candidate["analytical_plan"], field_strategy=self._strategy())
        self.assertTrue(report["passed"], report["failures"])

    def test_semantic_coverage_rejects_incomplete_status_candidates(self) -> None:
        complete = self._compile(QUESTION, [{"semantic_role": "http_status", "operator": "eq", "value": 404}])
        coverage = evaluate_semantic_coverage(
            question=QUESTION,
            analytical_plan=complete["analytical_plan"],
            query_args=complete["tool_args"],
            field_strategy=self._strategy(),
            requirement_contract=_contract(),
        )
        self.assertTrue(coverage["analyst_requirements"]["passed"])

        unconditional = dict(complete["tool_args"])
        unconditional["query"] = 'search index="web" sourcetype="access_combined" | stats count as request_count'
        rejected = evaluate_semantic_coverage(
            question=QUESTION,
            analytical_plan=complete["analytical_plan"],
            query_args=unconditional,
            field_strategy=self._strategy(),
            requirement_contract=_contract(),
        )
        self.assertFalse(rejected["passed"])
        self.assertIn(
            "REQUIRED_PREDICATE_MISSING:http_status:404",
            rejected["recoverable_gaps"],
        )

    def test_runtime_never_uses_static_status_alias_bridge(self) -> None:
        candidate = {
            "query": 'search index="web" sourcetype="access_combined" status=404 | stats count as request_count'
        }
        report = evaluate_candidate_requirements(
            _contract(),
            candidate,
            field_strategy={"roles": {"status": {"binding_status": "unresolved"}}},
        )
        self.assertFalse(report["passed"])
        self.assertIn("SEMANTIC_ROLE_UNRESOLVED:http_status", report["failures"])

    def test_verified_status_fast_path_has_no_new_required_model(self) -> None:
        state = {
            "validation_ok": True,
            "final_plan": {"source": "analytical_plan_compiler", "deterministic_capability": {"families": ["simple_count"]}},
            "field_discovery_output": {"skipped": True},
            "semantic_coverage_output": {"passed": True},
            "semantic_candidate_output": {"blocked": False, "selected_candidate": {"validation_decision": "approved"}},
        }
        decision = pre_execution_routing(state, state["final_plan"], review_profile="normal")
        self.assertEqual(decision["primary_path"], "FAST_PATH")
        self.assertFalse(decision["decisions"]["writer"]["required"])


if __name__ == "__main__":
    unittest.main()
