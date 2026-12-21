#!/usr/bin/env python3
"""Phase 3 regressions for evidence-backed HTTP-method binding."""

from __future__ import annotations

from fixture_semantic_probe import complete_semantic_probe_verifier

import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from analyst_requirements import (  # noqa: E402
    build_analyst_requirement_contract,
    evaluate_candidate_requirements,
)
from spl_field_strategy import (  # noqa: E402
    apply_field_policy_to_plan,
    clear_field_verification_cache,
    evaluate_http_method_evidence,
    resolve_field_strategy,
)
from spl_plan_compiler import AnalyticalPlanCompileError, compile_analytical_plan  # noqa: E402
from spl_plan_migration import compile_bound_analytical_plan  # noqa: E402
from query_policy import validate_query_args  # noqa: E402


QUESTION = "How many POST requests show up in my Apache logs?"
APACHE_QUERY = (
    'search index=web sourcetype=access_combined '
    '| rex field=_raw "^(?<clientip>\\S+) \\S+ \\S+ \\[[^\\]]+\\] '
    '\\"(?<method>[A-Z]+) (?<uri_path>\\S+) [^\\"]+\\" (?<status>\\d{3})" '
    '| stats count by method'
)


def _contract() -> dict:
    return build_analyst_requirement_contract(QUESTION).to_dict()


def _bound(*, index_expr: str = "index=web", sourcetype: str = "access_combined") -> dict:
    return {
        "intent": "apache_access_top_ips",
        "index_expr": index_expr,
        "sourcetype": sourcetype,
        "role_mappings": {"method": ["method", "http_method", "verb"]},
    }


def _plan(*, field: str = "method") -> dict:
    return {
        "version": "1.0",
        "datasets": [
            {
                "index": "web",
                "sourcetype": "access_combined",
                "filters": [{"field": field, "operator": "eq", "value": "POST"}],
            }
        ],
        "normalizations": [],
        "analysis": {
            "dimensions": [],
            "measures": [{"name": "request_count", "function": "count"}],
            "post_aggregation_predicates": [],
            "time_bin": None,
            "ratios": [],
            "intersections": [],
            "ranking": [],
            "output_fields": ["request_count"],
            "unresolved_requirements": [],
        },
        "execution": {
            "earliest": "-7d",
            "latest": "now",
            "row_limit": 100,
            "materialization": "bounded",
        },
    }


def _evidence(
    *,
    sampled: int = 100,
    populated: int = 100,
    recognized: int = 100,
    distinct: int = 3,
    hits: int = 10,
    values: tuple[str, ...] = ("GET", "POST", "HEAD"),
) -> dict:
    return {
        "sampled_events": sampled,
        "populated_events": populated,
        "recognized_events": recognized,
        "recognized_distinct": distinct,
        "required_literal_hits": hits,
        "observed_values": list(values),
    }


class HttpMethodEvidenceTests(unittest.TestCase):
    def test_value_domain_thresholds_are_deterministic(self) -> None:
        self.assertTrue(evaluate_http_method_evidence(_evidence())["verified"])
        self.assertTrue(
            evaluate_http_method_evidence(
                _evidence(sampled=100, populated=90, recognized=75, distinct=3)
            )["verified"]
        )
        dirty = evaluate_http_method_evidence(
            _evidence(sampled=100, populated=90, recognized=70, distinct=3)
        )
        self.assertFalse(dirty["verified"])
        self.assertIn("SEMANTIC_BINDING_VALUE_DOMAIN_MISMATCH", dirty["reason_codes"])

    def test_misleading_sparse_and_single_value_fields_are_rejected(self) -> None:
        misleading = evaluate_http_method_evidence(
            _evidence(recognized=33, distinct=1, values=("DELETE",))
        )
        self.assertFalse(misleading["verified"])
        sparse = evaluate_http_method_evidence(
            _evidence(sampled=100, populated=20, recognized=20, distinct=3)
        )
        self.assertFalse(sparse["verified"])
        self.assertIn("SEMANTIC_BINDING_LOW_COVERAGE", sparse["reason_codes"])
        one = evaluate_http_method_evidence(
            _evidence(sampled=5, populated=5, recognized=5, distinct=1, values=("GET",))
        )
        self.assertFalse(one["verified"])

    def test_single_verb_requires_independent_semantic_corroboration(self) -> None:
        single_post = _evidence(
            sampled=20,
            populated=20,
            recognized=20,
            distinct=1,
            hits=20,
            values=("POST",),
        )
        weak = evaluate_http_method_evidence(single_post)
        self.assertFalse(weak["verified"])
        self.assertEqual(weak["evidence_strength"], "single_value_uncorroborated")
        self.assertIn("SEMANTIC_BINDING_INSUFFICIENT_VALUE_DIVERSITY", weak["reason_codes"])

        corroborated = evaluate_http_method_evidence(
            single_post,
            independent_corroboration=("registered_cim_semantic_mapping:access_combined",),
        )
        self.assertTrue(corroborated["verified"])
        self.assertEqual(corroborated["evidence_strength"], "single_value_corroborated")

    def test_one_recognized_verb_cannot_overcome_contradictory_values(self) -> None:
        verdict = evaluate_http_method_evidence(
            _evidence(
                sampled=100,
                populated=100,
                recognized=25,
                distinct=1,
                values=("POST",),
            ),
            independent_corroboration=("registered_deterministic_raw_extraction",),
        )
        self.assertFalse(verdict["verified"])
        self.assertIn("SEMANTIC_BINDING_VALUE_DOMAIN_MISMATCH", verdict["reason_codes"])

    def test_zero_post_hits_do_not_invalidate_verified_domain(self) -> None:
        verdict = evaluate_http_method_evidence(
            _evidence(hits=0, values=("GET", "HEAD"), distinct=2)
        )
        self.assertTrue(verdict["verified"])
        self.assertEqual(verdict["required_literal_hits"], 0)

    def test_default_probe_is_bounded_scoped_and_read_only(self) -> None:
        from spl_field_strategy import _default_semantic_value_verifier

        captured = {}

        def run(args, **_kwargs):
            captured.update(args)
            return {"structured": {"results": [_evidence()]}}

        with patch("minimal_question_to_answer.run_splunk_query_args", side_effect=run):
            _default_semantic_value_verifier(
                {
                    "index": "web",
                    "sourcetype": "access_combined",
                    "expression": "method",
                    "earliest_time": "-7d",
                    "latest_time": "now",
                    "required_literals": ["POST"],
                }
            )
        query = captured["query"]
        self.assertIn('index="web" sourcetype="access_combined"', query)
        self.assertIn("| head 200 |", query)
        self.assertEqual(captured["row_limit"], 1)
        self.assertTrue(validate_query_args(captured)[0])


class HttpMethodStrategyTests(unittest.TestCase):
    def setUp(self) -> None:
        clear_field_verification_cache()

    def _resolve(self, field_verifier, value_verifier, **kwargs):
        return resolve_field_strategy(
            QUESTION,
            {
                "intent": kwargs.pop("intent", "apache_access_top_ips"),
                "canonical_template_query": kwargs.pop("query", APACHE_QUERY),
                "analytical_plan": kwargs.pop("analytical_plan", _plan()),
            },
            field_bind_output=kwargs.pop("bound", _bound()),
            profile=kwargs.pop("profile", {}),
            verifier=field_verifier,
            semantic_value_verifier=complete_semantic_probe_verifier(value_verifier),
            analyst_requirement_contract=_contract(),
            **kwargs,
        )

    def test_verified_cim_native_and_alternate_aliases(self) -> None:
        for field, expected_kind in (
            ("http_method", "cim"),
            ("method", "native"),
            ("verb", "native"),
        ):
            clear_field_verification_cache()
            strategy = self._resolve(
                lambda *_args, field=field: {field, "_raw"},
                lambda _request: _evidence(),
            )
            binding = strategy["roles"]["method"]
            self.assertEqual(binding["binding_status"], "verified")
            self.assertEqual(binding["binding_kind"], expected_kind)
            self.assertEqual(binding["trusted_fields"], [field])

    def test_single_post_cim_field_requires_and_uses_scoped_registry_corroboration(self) -> None:
        strategy = self._resolve(
            lambda *_args: {"http_method", "_raw"},
            lambda _request: _evidence(
                sampled=20,
                populated=20,
                recognized=20,
                distinct=1,
                hits=20,
                values=("POST",),
            ),
        )
        binding = strategy["roles"]["method"]
        self.assertEqual(binding["binding_status"], "verified")
        self.assertEqual(binding["binding_kind"], "cim")
        self.assertEqual(
            binding["sample_stats"]["domains"][0]["independent_corroboration"],
            ["registered_cim_semantic_mapping:access_combined"],
        )

    def test_single_verb_generic_native_field_stays_unresolved(self) -> None:
        strategy = resolve_field_strategy(
            QUESTION,
            {
                "intent": "custom_http_activity",
                "canonical_template_query": "search index=web sourcetype=custom:web | stats count by method",
                "analytical_plan": {
                    **_plan(),
                    "datasets": [
                        {**_plan()["datasets"][0], "sourcetype": "custom:web"}
                    ],
                },
            },
            field_bind_output={
                "intent": "custom_http_activity",
                "index_expr": "index=web",
                "sourcetype": "custom:web",
                "role_mappings": {"method": ["method"]},
            },
            profile={},
            verifier=lambda *_args: {"method", "_raw"},
            semantic_value_verifier=complete_semantic_probe_verifier(lambda _request: _evidence(
                sampled=20,
                populated=20,
                recognized=20,
                distinct=1,
                hits=20,
                values=("POST",),
            )),
            analyst_requirement_contract=_contract(),
        )
        binding = strategy["roles"]["method"]
        self.assertEqual(binding["binding_status"], "unresolved")
        self.assertIn("SEMANTIC_BINDING_INSUFFICIENT_VALUE_DIVERSITY", binding["reason_codes"])

    def test_single_post_cim_named_field_without_registered_mapping_stays_unresolved(self) -> None:
        plan = _plan(field="http_method")
        plan["datasets"] = [{**plan["datasets"][0], "sourcetype": "custom:web"}]
        strategy = resolve_field_strategy(
            QUESTION,
            {
                "intent": "custom_http_activity",
                "canonical_template_query": "search index=web sourcetype=custom:web | stats count by http_method",
                "analytical_plan": plan,
            },
            field_bind_output={
                "intent": "custom_http_activity",
                "index_expr": "index=web",
                "sourcetype": "custom:web",
                "role_mappings": {"method": ["http_method"]},
            },
            profile={},
            verifier=lambda *_args: {"http_method", "_raw"},
            semantic_value_verifier=complete_semantic_probe_verifier(lambda _request: _evidence(
                sampled=20,
                populated=20,
                recognized=20,
                distinct=1,
                hits=20,
                values=("POST",),
            )),
            analyst_requirement_contract=_contract(),
        )
        self.assertEqual(strategy["roles"]["method"]["binding_status"], "unresolved")

    def test_generic_lowercase_delete_stays_unresolved(self) -> None:
        strategy = resolve_field_strategy(
            QUESTION,
            {
                "intent": "custom_http_activity",
                "canonical_template_query": "search index=web sourcetype=custom:web | stats count by method",
                "analytical_plan": {
                    **_plan(),
                    "datasets": [
                        {**_plan()["datasets"][0], "sourcetype": "custom:web"}
                    ],
                },
            },
            field_bind_output={
                "intent": "custom_http_activity",
                "index_expr": "index=web",
                "sourcetype": "custom:web",
                "role_mappings": {"method": ["method"]},
            },
            profile={},
            verifier=lambda *_args: {"method", "_raw"},
            semantic_value_verifier=complete_semantic_probe_verifier(lambda _request: _evidence(
                sampled=20,
                populated=20,
                recognized=20,
                distinct=1,
                values=("DELETE",),
            )),
            analyst_requirement_contract=_contract(),
        )
        self.assertEqual(strategy["roles"]["method"]["binding_status"], "unresolved")

    def test_registered_apache_extraction_can_verify_single_post(self) -> None:
        strategy = self._resolve(
            lambda *_args: {"_raw"},
            lambda request: (
                _evidence(
                    sampled=20,
                    populated=20,
                    recognized=20,
                    distinct=1,
                    hits=20,
                    values=("POST",),
                )
                if request["prelude"].startswith("rex ")
                else _evidence(recognized=0, distinct=0, values=())
            ),
        )
        binding = strategy["roles"]["method"]
        self.assertEqual(binding["binding_status"], "verified")
        self.assertEqual(binding["binding_kind"], "deterministic_raw")
        self.assertEqual(
            binding["sample_stats"]["domains"][0]["independent_corroboration"],
            ["registered_deterministic_raw_extraction"],
        )

    def test_requested_post_absent_from_verified_multi_value_sample_is_valid_zero(self) -> None:
        strategy = self._resolve(
            lambda *_args: {"http_method", "_raw"},
            lambda _request: _evidence(
                sampled=20,
                populated=20,
                recognized=20,
                distinct=3,
                hits=0,
                values=("GET", "HEAD", "OPTIONS"),
            ),
        )
        binding = strategy["roles"]["method"]
        self.assertEqual(binding["binding_status"], "verified")
        self.assertEqual(binding["sample_stats"]["required_literal_hits"], 0)
        candidate = compile_bound_analytical_plan(
            QUESTION,
            _plan(),
            intent="apache_access_top_ips",
            field_strategy=strategy,
            require_supported=True,
        )
        report = evaluate_candidate_requirements(
            _contract(),
            candidate["tool_args"],
            analytical_plan=candidate["analytical_plan"],
            field_strategy=strategy,
        )
        self.assertTrue(report["passed"], report["failures"])

    def test_name_and_stale_profile_do_not_override_contradictory_live_values(self) -> None:
        profile = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "index_sourcetype_field_inventory": {
                "web": {
                    "access_combined": {
                        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                        "fields": [
                            {
                                "field": "method",
                                "count": 100,
                                "sample_values": ["GET", "POST", "HEAD"],
                            }
                        ],
                    }
                }
            },
        }
        strategy = self._resolve(
            lambda *_args: {"method", "_raw"},
            lambda _request: _evidence(recognized=33, distinct=1, values=("DELETE",)),
            profile=profile,
        )
        binding = strategy["roles"]["method"]
        self.assertEqual(binding["binding_status"], "unresolved")
        self.assertEqual(binding["evidence_level"], "contradicted")

    def test_coalesce_must_verify_across_every_domain(self) -> None:
        def fields(index, *_args):
            return {"method", "_raw"} if index == "web" else {"http_method", "_raw"}

        strategy = self._resolve(
            fields,
            lambda request: _evidence() if request["expression"].startswith("coalesce(") else _evidence(distinct=0, recognized=0, values=()),
            bound={
                **_bound(index_expr="(index=web OR index=archive)"),
                "candidate_domains": [
                    {"index": "web", "sourcetype": "access_combined"},
                    {"index": "archive", "sourcetype": "access_combined"},
                ],
            },
            analytical_plan={
                **_plan(),
                "datasets": [
                    _plan()["datasets"][0],
                    {**_plan()["datasets"][0], "index": "archive"},
                ],
            },
        )
        binding = strategy["roles"]["method"]
        self.assertEqual(binding["binding_status"], "verified")
        self.assertEqual(binding["binding_kind"], "coalesce")

    def test_cross_sourcetype_binding_does_not_leak(self) -> None:
        plan = _plan()
        plan["datasets"].append(
            {
                "index": "web",
                "sourcetype": "custom:access",
                "filters": [{"field": "method", "operator": "eq", "value": "POST"}],
            }
        )
        strategy = self._resolve(
            lambda *_args: {"method", "_raw"},
            lambda request: _evidence() if request["sourcetype"] == "access_combined" else _evidence(recognized=0, distinct=0, values=()),
            analytical_plan=plan,
            bound={
                **_bound(),
                "candidate_domains": [
                    {"index": "web", "sourcetype": "access_combined"},
                    {"index": "web", "sourcetype": "custom:access"},
                ],
            },
        )
        self.assertEqual(strategy["roles"]["method"]["binding_status"], "unresolved")

    def test_single_value_cim_corroboration_cannot_leak_across_sourcetypes(self) -> None:
        plan = _plan(field="http_method")
        plan["datasets"].append(
            {
                "index": "archive",
                "sourcetype": "custom:web",
                "filters": [{"field": "http_method", "operator": "eq", "value": "POST"}],
            }
        )
        strategy = resolve_field_strategy(
            QUESTION,
            {
                "intent": "custom_http_activity",
                "canonical_template_query": "search index=web sourcetype=access_combined | stats count by http_method",
                "analytical_plan": plan,
            },
            field_bind_output={
                "intent": "custom_http_activity",
                "index_expr": "(index=web OR index=archive)",
                "sourcetype": "access_combined",
                "candidate_domains": [
                    {"index": "web", "sourcetype": "access_combined"},
                    {"index": "archive", "sourcetype": "custom:web"},
                ],
                "role_mappings": {"method": ["http_method"]},
            },
            profile={},
            verifier=lambda *_args: {"http_method", "_raw"},
            semantic_value_verifier=complete_semantic_probe_verifier(lambda _request: _evidence(
                sampled=20,
                populated=20,
                recognized=20,
                distinct=1,
                hits=20,
                values=("POST",),
            )),
            analyst_requirement_contract=_contract(),
        )
        binding = strategy["roles"]["method"]
        self.assertEqual(binding["binding_status"], "unresolved")
        self.assertEqual(len(binding["scope"]["domains"]), 2)

    def test_explicit_dataset_locks_filter_profile_candidate_domains(self) -> None:
        probed: list[tuple[str, str]] = []

        def fields(index, sourcetype, *_args):
            probed.append((index, sourcetype))
            return {"method", "_raw"}

        strategy = self._resolve(
            fields,
            lambda _request: _evidence(),
            bound={
                **_bound(),
                "dataset_locks": {
                    "indexes": ["web"],
                    "sourcetypes": ["access_combined"],
                },
                "candidate_domains": [
                    {"index": "web", "sourcetype": "access_combined"},
                    {"index": "archive", "sourcetype": "access_combined"},
                    {"index": "web", "sourcetype": "custom:access"},
                ],
            },
        )
        self.assertEqual(strategy["roles"]["method"]["binding_status"], "verified")
        self.assertEqual(probed, [("web", "access_combined")])
        self.assertEqual(
            strategy["roles"]["method"]["scope"]["domains"],
            [{"index": "web", "sourcetype": "access_combined"}],
        )

    def test_configured_structured_and_apache_raw_extractions_are_verified(self) -> None:
        structured = self._resolve(
            lambda *_args: {"_raw"},
            lambda request: _evidence() if request["prelude"].startswith("spath ") else _evidence(distinct=0),
            intent="stream_http_activity",
            query=(
                "search index=web sourcetype=stream:http "
                "| spath input=_raw path=http_method output=http_method "
                "| stats count by http_method"
            ),
            bound={**_bound(sourcetype="stream:http"), "intent": "stream_http_activity"},
            analytical_plan={
                **_plan(),
                "datasets": [
                    {
                        **_plan()["datasets"][0],
                        "sourcetype": "stream:http",
                    }
                ],
            },
        )
        self.assertEqual(structured["roles"]["method"]["binding_kind"], "structured")

        clear_field_verification_cache()
        raw = self._resolve(
            lambda *_args: {"_raw"},
            lambda request: _evidence() if request["prelude"].startswith("rex ") else _evidence(distinct=0),
        )
        self.assertEqual(raw["roles"]["method"]["binding_kind"], "deterministic_raw")

    def test_semantic_probe_cache_is_domain_and_profile_scoped(self) -> None:
        calls = 0

        def values(_request):
            nonlocal calls
            calls += 1
            return _evidence()

        self._resolve(lambda *_args: {"method", "_raw"}, values)
        second = self._resolve(lambda *_args: {"method", "_raw"}, values)
        self.assertEqual(calls, 1)
        self.assertTrue(second["roles"]["method"]["sample_stats"]["domains"][0]["cache_hit"])
        self._resolve(
            lambda *_args: {"method", "_raw"},
            values,
            profile={"timestamp_utc": "2026-08-19T12:00:00+00:00"},
        )
        self.assertEqual(calls, 2)


class HttpMethodCompilerIntegrationTests(unittest.TestCase):
    @staticmethod
    def _semantic_placeholder_plan() -> dict:
        plan = _plan()
        plan["datasets"][0]["filters"] = [
            {"semantic_role": "http_method", "operator": "eq", "value": "POST"}
        ]
        return plan

    def test_verified_binding_resolves_placeholder_before_compilation(self) -> None:
        strategy = {
            "roles": {
                "method": {
                    "semantic_role": "http_method",
                    "binding_status": "verified",
                    "binding_kind": "native",
                    "trusted_fields": ["method"],
                    "normalization": {
                        "output": "method", "kind": "native", "fields": ["method"],
                        "source_field": "_raw", "pattern": "", "path": "",
                    },
                    "evidence_level": "live_verified",
                }
            }
        }
        candidate = compile_bound_analytical_plan(
            QUESTION,
            self._semantic_placeholder_plan(),
            field_strategy=strategy,
            require_supported=True,
        )
        predicate = candidate["analytical_plan"]["analysis"]["pre_aggregation_predicates"][0]
        self.assertEqual(predicate, {"field": "method", "operator": "eq", "value": "POST"})
        self.assertIn('where method="POST"', candidate["tool_args"]["query"])

    def test_unresolved_placeholder_fails_before_bound_compilation(self) -> None:
        with self.assertRaisesRegex(AnalyticalPlanCompileError, "predicate_field_invalid"):
            compile_bound_analytical_plan(
                QUESTION,
                self._semantic_placeholder_plan(),
                field_strategy={"roles": {}},
                require_supported=True,
            )

    def test_placeholder_is_rejected_by_raw_deterministic_compiler(self) -> None:
        with self.assertRaisesRegex(AnalyticalPlanCompileError, "predicate_field_invalid"):
            compile_analytical_plan(self._semantic_placeholder_plan())

    def test_verified_alias_compiles_after_normalization_before_stats(self) -> None:
        strategy = {
            "roles": {
                "method": {
                    "semantic_role": "http_method",
                    "binding_status": "verified",
                    "binding_kind": "cim",
                    "trusted_fields": ["http_method"],
                    "normalization": {
                        "output": "method",
                        "kind": "native",
                        "fields": ["http_method"],
                        "source_field": "_raw",
                        "pattern": "",
                        "path": "",
                    },
                    "evidence_level": "live_verified",
                }
            }
        }
        candidate = compile_bound_analytical_plan(
            QUESTION,
            _plan(),
            intent="apache_access_top_ips",
            field_strategy=strategy,
            require_supported=True,
        )
        query = candidate["tool_args"]["query"]
        self.assertEqual(candidate["analytical_plan"]["version"], "1.3")
        self.assertEqual(
            candidate["analytical_plan"]["analysis"]["pre_aggregation_predicates"],
            [{"field": "method", "operator": "eq", "value": "POST"}],
        )
        self.assertLess(query.index("eval method=http_method"), query.index('where method="POST"'))
        self.assertLess(query.index('where method="POST"'), query.index("stats count as request_count"))
        report = evaluate_candidate_requirements(
            _contract(),
            candidate["tool_args"],
            analytical_plan=candidate["analytical_plan"],
            field_strategy=strategy,
        )
        self.assertTrue(report["passed"], report["failures"])

    def test_verified_structured_and_raw_bindings_compile_deterministically(self) -> None:
        normalizations = (
            {
                "binding_kind": "structured",
                "normalization": {
                    "output": "method",
                    "kind": "spath",
                    "fields": ["_raw"],
                    "source_field": "_raw",
                    "pattern": "",
                    "path": "http_method",
                },
                "stage": "spath input=_raw path=\"http_method\" output=method",
            },
            {
                "binding_kind": "deterministic_raw",
                "normalization": {
                    "output": "method",
                    "kind": "rex",
                    "fields": ["_raw"],
                    "source_field": "_raw",
                    "pattern": '\\\"(?<method>[A-Z]+) \\S+',
                    "path": "",
                },
                "stage": "rex field=_raw",
            },
        )
        for item in normalizations:
            strategy = {
                "roles": {
                    "method": {
                        "semantic_role": "http_method",
                        "binding_status": "verified",
                        "binding_kind": item["binding_kind"],
                        "trusted_fields": ["method"],
                        "normalization": item["normalization"],
                        "evidence_level": "live_verified_extraction",
                    }
                }
            }
            candidate = compile_bound_analytical_plan(
                QUESTION,
                _plan(),
                field_strategy=strategy,
                require_supported=True,
            )
            query = candidate["tool_args"]["query"]
            self.assertIn(item["stage"], query)
            self.assertLess(query.index(item["stage"]), query.index('where method="POST"'))
            rewritten, policy = apply_field_policy_to_plan(candidate, strategy)
            self.assertIn(item["stage"], rewritten["tool_args"]["query"])
            if item["binding_kind"] in {"structured", "deterministic_raw"}:
                self.assertTrue(
                    any(
                        action.startswith("preserved_verified_semantic_extraction")
                        for action in policy["actions"]
                    )
                )

    def test_unverified_profile_name_cannot_bind_required_method(self) -> None:
        candidate = compile_bound_analytical_plan(
            QUESTION,
            _plan(),
            field_bind={"profile_native_fields": ["method"]},
            field_strategy={"roles": {}},
            require_supported=True,
        )
        report = evaluate_candidate_requirements(
            _contract(),
            candidate["tool_args"],
            analytical_plan=candidate["analytical_plan"],
            field_strategy={"roles": {}},
        )
        self.assertFalse(report["passed"])
        self.assertIn("SEMANTIC_ROLE_UNRESOLVED:http_method", report["failures"])


if __name__ == "__main__":
    unittest.main()
