#!/usr/bin/env python3
"""Expansion D regressions for scoped authentication-outcome binding."""

from __future__ import annotations

from fixture_semantic_probe import complete_semantic_probe_verifier

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from analyst_requirements import (  # noqa: E402
    build_analyst_requirement_contract,
    evaluate_candidate_requirements,
    extract_authentication_outcomes,
)
from environment_profile import KNOWN_SOURCETYPE_SEMANTICS  # noqa: E402
from spl_field_strategy import (  # noqa: E402
    _default_semantic_value_verifier,
    clear_field_verification_cache,
    evaluate_authentication_outcome_evidence,
    resolve_field_strategy,
)
from spl_plan_compiler import AnalyticalPlanCompileError  # noqa: E402
from spl_plan_migration import compile_bound_analytical_plan  # noqa: E402
from spl_runtime_routing import DISCOVERY_PATH, FAST_PATH, pre_execution_routing  # noqa: E402
from spl_semantic_coverage import evaluate_semantic_coverage  # noqa: E402


def _mapping(
    field: str,
    *,
    success: list | None = None,
    failure: list | None = None,
    kind: str = "value_map",
    complete: bool = True,
    scope_to_values: bool = False,
) -> dict:
    return {
        "kind": kind,
        "fields": [field],
        "values": {
            "success": list(success if success is not None else ["Success"]),
            "failure": list(failure if failure is not None else ["Failed"]),
        },
        "scope_to_values": scope_to_values,
        "complete_attempt_universe": complete,
        "mapping_version": f"test_{kind}_v1",
    }


def _registry_block(mapping: dict | None) -> dict:
    return {
        "description": "Synthetic exact-scope authentication events.",
        "use_cases": ["identity_auth_activity"],
        "field_aliases": {},
        "semantic_mappings": {"authentication_outcome": mapping} if mapping else {},
        "confidence": "high",
        "sources": ["synthetic_public_oracle"],
    }


def _evidence(
    *,
    sampled: int = 20,
    populated: int = 20,
    recognized: int = 20,
    distinct: int = 2,
    hits: int = 0,
    values: tuple[str, ...] = ("Success", "Failed"),
) -> dict:
    return {
        "sampled_events": sampled,
        "populated_events": populated,
        "recognized_events": recognized,
        "recognized_distinct": distinct,
        "required_literal_hits": hits,
        "observed_values": list(values),
    }


def _plan(
    *,
    index: str = "auth",
    sourcetype: str = "synthetic:auth",
    outcome: str = "failure",
    measures: list[dict] | None = None,
    dimensions: list[str] | None = None,
    ratios: list[dict] | None = None,
    extra_filters: list[dict] | None = None,
) -> dict:
    dimensions = list(dimensions or [])
    measures = list(measures or [{"name": "authentication_count", "function": "count"}])
    filters = [
        {"semantic_role": "authentication_outcome", "operator": "eq", "value": outcome},
        *(extra_filters or []),
    ]
    output_fields = [*dimensions, *(str(item["name"]) for item in measures)]
    output_fields.extend(str(item["name"]) for item in ratios or [])
    return {
        "version": "1.1",
        "datasets": [{"index": index, "sourcetype": sourcetype, "filters": filters}],
        "normalizations": [],
        "analysis": {
            "dimensions": dimensions,
            "measures": measures,
            "pre_aggregation_predicates": [],
            "post_aggregation_predicates": [],
            "time_bin": None,
            "ratios": list(ratios or []),
            "intersections": [],
            "ranking": [],
            "output_fields": output_fields,
            "unresolved_requirements": [],
        },
        "execution": {"earliest": "-7d", "latest": "now", "row_limit": 100, "materialization": "bounded"},
    }


def _resolve(
    question: str,
    *,
    sourcetype: str = "synthetic:auth",
    field: str = "result",
    mapping: dict | None = None,
    evidence: dict | None = None,
    plan: dict | None = None,
) -> dict:
    plan = plan or _plan(sourcetype=sourcetype)
    contract = build_analyst_requirement_contract(question).to_dict()
    clear_field_verification_cache()
    with patch.dict(
        KNOWN_SOURCETYPE_SEMANTICS,
        {sourcetype: _registry_block(mapping)},
        clear=False,
    ):
        return resolve_field_strategy(
            question,
            {"intent": "failed_login_activity", "analytical_plan": plan},
            field_bind_output={
                "intent": "failed_login_activity",
                "index_expr": "index=auth",
                "sourcetype": sourcetype,
                "candidate_domains": [{"index": "auth", "sourcetype": sourcetype}],
            },
            profile={},
            verifier=lambda *_args: {field, "_raw"},
            semantic_value_verifier=complete_semantic_probe_verifier(lambda _request: evidence or _evidence()),
            analyst_requirement_contract=contract,
        )


class AuthenticationOutcomeRequirementTests(unittest.TestCase):
    def test_explicit_authentication_outcomes_are_captured(self) -> None:
        failures = (
            "failed logins",
            "failed authentication",
            "failure authentication",
            "failure authentications",
            "login failures",
            "unsuccessful login attempts",
            "authentication attempts failed",
        )
        successes = (
            "successful logins",
            "successful authentication",
            "success authentication",
            "success authentications",
            "authenticated successfully",
        )
        for question in failures:
            with self.subTest(question=question):
                self.assertEqual(extract_authentication_outcomes(question), ("failure",))
        for question in successes:
            with self.subTest(question=question):
                self.assertEqual(extract_authentication_outcomes(question), ("success",))
        contract = build_analyst_requirement_contract("Count failed logins")
        self.assertEqual(contract.predicates[0].semantic_role, "authentication_outcome")
        self.assertEqual(contract.predicates[0].value, "failure")
        self.assertIn("authentication", contract.domain_hints)

    def test_generic_success_failure_language_is_not_authentication(self) -> None:
        for question in (
            "failed HTTP requests",
            "failed processes",
            "successful deployments",
            "failed jobs",
            "successful API requests",
            "show action=failure",
            "status=failure",
            "result=failure",
            "backup success",
            "query success",
            'message="failure authentication"',
            'search for phrase "success authentication"',
        ):
            with self.subTest(question=question):
                self.assertEqual(extract_authentication_outcomes(question), ())
                self.assertNotIn(
                    "authentication_outcome",
                    {item.semantic_role for item in build_analyst_requirement_contract(question).predicates},
                )

    def test_reversed_authentication_phrases_preserve_count_and_time(self) -> None:
        failure = build_analyst_requirement_contract(
            "Count failure authentication last 7 days."
        )
        self.assertEqual(
            [(item.semantic_role, item.operator, item.value) for item in failure.predicates],
            [("authentication_outcome", "eq", "failure")],
        )
        self.assertEqual(failure.time.earliest, "-7d")
        self.assertEqual(failure.time.latest, "now")
        self.assertEqual([item.function for item in failure.measures], ["count"])

        success = build_analyst_requirement_contract(
            "Count success authentication before 2026-08-27T14:00:00Z."
        )
        self.assertEqual(
            [(item.semantic_role, item.operator, item.value) for item in success.predicates],
            [("authentication_outcome", "eq", "success")],
        )
        self.assertEqual(success.time.earliest, "0")
        self.assertEqual(success.time.latest, "2026-08-27T14:00:00Z")
        self.assertEqual([item.function for item in success.measures], ["count"])

        generic_ratio = build_analyst_requirement_contract(
            "Percentage of failed events by user."
        )
        self.assertEqual(
            {item.semantic_role for item in generic_ratio.predicates}, set()
        )
        self.assertEqual(
            [item.reason for item in generic_ratio.ratio_intents],
            ["RATIO_NUMERATOR_SEMANTICS_UNRESOLVED"],
        )

    def test_current_generated_corpus_has_no_false_positive_contract_change(self) -> None:
        root = Path(__file__).resolve().parents[2]
        for split in ("train", "dev"):
            payload = json.loads((root / "benchmarks" / "scenario_splits" / "generated" / f"{split}.json").read_text())
            for scenario in payload["scenarios"]:
                contract = build_analyst_requirement_contract(scenario["question"])
                self.assertFalse(
                    any(item.semantic_role == "authentication_outcome" for item in contract.predicates),
                    scenario["id"],
                )


class AuthenticationOutcomeEvidenceTests(unittest.TestCase):
    def test_values_and_names_without_registered_auth_context_are_unresolved(self) -> None:
        strategy = _resolve(
            "Count failed logins",
            field="login_result",
            mapping=None,
            evidence=_evidence(values=("success", "failure")),
        )
        binding = strategy["roles"]["authentication_outcome"]
        self.assertEqual(binding["binding_status"], "unresolved")
        self.assertIn("SEMANTIC_BINDING_AUTHENTICATION_CONTEXT_UNPROVEN", binding["reason_codes"])

    def test_registered_native_mapping_and_requested_value_absence_verify(self) -> None:
        strategy = _resolve(
            "Count failed logins",
            field="result",
            mapping=_mapping("result", success=["Succeeded"], failure=["Failed"]),
            evidence=_evidence(distinct=1, hits=0, values=("Succeeded",)),
        )
        binding = strategy["roles"]["authentication_outcome"]
        self.assertEqual(binding["binding_status"], "verified")
        self.assertEqual(binding["predicate_projection"]["failure"]["value"], "Failed")
        self.assertEqual(binding["sample_stats"]["required_literal_hits"], 0)

    def test_boolean_direction_is_exact_scope_registered(self) -> None:
        true_success = _resolve(
            "Count successful logins",
            sourcetype="synthetic:bool-success",
            field="authenticationStatus",
            mapping=_mapping("authenticationStatus", success=[True], failure=[False]),
            evidence=_evidence(values=("true", "false")),
            plan=_plan(sourcetype="synthetic:bool-success", outcome="success"),
        )["roles"]["authentication_outcome"]
        true_failure = _resolve(
            "Count failed logins",
            sourcetype="synthetic:bool-failure",
            field="authenticationStatus",
            mapping=_mapping("authenticationStatus", success=[False], failure=[True]),
            evidence=_evidence(values=("true", "false")),
            plan=_plan(sourcetype="synthetic:bool-failure"),
        )["roles"]["authentication_outcome"]
        self.assertIs(true_success["predicate_projection"]["success"]["value"], True)
        self.assertIs(true_failure["predicate_projection"]["failure"]["value"], True)
        self.assertNotEqual(true_success["mapping_fingerprint"], true_failure["mapping_fingerprint"])

    def test_numeric_mapping_does_not_leak_to_another_source(self) -> None:
        verified = _resolve(
            "Count failed logins",
            sourcetype="synthetic:numeric-auth",
            field="status",
            mapping=_mapping("status", success=[0], failure=[1]),
            evidence=_evidence(values=("0", "1")),
            plan=_plan(sourcetype="synthetic:numeric-auth"),
        )["roles"]["authentication_outcome"]
        unresolved = _resolve(
            "Count failed logins",
            sourcetype="synthetic:numeric-job",
            field="status",
            mapping=None,
            evidence=_evidence(values=("0", "1")),
            plan=_plan(sourcetype="synthetic:numeric-job"),
        )["roles"]["authentication_outcome"]
        self.assertEqual(verified["binding_status"], "verified")
        self.assertEqual(unresolved["binding_status"], "unresolved")

    def test_live_usability_and_purity_remain_required(self) -> None:
        corroboration = ("registered_authentication_mapping:synthetic:auth:v1",)
        empty = evaluate_authentication_outcome_evidence(
            _evidence(sampled=20, populated=0, recognized=0, distinct=0, values=()),
            independent_corroboration=corroboration,
        )
        dirty = evaluate_authentication_outcome_evidence(
            _evidence(sampled=20, populated=20, recognized=10),
            independent_corroboration=corroboration,
        )
        self.assertFalse(empty["verified"])
        self.assertFalse(dirty["verified"])
        self.assertIn("SEMANTIC_BINDING_VALUE_DOMAIN_MISMATCH", dirty["reason_codes"])

    def test_windows_event_implied_mapping_is_exact_scope(self) -> None:
        plan = _plan(index="windows", sourcetype="wineventlog:security")
        clear_field_verification_cache()
        strategy = resolve_field_strategy(
            "Count failed logins in index=windows sourcetype=wineventlog:security",
            {"intent": "windows_auth_failures", "analytical_plan": plan},
            field_bind_output={
                "intent": "windows_auth_failures",
                "index_expr": "index=windows",
                "sourcetype": "wineventlog:security",
                "candidate_domains": [{"index": "windows", "sourcetype": "wineventlog:security"}],
            },
            profile={},
            verifier=lambda *_args: {"EventCode", "_raw"},
            semantic_value_verifier=complete_semantic_probe_verifier(lambda _request: _evidence(values=("4624", "4625"))),
            analyst_requirement_contract=build_analyst_requirement_contract("Count failed logins").to_dict(),
        )
        binding = strategy["roles"]["authentication_outcome"]
        self.assertEqual(binding["binding_kind"], "event_predicate")
        self.assertEqual(binding["predicate_projection"]["success"]["value"], 4624)
        self.assertEqual(binding["predicate_projection"]["failure"]["value"], 4625)

    def test_registered_structured_field_requires_exact_mapping(self) -> None:
        verified = _resolve(
            "Count failed authentication",
            sourcetype="synthetic:json-auth",
            field="loginStatus",
            mapping=_mapping("loginStatus", success=["SUCCESS"], failure=["FAILURE"], kind="structured"),
            plan=_plan(sourcetype="synthetic:json-auth"),
        )["roles"]["authentication_outcome"]
        unresolved = _resolve(
            "Count failed authentication",
            sourcetype="synthetic:json-unknown",
            field="userIdentity.loginStatus",
            mapping=None,
            plan=_plan(sourcetype="synthetic:json-unknown"),
        )["roles"]["authentication_outcome"]
        self.assertEqual(verified["binding_status"], "verified")
        self.assertEqual(unresolved["binding_status"], "unresolved")

    def test_default_probe_is_bounded_and_uses_registered_mapping_only(self) -> None:
        captured: dict = {}

        def fake_run(args, **kwargs):
            captured.update(args)
            return {"structured": {"results": []}}

        import minimal_question_to_answer

        with patch.object(minimal_question_to_answer, "run_splunk_query_args", fake_run):
            _default_semantic_value_verifier(
                {
                    "semantic_role": "authentication_outcome",
                    "index": "windows",
                    "sourcetype": "wineventlog:security",
                    "expression": "EventCode",
                    "required_literals": ["failure"],
                    "authentication_mapping": {
                        "values": {"success": [4624], "failure": [4625]},
                        "scope_to_values": True,
                    },
                    "earliest_time": "-24h",
                    "latest_time": "now",
                }
            )
        self.assertIn('index="windows" sourcetype="wineventlog:security"', captured["query"])
        self.assertIn("EventCode=4624", captured["query"])
        self.assertIn("EventCode=4625", captured["query"])
        self.assertIn("head 200", captured["query"])
        self.assertEqual(captured["row_limit"], 1)


class AuthenticationOutcomeCompilationTests(unittest.TestCase):
    def _compiled(self, *, question: str = "Count failed logins", mapping: dict | None = None, plan: dict | None = None) -> tuple[dict, dict]:
        plan = plan or _plan()
        mapping = mapping or _mapping("result", success=["Success", "Succeeded"], failure=["Failure", "Failed"])
        strategy = _resolve(question, field="result", mapping=mapping, plan=plan)
        candidate = compile_bound_analytical_plan(
            question,
            plan,
            intent="failed_login_activity",
            field_bind={"index_expr": "index=auth", "sourcetype": "synthetic:auth"},
            field_strategy=strategy,
        )
        return candidate, strategy

    def test_direct_projection_compiles_and_passes_semantic_enforcement(self) -> None:
        candidate, strategy = self._compiled()
        query = candidate["tool_args"]["query"]
        self.assertIn('result IN ("Failure","Failed")', query)
        contract = build_analyst_requirement_contract("Count failed logins").to_dict()
        report = evaluate_candidate_requirements(
            contract,
            candidate["tool_args"],
            analytical_plan=candidate["analytical_plan"],
            field_strategy=strategy,
        )
        self.assertTrue(report["passed"], report["failures"])
        coverage = evaluate_semantic_coverage(
            question="Count failed logins",
            analytical_plan=candidate["analytical_plan"],
            query_args=candidate["tool_args"],
            field_strategy=strategy,
            requirement_contract=contract,
        )
        self.assertTrue(coverage["passed"], coverage["hard_failures"])

    def test_negative_outcome_projection_preserves_canonical_polarity(self) -> None:
        question = "exclude failed logins"
        contract = build_analyst_requirement_contract(question)
        self.assertEqual(contract.predicates[0].operator, "neq")
        self.assertEqual(contract.predicates[0].value, "failure")
        plan = _plan(outcome="failure")
        plan["datasets"][0]["filters"][0]["operator"] = "neq"
        candidate, strategy = self._compiled(question=question, plan=plan)
        self.assertIn('NOT (result IN ("Failure","Failed"))', candidate["tool_args"]["query"])
        report = evaluate_candidate_requirements(
            contract,
            candidate["tool_args"],
            analytical_plan=candidate["analytical_plan"],
            field_strategy=strategy,
        )
        self.assertTrue(report["passed"], report["failures"])

    def test_wrong_or_missing_outcome_is_rejected(self) -> None:
        candidate, strategy = self._compiled()
        contract = build_analyst_requirement_contract("Count failed logins").to_dict()
        for query in (
            'search index="auth" sourcetype="synthetic:auth" | stats count as authentication_count',
            'search index="auth" sourcetype="synthetic:auth" | where result="Success" | stats count as authentication_count',
        ):
            report = evaluate_candidate_requirements(
                contract,
                {"query": query},
                analytical_plan=candidate["analytical_plan"],
                field_strategy=strategy,
            )
            self.assertFalse(report["passed"])
            self.assertTrue(any(item.startswith("REQUIRED_PREDICATE_MISSING:authentication_outcome") for item in report["failures"]))

    def test_percentage_uses_authentication_attempt_denominator(self) -> None:
        question = "What percentage of authentication attempts failed?"
        plan = _plan(
            measures=[
                {"name": "failed_attempts", "function": "count", "condition": {"semantic_role": "authentication_outcome", "operator": "eq", "value": "failure"}},
                {"name": "total_attempts", "function": "count"},
            ],
            ratios=[{"name": "failure_pct", "numerator": "failed_attempts", "denominator": "total_attempts", "scale": 100, "zero_policy": "zero"}],
        )
        plan["datasets"][0]["filters"] = []
        candidate, _strategy = self._compiled(question=question, plan=plan)
        query = candidate["tool_args"]["query"]
        self.assertIn('count(eval(result IN ("Failure","Failed"))) as failed_attempts', query)
        self.assertIn('count(eval(result IN ("Success","Succeeded","Failure","Failed"))) as total_attempts', query)

    def test_percentage_without_complete_attempt_universe_fails_closed(self) -> None:
        question = "What percentage of authentication attempts failed?"
        plan = _plan(
            measures=[
                {"name": "failed_attempts", "function": "count", "condition": {"semantic_role": "authentication_outcome", "operator": "eq", "value": "failure"}},
                {"name": "total_attempts", "function": "count"},
            ],
            ratios=[{"name": "failure_pct", "numerator": "failed_attempts", "denominator": "total_attempts", "scale": 100, "zero_policy": "zero"}],
        )
        plan["datasets"][0]["filters"] = []
        with self.assertRaises(AnalyticalPlanCompileError) as raised:
            self._compiled(question=question, plan=plan, mapping=_mapping("result", complete=False))
        self.assertIn("required_semantic_role_unresolved:authentication_denominator", str(raised.exception))

    def test_user_and_source_ip_compose_with_outcome(self) -> None:
        plan = _plan(
            extra_filters=[
                {"semantic_role": "user", "operator": "eq", "value": "jsmith"},
                {"semantic_role": "src_ip", "operator": "eq", "value": "10.0.0.5"},
            ]
        )
        strategy = _resolve("Count failed logins for user jsmith from 10.0.0.5", field="result", mapping=_mapping("result"), plan=plan)
        strategy["roles"].update(
            {
                "user": {
                    "semantic_role": "user", "binding_status": "verified", "trusted_fields": ["username"],
                    "normalization": {"output": "user", "kind": "native", "fields": ["username"]},
                },
                "src_ip": {
                    "semantic_role": "src_ip", "binding_status": "verified", "trusted_fields": ["src"],
                    "normalization": {"output": "src_ip", "kind": "native", "fields": ["src"]},
                },
            }
        )
        candidate = compile_bound_analytical_plan(
            "Count failed logins for user jsmith from 10.0.0.5",
            plan,
            intent="failed_login_activity",
            field_bind={"index_expr": "index=auth", "sourcetype": "synthetic:auth"},
            field_strategy=strategy,
        )
        query = candidate["tool_args"]["query"]
        self.assertIn('result="Failed"', query)
        self.assertIn('user="jsmith"', query)
        self.assertIn('src_ip="10.0.0.5"', query)

    def test_runtime_routes_verified_and_missing_evidence_without_new_review_calls(self) -> None:
        candidate, _strategy = self._compiled()
        candidate["source"] = "analytical_plan_compiler"
        with patch.dict("os.environ", {"AGTSMITH_RUNTIME_ROUTING_MODE": "prefer"}):
            fast = pre_execution_routing(
                {"field_discovery_output": {"skipped": True}, "field_strategy_output": {}},
                candidate,
                review_profile="security",
            )
            discovery = pre_execution_routing(
                {"field_discovery_output": {"skipped": False}, "field_strategy_output": {}},
                candidate,
                review_profile="security",
            )
        self.assertEqual(fast["primary_path"], FAST_PATH)
        self.assertEqual(discovery["primary_path"], DISCOVERY_PATH)
        self.assertFalse(fast["decisions"]["security_review"]["required"])
        self.assertFalse(fast["decisions"]["spl_validate"]["required"])


if __name__ == "__main__":
    unittest.main()
