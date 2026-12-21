"""Expansion C regressions for canonical, scoped user binding."""

from __future__ import annotations

from fixture_semantic_probe import complete_semantic_probe_verifier

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from analyst_requirements import (  # noqa: E402
    build_analyst_requirement_contract,
    evaluate_candidate_requirements,
    extract_user_identity_predicates,
)
from spl_field_strategy import clear_field_verification_cache, resolve_field_strategy  # noqa: E402
from spl_plan_migration import compile_bound_analytical_plan  # noqa: E402
from spl_runtime_routing import pre_execution_routing  # noqa: E402


def _plan(role: str, value: str, *, sourcetype: str, dimensions: list[str] | None = None) -> dict:
    dimensions = dimensions or []
    return {
        "version": "1.1",
        "datasets": [{"index": "auth", "sourcetype": sourcetype, "filters": [{"semantic_role": role, "operator": "eq", "value": value}]}],
        "normalizations": [],
        "analysis": {"dimensions": dimensions, "measures": [{"function": "count", "name": "event_count"}], "pre_aggregation_predicates": [], "post_aggregation_predicates": [], "time_bin": None, "ratios": [], "intersections": [], "ranking": [], "output_fields": [*dimensions, "event_count"], "unresolved_requirements": []},
        "execution": {"earliest": "-7d", "latest": "now", "row_limit": 100, "materialization": "bounded"},
    }


def _evidence(values: list[str] | None = None, populated: int = 100) -> dict:
    return {"sampled_events": 100, "populated_events": populated, "recognized_events": populated, "recognized_distinct": len(values or ["alice"]), "observed_values": values or ["alice", "svc_splunk", "machine01$"]}


class UserIdentityBindingTests(unittest.TestCase):
    def setUp(self) -> None:
        clear_field_verification_cache()

    def _resolve(self, question: str, field: str, *, sourcetype: str = "linux_secure", intent: str = "linux_auth_failures", evidence: dict | None = None) -> dict:
        contract = build_analyst_requirement_contract(question).to_dict()
        value = str(contract["predicates"][0]["value"]) if contract["predicates"] else "jsmith"
        plan = _plan("user", value, sourcetype=sourcetype)
        return resolve_field_strategy(
            question,
            {"intent": intent, "analytical_plan": plan},
            field_bind_output={"intent": intent, "index_expr": "index=auth", "sourcetype": sourcetype, "role_mappings": {"user": [field]}},
            profile={}, verifier=lambda *_args: {field},
            semantic_value_verifier=complete_semantic_probe_verifier(lambda _request: evidence or _evidence()),
            analyst_requirement_contract=contract,
        )

    def test_explicit_identity_capture_preserves_literals_and_not_dimensions(self) -> None:
        cases = {
            "events for user jsmith": "jsmith",
            "user=jsmith": "jsmith",
            "username alice@example.com": "alice@example.com",
            r"account DOMAIN\jsmith": r"DOMAIN\jsmith",
            "user svc_splunk": "svc_splunk",
            "user machine01$": "machine01$",
            'user="john smith"': "john smith",
        }
        for question, expected in cases.items():
            with self.subTest(question=question):
                self.assertEqual(str(extract_user_identity_predicates(question)[0].value), expected)
        for question in (
            "show user activity", "count users", "top 10 users", "group by user",
            "collect the observed user and host values",
            "identify source values that connect user with eventName",
            "include distinct account cardinality",
        ):
            with self.subTest(question=question):
                self.assertEqual(extract_user_identity_predicates(question), ())
        contract = build_analyst_requirement_contract("Top 10 users by host.").to_dict()
        self.assertNotIn("10", [item["value"] for item in contract["predicates"]])

    def test_user_literal_clause_boundaries_preserve_explicit_values_and_sets(self) -> None:
        for question in (
            "Users with more than 5 events.",
            "Users with failed logins.",
            "Users with activity today.",
            "Users with source IP 10.0.0.5.",
        ):
            with self.subTest(question=question):
                self.assertEqual(extract_user_identity_predicates(question), ())

        for question, expected in (
            ("user=alice, with no authoritative mapping", ["alice"]),
            ("user=alice, with no results", ["alice"]),
            ("user=jsmith, with activity today", ["jsmith"]),
            ("user=with", ["with"]),
            ('user="with"', ["with"]),
            ('for user "with"', ["with"]),
            ("users alice and bob", ["alice", "bob"]),
            ("users alice, bob", ["alice", "bob"]),
            ("users alice, bob, and charlie", ["alice", "bob", "charlie"]),
            ("for users alice and bob", ["alice", "bob"]),
        ):
            with self.subTest(question=question):
                predicates = extract_user_identity_predicates(question)
                self.assertEqual([item.value for item in predicates], expected)

        excluded = build_analyst_requirement_contract(
            "excluding users SYSTEM and svc_backup"
        )
        self.assertEqual(
            [(item.operator, item.value) for item in excluded.predicates],
            [("not_in", ["SYSTEM", "svc_backup"])],
        )
        generic_ratio = build_analyst_requirement_contract(
            "Percentage of failed events by user."
        )
        self.assertEqual(generic_ratio.ratio_intents[0].reason, "RATIO_NUMERATOR_SEMANTICS_UNRESOLVED")
        self.assertEqual(
            [item for item in generic_ratio.predicates if item.semantic_role == "user"],
            [],
        )

    def test_scoped_user_mapping_verifies_but_names_and_values_do_not(self) -> None:
        verified = self._resolve("events for user jsmith", "user")
        self.assertEqual(verified["roles"]["user"]["binding_status"], "verified")
        weak = self._resolve("events for user jsmith", "username", sourcetype="custom:app", intent="custom_activity")
        self.assertEqual(weak["roles"]["user"]["binding_status"], "unresolved")
        empty = self._resolve("events for user jsmith", "user", evidence=_evidence(populated=0))
        self.assertEqual(empty["roles"]["user"]["binding_status"], "unresolved")

    def test_windows_target_is_scoped_and_subject_target_ambiguity_fails_closed(self) -> None:
        target = self._resolve("events for user DOMAIN\\jsmith", "TargetUserName", sourcetype="wineventlog:security", intent="windows_auth_failures")
        self.assertEqual(target["roles"]["user"]["binding_status"], "verified")
        ambiguous = self._resolve("events for user jsmith", "TargetUserName", sourcetype="xmlwineventlog", intent="windows_auth_failures")
        self.assertEqual(ambiguous["roles"]["user"]["binding_status"], "unresolved")

    def test_compilation_enforcement_zero_and_fast_path(self) -> None:
        question = r"Count events for user DOMAIN\jsmith."
        strategy = self._resolve(question, "TargetUserName", sourcetype="wineventlog:security", intent="windows_auth_failures")
        compiled = compile_bound_analytical_plan(question, _plan("user", r"DOMAIN\jsmith", sourcetype="wineventlog:security", dimensions=["user"]), field_strategy=strategy, require_supported=True)
        self.assertIn("stats count as event_count by user", compiled["tool_args"]["query"])
        self.assertIn('DOMAIN\\\\jsmith', compiled["tool_args"]["query"])
        report = evaluate_candidate_requirements(build_analyst_requirement_contract(question).to_dict(), compiled["tool_args"], analytical_plan=compiled["analytical_plan"], field_strategy=strategy)
        self.assertTrue(report["passed"], report["failures"])
        wrong = evaluate_candidate_requirements(build_analyst_requirement_contract(question).to_dict(), {"query": 'search index="auth" sourcetype="wineventlog:security" SubjectUserName="DOMAIN\\jsmith" | stats count'}, field_strategy=strategy)
        self.assertFalse(wrong["passed"])
        self.assertIn(r"REQUIRED_PREDICATE_MISSING:user:DOMAIN\jsmith", wrong["failures"])
        state = {"validation_ok": True, "final_plan": {"source": "analytical_plan_compiler", "deterministic_capability": {"families": ["simple_count"]}}, "field_discovery_output": {"skipped": True}, "semantic_coverage_output": {"passed": True}, "semantic_candidate_output": {"blocked": False, "selected_candidate": {"validation_decision": "approved"}}}
        self.assertEqual(pre_execution_routing(state, state["final_plan"], review_profile="normal")["primary_path"], "FAST_PATH")

    def test_user_dimension_distinct_top_and_time_series_compile(self) -> None:
        strategy = self._resolve("events for user jsmith", "user")
        grouped = _plan("user", "jsmith", sourcetype="linux_secure", dimensions=["user"])
        top = dict(grouped)
        top["analysis"] = dict(grouped["analysis"])
        top["analysis"]["ranking"] = [{"field": "event_count", "direction": "desc", "limit": 10}]
        top_compiled = compile_bound_analytical_plan("Top 10 users.", top, field_strategy=strategy, require_supported=True)
        self.assertIn("stats count as event_count by user", top_compiled["tool_args"]["query"])
        self.assertTrue(top_compiled["tool_args"]["query"].endswith("head 10"))
        distinct = _plan("user", "jsmith", sourcetype="linux_secure")
        distinct["analysis"]["measures"] = [{"function": "dc", "field": "user", "name": "distinct_users"}]
        distinct["analysis"]["output_fields"] = ["distinct_users"]
        self.assertIn("dc(user) as distinct_users", compile_bound_analytical_plan("How many distinct users?", distinct, field_strategy=strategy, require_supported=True)["tool_args"]["query"])
        series = _plan("user", "jsmith", sourcetype="linux_secure")
        series["analysis"]["time_bin"] = {"field": "_time", "span": "1h", "alias": "bucket"}
        series["analysis"]["output_fields"] = ["bucket", "event_count"]
        self.assertIn("bin _time span=1h", compile_bound_analytical_plan("Show activity for jsmith over time.", series, field_strategy=strategy, require_supported=True)["tool_args"]["query"])


if __name__ == "__main__":
    unittest.main()
