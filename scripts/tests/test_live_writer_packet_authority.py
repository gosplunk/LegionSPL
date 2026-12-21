#!/usr/bin/env python3
"""Public live-writer packet authority regressions."""

from __future__ import annotations

import unittest
from pathlib import Path
from unittest.mock import patch

from analyst_requirements import build_analyst_requirement_contract
from public_adversarial_challenge_schema import load_challenge_corpus
from run_public_adversarial_spl_challenge import (
    LiveCallBudget,
    _fixture_scoped_approved_plan,
    _fixture_writer_authority,
    _reference_plan,
    _safe_live_writer_anchor,
    evaluate_live_case,
)
from spl_writer_prompt import build_writer_user_payload
from spl_semantic_coverage import evaluate_semantic_coverage


ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "benchmarks" / "public_adversarial_spl_challenge_v1.json"


class LiveWriterPacketAuthorityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        corpus = load_challenge_corpus(CORPUS)
        cls.cases = {
            item["id"]: item
            for item in corpus.cases
            if item["id"] in {f"challenge-{number}" for number in range(101, 109)}
        }

    def test_fixture_authority_is_complete_and_unsafe_anchor_is_absent(self) -> None:
        self.assertEqual(len(self.cases), 8)
        for case_id, case in sorted(self.cases.items()):
            approved, plan_findings = _fixture_scoped_approved_plan(case, _reference_plan(case))
            self.assertEqual(plan_findings, [], case_id)
            self.assertIsNotNone(approved, case_id)
            field_bind, strategy, binding_findings = _fixture_writer_authority(case, approved or {})
            self.assertEqual(binding_findings, [], case_id)
            self.assertEqual(
                field_bind["binding_scope"]["authority"],
                "ENVIRONMENT_FIXTURE_AUTHORITY",
                case_id,
            )
            self.assertEqual(
                strategy["fixture_authority"]["kind"],
                "ENVIRONMENT_FIXTURE_AUTHORITY",
                case_id,
            )
            anchor, diagnostic = _safe_live_writer_anchor(case["question"], approved or {})
            self.assertEqual(anchor, "", case_id)
            self.assertEqual(diagnostic["status"], "ABSENT", case_id)

    def test_writer_payload_can_disable_automatic_template_fallback(self) -> None:
        case = self.cases["challenge-106"]
        approved, _ = _fixture_scoped_approved_plan(case, _reference_plan(case))
        payload = build_writer_user_payload(
            question=case["question"],
            planner_output={"intent": "", "analytical_plan": approved},
            canonical_template_query="",
            analyst_requirement_contract=build_analyst_requirement_contract(case["question"]),
            compact=True,
            allow_template_fallback=False,
        )
        self.assertNotIn("canonical_template_query", payload)
        serialized = str(payload)
        for contaminant in ("index=main", "osquery:results", "hostIdentifier", "cmdline"):
            self.assertNotIn(contaminant, serialized)

    def test_osquery_anchor_requires_actual_output_dimensions_not_source_fields(self) -> None:
        plan = {
            "version": "1.1",
            "datasets": [
                {
                    "index": "main",
                    "sourcetype": "osquery:results",
                    "platform": "cross_domain",
                    "filters": [],
                }
            ],
            "normalizations": [],
            "analysis": {
                "dimensions": ["hostIdentifier", "action", "path", "cmdline"],
                "measures": [{"name": "count", "function": "count", "field": "", "condition": None}],
                "pre_aggregation_predicates": [],
                "pre_aggregation_predicate_groups": [],
                "post_aggregation_predicates": [],
                "time_bin": None,
                "ratios": [],
                "intersections": [],
                "ranking": [],
                "output_fields": ["hostIdentifier", "action", "path", "cmdline", "count"],
                "unresolved_requirements": [],
            },
            "execution": {
                "earliest": "-7d",
                "latest": "now",
                "row_limit": 20,
                "materialization": "bounded",
            },
        }
        anchor, diagnostic = _safe_live_writer_anchor(
            "Show osquery process monitoring added processes.",
            plan,
        )
        # The real template extracts hostIdentifier/path, then aliases them to
        # host/process_path and groups by process_name too. Source-field names
        # are not the resulting output schema and cannot authorize this anchor.
        self.assertEqual(anchor, "")
        self.assertEqual(diagnostic["reason"], "template_scope_or_shape_mismatch")
        plan["analysis"]["dimensions"] = ["host", "action", "process_name", "process_path", "cmdline"]
        plan["analysis"]["output_fields"] = [*plan["analysis"]["dimensions"], "count"]
        anchor, diagnostic = _safe_live_writer_anchor(
            "Show osquery process monitoring added processes.", plan,
        )
        self.assertIn("sourcetype=osquery:results", anchor)
        self.assertIn("stats count by host action process_name process_path cmdline", anchor)
        self.assertEqual(diagnostic["status"], "SCOPED_MATCH")

    def test_live_writer_uses_production_packet_and_production_gate(self) -> None:
        case = self.cases["challenge-101"]
        planner_plan = _reference_plan(case)
        responses = iter(
            [
                {"intent": "", "analytical_plan": planner_plan},
                {
                    "query": (
                        "search index=challenge_authentication "
                        "sourcetype=challenge:authentication "
                        "| stats values(user) AS values_1 BY user "
                        "| table user values_1"
                    ),
                    "earliest_time": "-7d",
                    "latest_time": "now",
                    "row_limit": 100,
                },
            ]
        )
        calls: list[dict] = []

        def fake_live_call(**kwargs):
            kwargs["budget"].take()
            calls.append(kwargs)
            return next(responses)

        with patch(
            "run_public_adversarial_spl_challenge._live_call",
            side_effect=fake_live_call,
        ):
            result = evaluate_live_case(
                case,
                budget=LiveCallBudget(2),
                timeout=1,
                endpoint="http://explicit.example:11434",
                role_map={
                    "planner": {"resolved_model": "planner-test"},
                    "writer": {"resolved_model": "writer-test"},
                    "repair": {"resolved_model": "writer-test"},
                },
            )

        writer_payload = calls[1]["payload"]
        self.assertIn("approved_plan", writer_payload)
        self.assertIn("analyst_requirement_contract", writer_payload)
        self.assertIn("field_binding_context", writer_payload)
        self.assertIn("field_strategy", writer_payload)
        # The synthetic planner response has no native validation receipt. Its
        # proposed output aliases must not become authoritative writer schema.
        self.assertEqual(writer_payload["approved_plan"]["planner_authority"], "advisory_unvalidated")
        self.assertNotIn("analytical_plan", writer_payload["approved_plan"])
        self.assertNotIn("required_output_schema", writer_payload)
        requirements = writer_payload["authoritative_requirements"]
        self.assertEqual(requirements["required_outputs"], ["user", "user_values"])
        self.assertEqual(requirements["grouping_requirements"], [{"kind": "semantic_role", "semantic_role": "user"}])
        self.assertEqual(requirements["measures"][0]["function"], "values")
        self.assertEqual(requirements["measures"][0]["semantic_role"], "user")
        binding = writer_payload["field_binding_context"]
        self.assertEqual(binding["index_expr"], "index=challenge_authentication")
        self.assertEqual(binding["sourcetype"], "challenge:authentication")
        self.assertEqual(binding["binding_scope"]["authority"], "ENVIRONMENT_FIXTURE_AUTHORITY")
        self.assertEqual(binding["role_mappings"]["user"], ["user"])
        self.assertNotIn("canonical_template_query", writer_payload)
        self.assertEqual(
            result["writer_packet_authority"]["status"],
            "PRODUCTION_EQUIVALENT_AUTHORITATIVE_PACKET",
        )
        self.assertTrue(result["writer_packet_authority"]["production_packet_builder"])
        self.assertTrue(result["writer_diagnostic"]["semantic"]["passed"])
        self.assertTrue(result["writer_diagnostic"]["production_gate"]["accepted"])
        self.assertTrue(result["production_equivalent_strict_pass"])

    def test_structural_scorer_accepts_good_spl_and_rejects_authority_mutations(self) -> None:
        case = self.cases["challenge-106"]
        approved, _ = _fixture_scoped_approved_plan(case, _reference_plan(case))
        _, strategy, _ = _fixture_writer_authority(case, approved or {})
        contract = build_analyst_requirement_contract(case["question"])
        common = {
            "question": case["question"],
            "analytical_plan": approved or {},
            "field_strategy": strategy,
            "requirement_contract": contract,
        }

        def score(query: str) -> dict:
            return evaluate_semantic_coverage(
                **common,
                query_args={
                    "query": query,
                    "earliest_time": "-7d",
                    "latest_time": "now",
                    "row_limit": 100,
                },
            )

        prefix = "search index=challenge_dns sourcetype=challenge:dns"
        self.assertTrue(
            score(f"{prefix} | stats latest(_time) AS latest_1 BY user | table user latest_1")["passed"]
        )
        mutations = (
            f"{prefix} | stats max(_time) AS latest_1 BY user | table user latest_1",
            f"{prefix} | stats latest(_time) AS latest_1 BY host | table host latest_1",
            "search index=main sourcetype=challenge:dns "
            "| stats latest(_time) AS latest_1 BY user | table user latest_1",
            f"{prefix} | stats latest(_time) AS wrong BY user | table user wrong",
        )
        for query in mutations:
            self.assertFalse(score(query)["passed"], query)


if __name__ == "__main__":
    unittest.main()
