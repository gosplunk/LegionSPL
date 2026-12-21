#!/usr/bin/env python3
"""Deterministic Live Scoring V2 regressions; no model calls."""

from __future__ import annotations

import unittest
from pathlib import Path

from analyst_requirements import build_analyst_requirement_contract, evaluate_candidate_requirements
from public_adversarial_challenge_schema import load_challenge_corpus
from rescore_public_live_writer_diagnostic_v2 import DEFAULT_SOURCE, SOURCE_SHA256, rescore
from run_public_adversarial_spl_challenge import (
    _fixture_scoped_approved_plan,
    _fixture_writer_authority,
    _reference_plan,
    normalize_live_writer_response,
    score_live_writer_response,
)
from spl_semantic_coverage import evaluate_semantic_coverage


ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "benchmarks" / "public_adversarial_spl_challenge_v1.json"


class LiveWriterScoringV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        corpus = load_challenge_corpus(CORPUS)
        cls.cases = {
            item["id"]: item
            for item in corpus.cases
            if item["id"] in {f"challenge-{number}" for number in range(101, 109)}
        }

    def _authority(self, case_id: str):
        case = self.cases[case_id]
        approved, findings = _fixture_scoped_approved_plan(case, _reference_plan(case))
        self.assertEqual(findings, [])
        _, strategy, findings = _fixture_writer_authority(case, approved or {})
        self.assertEqual(findings, [])
        return case, approved or {}, strategy or {}, build_analyst_requirement_contract(case["question"])

    def _nested_response(self, case_id: str, *, query: str) -> dict:
        return {
            "selected_tool": "splunk_run_query",
            "tool_args": {
                "query": query,
                "earliest_time": "-7d",
                "latest_time": "now",
                "row_limit": 100,
            },
            "confidence": 1.0,
            "reason": "public synthetic test",
            "caveats": [],
        }

    def test_response_adapter_nested_legacy_conflict_missing_and_malformed(self) -> None:
        nested = self._nested_response("challenge-106", query="search index=dns | stats latest(_time) BY user")
        adapted = normalize_live_writer_response(nested)
        self.assertTrue(adapted["response_schema"]["passed"])
        self.assertEqual(adapted["response_schema"]["kind"], "PRODUCTION_NESTED_TOOL_ARGS")
        self.assertEqual(adapted["normalized_writer_candidate"]["tool_args"]["query"], nested["tool_args"]["query"])

        legacy = {"query": "search index=dns | stats latest(_time) BY user", "earliest_time": "-7d", "latest_time": "now", "row_limit": 100}
        self.assertEqual(
            normalize_live_writer_response(legacy)["response_schema"]["kind"],
            "LEGACY_TOP_LEVEL_COMPATIBILITY",
        )
        identical = {**nested, **legacy}
        self.assertTrue(normalize_live_writer_response(identical)["response_schema"]["passed"])
        conflicting = {**nested, "query": "search index=other | stats count"}
        conflict = normalize_live_writer_response(conflicting)
        self.assertFalse(conflict["response_schema"]["passed"])
        self.assertIn("WRITER_RESPONSE_CONFLICT:query", conflict["response_schema"]["failures"])
        self.assertEqual(
            conflict["normalized_writer_candidate"]["tool_args"]["query"],
            nested["tool_args"]["query"],
        )
        missing = normalize_live_writer_response({"selected_tool": "splunk_run_query", "tool_args": {}})
        self.assertIn("WRITER_QUERY_MISSING", missing["response_schema"]["failures"])
        malformed = normalize_live_writer_response({"tool_args": []})
        self.assertIn("WRITER_RESPONSE_SCHEMA_INVALID:tool_args_not_object", malformed["response_schema"]["failures"])

    def test_known_good_nested_responses_cover_all_writer_functions(self) -> None:
        for case_id, case in sorted(self.cases.items()):
            case, plan, strategy, contract = self._authority(case_id)
            measure = plan["analysis"]["measures"][0]
            name = measure["name"]
            function = measure["function"]
            field = measure["field"]
            dataset = plan["datasets"][0]
            query = (
                f'search index={dataset["index"]} sourcetype={dataset["sourcetype"]} '
                f'| stats {function}({field}) AS {name} BY user | table user {name}'
            )
            diagnostic = score_live_writer_response(
                case=case,
                writer_response=self._nested_response(case_id, query=query),
                approved_plan=plan,
                field_strategy=strategy,
                requirement_contract=contract,
            )
            self.assertTrue(diagnostic["response_schema"]["passed"], case_id)
            self.assertTrue(diagnostic["semantic"]["passed"], case_id)
            self.assertTrue(diagnostic["production_gate"]["accepted"], case_id)

    def test_mutations_fail_and_scoring_never_adds_search(self) -> None:
        case, plan, strategy, contract = self._authority("challenge-106")
        prefix = "search index=challenge_dns sourcetype=challenge:dns"
        valid_query = f"{prefix} | stats latest(_time) AS latest_1 BY user | table user latest_1"
        mutations = (
            f"{prefix} | stats max(_time) AS latest_1 BY user | table user latest_1",
            f"{prefix} | stats latest(host) AS latest_1 BY user | table user latest_1",
            f"{prefix} | stats latest(_time) AS latest_1 BY host | table host latest_1",
            "search index=main sourcetype=challenge:dns | stats latest(_time) AS latest_1 BY user | table user latest_1",
            f"{prefix} | stats latest(_time) AS wrong BY user | table user wrong",
        )
        for query in mutations:
            diagnostic = score_live_writer_response(
                case=case,
                writer_response=self._nested_response("challenge-106", query=query),
                approved_plan=plan,
                field_strategy=strategy,
                requirement_contract=contract,
            )
            self.assertFalse(diagnostic["semantic"]["passed"], query)
            self.assertFalse(diagnostic["production_gate"]["accepted"], query)

        bare = valid_query.removeprefix("search ")
        diagnostic = score_live_writer_response(
            case=case,
            writer_response=self._nested_response("challenge-106", query=bare),
            approved_plan=plan,
            field_strategy=strategy,
            requirement_contract=contract,
        )
        self.assertEqual(diagnostic["query_args"]["query"], bare)
        self.assertFalse(diagnostic["query_policy"]["passed"])
        self.assertFalse(diagnostic["parser"]["passed"])
        self.assertTrue(diagnostic["semantic"]["passed"])
        self.assertFalse(diagnostic["production_gate"]["accepted"])

    def test_public_production_gate_parity(self) -> None:
        case, plan, strategy, contract = self._authority("challenge-106")
        query = "index=challenge_dns sourcetype=challenge:dns | stats latest(_time) AS latest_1 BY user"
        diagnostic = score_live_writer_response(
            case=case,
            writer_response=self._nested_response("challenge-106", query=query),
            approved_plan=plan,
            field_strategy=strategy,
            requirement_contract=contract,
        )
        direct = evaluate_semantic_coverage(
            question=case["question"],
            analytical_plan=plan,
            query_args=diagnostic["query_args"],
            field_strategy=strategy,
            requirement_contract=contract,
        )
        requirement = evaluate_candidate_requirements(
            contract,
            diagnostic["query_args"],
            analytical_plan=plan,
            field_strategy=strategy,
        )
        self.assertTrue(direct["passed"])
        self.assertTrue(requirement["passed"])
        self.assertFalse(diagnostic["production_gate"]["accepted"])
        self.assertFalse(diagnostic["query_policy"]["passed"])

    def test_immutable_diagnostic_rescores_to_derived_v2_result(self) -> None:
        self.assertTrue(DEFAULT_SOURCE.is_file())
        self.assertEqual(__import__("hashlib").sha256(DEFAULT_SOURCE.read_bytes()).hexdigest(), SOURCE_SHA256)
        payload = rescore(DEFAULT_SOURCE)
        self.assertEqual(payload["live_scoring_revision"], 2)
        self.assertEqual(payload["source_diagnostic"]["sha256"], SOURCE_SHA256)
        self.assertEqual(payload["summary"]["writer_structural_semantic_pass"], 3)
        self.assertEqual(payload["summary"]["writer_output_schema_pass"], 3)
        self.assertEqual(payload["summary"]["production_gate_acceptance"], 0)
        self.assertEqual(payload["summary"]["model_calls"], 0)


if __name__ == "__main__":
    unittest.main()
