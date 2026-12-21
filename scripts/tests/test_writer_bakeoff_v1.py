#!/usr/bin/env python3
"""Deterministic tests for Broad SPL Writer Bakeoff V1."""

from __future__ import annotations

from collections import Counter
import copy
import hashlib
import json
import unittest

from run_writer_bakeoff_v1 import (
    CANDIDATES,
    CORPUS,
    CORPUS_SHA256,
    PROMPT_SHA256,
    build_packets,
    load_frozen_corpus,
    score_oracle,
    score_response,
)


class WriterBakeoffV1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.corpus = load_frozen_corpus()
        cls.packets = build_packets(cls.corpus)

    def test_corpus_is_frozen_and_balanced(self) -> None:
        self.assertEqual(hashlib.sha256(CORPUS.read_bytes()).hexdigest(), CORPUS_SHA256)
        cases = self.corpus["cases"]
        self.assertEqual(len(cases), 48)
        self.assertEqual(Counter(case["tier"] for case in cases), Counter({1: 16, 2: 16, 3: 16}))
        self.assertEqual(len({case["id"] for case in cases}), 48)

    def test_candidate_set_is_exact(self) -> None:
        self.assertEqual(
            [item[1] for item in CANDIDATES],
            [
                "granite4.2:3b",
                "granite4.2:8b",
                "phi4-mini:3.8b-q4_K_M",
                "codegemma:7b-instruct-q3_K_M",
            ],
        )

    def test_packets_share_prompt_schema_and_do_not_leak_references(self) -> None:
        self.assertEqual(len(self.packets), 48)
        self.assertTrue(all(packet["packet_hashes"]["system_sha256"] == PROMPT_SHA256 for packet in self.packets))
        self.assertEqual(len({packet["packet_hashes"]["schema_sha256"] for packet in self.packets}), 1)
        self.assertEqual(len({packet["packet_hashes"]["model_independent_input_sha256"] for packet in self.packets}), 48)
        for packet in self.packets:
            reference = packet["case"]["oracle"]["reference_validation_query"].casefold()
            self.assertNotIn(reference, json.dumps(packet["payload"], sort_keys=True).casefold())
            self.assertFalse(packet["payload"].get("canonical_template_query"))

    def test_public_workspace_and_advanced_coverage(self) -> None:
        tier_two = [case for case in self.corpus["cases"] if case["tier"] == 2]
        tier_three = [case for case in self.corpus["cases"] if case["tier"] == 3]
        self.assertEqual(sum(case["evidence"]["mode"] == "RAG_SIMULATED_EVIDENCE_PACKET" for case in tier_two), 16)
        self.assertGreaterEqual(sum(bool(case["approved_plan"]["normalizations"]) for case in tier_two), 12)
        self.assertGreaterEqual(sum(len(case["oracle"]["required_commands"]) >= 3 for case in tier_three), 8)
        commands = {command for case in self.corpus["cases"] for command in case["oracle"]["required_commands"]}
        self.assertTrue(
            {"search", "stats", "timechart", "bin", "sort", "head", "eval", "where", "rex", "spath", "lookup", "eventstats", "streamstats", "tstats", "fields", "table"}.issubset(commands)
        )

    def test_every_reference_query_passes_frozen_structural_oracle(self) -> None:
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                scored = score_oracle(
                    case,
                    {
                        "query": case["oracle"]["reference_validation_query"],
                        "earliest_time": case["oracle"]["required_time"]["earliest"],
                        "latest_time": case["oracle"]["required_time"]["latest"],
                    },
                )
                self.assertTrue(scored["structural_semantic_passed"], scored)
                self.assertTrue(scored["output_schema_passed"], scored)
                self.assertEqual(scored["unsupported_invention_count"], 0, scored)

    def test_every_reference_candidate_passes_current_policy_parser_and_gate(self) -> None:
        for packet in self.packets:
            case = packet["case"]
            raw = {
                "selected_tool": "splunk_run_query",
                "tool_args": {
                    "query": case["oracle"]["reference_validation_query"],
                    "earliest_time": case["oracle"]["required_time"]["earliest"],
                    "latest_time": case["oracle"]["required_time"]["latest"],
                    "row_limit": 200,
                },
            }
            with self.subTest(case=case["id"]):
                scored = score_response(packet, raw)
                self.assertTrue(scored["response_schema"]["passed"], scored)
                self.assertTrue(scored["query_policy"]["passed"], scored)
                self.assertTrue(scored["parser"]["passed"], scored)
                self.assertTrue(scored["production_gate"]["accepted"], scored)

    def test_wrong_scope_function_field_dimension_output_and_invention_fail(self) -> None:
        case = copy.deepcopy(next(item for item in self.corpus["cases"] if item["id"] == "wb1-006"))
        base = case["oracle"]["reference_validation_query"]
        args = {
            "earliest_time": case["oracle"]["required_time"]["earliest"],
            "latest_time": case["oracle"]["required_time"]["latest"],
        }
        mutations = {
            "scope": base.replace("index=core_auth", "index=invented"),
            "function": base.replace("latest(_time)", "max(_time)"),
            "field": base.replace("latest(_time)", "latest(event_time)"),
            "dimension": base.replace(" by user", " by host").replace("table user", "table host"),
            "output": base.replace("as last_seen", "as other_output").replace("table user last_seen", "table user other_output"),
            "invention": base.replace(" by user", " by user invented_field").replace("table user last_seen", "table user last_seen invented_field"),
        }
        for component, query in mutations.items():
            with self.subTest(component=component):
                scored = score_oracle(case, {**args, "query": query})
                self.assertFalse(
                    scored["structural_semantic_passed"] and scored["output_schema_passed"],
                    scored,
                )


if __name__ == "__main__":
    unittest.main()
