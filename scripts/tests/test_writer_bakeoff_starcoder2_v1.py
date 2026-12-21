#!/usr/bin/env python3
"""Deterministic integrity tests for StarCoder2 Writer Bakeoff V1."""

from __future__ import annotations

from collections import Counter
import hashlib
import unittest

from run_public_adversarial_spl_challenge import LIVE_SCORING_REVISION
from run_writer_bakeoff_v1 import CORPUS, CORPUS_SHA256, PROMPT_SHA256, score_response
from run_writer_bakeoff_starcoder2_v1 import (
    BROAD_MANIFEST,
    BROAD_MANIFEST_SHA256,
    CANDIDATES,
    MEANINGFUL_ACCEPTANCE_FLOOR,
    MEANINGFUL_SEMANTIC_FLOOR,
    rotated_order,
    verify_frozen_inputs,
)


class StarCoder2WriterBakeoffV1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.broad, cls.corpus, cls.packets = verify_frozen_inputs()

    def test_frozen_corpus_and_broad_manifest_are_unchanged(self) -> None:
        self.assertEqual(hashlib.sha256(CORPUS.read_bytes()).hexdigest(), CORPUS_SHA256)
        self.assertEqual(hashlib.sha256(BROAD_MANIFEST.read_bytes()).hexdigest(), BROAD_MANIFEST_SHA256)
        self.assertEqual(len(self.corpus["cases"]), 48)
        self.assertEqual(Counter(case["tier"] for case in self.corpus["cases"]), Counter({1: 16, 2: 16, 3: 16}))

    def test_candidate_set_is_exact_and_starcoder2_only(self) -> None:
        self.assertEqual(
            [model for _key, model, _label in CANDIDATES],
            [
                "starcoder2:3b",
                "starcoder2:7b-q4_K_M",
                "starcoder2:15b-q2_K",
                "starcoder2:15b-instruct-v0.1-q2_K",
            ],
        )

    def test_prompt_packets_settings_and_scoring_match_frozen_bakeoff(self) -> None:
        self.assertEqual(self.broad["writer_prompt_sha256"], PROMPT_SHA256)
        self.assertEqual(self.broad["live_scoring_revision"], LIVE_SCORING_REVISION, 2)
        actual = {packet["case"]["id"]: packet["packet_hashes"] for packet in self.packets}
        self.assertEqual(actual, self.broad["packet_identity"])
        self.assertTrue(all(packet["case"]["evidence"]["mode"] == "RAG_SIMULATED_EVIDENCE_PACKET" for packet in self.packets if packet["case"]["tier"] == 2))
        self.assertTrue(all(not packet["payload"].get("canonical_template_query") for packet in self.packets))

    def test_case_major_rotation_is_balanced(self) -> None:
        positions: Counter[tuple[str, int]] = Counter()
        for case_index in range(48):
            order = rotated_order(case_index)
            self.assertEqual({key for key, _model, _label in order}, {item[0] for item in CANDIDATES})
            for position, (key, _model, _label) in enumerate(order):
                positions[(key, position)] += 1
        self.assertEqual(set(positions.values()), {12})

    def test_meaningful_improvement_is_not_one_case(self) -> None:
        self.assertEqual(MEANINGFUL_ACCEPTANCE_FLOOR, 24)
        self.assertEqual(MEANINGFUL_SEMANTIC_FLOOR, 24)

    def test_frozen_reference_candidates_still_pass_scoring_v2(self) -> None:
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
                self.assertTrue(scored["production_gate"]["accepted"], scored)


if __name__ == "__main__":
    unittest.main()
