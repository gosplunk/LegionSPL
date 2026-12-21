#!/usr/bin/env python3
"""Deterministic Writer Model Comparison V1 harness tests."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from run_writer_model_comparison_v1 import (
    CASE_IDS,
    EXPECTED_PROMPT_SHA256,
    SOURCE_DIAGNOSTIC,
    _read_json,
    _earliest_failure,
    _earliest_failure_from_scored_row,
    build_replay_cases,
    granite_reference_payload,
    run_candidate,
)


class WriterModelComparisonV1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = _read_json(SOURCE_DIAGNOSTIC)
        cls.replay = build_replay_cases(cls.source)

    def test_all_eight_packets_reproduce_frozen_granite_hashes(self) -> None:
        self.assertEqual([item["case"]["id"] for item in self.replay], list(CASE_IDS))
        for item in self.replay:
            self.assertEqual(item["source_provenance"]["system_packet_sha256"], EXPECTED_PROMPT_SHA256)
            self.assertEqual(
                item["packet_manifest"],
                item["source_case"]["writer_packet_authority"]["packet_manifest"],
            )
            self.assertEqual(item["anchor"]["status"], "ABSENT")

    def test_model_independent_inputs_are_nonempty_and_case_specific(self) -> None:
        hashes = [item["model_independent_input_sha256"] for item in self.replay]
        self.assertEqual(len(set(hashes)), 8)
        self.assertTrue(all(len(value) == 64 for value in hashes))

    def test_granite_reference_is_reused_without_inference(self) -> None:
        role = self.source["live_configured_model_evidence"]["model_role_map"]["writer"]
        inventory = {
            "models": {
                "granite4:3b": {
                    "configured_model": "granite4:3b",
                    "resolved_model": "granite4:3b",
                    "digest": role["digest"],
                    "size": role["size"],
                }
            }
        }
        payload = granite_reference_payload(self.source, self.replay, inventory)
        self.assertEqual(payload["model_calls"], 0)
        self.assertEqual(payload["aggregate"]["production_gate"], 0)
        self.assertEqual(payload["aggregate"]["structural_semantic"], 1)
        self.assertEqual(payload["aggregate"]["output_schema"], 5)

    def test_failure_taxonomy_uses_production_normalized_candidate(self) -> None:
        diagnostic = {
            "normalized_writer_candidate": {
                "tool_args": {"query": "search index=fixture | stats count"}
            },
            "response_schema": {"passed": True},
            "query_policy": {"passed": True},
            "semantic": {
                "passed": True,
                "structural_components": {
                    "dataset_scope": True,
                    "measure_function": True,
                    "measure_field": True,
                    "dimension": True,
                    "output_schema": True,
                },
            },
            "production_gate": {"accepted": True},
        }
        self.assertEqual(_earliest_failure(diagnostic), "PASS")

    def test_persisted_score_taxonomy_can_be_corrected_without_model_calls(self) -> None:
        row = {
            "query_present": True,
            "response_schema": {"passed": True},
            "query_policy": {"passed": True},
            "structural_components": {
                "dataset_scope": True,
                "measure_function": False,
                "measure_field": False,
                "dimension": True,
                "output_schema": True,
            },
            "semantic": {"passed": False},
            "production_gate": {"accepted": False},
        }
        self.assertEqual(
            _earliest_failure_from_scored_row(row),
            "WRITER_MEASURE_FUNCTION_ERROR",
        )

    def test_candidate_lane_makes_only_eight_writer_calls(self) -> None:
        calls: list[dict] = []

        def fake_live_call(**kwargs):
            kwargs["budget"].take()
            calls.append(kwargs)
            return {
                "selected_tool": "splunk_run_query",
                "tool_args": {
                    "query": "",
                    "earliest_time": "-7d",
                    "latest_time": "now",
                    "row_limit": 100,
                },
            }

        with patch("run_writer_model_comparison_v1._live_call", side_effect=fake_live_call):
            payload = run_candidate(
                candidate_name="test_model",
                model_tag="test-model:latest",
                model={
                    "resolved_model": "test-model:latest",
                    "digest": "a" * 64,
                    "size": 1,
                },
                replay_cases=self.replay,
            )
        self.assertEqual(len(calls), 8)
        self.assertTrue(all(call["role"] == "writer" for call in calls))
        self.assertEqual(payload["writer_calls"], 8)
        self.assertEqual(payload["planner_calls"], 0)
        self.assertEqual(payload["repair_calls"], 0)
        self.assertEqual(payload["reviewer_calls"], 0)


if __name__ == "__main__":
    unittest.main()
