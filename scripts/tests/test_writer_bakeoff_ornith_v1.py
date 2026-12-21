#!/usr/bin/env python3
"""Deterministic integrity tests for Ornith 1.5 Writer Bakeoff V1."""

from __future__ import annotations

import ast
from collections import Counter
import hashlib
from pathlib import Path
import unittest

import run_writer_bakeoff_ornith_v1 as ornith


class OrnithWriterBakeoffV1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.packets, cls.archived_c, cls.replay, _frozen = ornith.verify_inputs()

    def test_exact_requested_candidates_only(self) -> None:
        self.assertEqual(
            [(candidate.requested_identity, candidate.resolved_tag) for candidate in ornith.CANDIDATES],
            [
                ("Ornith-1.5-9B-GGUF:Q8_0", "hf.co/ornith-ai/Ornith-1.5-9B-GGUF:Q8_0"),
                ("Ornith-1.5-35B-A3B-GGUF:Q4_K_M", "hf.co/ornith-ai/Ornith-1.5-35B-A3B-GGUF:Q4_K_M"),
            ],
        )

    def test_frozen_corpus_prompt_packets_and_retrieval(self) -> None:
        self.assertEqual(len(self.packets), 48)
        self.assertEqual(Counter(packet["case"]["tier"] for packet in self.packets), Counter({1: 16, 2: 16, 3: 16}))
        self.assertEqual(ornith.CORPUS_SHA256, "f2a0215c6f9db1f9cc01c3d3d5abcd4f9b7a5abd521913913e559931f564efe2")
        self.assertEqual(ornith.PROMPT_SHA256, "4cace8fdef64e46dcce84b1837b267b5fa501bbec3e88bfdc01d32fc794b20b1")
        self.assertEqual(self.replay["identity"]["retrieval_selection_sha256"], ornith.RETRIEVAL_SELECTION_SHA256)
        self.assertEqual(self.replay["identity"]["embedding_calls"], 0)
        self.assertTrue(all(packet["case"]["evidence"]["mode"] == "RAG_SIMULATED_EVIDENCE_PACKET" for packet in self.packets if packet["case"]["tier"] == 2))

    def test_historical_artifacts_are_hash_locked(self) -> None:
        verified = ornith.verify_historical_artifacts()
        self.assertEqual(len(verified), 5)
        for record in verified.values():
            path = ornith.ROOT / record["path"]
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), record["sha256"])

    def test_stage2_gate_is_predeclared_and_not_one_case_noise(self) -> None:
        base = {
            "production_gate": 19,
            "tier_production_gate": {"2": 6, "3": 1},
            "contract_retention": {"rate": 0.90},
            "unsupported_invention_count": 5,
        }
        self.assertFalse(ornith.stage2_gate(base)["passed"])
        self.assertTrue(ornith.stage2_gate(base | {"production_gate": 24})["passed"])
        self.assertTrue(ornith.stage2_gate(base | {"tier_production_gate": {"2": 6, "3": 5}})["passed"])
        self.assertTrue(ornith.stage2_gate(base | {"contract_retention": {"rate": 0.98}, "unsupported_invention_count": 5})["passed"])
        observed_ornith_9b = {
            "production_gate": 22,
            "tier_production_gate": {"2": 8, "3": 1},
            "contract_retention": {"rate": 262 / 266},
            "unsupported_invention_count": 2,
        }
        gate = ornith.stage2_gate(observed_ornith_9b)
        self.assertTrue(gate["passed"])
        self.assertIn("OTHER_CLEAR_ARCHITECTURAL_ADVANTAGE_WITH_AT_LEAST_19_OVERALL", gate["reasons"])

    def test_serving_profile_is_bounded_serial_and_default_thinking(self) -> None:
        profile = ornith.SERVING_PROFILE
        self.assertEqual(profile["num_ctx"], 16_384)
        self.assertEqual(profile["num_predict"], 4_096)
        self.assertEqual(profile["keep_alive"], "10m")
        self.assertEqual(profile["max_concurrency"], 1)
        self.assertEqual(profile["temperature"], 0.0)
        self.assertEqual(profile["seed"], 17)
        self.assertEqual(profile["thinking_control"], "default")

    def test_no_parallelism_model_adapter_or_upstream_calls(self) -> None:
        source = Path(ornith.__file__).read_text(encoding="utf-8")
        tree = ast.parse(source)
        names = {node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertNotIn("gather", names)
        self.assertNotIn("ThreadPoolExecutor", names)
        self.assertNotIn("build_index", source)
        self.assertIn('"planner": 0', source)
        self.assertIn('"reviewer": 0', source)
        self.assertIn('"embedding": 0', source)

    def test_outputs_are_new_and_write_once(self) -> None:
        self.assertEqual(len(set(ornith.OUTPUTS.values())), 9)
        self.assertTrue(all("writer_bakeoff_ornith_v1" in str(path) for path in ornith.OUTPUTS.values()))


if __name__ == "__main__":
    unittest.main()
