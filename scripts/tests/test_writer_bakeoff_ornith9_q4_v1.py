#!/usr/bin/env python3
"""Guardrails for the Ornith 9B Q4 two-profile quantization study."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
import unittest

from ollama_client import build_ollama_chat_payload
import run_writer_bakeoff_ornith9_q4_v1 as q4


class Ornith9Q4V1Tests(unittest.TestCase):
    def test_exact_candidate(self) -> None:
        self.assertEqual(q4.CANDIDATE.resolved_tag, "hf.co/ornith-ai/Ornith-1.5-9B-GGUF:Q4_K_M")
        self.assertEqual(q4.CANDIDATE.digest, "580b55f1a756c5c133c1164373e658676113187de07908c5dd3acaca5cfefdd1")

    def test_profiles_are_separate_and_exact(self) -> None:
        self.assertEqual(q4.BASE_PROFILE["num_ctx"], 16_384)
        self.assertEqual(q4.BASE_PROFILE["num_predict"], 4_096)
        self.assertEqual(q4.BASE_PROFILE["keep_alive"], "10m")
        self.assertEqual(q4.BASE_PROFILE["timeout_seconds"], 600)
        self.assertEqual(q4.BASE_PROFILE["max_concurrency"], 1)
        default = build_ollama_chat_payload(
            model="model", system_prompt="system", user_text="user", keep_alive="10m",
            thinking_control="default", generation_options={"num_ctx": 16_384},
        )
        disabled = build_ollama_chat_payload(
            model="model", system_prompt="system", user_text="user", keep_alive="10m",
            thinking_control="disabled", generation_options={"num_ctx": 16_384},
        )
        self.assertNotIn("think", default)
        self.assertIs(disabled["think"], False)
        self.assertNotIn("think", disabled["options"])

    def test_smoke_and_outputs_are_exact_and_append_only(self) -> None:
        self.assertEqual(q4.SMOKE_CASE_IDS, ("wb1-001", "wb1-017", "wb1-033", "wb1-048"))
        self.assertEqual(len(set(q4.OUTPUTS.values())), len(q4.OUTPUTS))
        self.assertTrue(set(q4.OUTPUTS.values()).isdisjoint(set(q4.ornith.OUTPUTS.values())))
        self.assertTrue(set(q4.OUTPUTS.values()).isdisjoint(set(q4.ornith35.OUTPUTS.values())))

    def test_frozen_inputs_and_retrieval(self) -> None:
        packets, archived_c, replay, _frozen = q4.ornith.verify_inputs()
        self.assertEqual(len(packets), 48)
        self.assertEqual(replay["identity"]["retrieval_selection_sha256"], q4.ornith.RETRIEVAL_SELECTION_SHA256)
        self.assertEqual(replay["identity"]["embedding_calls"], 0)
        self.assertEqual(len(archived_c["retrieval"]), 48)

    def test_q8_and_ornith35_references_are_hash_locked(self) -> None:
        for path, expected in (
            (q4.Q8_NATIVE, q4.Q8_NATIVE_SHA256),
            (q4.Q8_SKILL, q4.Q8_SKILL_SHA256),
            (q4.ORNITH35_MANIFEST, q4.ORNITH35_MANIFEST_SHA256),
        ):
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), expected)

    def test_quality_thresholds(self) -> None:
        preserved = {"production_gate": 32, "tier_production_gate": {"3": 10}, "unsupported_invention_count": 2}
        acceptable = {"production_gate": 29, "tier_production_gate": {"3": 9}, "unsupported_invention_count": 3}
        degraded = {"production_gate": 28, "tier_production_gate": {"3": 8}, "unsupported_invention_count": 0}
        self.assertEqual(q4.quality_classification(preserved), "Q4_QUALITY_PRESERVED")
        self.assertEqual(q4.quality_classification(acceptable), "Q4_QUALITY_ACCEPTABLE")
        self.assertEqual(q4.quality_classification(degraded), "Q4_QUALITY_DEGRADED")

    def test_no_parallel_or_upstream_inference(self) -> None:
        source = Path(q4.__file__).read_text(encoding="utf-8")
        tree = ast.parse(source)
        names = {node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertNotIn("gather", names)
        self.assertNotIn("ThreadPoolExecutor", names)
        self.assertIn('"planner": 0', source)
        self.assertIn('"reviewer": 0', source)
        self.assertIn('"embedding": 0', source)
        self.assertIn("LiveCallBudget(390)", source)


if __name__ == "__main__":
    unittest.main()
