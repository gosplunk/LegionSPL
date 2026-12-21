#!/usr/bin/env python3
"""Integrity tests for the thinking-disabled Ornith 35B V2 bakeoff."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
import unittest

from ollama_client import build_ollama_chat_payload
import run_writer_bakeoff_ornith35_v2 as v2


class Ornith35V2Tests(unittest.TestCase):
    def test_exact_model_and_think_false_serving_profile(self) -> None:
        self.assertEqual(v2.CANDIDATE.resolved_tag, "hf.co/ornith-ai/Ornith-1.5-35B-A3B-GGUF:Q4_K_M")
        self.assertEqual(v2.CANDIDATE.digest, "e418857d056538b10aaffb08e62148e1841fed50ed8c0ba44b6d2de0036e332e")
        self.assertEqual(v2.SERVING_PROFILE["thinking_control"], "disabled")
        self.assertIs(v2.SERVING_PROFILE["top_level_think"], False)
        self.assertEqual(v2.SERVING_PROFILE["num_ctx"], 16_384)
        self.assertEqual(v2.SERVING_PROFILE["num_predict"], 4_096)
        self.assertEqual(v2.SERVING_PROFILE["keep_alive"], "10m")
        self.assertEqual(v2.SERVING_PROFILE["timeout_seconds"], 600)
        self.assertEqual(v2.SERVING_PROFILE["max_concurrency"], 1)

    def test_serialized_request_has_only_top_level_think_false(self) -> None:
        payload = build_ollama_chat_payload(
            model=v2.CANDIDATE.resolved_tag,
            system_prompt="system",
            user_text='{"task":"diagnostic"}',
            keep_alive="10m",
            thinking_control="disabled",
            generation_options={"num_ctx": 16_384, "num_predict": 4_096},
        )
        self.assertIs(payload["think"], False)
        self.assertNotIn("think", payload["options"])

    def test_exact_smoke_selection_and_write_once_outputs(self) -> None:
        self.assertEqual(v2.SMOKE_CASE_IDS, ("wb1-001", "wb1-017", "wb1-033", "wb1-048"))
        self.assertEqual(set(v2.OUTPUTS), {"smoke", "a", "b", "c", "d", "manifest"})
        self.assertEqual(len(set(v2.OUTPUTS.values())), 6)
        for path in v2.OUTPUTS.values():
            self.assertIn("ornith35_v2_", path.name)
        self.assertTrue(set(v2.OUTPUTS.values()).isdisjoint(set(v2.ornith.OUTPUTS.values())))

    def test_frozen_packet_and_retrieval_identity(self) -> None:
        packets, archived_c, replay, _frozen = v2.ornith.verify_inputs()
        self.assertEqual(len(packets), 48)
        self.assertEqual(replay["identity"]["retrieval_selection_sha256"], v2.ornith.RETRIEVAL_SELECTION_SHA256)
        self.assertEqual(replay["identity"]["embedding_calls"], 0)
        self.assertEqual(len(archived_c["retrieval"]), 48)

    def test_historical_artifacts_are_hash_locked(self) -> None:
        verified = v2.verify_historical()
        self.assertIn("ornith35_default_partial", verified)
        self.assertIn("granite30b_v3", verified)
        for key, (path, expected) in v2.HISTORICAL_ARTIFACTS.items():
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), expected, key)

    def test_no_upstream_inference_or_parallel_generation(self) -> None:
        source = Path(v2.__file__).read_text(encoding="utf-8")
        tree = ast.parse(source)
        names = {
            node.func.id for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        self.assertNotIn("gather", names)
        self.assertNotIn("ThreadPoolExecutor", names)
        self.assertIn('"planner": 0', source)
        self.assertIn('"reviewer": 0', source)
        self.assertIn('"embedding": 0', source)
        self.assertIn("LiveCallBudget(196)", source)


if __name__ == "__main__":
    unittest.main()
