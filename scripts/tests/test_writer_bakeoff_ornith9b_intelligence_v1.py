#!/usr/bin/env python3
"""Integrity tests for the Ornith 9B Writer Intelligence continuation."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
import unittest

import run_writer_bakeoff_ornith9b_intelligence_v1 as intelligence


class Ornith9BWriterIntelligenceV1Tests(unittest.TestCase):
    def test_native_artifact_is_reused_and_hash_locked(self) -> None:
        self.assertEqual(hashlib.sha256(intelligence.NATIVE_ARTIFACT.read_bytes()).hexdigest(), intelligence.NATIVE_ARTIFACT_SHA256)
        frozen = intelligence.verify_native_and_historical()
        self.assertEqual(frozen["native"]["aggregate"]["production_gate"], 22)
        self.assertTrue(frozen["corrected_gate"]["passed"])
        self.assertIn("OTHER_CLEAR_ARCHITECTURAL_ADVANTAGE_WITH_AT_LEAST_19_OVERALL", frozen["corrected_gate"]["reasons"])

    def test_exact_model_and_default_thinking(self) -> None:
        self.assertEqual(intelligence.CANDIDATE.resolved_tag, "hf.co/ornith-ai/Ornith-1.5-9B-GGUF:Q8_0")
        self.assertEqual(intelligence.CANDIDATE.digest, "4c5b5d17a0e9949ad1d3ad4579401e14dfc97a297b5690286d247acd01926579")
        self.assertEqual(intelligence.ornith.SERVING_PROFILE["thinking_control"], "default")

    def test_frozen_retrieval_identity_and_zero_embeddings(self) -> None:
        packets, archived_c, replay, _frozen = intelligence.ornith.verify_inputs()
        self.assertEqual(len(packets), 48)
        self.assertEqual(replay["identity"]["retrieval_selection_sha256"], intelligence.ornith.RETRIEVAL_SELECTION_SHA256)
        self.assertEqual(replay["identity"]["embedding_calls"], 0)
        self.assertEqual(len(archived_c["retrieval"]), 48)

    def test_append_only_outputs_exclude_native_and_original_manifest(self) -> None:
        self.assertEqual(set(intelligence.OUTPUTS), {"b", "c", "d", "manifest"})
        self.assertNotIn(intelligence.NATIVE_ARTIFACT, intelligence.OUTPUTS.values())
        self.assertNotIn(intelligence.NATIVE_MANIFEST, intelligence.OUTPUTS.values())
        self.assertIn("writer_intelligence_manifest", intelligence.OUTPUTS["manifest"].name)

    def test_no_native_35b_planner_reviewer_or_embedding_execution(self) -> None:
        source = Path(intelligence.__file__).read_text(encoding="utf-8")
        tree = ast.parse(source)
        names = {node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertNotIn("gather", names)
        self.assertNotIn("ThreadPoolExecutor", names)
        self.assertNotIn('mode="native"', source)
        self.assertNotIn("35b", source.lower())
        self.assertIn('"native": 0', source)
        self.assertIn('"planner": 0', source)
        self.assertIn('"reviewer": 0', source)
        self.assertIn('"embedding": 0', source)


if __name__ == "__main__":
    unittest.main()
