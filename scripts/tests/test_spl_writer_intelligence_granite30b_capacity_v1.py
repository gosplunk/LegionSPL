from __future__ import annotations

import ast
import hashlib
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path: sys.path.insert(0, str(SCRIPTS))

import run_spl_writer_intelligence_granite30b_capacity_v1 as ceiling


class Granite30BCapacityCeilingTests(unittest.TestCase):
    def test_exact_model_and_frozen_control(self):
        self.assertEqual(ceiling.MODEL, "granite4.2:30b")
        self.assertEqual(ceiling.ENDPOINT, "http://192.0.2.173:11434")
        self.assertEqual(ceiling.PROMPT_SHA256, "4cace8fdef64e46dcce84b1837b267b5fa501bbec3e88bfdc01d32fc794b20b1")
        self.assertEqual(ceiling.LIVE_SCORING_REVISION, 2)
        self.assertEqual(hashlib.sha256(ceiling.CAPACITY8_MANIFEST.read_bytes()).hexdigest(), ceiling.CAPACITY8_MANIFEST_SHA256)

    def test_replay_identity_and_frozen_retrieval(self):
        packets, archived_b, archived_c, replay, frozen = ceiling.verify_inputs()
        self.assertEqual(len(packets), 48)
        self.assertEqual(archived_b["retrieval"], archived_c["retrieval"])
        self.assertEqual(replay["identity"]["b_payload_matches"], 48)
        self.assertEqual(replay["identity"]["c_payload_matches"], 48)
        self.assertFalse(replay["identity"]["retrieval_reexecuted"])
        self.assertEqual(frozen["capacity8"]["common_provenance"]["input_identity"]["retrieval_selection_sha256"], replay["identity"]["retrieval_selection_sha256"])

    def test_no_retrieval_or_embedding_execution(self):
        tree = ast.parse(Path(ceiling.__file__).read_text(encoding="utf-8"))
        called = {node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertNotIn("prepare_retrievals", called)
        self.assertNotIn("OllamaEmbeddingProvider", called)
        self.assertNotIn("WriterKnowledgeRetriever", called)

    def test_four_distinct_write_once_outputs(self):
        self.assertEqual(set(ceiling.OUTPUTS), {"a", "b", "c", "d", "manifest"})
        self.assertEqual(len(set(ceiling.OUTPUTS.values())), 5)

    def test_single_repair_attempt(self):
        source = Path(ceiling.__file__).read_text(encoding="utf-8")
        self.assertIn('"maximum_attempts": 1', source)
        self.assertIn('role="repair"', source)
        self.assertNotIn("granite4.2:3b", source)


if __name__ == "__main__": unittest.main()
