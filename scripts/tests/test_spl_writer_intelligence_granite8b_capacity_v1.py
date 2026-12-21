from __future__ import annotations

import ast
import hashlib
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import run_spl_writer_intelligence_granite8b_capacity_v1 as capacity


class Granite8BCapacityControlTests(unittest.TestCase):
    def test_frozen_historical_inputs(self):
        verified = capacity.verify_historical()
        self.assertEqual(len(verified), 10)
        for name, (path, expected) in capacity.HISTORICAL.items():
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), expected, name)

    def test_exact_model_prompt_endpoint_and_scorer(self):
        self.assertEqual(capacity.MODEL, "granite4.2:8b")
        self.assertEqual(capacity.ENDPOINT, "http://192.0.2.173:11434")
        self.assertEqual(capacity.PROMPT_SHA256, "4cace8fdef64e46dcce84b1837b267b5fa501bbec3e88bfdc01d32fc794b20b1")
        self.assertEqual(capacity.LIVE_SCORING_REVISION, 2)

    def test_archived_retrieval_and_packet_replay_is_identical(self):
        packets, archived_b, archived_c, replay = capacity.replay_inputs()
        self.assertEqual(len(packets), 48)
        self.assertEqual(archived_b["retrieval"], archived_c["retrieval"])
        identity = replay["identity"]
        self.assertEqual(identity["status"], "IDENTICAL_MODEL_INDEPENDENT_INPUTS")
        self.assertEqual(identity["b_payload_matches"], 48)
        self.assertEqual(identity["c_payload_matches"], 48)
        self.assertEqual(identity["a8_base_payload_matches"], 48)
        self.assertFalse(identity["retrieval_reexecuted"])
        self.assertEqual(identity["embedding_calls"], 0)

    def test_capacity_runner_does_not_build_or_retrieve(self):
        tree = ast.parse(Path(capacity.__file__).read_text(encoding="utf-8"))
        imported = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, (ast.Import, ast.ImportFrom))
            for alias in node.names
        }
        self.assertNotIn("WriterKnowledgeRetriever", imported)
        self.assertNotIn("OllamaEmbeddingProvider", imported)
        names = {node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertNotIn("prepare_retrievals", names)

    def test_repair_is_single_attempt_and_uses_same_model(self):
        source = Path(capacity.__file__).read_text(encoding="utf-8")
        self.assertIn('"maximum_attempts": 1', source)
        self.assertIn('role="repair"', source)
        self.assertNotIn("granite4.2:3b", source)

    def test_new_outputs_are_distinct_from_historical(self):
        old = {path.resolve() for path, _ in capacity.HISTORICAL.values()}
        self.assertTrue(all(path.resolve() not in old for path in capacity.OUTPUTS.values()))


if __name__ == "__main__":
    unittest.main()
