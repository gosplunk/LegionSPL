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

import run_spl_writer_intelligence_granite30b_capacity_v2 as v2


class Granite30BCapacityV2Tests(unittest.TestCase):
    def test_exact_model_endpoint_and_serving_profile(self):
        self.assertEqual(v2.MODEL, "granite4.2:30b")
        self.assertEqual(v2.ENDPOINT, "http://192.0.2.173:11434")
        self.assertEqual(v2.SERVING_PROFILE["num_ctx"], 16_384)
        self.assertEqual(v2.SERVING_PROFILE["num_predict"], 4_096)
        self.assertEqual(v2.SERVING_PROFILE["keep_alive"], "10m")
        self.assertEqual(v2.SERVING_PROFILE["timeout_seconds"], 600)
        self.assertEqual(v2.SERVING_PROFILE["max_concurrency"], 1)
        self.assertEqual(v2.SERVING_PROFILE["transport_circuit_breaker"], 2)

    def test_v1_artifacts_are_immutable(self):
        verified = v2.verify_v1_immutable()
        self.assertEqual(set(verified), {"a", "b", "c", "d", "manifest"})
        for key, (path, expected) in v2.V1_ARTIFACTS.items():
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), expected, key)

    def test_context_budget_has_headroom_for_generation_and_repair(self):
        packets, _b, c, _replay, _frozen = v2.v1.verify_inputs()
        proof = v2.context_budget_proof(packets, c["retrieval"])
        self.assertTrue(proof["passed"])
        self.assertLess(proof["input_plus_output_tokens"], v2.SERVING_PROFILE["num_ctx"])
        self.assertLess(proof["repair_worst_case_tokens"], v2.SERVING_PROFILE["num_ctx"])

    def test_smoke_selection_is_deterministic_and_balanced(self):
        self.assertEqual(v2.SMOKE_CASE_IDS, ("wb1-001", "wb1-017", "wb1-033", "wb1-048"))
        packets, _b, _c, _replay, _frozen = v2.v1.verify_inputs()
        by_id = {packet["case"]["id"]: packet for packet in packets}
        self.assertEqual([by_id[case_id]["case"]["tier"] for case_id in v2.SMOKE_CASE_IDS], [1, 2, 3, 3])

    def test_request_sets_all_bounded_runtime_options(self):
        source = Path(v2.__file__).read_text(encoding="utf-8")
        for required in ('"num_ctx"', '"num_predict"', '"keep_alive"', '"temperature"', '"seed"'):
            self.assertIn(required, source)
        self.assertIn('trust_env=False', source)

    def test_full_run_is_sequential_and_has_circuit_breaker(self):
        tree = ast.parse(Path(v2.__file__).read_text(encoding="utf-8"))
        names = {node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertNotIn("gather", names)
        self.assertNotIn("ThreadPoolExecutor", names)
        self.assertNotIn("ProcessPoolExecutor", names)
        self.assertIn("ServingRegression", names)

    def test_no_retrieval_or_embedding_execution(self):
        tree = ast.parse(Path(v2.__file__).read_text(encoding="utf-8"))
        names = {node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertNotIn("prepare_retrievals", names)
        self.assertNotIn("OllamaEmbeddingProvider", names)
        self.assertNotIn("WriterKnowledgeRetriever", names)

    def test_write_once_v2_artifacts_do_not_overlap_v1(self):
        self.assertEqual(set(v2.OUTPUTS), {"serving", "smoke", "a", "b", "c", "d", "manifest"})
        self.assertEqual(len(set(v2.OUTPUTS.values())), 7)
        self.assertTrue(set(v2.OUTPUTS.values()).isdisjoint(set(v2.v1.OUTPUTS.values())))


if __name__ == "__main__":
    unittest.main()
