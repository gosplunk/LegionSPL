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

import run_spl_writer_intelligence_granite30b_capacity_v3 as v3


class Granite30BCapacityV3Tests(unittest.TestCase):
    def test_exact_model_and_think_false_profile(self) -> None:
        self.assertEqual(v3.runner.MODEL, "granite4.2:30b")
        self.assertEqual(v3.runner.MODEL_DIGEST, "be22829aa92aad40153c3b2cfd628269ac9281967e74c44d96750568a5af8ed4")
        self.assertEqual(v3.SERVING_PROFILE["thinking_control"], "disabled")
        self.assertIs(v3.SERVING_PROFILE["top_level_think"], False)
        self.assertEqual(v3.SERVING_PROFILE["num_ctx"], 16_384)
        self.assertEqual(v3.SERVING_PROFILE["num_predict"], 4_096)
        self.assertEqual(v3.SERVING_PROFILE["keep_alive"], "10m")
        self.assertEqual(v3.SERVING_PROFILE["max_concurrency"], 1)

    def test_frozen_inputs_and_retrieval_are_unchanged(self) -> None:
        packets, _b, c, replay, _frozen = v3.runner.v1.verify_inputs()
        self.assertEqual(len(packets), 48)
        self.assertEqual(replay["identity"]["retrieval_selection_sha256"], "9f764610dcf854186cb7c5930bf7971e8dd2754d1608dfbe8b16688cec28b542")
        proof = v3.runner.context_budget_proof(packets, c["retrieval"])
        self.assertTrue(proof["passed"])

    def test_v3_outputs_are_write_once_and_do_not_overlap_prior_versions(self) -> None:
        outputs = v3.OUTPUTS
        self.assertEqual(set(outputs), {"serving", "smoke", "a", "b", "c", "d", "manifest"})
        self.assertEqual(len(set(outputs.values())), 7)
        for path in outputs.values():
            self.assertIn("granite30b_v3_", path.name)
        self.assertTrue(set(outputs.values()).isdisjoint(set(v3.runner.v1.OUTPUTS.values())))

    def test_prior_artifacts_are_hash_verified(self) -> None:
        for key in ("granite30b_v2_serving", "granite30b_v2_manifest", "broad_writer_bakeoff_manifest", "starcoder2_bakeoff_manifest"):
            self.assertIn(key, v3.PRIOR_ARTIFACTS)
            path, expected = v3.PRIOR_ARTIFACTS[key]
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), expected)

    def test_serial_execution_and_dual_circuit_breakers(self) -> None:
        source = Path(v3.runner.__file__).read_text(encoding="utf-8")
        tree = ast.parse(source)
        names = {node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertNotIn("gather", names)
        self.assertNotIn("ThreadPoolExecutor", names)
        self.assertIn("ServingRegression", names)
        self.assertIn("unusable_response_circuit_breaker", source)

    def test_smoke_ids_are_exactly_frozen_selection(self) -> None:
        self.assertEqual(v3.runner.SMOKE_CASE_IDS, ("wb1-001", "wb1-017", "wb1-033", "wb1-048"))


if __name__ == "__main__":
    unittest.main()
