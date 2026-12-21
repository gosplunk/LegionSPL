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

import run_spl_writer_intelligence_granite8b_thinkfalse_parity_v2 as parity


class Granite8BThinkFalseParityV2Tests(unittest.TestCase):
    def test_exact_model_and_30b_matching_serving_profile(self) -> None:
        self.assertEqual(parity.MODEL, "granite4.2:8b")
        self.assertEqual(parity.MODEL_DIGEST, "f586c02fdecdf151b656207c339aa003997345774a41768bac1fd6d2fb85913b")
        profile = parity.SERVING_PROFILE
        self.assertEqual(profile["thinking_control"], "disabled")
        self.assertIs(profile["top_level_think"], False)
        self.assertEqual(profile["num_ctx"], 16_384)
        self.assertEqual(profile["num_predict"], 4_096)
        self.assertEqual(profile["keep_alive"], "10m")
        self.assertEqual(profile["timeout_seconds"], 600)
        self.assertEqual(profile["max_concurrency"], 1)
        self.assertEqual(profile["temperature"], 0.0)
        self.assertEqual(profile["seed"], 17)

    def test_frozen_inputs_and_retrieval_identity(self) -> None:
        packets, _b, c, replay, _frozen = parity.runner.v1.verify_inputs()
        self.assertEqual(len(packets), 48)
        self.assertEqual(replay["identity"]["retrieval_selection_sha256"], "9f764610dcf854186cb7c5930bf7971e8dd2754d1608dfbe8b16688cec28b542")
        self.assertEqual(replay["identity"]["embedding_calls"], 0)
        self.assertTrue(parity.runner.context_budget_proof(packets, c["retrieval"])["passed"])

    def test_prior_artifacts_are_hash_verified(self) -> None:
        for path, expected in parity.PRIOR_ARTIFACTS.values():
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), expected)

    def test_outputs_are_new_write_once_paths(self) -> None:
        self.assertEqual(set(parity.OUTPUTS), {"a", "b", "c", "d", "manifest"})
        self.assertEqual(len(set(parity.OUTPUTS.values())), 5)
        for path in parity.OUTPUTS.values():
            self.assertIn("granite8b_thinkfalse_parity_v2_", path.name)
        self.assertTrue(set(parity.OUTPUTS.values()).isdisjoint(set(parity.runner.capacity8.OUTPUTS.values())))

    def test_serial_execution_and_dual_circuit_breakers(self) -> None:
        source = Path(parity.__file__).read_text(encoding="utf-8")
        tree = ast.parse(source)
        names = {node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertNotIn("gather", names)
        self.assertNotIn("ThreadPoolExecutor", names)
        self.assertIn("consecutive_transport_failures", source)
        self.assertIn("consecutive_unusable_responses", source)

    def test_no_qualification_smoke_planner_or_embedding_calls(self) -> None:
        source = Path(parity.__file__).read_text(encoding="utf-8")
        self.assertNotIn("generic_qualification_payload(", source)
        self.assertNotIn("SMOKE_CASE_IDS", source)
        self.assertIn('"planner": 0', source)
        self.assertIn('"embedding": 0', source)


if __name__ == "__main__":
    unittest.main()
