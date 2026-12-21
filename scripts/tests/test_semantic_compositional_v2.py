from __future__ import annotations

import json
import unittest

from run_live_semantic_v2 import LIVE_CASE_IDS, _load_cases, _report_payload
from runtime_config import PROJECT_ROOT
from holdout_firewall import protected_evaluation_access_enabled


class SemanticCompositionalV2Tests(unittest.TestCase):
    def test_public_corpus_has_required_size_and_metadata(self) -> None:
        self._assert_corpora({"natural_language_semantic_fuzz_v1.json": 200})

    @unittest.skipUnless(protected_evaluation_access_enabled(), "explicit protected evaluation only")
    def test_protected_corpus_has_required_size_and_metadata(self) -> None:
        self._assert_corpora({"natural_language_semantic_holdout_v1.json": 50})

    def _assert_corpora(self, expected: dict[str, int]) -> None:
        for name, count in expected.items():
            with self.subTest(name=name):
                path = PROJECT_ROOT / "benchmarks" / name
                payload = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(len(payload["cases"]), count)
                for case in payload["cases"]:
                    self.assertIn("typed_interpretation", case)
                    self.assertIn("spl_written", case)
                    self.assertIn("expected_disposition", case)
                    self.assertIn("preserved_constraints", case)
                    self.assertIn("live_execution_occurred", case)

    def test_live_seed_is_exactly_25_unique_public_questions(self) -> None:
        self.assertEqual(len(LIVE_CASE_IDS), 25)
        self.assertEqual(len(set(LIVE_CASE_IDS)), 25)
        cases = _load_cases()
        self.assertEqual(len(cases), 25)
        self.assertEqual(
            [str(case["id"]) for case in cases],
            list(LIVE_CASE_IDS),
        )

    def test_live_report_counts_rollout_outcomes(self) -> None:
        payload = _report_payload(
            [
                {
                    "passed": True,
                    "spl_written": True,
                    "live_execution_occurred": True,
                    "disposition": "execute",
                    "rollout_metrics": {
                        "repair_attempted": True,
                        "repair_success": True,
                        "false_block": False,
                        "unsafe_block": False,
                    },
                }
            ],
            "http://127.0.0.1:8787",
        )
        self.assertEqual(payload["summary"]["total"], 1)
        self.assertEqual(payload["summary"]["repair_success"], 1)
        self.assertEqual(payload["summary"]["false_blocks"], 0)


if __name__ == "__main__":
    unittest.main()
