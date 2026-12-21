#!/usr/bin/env python3
from __future__ import annotations

import unittest

from run_phase5_prompt_rag_eval import evaluate_context_variant


class Phase5PromptRagEvalTests(unittest.TestCase):
    def test_compact_runner_is_offline_and_holdout_safe(self) -> None:
        report = evaluate_context_variant(split="train", variant="compact", max_cases=2)
        self.assertEqual(report["scenario_count"], 2)
        self.assertEqual(report["model_calls"], 0)
        self.assertFalse(report["protected_eval21_accessed"])
        self.assertEqual(report["metrics"]["budget_failures"], 0)

    def test_protected_split_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "protected_split_forbidden"):
            evaluate_context_variant(split="holdout", variant="compact", max_cases=1)

    def test_compact_variant_is_smaller_than_full_on_same_cases(self) -> None:
        full = evaluate_context_variant(split="train", variant="full", max_cases=3)
        compact = evaluate_context_variant(split="train", variant="compact", max_cases=3)
        self.assertLess(
            compact["metrics"]["median_total_chars"],
            full["metrics"]["median_total_chars"],
        )


if __name__ == "__main__":
    unittest.main()
