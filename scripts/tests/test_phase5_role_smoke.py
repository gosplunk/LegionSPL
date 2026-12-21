#!/usr/bin/env python3
from __future__ import annotations

import unittest

from run_phase5_role_smoke import (
    _is_live_reviewer_schema,
    _repair_characterization_cases,
    _repair_shape_check,
)


class Phase5RoleSmokeTests(unittest.TestCase):
    def test_summary_generation_has_deterministic_token_bound_below_role_ceiling(self) -> None:
        import langgraph_multi_model_soc as mm

        options = mm._summary_generation_options()
        self.assertEqual(options["temperature"], 0.0)
        self.assertEqual(options["seed"], 17)
        self.assertEqual(options["num_predict"], mm.SUMMARY_MAX_PREDICT_TOKENS)
        # The final-summary role includes reasoning models: a 512-token ceiling
        # can exhaust reasoning before any final answer. Keep a finite budget.
        self.assertLessEqual(options["num_predict"], 8192)
        self.assertGreaterEqual(options["num_predict"], 128)

    def test_reviewer_bypass_cannot_count_as_live_smoke_success(self) -> None:
        self.assertFalse(
            _is_live_reviewer_schema(
                {
                    "approved": True,
                    "revised_tool_args": {},
                    "issues": [],
                    "rationale": "non_security_profile_bypass",
                    "source": "security_review_skipped",
                }
            )
        )

    def test_live_reviewer_schema_requires_model_source_and_contract_keys(self) -> None:
        self.assertTrue(
            _is_live_reviewer_schema(
                {
                    "approved": True,
                    "revised_tool_args": {},
                    "issues": [],
                    "rationale": "validated",
                    "source": "security_reviewer_model",
                }
            )
        )
        self.assertFalse(_is_live_reviewer_schema({"source": "security_reviewer_model"}))

    def test_repair_characterization_is_bounded_and_protected_data_free(self) -> None:
        cases = _repair_characterization_cases()
        self.assertEqual(len(cases), 7)
        self.assertEqual(len({case["id"] for case in cases}), 7)
        self.assertFalse(any("eval21" in str(case).casefold() or "holdout" in str(case).casefold() for case in cases))

    def test_repair_shape_checks_cover_dimension_alias_syntax_predicate_and_projection(self) -> None:
        valid = 'search index="linux" method="POST" | stats count as request_count by host | fields host request_count'
        for check in ("dimension", "alias", "syntax", "predicate", "projection"):
            self.assertTrue(_repair_shape_check(valid, check)[0], check)
        self.assertFalse(_repair_shape_check('search index="linux" | stats count', "dimension")[0])


if __name__ == "__main__":
    unittest.main()
