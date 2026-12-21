from __future__ import annotations

import unittest
from unittest.mock import patch

from semantic_disposition import (
    AUTHORITY_BLOCK,
    BOUNDED_RECOVERY,
    CLARIFICATION_REQUIRED,
    EXECUTE,
    HARD_BLOCK,
    PASS,
    SAFETY_BLOCK,
    SEMANTIC_CONTRADICTION,
    UNPROVEN_WARNING,
    classify_semantic_disposition,
    semantic_disposition_mode,
)


class SemanticDispositionTests(unittest.TestCase):
    def test_unresolved_role_is_recoverable_not_a_safety_block(self) -> None:
        result = classify_semantic_disposition(
            ["SEMANTIC_ROLE_UNRESOLVED:authentication_outcome"],
            field_strategy={
                "roles": {
                    "authentication_outcome": {
                        "classification": "regex_fallback",
                        "candidate_fields": [],
                    }
                }
            },
        )
        self.assertEqual(result["disposition"], BOUNDED_RECOVERY)
        self.assertEqual(result["hard_blocks"], [])
        self.assertEqual(
            result["role_recovery"]["authentication_outcome"],
            "extract",
        )

    def test_binding_intent_and_composition_gaps_are_recoverable(self) -> None:
        for failure in (
            "SEMANTIC_BINDING_UNRESOLVED:dest_port",
            "REQUIRED_FIELD_MISSING:src_ip",
            "INTENT_MISMATCH:network_flow_summary",
            "COMPOSITION_LINK_MISSING:host_to_apache",
        ):
            with self.subTest(failure=failure):
                result = classify_semantic_disposition([failure])
                self.assertEqual(result["disposition"], BOUNDED_RECOVERY)
                self.assertEqual(result["hard_blocks"], [])

    def test_recoverable_gap_becomes_clarification_after_recovery(self) -> None:
        result = classify_semantic_disposition(
            ["REQUIRED_PREDICATE_MISSING:user:alice"],
            after_recovery=True,
        )
        self.assertEqual(result["disposition"], CLARIFICATION_REQUIRED)
        self.assertFalse(result["final_query_allowed"])

    def test_bounded_scope_proof_limit_is_a_warning_not_a_safety_block(self) -> None:
        result = classify_semantic_disposition(
            ["INTENT_SCOPE_UNPROVEN:post_aggregation_filter"],
            after_recovery=True,
        )
        self.assertEqual(result["disposition"], CLARIFICATION_REQUIRED)
        self.assertEqual(result["hard_blocks"], [])
        self.assertTrue(result["can_probe"])
        self.assertFalse(result["final_query_allowed"])
        self.assertEqual(result["guardrail_disposition"], UNPROVEN_WARNING)
        self.assertTrue(result["candidate_display_allowed"])
        self.assertFalse(result["candidate_execution_allowed"])
        self.assertTrue(result["candidate_repair_needed"])

    def test_supported_read_only_constructs_need_population_proof_before_final_execution(self) -> None:
        findings = [
            "INTENT_SCOPE_UNPROVEN:tstats",
            "INTENT_SCOPE_UNPROVEN:pre_aggregation_eval",
            "INTENT_SCOPE_UNPROVEN:pre_aggregation_rex",
            "INTENT_SCOPE_UNPROVEN:pre_aggregation_sort",
            "INTENT_SCOPE_UNPROVEN:unsupported_selection_expression",
        ]
        result = classify_semantic_disposition(findings)
        self.assertEqual(result["guardrail_disposition"], UNPROVEN_WARNING)
        self.assertEqual(result["candidate_warning_reasons"], findings)
        self.assertFalse(result["candidate_execution_allowed"])
        self.assertTrue(result["candidate_repair_needed"])
        self.assertTrue(result["can_probe"])

    def test_authority_violation_wins_over_unproven_warning(self) -> None:
        result = classify_semantic_disposition(
            [
                "INTENT_SCOPE_UNPROVEN:tstats",
                "EXPLICIT_INDEX_LOCK_VIOLATED:expected=foo:actual=bar",
            ]
        )
        self.assertEqual(result["guardrail_disposition"], AUTHORITY_BLOCK)
        self.assertFalse(result["candidate_execution_allowed"])
        self.assertIn("INTENT_SCOPE_UNPROVEN:tstats", result["candidate_warning_reasons"])

    def test_concrete_missing_dimension_is_semantic_contradiction(self) -> None:
        result = classify_semantic_disposition(["REQUIRED_DIMENSION_MISSING:state"])
        self.assertEqual(result["guardrail_disposition"], SEMANTIC_CONTRADICTION)
        self.assertTrue(result["candidate_display_allowed"])
        self.assertFalse(result["candidate_execution_allowed"])
        self.assertTrue(result["candidate_repair_needed"])

    def test_destructive_policy_failure_is_safety_block(self) -> None:
        result = classify_semantic_disposition(["policy:blocked_command:delete"])
        self.assertEqual(result["guardrail_disposition"], SAFETY_BLOCK)
        self.assertFalse(result["candidate_execution_allowed"])

    def test_fully_proven_candidate_is_pass(self) -> None:
        result = classify_semantic_disposition([])
        self.assertEqual(result["guardrail_disposition"], PASS)
        self.assertTrue(result["candidate_execution_allowed"])
        self.assertFalse(result["candidate_repair_needed"])

    def test_explicit_scope_and_safety_failures_remain_hard_blocks(self) -> None:
        for failure in (
            "EXPLICIT_INDEX_LOCK_VIOLATED",
            "dataset:sourcetype_scope_mismatch:expected=a:actual=b",
            "policy:blocked_command:delete",
            "TIME_EXPRESSION_UNSUPPORTED:conflicting_time_expressions",
            "CONFLICTING_LITERAL:http_status:404:500",
        ):
            with self.subTest(failure=failure):
                result = classify_semantic_disposition([failure])
                self.assertEqual(result["disposition"], HARD_BLOCK)
                self.assertIn(failure, result["hard_blocks"])

    def test_genuine_scope_ambiguity_requests_clarification(self) -> None:
        for failure in (
            "MULTI_DATASET_SCOPE_UNRESOLVED",
            "RATIO_NUMERATOR_SEMANTICS_UNRESOLVED",
        ):
            with self.subTest(failure=failure):
                result = classify_semantic_disposition([failure])
                self.assertEqual(
                    result["disposition"],
                    CLARIFICATION_REQUIRED,
                )
                self.assertFalse(result["candidate_execution_allowed"])

    def test_unknown_and_missing_derivation_are_proof_gaps_not_safety_claims(self):
        for failure in ['REQUIRED_DERIVATION_MISSING:bucket_epoch:epoch_bucket', 'new_verifier_unrecognized_form']:
            with self.subTest(failure=failure):
                result=classify_semantic_disposition([failure])
                self.assertEqual(result['guardrail_disposition'],UNPROVEN_WARNING)
                self.assertEqual(result['disposition'],BOUNDED_RECOVERY)
                self.assertEqual(result['safety_blocks'],[])
                self.assertTrue(result['candidate_display_allowed'])
                self.assertTrue(result['can_probe'])
                self.assertFalse(result['candidate_execution_allowed'])
                self.assertTrue(result['candidate_repair_needed'])
                terminal=classify_semantic_disposition([failure],after_recovery=True)
                self.assertEqual(terminal['disposition'],CLARIFICATION_REQUIRED)
                self.assertFalse(terminal['final_query_allowed'])

    def test_native_field_and_order_mismatches_are_semantic_not_unsafe(self):
        for failure in ['INTENT_SCOPE_FIELD_CASE_MISMATCH:sourceip',
                        'REQUIRED_SORT_FIELD_MISSING:Sources',
                        'REQUIRED_NUMERIC_SORT_MISSING:DestinationPort',
                        'EXACT_OUTPUT_SCHEMA_MISMATCH',
                        'REQUIRED_SORT_PRECEDENCE_MISSING']:
            with self.subTest(failure=failure):
                result=classify_semantic_disposition([failure])
                self.assertEqual(result['guardrail_disposition'],SEMANTIC_CONTRADICTION)
                self.assertEqual(result['safety_blocks'],[])
                self.assertTrue(result['candidate_repair_needed'])
                self.assertFalse(result['candidate_execution_allowed'])

    def test_empty_failures_execute(self) -> None:
        self.assertEqual(
            classify_semantic_disposition([])["disposition"],
            EXECUTE,
        )

    def test_rollout_mode_defaults_to_prefer_and_is_bounded(self) -> None:
        with patch.dict("os.environ", {}, clear=True):
            self.assertEqual(semantic_disposition_mode(), "prefer")
        with patch.dict(
            "os.environ",
            {"AGTSMITH_SEMANTIC_DISPOSITION_MODE": "invalid"},
            clear=True,
        ):
            self.assertEqual(semantic_disposition_mode(), "prefer")


if __name__ == "__main__":
    unittest.main()
