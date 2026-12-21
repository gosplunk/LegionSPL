#!/usr/bin/env python3
"""Focused no-model integrity tests for C1/C2 defect review and repair."""

from __future__ import annotations

from collections import Counter
import copy
import unittest

import run_validated_spl_composition_c1_c2_v1 as c12


class ValidatedCompositionC1C2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pre = c12.verify_no_model_prerequisites()
        cls.public_by_id = {str(row["id"]): row for row in cls.pre["public_cases"]}

    def test_frozen_b2_and_source_identities(self) -> None:
        self.assertEqual(48, self.pre["b2_baseline"]["strict_advanced_cases"])
        self.assertEqual(0, self.pre["b2_baseline"]["strict_advanced_acceptance"])
        self.assertEqual(384, c12.read_json(c12.MEMORY_MANIFEST_PATH)["counts"]["record_count"])
        self.assertEqual(c12.EXPECTED_B2_RESULTS_SHA256, c12.sha256_file(c12.B2_RESULTS_PATH))
        self.assertEqual(c12.EXPECTED_B2_RUNNER_SHA256, c12.sha256_file(c12.ROOT / "scripts/run_validated_spl_composition_b1_b2_v1.py"))

    def test_selection_is_deterministic_balanced_and_gold_independent(self) -> None:
        selected = self.pre["selected"]
        self.assertEqual(24, len(selected))
        self.assertEqual({2}, set(Counter(row["family"] for row in selected).values()))
        self.assertEqual(12, len({row["family"] for row in selected}))
        self.assertEqual(selected, c12.deterministic_stratified_selection(self.pre["selection_rows"]))
        self.assertFalse(any(c12._contains_forbidden_evaluation_key(row) for row in selected))
        self.assertTrue(all(set(row) == {"case_id", "family", "failure_class", "rank_sha256"} for row in selected))

    def test_review_schema_accepts_localized_report(self) -> None:
        case_id = self.pre["selected"][0]["case_id"]
        report = {
            "case_id": case_id,
            "decision": "repair",
            "defects": [{
                "defect_class": "aggregation/function error",
                "stage_indices": [3],
                "affected_commands": ["stats"],
                "affected_fields": ["acv1_event_count"],
                "localized_evidence": ["The event cardinality aggregate uses the wrong function form."],
                "minimal_repair_constraints": ["Change only the aggregate function and preserve its alias."],
            }],
            "preserve_constraints": list(c12.PRESERVE_CONSTRAINTS),
        }
        self.assertEqual(report, c12.validate_review_response(report, case_id))

    def test_review_schema_rejects_replacement_spl_and_extra_keys(self) -> None:
        case_id = self.pre["selected"][0]["case_id"]
        report = {
            "case_id": case_id,
            "decision": "repair",
            "defects": [{
                "defect_class": "missing/wrong stage",
                "stage_indices": [2],
                "affected_commands": ["stats"],
                "affected_fields": [],
                "localized_evidence": ["search index=example | stats count"],
                "minimal_repair_constraints": ["Replace the pipeline."],
            }],
            "preserve_constraints": list(c12.PRESERVE_CONSTRAINTS),
        }
        with self.assertRaises(c12.C12IntegrityError):
            c12.validate_review_response(report, case_id)
        no_action = {
            "case_id": case_id,
            "decision": "no-actionable-defect",
            "defects": [],
            "preserve_constraints": list(c12.PRESERVE_CONSTRAINTS),
            "replacement_spl": "",
        }
        with self.assertRaises(c12.C12IntegrityError):
            c12.validate_review_response(no_action, case_id)

    def test_writer_schema_is_exact_and_bounded(self) -> None:
        case_id = self.pre["selected"][0]["case_id"]
        baseline = self.pre["baselines"][case_id]["raw_response"]
        validated = c12.validate_writer_response(baseline)
        self.assertEqual("splunk_run_query", validated["selected_tool"])
        invalid = copy.deepcopy(validated)
        invalid["tool_args"]["row_limit"] = 201
        with self.assertRaises(c12.C12IntegrityError):
            c12.validate_writer_response(invalid)
        invalid = copy.deepcopy(validated)
        invalid["legacy_query"] = ""
        with self.assertRaises(c12.C12IntegrityError):
            c12.validate_writer_response(invalid)

    def test_model_payloads_exclude_evaluation_keys(self) -> None:
        selected = self.pre["selected"][0]
        case_id = selected["case_id"]
        public_case = self.public_by_id[case_id]
        packet = self.pre["packets"][case_id]
        baseline = self.pre["baselines"][case_id]["raw_response"]
        baseline_validation = self.pre["baseline_validations"][case_id]
        review_payload = c12.build_review_payload(public_case, packet, baseline, baseline_validation)
        self.assertFalse(c12._contains_forbidden_evaluation_key(review_payload))
        report = {
            "case_id": case_id,
            "decision": "repair",
            "defects": [{
                "defect_class": "missing/wrong stage",
                "stage_indices": [2],
                "affected_commands": ["eval"],
                "affected_fields": [],
                "localized_evidence": ["A requested derivation stage is absent before aggregation."],
                "minimal_repair_constraints": ["Insert only the supported derivation before aggregation."],
            }],
            "preserve_constraints": list(c12.PRESERVE_CONSTRAINTS),
        }
        repair_payload = c12.build_repair_payload(
            public_case=public_case,
            packet=packet,
            baseline_candidate=baseline,
            baseline_validation=baseline_validation,
            sketch=self.pre["sketches"][case_id],
            memory_packet=c12.b2._memory_packet(self.pre["traces"][case_id]["selected"]),
            review=report,
        )
        self.assertFalse(c12._contains_forbidden_evaluation_key(repair_payload))
        self.assertNotIn("composition_sketch", review_payload)
        self.assertIn("composition_sketch", repair_payload)

    def test_fail_closed_promotion_rejects_time_regression(self) -> None:
        selected = self.pre["selected"][0]
        case_id = selected["case_id"]
        public_case = self.public_by_id[case_id]
        packet = self.pre["packets"][case_id]
        baseline = c12.validate_writer_response(self.pre["baselines"][case_id]["raw_response"])
        changed = copy.deepcopy(baseline)
        changed["tool_args"]["earliest_time"] = "-30d"
        repaired = c12.deterministic_validation(
            public_case=public_case,
            packet=packet,
            candidate=changed,
            sketch=self.pre["sketches"][case_id],
        )
        locality = c12.stage_locality(baseline["tool_args"]["query"], changed["tool_args"]["query"])
        decision = c12.promotion_decision(self.pre["baseline_validations"][case_id], repaired, locality)
        self.assertFalse(decision["promote"])
        self.assertFalse(decision["checks"]["all_production_contract_output_safety_checks"])
        self.assertFalse(decision["gold_or_reference_consulted"])

    def test_stage_locality_bounds_rewrites(self) -> None:
        baseline = "search index=x | eval a=1 | stats count as n by a | table a n"
        local = "search index=x | eval a=2 | stats count as n by a | table a n"
        rewrite = "search index=x | rex field=_raw x | spath | mvexpand y | eventstats count | stats avg(z) as q | sort q | table q"
        self.assertTrue(c12.stage_locality(baseline, local)["passed"])
        self.assertFalse(c12.stage_locality(baseline, rewrite)["passed"])

    def test_preregistration_fixes_gate_budget_and_regression_fallback(self) -> None:
        prereg = c12.build_preregistration(self.pre)
        self.assertEqual(24, prereg["call_budget"]["reviewer_calls_exact"])
        self.assertEqual(24, prereg["call_budget"]["repair_calls_maximum"])
        self.assertEqual(48, prereg["call_budget"]["core_model_calls_maximum"])
        self.assertEqual(10, prereg["gate"]["eligible_selected_conversion_count_minimum"])
        self.assertEqual(5, prereg["gate"]["full_frozen_48_advanced_acceptance_gain_minimum"])
        self.assertEqual(0, prereg["regression_check"]["frozen_b2_previously_passing_candidates"])
        self.assertEqual(0, prereg["regression_check"]["extra_model_calls"])
        self.assertFalse(prereg["case_eligibility"]["per_case_gold_scores_used_for_selection"])

    def test_results_integrity_when_present(self) -> None:
        if not c12.RESULTS_PATH.exists() and not c12.MANIFEST_PATH.exists():
            self.skipTest("write-once inference artifacts do not exist yet")
        verified = c12.verify_results()
        self.assertEqual("PASS", verified["status"])
        self.assertLessEqual(verified["model_calls"], 48)


if __name__ == "__main__":
    unittest.main(verbosity=2)
