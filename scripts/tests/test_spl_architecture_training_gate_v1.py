#!/usr/bin/env python3
"""Focused deterministic tests for SPL architecture training gate V1."""
from __future__ import annotations

import copy
import stat
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import build_spl_architecture_training_gate_v1 as gate


class SplArchitectureTrainingGateV1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.decision = gate.build_decision()

    def test_authoritative_public_claims_reconcile(self) -> None:
        evidence = gate.load_and_reconcile_evidence()
        self.assertEqual(
            38, evidence["nine"]["aggregate"]["d_tf"]["production_gate"]
        )
        self.assertEqual(
            40, evidence["thirty_five"]["aggregate"]["d"]["production_gate"]
        )
        self.assertEqual("FAIL", evidence["a1"]["gate"]["decision"])
        self.assertEqual("FAIL", evidence["b2"]["gate"]["decision"])
        self.assertEqual("FAIL", evidence["c2"]["gate"]["decision"])

    def test_all_cited_source_hashes_match(self) -> None:
        self.assertEqual(
            dict(sorted(gate.SOURCE_HASHES.items())),
            gate.verify_source_hashes(),
        )

    def test_source_hash_drift_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source.json"
            source.write_text("{}\n", encoding="utf-8")
            expected = {"source.json": gate.sha256_file(source)}
            gate.verify_source_hashes(root, expected)
            source.write_text('{"drift":true}\n', encoding="utf-8")
            with self.assertRaisesRegex(
                gate.DecisionIntegrityError, "hash drift"
            ):
                gate.verify_source_hashes(root, expected)

    def test_verdict_matches_required_gate_matrix(self) -> None:
        gate.validate_decision(self.decision)
        self.assertEqual(gate.VERDICT_DEFER, self.decision["verdict"])
        statuses = {item["id"]: item["status"] for item in self.decision["gates"]}
        self.assertEqual(
            {
                "teacher_target_competence_demonstrated": "FAIL",
                "portable_interface_frozen_and_passed": "FAIL",
                "train_only_target_coverage_adequate": "FAIL",
                "no_training_architecture_reasonably_exhausted": "FAIL",
                "evaluation_baseline_and_confirmation_ready": "PASS",
                "forgetting_general_code_preservation_plan_ready": "NOT_TESTED",
                "single_3090_feasibility_demonstrated": "NOT_TESTED",
                "adapter_policy_authorized": "FAIL",
            },
            statuses,
        )
        inconsistent = copy.deepcopy(self.decision)
        inconsistent["verdict"] = gate.VERDICT_REVIEW
        inconsistent["scientific_justification_now"] = True
        with self.assertRaisesRegex(
            gate.DecisionIntegrityError, "verdict/gate inconsistency"
        ):
            gate.validate_decision(inconsistent)

    def test_training_authorization_is_rejected(self) -> None:
        unauthorized = copy.deepcopy(self.decision)
        unauthorized["training_authorized"] = True
        with self.assertRaisesRegex(
            gate.DecisionIntegrityError, "cannot authorize training"
        ):
            gate.validate_decision(unauthorized)

    def test_public_evaluation_training_eligibility_is_rejected(self) -> None:
        invalid = copy.deepcopy(self.decision)
        invalid["public_experiment_evidence"]["advanced_composition_v1"][
            "training_eligible"
        ] = True
        with self.assertRaisesRegex(
            gate.DecisionIntegrityError,
            "public evaluation cases became training-eligible",
        ):
            gate.validate_decision(invalid)

    def test_forbidden_evaluation_path_reference_is_rejected(self) -> None:
        forbidden = "benchmarks/" + "eval" + "21" + "_cases.json"
        with self.assertRaisesRegex(
            gate.DecisionIntegrityError, "forbidden evaluation path"
        ):
            gate.validate_no_forbidden_path_references(
                {"source_path": forbidden}
            )

    def test_feasibility_is_separate_from_justification(self) -> None:
        feasibility = self.decision["technical_feasibility"]
        self.assertEqual(
            "LIKELY_FEASIBLE_NOT_DEMONSTRATED", feasibility["assessment"]
        )
        self.assertEqual("DEFER", feasibility["scientific_justification"])
        self.assertEqual("NOT_AUTHORIZED", feasibility["authorization"])

    def test_model_centric_fail_closed_policy_is_preserved(self) -> None:
        policy = self.decision["architecture_policy"]
        self.assertTrue(policy["agent_smith_remains_model_centric"])
        self.assertTrue(policy["deterministic_grounding_preserved"])
        self.assertTrue(policy["fail_closed_validators_preserved"])
        self.assertTrue(policy["fail_closed_execution_preserved"])
        self.assertEqual(
            "REJECTED",
            policy["typed_composition_compiler_as_core_architecture"],
        )
        self.assertEqual("NOT_AUTHORIZED", policy["lora_qlora_peft"])

    def test_external_aggregate_has_no_local_source_claim(self) -> None:
        aggregate = self.decision["externally_supplied_aggregate_evidence"]
        self.assertEqual([], aggregate["local_source_artifacts"])
        self.assertFalse(aggregate["case_level_content_accessed"])
        self.assertEqual(0, aggregate["intermediate_evaluations"])
        self.assertEqual({"accepted": 59, "cases": 112}, aggregate["overall"])
        self.assertEqual({"accepted": 0, "cases": 52}, aggregate["tier_3"])

    def test_builder_payloads_are_byte_deterministic(self) -> None:
        first = gate.expected_payloads()
        second = gate.expected_payloads()
        self.assertEqual(first, second)
        self.assertEqual(
            gate.FROZEN_AT,
            gate.read_json(
                ROOT
                / "artifacts"
                / "benchmark"
                / "spl_architecture_training_gate_v1"
                / "decision.json"
            )["generated_at"],
        )

    def test_frozen_outputs_and_manifest_hashes_verify(self) -> None:
        hashes = gate.verify_outputs()
        self.assertEqual(set(gate.OUTPUT_NAMES), set(hashes))
        artifact_root = (
            ROOT
            / "artifacts"
            / "benchmark"
            / "spl_architecture_training_gate_v1"
        )
        for name in gate.OUTPUT_NAMES:
            mode = (artifact_root / name).stat().st_mode
            self.assertFalse(
                mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)
            )
        manifest = gate.read_json(artifact_root / "manifest.json")
        self.assertEqual(
            gate.SOURCE_HASHES, manifest["source_artifacts"]
        )
        self.assertEqual(
            hashes["decision.json"],
            manifest["generated_artifacts"]["decision.json"],
        )
        self.assertEqual(
            hashes["rationale.md"],
            manifest["generated_artifacts"]["rationale.md"],
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
