from __future__ import annotations

import ast
from collections import Counter
import json
import os
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import build_spl_specialization_holdout_v1 as holdout
from holdout_firewall import HoldoutLeakageError, assert_training_source_path_allowed
from spl_specialization_schema import assert_public_path
from spl_specialization_holdout_v1_schema import validate_case_shape, validate_workspace_shape


class IndependentAuthoringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workspaces = holdout.build_workspaces()
        cls.blueprints = holdout.build_blueprints(cls.workspaces)

    def test_no_training_generator_dependency(self) -> None:
        proof = holdout.authoring_dependency_proof()
        self.assertEqual(proof["status"], "PASS")
        self.assertEqual(proof["forbidden_imports"], 0)
        for path in (ROOT / "scripts/build_spl_specialization_holdout_v1.py", ROOT / "scripts/spl_specialization_holdout_v1_schema.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            imported = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(alias.name.split(".")[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module.split(".")[0])
            self.assertTrue(imported.isdisjoint(holdout.FORBIDDEN_GENERATOR_MODULES))

    def test_fresh_workspace_namespace_and_count(self) -> None:
        self.assertEqual(len(self.workspaces), 24)
        self.assertEqual(len({row["workspace_id"] for row in self.workspaces}), 24)
        for row in self.workspaces:
            self.assertFalse(validate_workspace_shape(row))
            self.assertTrue(row["workspace_id"].startswith("shv1-ws-"))
            self.assertFalse(row["provenance"]["customer_data"])

    def test_target_distribution_and_known_weaknesses(self) -> None:
        self.assertEqual(len(self.blueprints), 120)
        self.assertEqual(Counter(row["tier"] for row in self.blueprints), Counter({1: 24, 2: 36, 3: 60}))
        tags = Counter(tag for row in self.blueprints for tag in set(row["capability_tags"]))
        for name in ("eval_case", "eventstats_ratio", "timechart", "macro_ratio"):
            self.assertGreaterEqual(tags[name], 6)

    def test_all_candidates_pass_offline_gates_and_overlap_firewall(self) -> None:
        accepted, rejected, _workspaces, _smoke = holdout.build_candidates(run_parser=False)
        self.assertEqual(len(accepted), 120)
        self.assertEqual(rejected, [])
        self.assertTrue(all(case["roundtrip_validation"]["accepted"] for case in accepted))
        self.assertTrue(all(case["local_validation"]["passed"] for case in accepted))
        self.assertTrue(all(case["workspace_validation"]["passed"] for case in accepted))
        self.assertTrue(all(case["policy_validation"]["passed"] for case in accepted))
        self.assertTrue(all(case["training_overlap_status"]["exact_overlap_clear"] for case in accepted))
        report = holdout.structural_report(accepted)
        self.assertGreaterEqual(report["novel_structural_percentage"], 50.0)
        self.assertGreaterEqual(report["tier3_novel_structural_percentage"], 70.0)


class TrainingAccessTrapTests(unittest.TestCase):
    def test_all_training_loaders_fail_closed(self) -> None:
        path = ROOT / "artifacts/protected/spl_specialization_holdout_v1/spl_specialization_holdout_v1_cases.jsonl"
        for asset in ("training_corpus_builder", "sft_data_loader", "dapt_data_loader", "generic_training_source_importer"):
            with self.subTest(asset=asset):
                with self.assertRaises(HoldoutLeakageError):
                    assert_training_source_path_allowed(path, asset_name=asset)

    def test_generic_importer_blocks_before_resolve_or_read(self) -> None:
        path = ROOT / "artifacts/protected/spl_specialization_holdout_v1/spl_specialization_holdout_v1_cases.jsonl"
        with mock.patch.object(Path, "resolve", side_effect=AssertionError("filesystem access attempted")) as resolve:
            with self.assertRaises(HoldoutLeakageError):
                assert_public_path(path)
            resolve.assert_not_called()


@unittest.skipUnless((holdout.OUT_DIR / "spl_specialization_holdout_v1_seal.json").is_file(), "sealed holdout not generated")
class GeneratedHoldoutTests(unittest.TestCase):
    def test_seal_and_case_integrity(self) -> None:
        check = holdout.verify_holdout_seal(authorized=True)
        self.assertEqual(check["status"], "PASS")
        self.assertGreaterEqual(check["case_count"], 96)
        self.assertLessEqual(check["case_count"], 120)

    def test_generated_cases_remain_valid_without_exposing_contents(self) -> None:
        path = holdout.OUT_DIR / "spl_specialization_holdout_v1_cases.jsonl"
        cases = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
        distribution = Counter(case["tier"] for case in cases)
        self.assertEqual(distribution[1], 24)
        self.assertEqual(distribution[2], 36)
        self.assertGreaterEqual(distribution[3], 36)
        self.assertGreaterEqual(len(cases), 96)
        self.assertTrue(all(not validate_case_shape(case) for case in cases))
        self.assertTrue(all(case["parser_validation"]["status"] in {"SPLUNK_PARSE_VALIDATED", "SPLUNK_PARSE_ENVIRONMENT_DEPENDENCY"} for case in cases))
        self.assertTrue(all(case["seal_status"] == "FROZEN_PRE_BASELINE" for case in cases))

    def test_authoring_artifacts_are_secret_free(self) -> None:
        report = json.loads((holdout.OUT_DIR / "spl_specialization_holdout_v1_secret_scan.json").read_text(encoding="utf-8"))
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["configured_secret_exact_matches"], 0)
        self.assertEqual(report["private_key_or_certificate_matches"], 0)


@unittest.skipUnless(holdout.PUBLIC_SUMMARY.is_file(), "baseline not generated")
class GeneratedBaselineTests(unittest.TestCase):
    def test_safe_public_summary_has_no_case_content(self) -> None:
        summary = json.loads(holdout.PUBLIC_SUMMARY.read_text(encoding="utf-8"))
        self.assertGreaterEqual(summary["case_count"], 96)
        self.assertLessEqual(summary["case_count"], 120)
        self.assertFalse(summary["contains_case_content"])
        self.assertFalse(summary["contains_gold_spl"])
        self.assertFalse(summary["contains_individual_failure_details"])

    def test_baseline_did_not_change_holdout_seal(self) -> None:
        before = holdout.verify_holdout_seal(authorized=True)
        summary = json.loads(holdout.PUBLIC_SUMMARY.read_text(encoding="utf-8"))
        self.assertEqual(before["seal_sha256"], summary["seal_hash"])


if __name__ == "__main__":
    unittest.main()
