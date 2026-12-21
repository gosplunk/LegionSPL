from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
import tempfile
import unittest

from advanced_composition_v1 import (
    ACCESS_CLASSIFICATION,
    FAMILY_IDS,
    TRAINING_EXCLUSION_CODE,
    build_cases,
    build_surface,
    load_generated_cases,
    score_candidate_local,
    sha256_file,
    validate_case,
    validate_surface,
    writer_score_adapter,
)
from run_advanced_composition_v1_parser_validation import compact_parser_result, run_parser_validation


class AdvancedCompositionV1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tempdir = tempfile.TemporaryDirectory()
        cls.output_dir = Path(cls.tempdir.name) / "advanced_composition_v1"
        cls.result = build_surface(cls.output_dir)
        cls.cases = load_generated_cases(cls.output_dir)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tempdir.cleanup()

    def test_exact_surface_shape(self) -> None:
        self.assertEqual(len(self.cases), 72)
        self.assertEqual(Counter(case["split"] for case in self.cases), {"dev": 48, "confirmation": 24})
        self.assertEqual(Counter(case["family"] for case in self.cases), {family: 6 for family in FAMILY_IDS})
        self.assertEqual(
            Counter(case["environment_scope"]["mode"] for case in self.cases),
            {"workspace_neutral": 36, "workspace_bound": 36},
        )
        self.assertGreater(len({case["composition"]["stage_count"] for case in self.cases}), 2)

    def test_schema_and_local_validator_accept_every_case(self) -> None:
        self.assertTrue(validate_surface(self.cases)["passed"])
        for case in self.cases:
            self.assertEqual(validate_case(case), [], case["id"])
            self.assertGreaterEqual(len(case["composition"]["grain_transitions"]), 2)
            self.assertTrue(case["composition"]["field_lifecycle"])

    def test_public_evaluation_only_training_exclusion(self) -> None:
        for case in self.cases:
            self.assertEqual(case["access_classification"], ACCESS_CLASSIFICATION)
            self.assertTrue(case["public"])
            self.assertTrue(case["evaluation_only"])
            self.assertFalse(case["training_eligible"])
            self.assertEqual(case["training_exclusion"]["code"], TRAINING_EXCLUSION_CODE)
            self.assertEqual(case["authorship"]["method"], "DETERMINISTIC_CODE_TEMPLATES_NO_LLM")

    def test_reference_queries_receive_full_local_oracle_score(self) -> None:
        for case in self.cases:
            candidate = {
                "query": case["reference"]["query"],
                "earliest_time": case["reference"]["earliest_time"],
                "latest_time": case["reference"]["latest_time"],
                "row_limit": case["reference"]["row_limit"],
            }
            score, notes = score_candidate_local(candidate, case)
            self.assertEqual((score, notes), (100, []), case["id"])
            writer_case = writer_score_adapter(case)
            self.assertEqual(writer_case["question"], case["question"])
            self.assertEqual(writer_case["expected_shape"], "table")
            self.assertIn("required_terms", writer_case)

    def test_contamination_checks_all_required_sources_and_dimensions(self) -> None:
        report = self.result["contamination"]
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["collision_count"], 0)
        self.assertEqual(
            set(report["comparison_dimensions"]),
            {"exact_nl", "normalized_nl", "exact_spl", "normalized_spl", "structural_spl"},
        )
        self.assertEqual(report["source_artifacts"]["public_writer_bakeoff_48"]["record_count"], 48)
        self.assertGreater(report["source_artifacts"]["v1_1_train"]["record_count"], 0)
        self.assertGreater(report["source_artifacts"]["v1_1_dev"]["record_count"], 0)

    def test_builder_is_byte_deterministic_and_hashes_match(self) -> None:
        before = {
            path.name: sha256_file(path)
            for path in self.output_dir.iterdir()
            if path.is_file()
        }
        rebuilt = build_surface(self.output_dir)
        after = {
            path.name: sha256_file(path)
            for path in self.output_dir.iterdir()
            if path.is_file()
        }
        self.assertEqual(before, after)
        manifest = json.loads((self.output_dir / "manifest.json").read_text(encoding="utf-8"))
        for name, digest in manifest["artifact_sha256"].items():
            self.assertEqual(sha256_file(self.output_dir / name), digest)
        self.assertEqual(sha256_file(self.output_dir / "manifest.json"), rebuilt["manifest_sha256"])

    def test_gold_truth_built_without_comparison_inputs(self) -> None:
        cases = build_cases()
        self.assertEqual(len(cases), 72)
        self.assertTrue(all(case["authorship"]["independent_of_compared_corpora"] for case in cases))

    def test_parser_output_is_credential_safe_and_aggregateable(self) -> None:
        raw = {
            "passed": True,
            "available": True,
            "status": "SPL_PARSE_PASSED",
            "reason_code": "SPL_PARSE_PASSED",
            "http_status": 200,
            "commands": ["search", "stats"],
            "auth_kind": "bearer",
            "messages": [{"type": "INFO", "text": "sensitive-value"}],
        }
        compact = compact_parser_result(self.cases[0], raw)
        self.assertNotIn("auth_kind", compact)
        self.assertNotIn("messages", compact)
        self.assertNotIn("sensitive-value", json.dumps(compact))

        def passing_parser(query: str) -> dict[str, object]:
            return {
                "passed": True,
                "available": True,
                "status": "SPL_PARSE_PASSED",
                "reason_code": "SPL_PARSE_PASSED",
                "http_status": 200,
                "commands": [part.strip().split()[0] for part in query.split("|")],
            }

        summary = run_parser_validation(self.output_dir, parser_runner=passing_parser)
        self.assertEqual(summary["total"], 72)
        self.assertEqual(summary["passed"], 72)
        self.assertTrue(summary["all_passed"])
        self.assertFalse(summary["credential_material_logged"])


if __name__ == "__main__":
    unittest.main()
