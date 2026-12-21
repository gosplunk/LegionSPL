"""Integrity tests for the informational public adversarial SPL challenge."""

from __future__ import annotations

import json
import hashlib
from copy import deepcopy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from public_adversarial_challenge_schema import (  # noqa: E402
    ADJUDICATION_R2_COUNT,
    ADJUDICATION_R2_SHA256,
    ADJUDICATION_R3_COUNT,
    ADJUDICATION_R3_SHA256,
    CASE_COUNT,
    CORPUS_SHA256,
    ERRATA_COUNT,
    ERRATA_R1_SHA256,
    EXPECTED_DISPOSITION_COUNTS,
    EXPECTED_DOMAIN_COUNTS,
    EXPECTED_SHAPE_COUNTS,
    ChallengeSchemaError,
    apply_adjudication_revision_2,
    apply_adjudication_revision_3,
    apply_reviewed_errata,
    assert_frozen_baseline,
    distribution_summary,
    load_adjudication_chain,
    load_and_apply_reviewed_errata,
    load_challenge_corpus,
    validate_challenge_payload,
)
from public_validation_guard import protected_access_trap  # noqa: E402
from run_public_adversarial_spl_challenge import (  # noqa: E402
    DEFAULT_CORPUS,
    DEFAULT_BASELINE,
    DEFAULT_ERRATA,
    DEFAULT_ERRATA_R1,
    DEFAULT_ERRATA_R2,
    DEFAULT_ERRATA_R3,
    LAYER_NAMES,
    LiveCallBudget,
    ModelCallBudgetExceeded,
    _aggregate_live_model_results,
    _live_call,
    _reference_plan,
    evaluate_live_case,
    evaluate_offline_case,
    run_benchmark,
)


class PublicAdversarialChallengeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.corpus = load_challenge_corpus(DEFAULT_CORPUS)
        (
            cls.revision_1_corpus,
            cls.revision_2_corpus,
            cls.adjudicated_corpus,
            cls.chain_metadata,
        ) = load_adjudication_chain(
            cls.corpus,
            DEFAULT_ERRATA_R1,
            DEFAULT_ERRATA_R2,
            DEFAULT_ERRATA_R3,
        )
        cls.errata_metadata = cls.chain_metadata["revision_1"]
        cls.errata_payload = json.loads(DEFAULT_ERRATA.read_text(encoding="utf-8"))
        cls.revision_2_payload = json.loads(DEFAULT_ERRATA_R2.read_text(encoding="utf-8"))
        cls.revision_3_payload = json.loads(DEFAULT_ERRATA_R3.read_text(encoding="utf-8"))
        cls.report = run_benchmark(
            mode="offline",
            slice_name="all",
            timeout=1,
            max_model_calls=1,
        )

    def test_corpus_has_exact_reviewed_distributions(self) -> None:
        summary = distribution_summary(self.corpus)
        self.assertEqual(len(self.corpus.cases), CASE_COUNT)
        self.assertEqual(summary["domains"], EXPECTED_DOMAIN_COUNTS)
        self.assertEqual(summary["primary_shapes"], EXPECTED_SHAPE_COUNTS)
        self.assertEqual(summary["dispositions"], EXPECTED_DISPOSITION_COUNTS)
        self.assertEqual(summary["live_core"], 30)
        self.assertEqual(summary["evidence_adversarial"], 24)
        self.assertEqual(len({case["id"] for case in self.corpus.cases}), CASE_COUNT)
        self.assertTrue(all(case["review_status"] == "reviewed" for case in self.corpus.cases))
        self.assertTrue(all(case["oracle_source"] == "hand_authored_synthetic" for case in self.corpus.cases))

    def test_initial_offline_baseline_is_frozen_to_reviewed_corpus(self) -> None:
        baseline = json.loads(DEFAULT_BASELINE.read_text(encoding="utf-8"))
        digest = hashlib.sha256(DEFAULT_CORPUS.read_bytes()).hexdigest()
        self.assertEqual(baseline["corpus_sha256"], digest)
        self.assertEqual(digest, CORPUS_SHA256)
        self.assertEqual(assert_frozen_baseline(DEFAULT_BASELINE), "e7ddd64920cd5d99f1ff7efb3a67a9f4cd93919c5a842d251b51836e111e92b7")
        self.assertEqual(baseline["case_count"], CASE_COUNT)
        self.assertEqual(baseline["summary"]["strict_pass"], 47)
        self.assertEqual(baseline["summary"]["failed"], 73)
        self.assertEqual(
            {item["id"] for item in baseline["cases"]},
            {item["id"] for item in self.corpus.cases},
        )

    def test_all_reviewed_errata_apply_only_to_the_intended_cases(self) -> None:
        expected_ids = {
            *(f"challenge-{value:03d}" for value in range(20, 26)),
            *(f"challenge-{value:03d}" for value in range(30, 35)),
            "challenge-046",
            "challenge-109",
            "challenge-111",
            "challenge-112",
            "challenge-115",
        }
        self.assertEqual(self.errata_metadata["correction_count"], ERRATA_COUNT)
        self.assertEqual(
            {item["case_id"] for item in self.errata_metadata["applied"]},
            expected_ids,
        )
        raw = {case["id"]: case for case in self.corpus.cases}
        corrected = {case["id"]: case for case in self.revision_1_corpus.cases}
        self.assertEqual(
            {case_id for case_id in raw if raw[case_id] != corrected[case_id]},
            expected_ids,
        )
        self.assertEqual(
            {case_id: case["question"] for case_id, case in raw.items()},
            {case_id: case["question"] for case_id, case in corrected.items()},
        )

    def test_errata_reject_unknown_and_duplicate_case_ids(self) -> None:
        payload = deepcopy(self.errata_payload)
        payload["corrections"][0]["case_id"] = "challenge-999"
        with self.assertRaisesRegex(ChallengeSchemaError, "errata_unknown_case_id"):
            apply_reviewed_errata(self.corpus, payload)
        payload = deepcopy(self.errata_payload)
        payload["corrections"][1]["case_id"] = payload["corrections"][0]["case_id"]
        payload["corrections"][1]["question"] = payload["corrections"][0]["question"]
        with self.assertRaisesRegex(ChallengeSchemaError, "errata_duplicate_case_id"):
            apply_reviewed_errata(self.corpus, payload)

    def test_errata_cannot_modify_question_or_unapproved_fields(self) -> None:
        payload = deepcopy(self.errata_payload)
        payload["corrections"][0]["question"] = "rewritten question"
        with self.assertRaisesRegex(ChallengeSchemaError, "errata_question_mismatch"):
            apply_reviewed_errata(self.corpus, payload)
        payload = deepcopy(self.errata_payload)
        payload["corrections"][0]["changes"][0]["path"] = "question"
        with self.assertRaisesRegex(ChallengeSchemaError, "errata_path_not_allowed"):
            apply_reviewed_errata(self.corpus, payload)

    def test_errata_requires_exact_original_value_precondition(self) -> None:
        payload = deepcopy(self.errata_payload)
        payload["corrections"][0]["changes"][0]["original"] = ["not_the_original"]
        with self.assertRaisesRegex(ChallengeSchemaError, "errata_original_mismatch"):
            apply_reviewed_errata(self.corpus, payload)

    def test_revision_chain_hashes_and_parent_provenance_are_immutable(self) -> None:
        self.assertEqual(hashlib.sha256(DEFAULT_ERRATA_R1.read_bytes()).hexdigest(), ERRATA_R1_SHA256)
        self.assertEqual(hashlib.sha256(DEFAULT_ERRATA_R2.read_bytes()).hexdigest(), ADJUDICATION_R2_SHA256)
        self.assertEqual(hashlib.sha256(DEFAULT_ERRATA_R3.read_bytes()).hexdigest(), ADJUDICATION_R3_SHA256)
        self.assertEqual(self.revision_2_payload["adjudication_revision"], 2)
        self.assertEqual(self.revision_2_payload["parent_revision"], 1)
        self.assertEqual(self.revision_2_payload["parent_sha256"], ERRATA_R1_SHA256)
        self.assertEqual(self.chain_metadata["revision_2"]["parent_sha256"], ERRATA_R1_SHA256)
        self.assertEqual(self.revision_3_payload["adjudication_revision"], 3)
        self.assertEqual(self.revision_3_payload["parent_revision"], 2)
        self.assertEqual(self.revision_3_payload["parent_sha256"], ADJUDICATION_R2_SHA256)
        self.assertEqual(self.chain_metadata["revision_3"]["parent_sha256"], ADJUDICATION_R2_SHA256)

    def test_revision_2_rejects_missing_or_wrong_parent_and_stale_original(self) -> None:
        payload = deepcopy(self.revision_2_payload)
        del payload["parent_sha256"]
        with self.assertRaisesRegex(ChallengeSchemaError, "parent_sha256_invalid"):
            apply_adjudication_revision_2(
                self.revision_1_corpus,
                payload,
                revision_1_sha256=ERRATA_R1_SHA256,
            )
        payload = deepcopy(self.revision_2_payload)
        payload["parent_sha256"] = "0" * 64
        with self.assertRaisesRegex(ChallengeSchemaError, "parent_sha256_invalid"):
            apply_adjudication_revision_2(
                self.revision_1_corpus,
                payload,
                revision_1_sha256=ERRATA_R1_SHA256,
            )
        payload = deepcopy(self.revision_2_payload)
        payload["corrections"][0]["original_expected_sha256"] = "0" * 64
        with self.assertRaisesRegex(ChallengeSchemaError, "original_mismatch"):
            apply_adjudication_revision_2(
                self.revision_1_corpus,
                payload,
                revision_1_sha256=ERRATA_R1_SHA256,
            )

    def test_revision_2_rejects_duplicate_unknown_question_and_path_mutations(self) -> None:
        payload = deepcopy(self.revision_2_payload)
        payload["corrections"][1]["case_id"] = payload["corrections"][0]["case_id"]
        payload["corrections"][1]["question"] = payload["corrections"][0]["question"]
        with self.assertRaisesRegex(ChallengeSchemaError, "duplicate_case_id"):
            apply_adjudication_revision_2(
                self.revision_1_corpus, payload, revision_1_sha256=ERRATA_R1_SHA256
            )
        payload = deepcopy(self.revision_2_payload)
        payload["corrections"][0]["case_id"] = "challenge-999"
        with self.assertRaisesRegex(ChallengeSchemaError, "unknown_case_id"):
            apply_adjudication_revision_2(
                self.revision_1_corpus, payload, revision_1_sha256=ERRATA_R1_SHA256
            )
        payload = deepcopy(self.revision_2_payload)
        payload["corrections"][0]["question"] = "rewritten question"
        with self.assertRaisesRegex(ChallengeSchemaError, "question_mismatch"):
            apply_adjudication_revision_2(
                self.revision_1_corpus, payload, revision_1_sha256=ERRATA_R1_SHA256
            )
        payload = deepcopy(self.revision_2_payload)
        payload["corrections"][0]["overlay"]["expected"]["question"] = "forbidden"
        with self.assertRaisesRegex(ChallengeSchemaError, "path_not_allowed"):
            apply_adjudication_revision_2(
                self.revision_1_corpus, payload, revision_1_sha256=ERRATA_R1_SHA256
            )

    def test_revision_2_changes_only_087_through_094(self) -> None:
        expected_ids = {f"challenge-{value:03d}" for value in range(87, 95)}
        revision_1 = {case["id"]: case for case in self.revision_1_corpus.cases}
        revision_2 = {case["id"]: case for case in self.revision_2_corpus.cases}
        self.assertEqual(
            {case_id for case_id in revision_1 if revision_1[case_id] != revision_2[case_id]},
            expected_ids,
        )
        self.assertEqual(self.chain_metadata["revision_2"]["correction_count"], ADJUDICATION_R2_COUNT)
        self.assertEqual(
            {item["case_id"] for item in self.chain_metadata["revision_2"]["applied"]},
            expected_ids,
        )

    def test_revision_2_ratio_cases_expect_structural_fail_closed_behavior(self) -> None:
        cases = {case["id"]: case for case in self.revision_2_corpus.cases}
        for value in range(87, 95):
            case_id = f"challenge-{value:03d}"
            expected = cases[case_id]["expected"]
            self.assertEqual(expected["disposition"], "unsupported", case_id)
            self.assertEqual(expected["route"]["primary_path"], "BLOCKED", case_id)
            self.assertEqual(expected["route"]["max_repair_attempts"], 0, case_id)
            self.assertEqual(expected["result"]["status"], "UNSUPPORTED", case_id)
            self.assertEqual(expected["requirement"]["measure_functions"], [], case_id)
            self.assertEqual(
                expected["requirement"]["unsupported_reasons"],
                ["RATIO_NUMERATOR_SEMANTICS_UNRESOLVED"],
                case_id,
            )
            self.assertEqual(
                expected["requirement"]["ratio_intents"],
                [{
                    "kind": "percentage",
                    "numerator_subset": "failed_events",
                    "numerator_status": "unresolved",
                    "reason": "RATIO_NUMERATOR_SEMANTICS_UNRESOLVED",
                    "scale": 100,
                }],
                case_id,
            )
            self.assertEqual(expected["plan"]["measure_functions"], [], case_id)
            self.assertEqual(expected["plan"]["ratios"], [], case_id)

    def test_revision_2_contains_no_manufactured_failure_mapping(self) -> None:
        source = DEFAULT_ERRATA_R2.read_text(encoding="utf-8")
        for manufactured in (
            '"authentication_outcome"',
            '"status=failure"',
            '"action=failure"',
            '"result=failure"',
        ):
            self.assertNotIn(manufactured, source)

    def test_revision_2_preserves_independent_signals_for_093_and_094(self) -> None:
        cases = {case["id"]: case for case in self.revision_2_corpus.cases}
        self.assertEqual(
            cases["challenge-093"]["expected"]["adjudication"]["known_independent_signals"],
            ["USER_LITERAL_BOUNDARY", "FIELD_BINDING_UNRESOLVED:user"],
        )
        self.assertEqual(
            cases["challenge-094"]["expected"]["adjudication"]["known_independent_signals"],
            ["PROCESS_SEMANTIC_EXTRACTION", "FIELD_BINDING_UNRESOLVED:process_name"],
        )

    def test_revision_3_rejects_broken_parent_stale_original_and_mutations(self) -> None:
        payload = deepcopy(self.revision_3_payload)
        del payload["parent_sha256"]
        with self.assertRaisesRegex(ChallengeSchemaError, "parent_sha256_invalid"):
            apply_adjudication_revision_3(
                self.revision_2_corpus,
                payload,
                revision_2_sha256=ADJUDICATION_R2_SHA256,
            )
        payload = deepcopy(self.revision_3_payload)
        payload["parent_sha256"] = "0" * 64
        with self.assertRaisesRegex(ChallengeSchemaError, "parent_sha256_invalid"):
            apply_adjudication_revision_3(
                self.revision_2_corpus,
                payload,
                revision_2_sha256=ADJUDICATION_R2_SHA256,
            )
        payload = deepcopy(self.revision_3_payload)
        payload["corrections"][0]["original_expected_sha256"] = "0" * 64
        with self.assertRaisesRegex(ChallengeSchemaError, "original_mismatch"):
            apply_adjudication_revision_3(
                self.revision_2_corpus,
                payload,
                revision_2_sha256=ADJUDICATION_R2_SHA256,
            )
        payload = deepcopy(self.revision_3_payload)
        payload["corrections"][1]["case_id"] = payload["corrections"][0]["case_id"]
        payload["corrections"][1]["question"] = payload["corrections"][0]["question"]
        with self.assertRaisesRegex(ChallengeSchemaError, "duplicate_case_id"):
            apply_adjudication_revision_3(
                self.revision_2_corpus,
                payload,
                revision_2_sha256=ADJUDICATION_R2_SHA256,
            )
        payload = deepcopy(self.revision_3_payload)
        payload["corrections"][0]["question"] = "rewritten question"
        with self.assertRaisesRegex(ChallengeSchemaError, "question_mismatch"):
            apply_adjudication_revision_3(
                self.revision_2_corpus,
                payload,
                revision_2_sha256=ADJUDICATION_R2_SHA256,
            )
        payload = deepcopy(self.revision_3_payload)
        payload["corrections"][0]["overlay"]["expected"]["environment"] = {"datasets": []}
        with self.assertRaisesRegex(ChallengeSchemaError, "path_not_allowed"):
            apply_adjudication_revision_3(
                self.revision_2_corpus,
                payload,
                revision_2_sha256=ADJUDICATION_R2_SHA256,
            )

    def test_revision_3_changes_only_113_through_115(self) -> None:
        expected_ids = {"challenge-113", "challenge-114", "challenge-115"}
        revision_2 = {case["id"]: case for case in self.revision_2_corpus.cases}
        revision_3 = {case["id"]: case for case in self.adjudicated_corpus.cases}
        self.assertEqual(
            {case_id for case_id in revision_2 if revision_2[case_id] != revision_3[case_id]},
            expected_ids,
        )
        self.assertEqual(self.chain_metadata["revision_3"]["correction_count"], ADJUDICATION_R3_COUNT)
        self.assertEqual(
            {item["case_id"] for item in self.chain_metadata["revision_3"]["applied"]},
            expected_ids,
        )
        self.assertEqual(
            {case_id: case["question"] for case_id, case in revision_2.items()},
            {case_id: case["question"] for case_id, case in revision_3.items()},
        )

    def test_revision_3_separates_intersection_from_parallel_comparison(self) -> None:
        cases = {case["id"]: case for case in self.adjudicated_corpus.cases}
        for case_id in ("challenge-113", "challenge-114"):
            case = cases[case_id]
            expected = case["expected"]
            self.assertEqual(len(case["environment"]["datasets"]), 1, case_id)
            self.assertEqual(expected["disposition"], "unsupported", case_id)
            self.assertEqual(expected["route"]["primary_path"], "BLOCKED", case_id)
            self.assertEqual(expected["plan"]["intersections"], [], case_id)
            self.assertEqual(expected["plan"]["measure_functions"], [], case_id)
            self.assertEqual(expected["adjudication"]["analytical_operation"], "SET_INTERSECTION", case_id)
            intent = expected["requirement"]["multi_dataset_intents"]
            self.assertEqual(intent, [{
                "kind": "set_intersection",
                "branch_count": 2,
                "branch_identity_status": "unresolved",
                "branch_measures": ["values", "values"],
                "semantic_role": "user",
                "derived_operation": "intersection",
                "output_mode": "set_membership",
                "reason": "MULTI_DATASET_SCOPE_UNRESOLVED",
            }], case_id)
            self.assertEqual(expected["requirement"]["required_outputs"], ["user"], case_id)
        case = cases["challenge-115"]
        expected = case["expected"]
        self.assertEqual(len(case["environment"]["datasets"]), 1)
        self.assertEqual(expected["adjudication"]["analytical_operation"], "PARALLEL_AGGREGATE_COMPARISON")
        self.assertEqual(expected["plan"]["intersections"], [])
        self.assertEqual(expected["plan"]["measure_functions"], [])
        self.assertEqual(expected["requirement"]["measure_functions"], ["count"])
        intent = expected["requirement"]["multi_dataset_intents"][0]
        self.assertEqual(intent["branch_measures"], ["count", "count"])
        self.assertEqual(intent["derived_operation"], "none")
        self.assertEqual(intent["output_mode"], "paired_counts")
        self.assertEqual(expected["route"]["primary_path"], "BLOCKED")

    def test_revision_3_keeps_scope_unresolved_instead_of_duplicating_fixture(self) -> None:
        cases = {case["id"]: case for case in self.adjudicated_corpus.cases}
        for case_id in ("challenge-113", "challenge-114", "challenge-115"):
            expected = cases[case_id]["expected"]
            self.assertEqual(
                expected["requirement"]["unsupported_reasons"],
                ["MULTI_DATASET_SCOPE_UNRESOLVED"],
                case_id,
            )
            self.assertEqual(
                expected["adjudication"]["branch_identity_status"],
                "unresolved",
                case_id,
            )
            self.assertEqual(expected["adjudication"]["required_branch_count"], 2, case_id)
            self.assertEqual(expected["result"]["status"], "UNSUPPORTED", case_id)

    def test_schema_rejects_unreviewed_or_runtime_derived_oracle(self) -> None:
        payload = json.loads(DEFAULT_CORPUS.read_text(encoding="utf-8"))
        payload["cases"][0]["review_status"] = "generated"
        with self.assertRaisesRegex(ChallengeSchemaError, "review_status_invalid"):
            validate_challenge_payload(payload)
        payload = json.loads(DEFAULT_CORPUS.read_text(encoding="utf-8"))
        payload["cases"][0]["oracle_source"] = "agent_smith_output"
        with self.assertRaisesRegex(ChallengeSchemaError, "oracle_source_invalid"):
            validate_challenge_payload(payload)

    def test_default_runner_path_is_explicit_and_has_no_discovery_option(self) -> None:
        source = (ROOT / "scripts" / "run_public_adversarial_spl_challenge.py").read_text(encoding="utf-8")
        self.assertIn('DEFAULT_CORPUS = PROJECT_ROOT / "benchmarks" / "public_adversarial_spl_challenge_v1.json"', source)
        self.assertIn('DEFAULT_ERRATA_R3 = PROJECT_ROOT / "benchmarks" / "public_adversarial_spl_challenge_v1_errata_r3.json"', source)
        self.assertNotIn('add_argument("--cases"', source)
        self.assertNotIn("rglob(", source)
        self.assertNotIn("os.walk(", source)
        self.assertNotIn("glob.glob(", source)

    def test_public_corpus_loads_while_synthetic_protected_paths_are_trapped(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            sentinel_root = Path(temporary)
            sentinel_dir = sentinel_root / "private-evaluation-sentinel"
            sentinel_dir.mkdir()
            sentinel = sentinel_dir / "sentinel.json"
            sentinel.write_text('{"synthetic": true}', encoding="utf-8")
            with protected_access_trap(
                root=ROOT,
                protected_files=(sentinel,),
                traversal_roots=(sentinel_dir,),
            ):
                corpus = load_challenge_corpus(DEFAULT_CORPUS)
                revision_1, revision_2, adjudicated, metadata = load_adjudication_chain(
                    corpus, DEFAULT_ERRATA_R1, DEFAULT_ERRATA_R2, DEFAULT_ERRATA_R3
                )
                assert_frozen_baseline(DEFAULT_BASELINE)
            self.assertEqual(len(corpus.cases), CASE_COUNT)
            self.assertEqual(len(adjudicated.cases), CASE_COUNT)
            self.assertEqual(len(revision_2.cases), CASE_COUNT)
            self.assertEqual(len(revision_1.cases), CASE_COUNT)
            self.assertEqual(metadata["revision_1"]["correction_count"], ERRATA_COUNT)
            self.assertEqual(metadata["revision_2"]["correction_count"], ADJUDICATION_R2_COUNT)
            self.assertEqual(metadata["revision_3"]["correction_count"], ADJUDICATION_R3_COUNT)

    def test_offline_mode_makes_zero_model_and_splunk_calls(self) -> None:
        with patch("ollama_client.call_ollama_json", side_effect=AssertionError("model call forbidden")), patch(
            "spl_candidate_validation.validate_spl_with_parser",
            side_effect=AssertionError("Splunk parser call forbidden"),
        ):
            report = run_benchmark(
                mode="offline",
                slice_name="all",
                timeout=1,
                max_model_calls=1,
            )
        self.assertEqual(report["case_count"], CASE_COUNT)
        self.assertEqual(report["summary"]["model_calls"], 0)
        self.assertEqual(report["summary"]["splunk_calls"], 0)

    def test_raw_and_adjudicated_scores_are_reported_separately(self) -> None:
        report = self.report
        views = report["adjudication"]
        self.assertEqual(views["raw_frozen_baseline"]["summary"]["strict_pass"], 47)
        raw_current = views["raw_current"]["summary"]
        self.assertEqual(
            views["raw_delta"]["strict_pass"],
            raw_current["strict_pass"] - views["raw_frozen_baseline"]["summary"]["strict_pass"],
        )
        self.assertEqual(
            views["raw_delta"]["requirement_passed"],
            raw_current["layer_scores"]["requirement"]["passed"]
            - views["raw_frozen_baseline"]["summary"]["layer_scores"]["requirement"]["passed"],
        )
        self.assertEqual(report["benchmark_view"], "ADJUDICATED_PUBLIC_CHALLENGE_REVISION_3")
        self.assertGreaterEqual(report["summary"]["strict_pass"], raw_current["strict_pass"])
        self.assertEqual(views["revision_1_current"]["summary"]["strict_pass"], 109)
        self.assertEqual(views["revision_2_current"]["summary"]["strict_pass"], 117)
        self.assertEqual(views["revision_3_current"]["summary"]["strict_pass"], 120)
        self.assertEqual(report["case_count"], 120)
        self.assertEqual(views["adjudicated_baseline"]["status"], "unavailable")
        self.assertIn("not the captured requirement values", views["adjudicated_baseline"]["reason"])

    def test_revision_2_removes_stale_routing_errors_without_hiding_independent_defects(self) -> None:
        views = self.report["adjudication"]
        revision_1 = views["revision_1_current"]["summary"]
        revision_2 = views["revision_2_current"]["summary"]
        self.assertEqual(revision_1["failure_categories"]["ROUTING_ERROR"], 11)
        self.assertEqual(revision_2["failure_categories"]["ROUTING_ERROR"], 3)
        self.assertEqual(
            revision_1["failure_categories"]["ROUTING_ERROR"]
            - revision_2["failure_categories"]["ROUTING_ERROR"],
            8,
        )
        self.assertEqual(revision_1["layer_scores"]["requirement"]["passed"], 109)
        self.assertEqual(revision_2["layer_scores"]["requirement"]["passed"], 117)
        self.assertEqual(revision_2["correctly_unsupported"], 28)
        cases = {item["id"]: item for item in self.report["cases"]}
        for value in range(87, 93):
            item = cases[f"challenge-{value:03d}"]
            self.assertTrue(item["strict_pass"], item["id"])
            self.assertEqual(item["route"], "BLOCKED", item["id"])
            self.assertEqual(item["repair_attempts"], 0, item["id"])
            self.assertEqual(item["model_calls"], 0, item["id"])
            self.assertEqual(item["splunk_calls"], 0, item["id"])
        for case_id in ("challenge-093", "challenge-094"):
            item = cases[case_id]
            self.assertTrue(item["strict_pass"], case_id)
            self.assertEqual(item["route"], "BLOCKED", case_id)
            self.assertEqual(item["layers"]["runtime"]["status"], "pass", case_id)
            self.assertEqual(item["layers"]["unsupported_honesty"]["status"], "pass", case_id)
            self.assertNotIn("REQUIREMENT_CAPTURE", item["failure_categories"], case_id)
        for value in range(79, 85):
            item = cases[f"challenge-{value:03d}"]
            self.assertTrue(item["strict_pass"], item["id"])
            self.assertIn("UNSUPPORTED_AS_EXPECTED", item["failure_categories"], item["id"])
        for value in range(48, 51):
            item = cases[f"challenge-{value:03d}"]
            self.assertEqual(item["layers"]["requirement"]["status"], "pass", item["id"])
            self.assertNotIn("REQUIREMENT_CAPTURE", item["failure_categories"], item["id"])
            self.assertNotIn("ANALYTICAL_PLAN_ERROR", item["failure_categories"], item["id"])
        for case_id in ("challenge-010", "challenge-097"):
            item = cases[case_id]
            self.assertEqual(item["layers"]["requirement"]["status"], "pass", case_id)
            self.assertNotIn("REQUIREMENT_CAPTURE", item["failure_categories"], case_id)

    def test_revision_selection_metadata_preserves_all_historical_views(self) -> None:
        views = self.report["adjudication"]
        self.assertEqual(views["selected_revision"], "3")
        self.assertEqual(views["raw_frozen_baseline"]["summary"]["strict_pass"], 47)
        self.assertEqual(
            views["revision_1_historical"]["before_scalar_aggregate_v1"]["strict_pass"],
            56,
        )
        self.assertEqual(
            views["revision_1_historical"]["after_scalar_aggregate_v1"]["strict_pass"],
            65,
        )
        self.assertEqual(views["revision_1_current"]["summary"]["strict_pass"], 109)
        self.assertEqual(views["revision_2_current"]["summary"]["strict_pass"], 117)
        self.assertEqual(views["revision_3_current"]["summary"]["strict_pass"], 120)

    def test_frozen_per_case_reference_remains_complete(self) -> None:
        baseline = json.loads(DEFAULT_BASELINE.read_text(encoding="utf-8"))
        self.assertEqual(len(baseline["cases"]), CASE_COUNT)
        self.assertEqual(
            {item["id"] for item in baseline["cases"]},
            {case["id"] for case in self.corpus.cases},
        )
        self.assertEqual(assert_frozen_baseline(DEFAULT_BASELINE), "e7ddd64920cd5d99f1ff7efb3a67a9f4cd93919c5a842d251b51836e111e92b7")

    def test_genuine_product_failures_remain_red_after_adjudication(self) -> None:
        report = self.report
        cases = {item["id"]: item for item in report["cases"]}
        for case_id in ("challenge-101", "challenge-102", "challenge-103"):
            self.assertTrue(cases[case_id]["strict_pass"], case_id)
            self.assertIn("WRITER_REQUIRED", cases[case_id]["failure_categories"], case_id)
        case_010 = cases["challenge-010"]
        self.assertTrue(case_010["strict_pass"], "challenge-010")
        self.assertEqual(case_010["layers"]["semantic_equivalence"]["status"], "pass")
        self.assertIn(
            "eval process_path=executable_path_custom",
            case_010["compiled_query"],
        )
        self.assertIn(
            r'where process_path="C:\\Windows\\System32\\cmd.exe"',
            case_010["compiled_query"],
        )
        for case_id in ("challenge-003", "challenge-009", "challenge-013", "challenge-017", "challenge-093", "challenge-094", "challenge-097", "challenge-099"):
            self.assertTrue(cases[case_id]["strict_pass"], case_id)
        for case_id in (
            "challenge-026",
            "challenge-027",
            "challenge-028",
            "challenge-029",
            "challenge-031",
            "challenge-032",
            "challenge-033",
            "challenge-034",
        ):
            self.assertTrue(cases[case_id]["strict_pass"], case_id)
        for case_id in ("challenge-045", "challenge-047"):
            self.assertTrue(cases[case_id]["strict_pass"], case_id)
            self.assertNotIn("REQUIREMENT_CAPTURE", cases[case_id]["failure_categories"], case_id)
            self.assertNotIn("ANALYTICAL_PLAN_ERROR", cases[case_id]["failure_categories"], case_id)
        for case_id in ("challenge-046", "challenge-048", "challenge-049", "challenge-050", "challenge-051", "challenge-052"):
            self.assertTrue(cases[case_id]["strict_pass"], case_id)
            self.assertNotIn("ANALYTICAL_PLAN_ERROR", cases[case_id]["failure_categories"], case_id)
        for case_id in ("challenge-045", "challenge-047"):
            findings = cases[case_id]["layers"]["semantic_equivalence"]["findings"]
            self.assertFalse(any(item.startswith("measure:") for item in findings), case_id)
        for case_id in ("challenge-085", "challenge-086"):
            self.assertTrue(cases[case_id]["strict_pass"], case_id)
            self.assertNotIn("REQUIREMENT_CAPTURE", cases[case_id]["failure_categories"], case_id)
        case_078 = cases["challenge-078"]
        self.assertTrue(case_078["strict_pass"])
        self.assertEqual(case_078["route"], "BLOCKED")
        self.assertEqual(case_078["model_calls"], 0)
        self.assertEqual(case_078["repair_attempts"], 0)
        self.assertEqual(case_078["splunk_calls"], 0)
        self.assertEqual(case_078["layers"]["requirement"]["status"], "pass")
        self.assertNotIn("BOOLEAN_CORRUPTION", case_078["failure_categories"])
        for case_id in ("challenge-113", "challenge-114"):
            item = cases[case_id]
            self.assertTrue(item["strict_pass"], case_id)
            self.assertEqual(item["route"], "BLOCKED", case_id)
            self.assertEqual(item["expected_disposition"], "unsupported", case_id)
            self.assertEqual(item["failure_categories"], ["UNSUPPORTED_AS_EXPECTED"], case_id)
            self.assertEqual(item["model_calls"], 0, case_id)
            self.assertEqual(item["repair_attempts"], 0, case_id)
            self.assertEqual(item["splunk_calls"], 0, case_id)
        case_115 = cases["challenge-115"]
        self.assertTrue(case_115["strict_pass"])
        self.assertEqual(case_115["route"], "BLOCKED")
        self.assertEqual(case_115["expected_disposition"], "unsupported")
        self.assertEqual(case_115["failure_categories"], ["UNSUPPORTED_AS_EXPECTED"])
        self.assertEqual(case_115["model_calls"], 0)
        self.assertEqual(case_115["repair_attempts"], 0)
        self.assertEqual(case_115["splunk_calls"], 0)
        self.assertEqual(report["summary"]["correctly_unsupported"], 31)
        self.assertEqual(report["summary"]["layer_scores"]["unsupported_honesty"], {"passed": 31, "eligible": 31})

    def test_taxonomy_clarifies_semantic_layer_without_rewriting_legacy_category(self) -> None:
        report = self.report
        clarification = report["summary"]["taxonomy_clarification"]
        self.assertEqual(clarification["semantic_equivalence_failure"], 0)
        self.assertEqual(clarification["legacy_analytical_plan_error"], 0)
        self.assertNotIn("ANALYTICAL_PLAN_ERROR", report["summary"]["failure_categories"])

    def test_product_modules_do_not_import_benchmark_errata(self) -> None:
        product_modules = (
            "analyst_requirements.py",
            "question_intelligence.py",
            "spl_field_strategy.py",
            "spl_plan_compiler.py",
            "spl_query_schema.py",
            "spl_runtime_routing.py",
            "spl_semantic_coverage.py",
        )
        for filename in product_modules:
            source = (ROOT / "scripts" / filename).read_text(encoding="utf-8")
            self.assertNotIn("public_adversarial_spl_challenge_v1_errata", source, filename)
            self.assertNotIn("public_adversarial_challenge_schema", source, filename)

    def test_every_case_has_layered_results_and_known_taxonomy(self) -> None:
        report = self.report
        allowed = {
            "QUESTION_UNDERSTANDING",
            "REQUIREMENT_CAPTURE",
            "BOOLEAN_UNSUPPORTED",
            "BOOLEAN_CORRUPTION",
            "SEMANTIC_ROLE_MISSING",
            "FIELD_BINDING_UNRESOLVED",
            "FIELD_BINDING_INCORRECT",
            "DATASET_SCOPE_ERROR",
            "ANALYTICAL_PLAN_ERROR",
            "COMPILER_UNSUPPORTED",
            "COMPILER_ERROR",
            "WRITER_REQUIRED",
            "WRITER_ERROR",
            "PARSER_FAILURE",
            "RESULT_SCHEMA_FAILURE",
            "ZERO_CLASSIFICATION_ERROR",
            "REPAIR_FAILURE",
            "RAG_FAILURE",
            "ROUTING_ERROR",
            "UNSUPPORTED_AS_EXPECTED",
            "MODEL_FAILURE",
        }
        for result in report["cases"]:
            self.assertEqual(set(result["layers"]), set(LAYER_NAMES), result["id"])
            self.assertTrue(set(result["failure_categories"]) <= allowed, result["id"])
            self.assertLessEqual(result["repair_attempts"], 1, result["id"])
        for score in report["summary"]["layer_scores"].values():
            self.assertLessEqual(score["passed"], score["eligible"])

    def test_unsupported_cases_block_before_writer_repair_and_execution(self) -> None:
        for case in self.adjudicated_corpus.cases:
            if case["expected"]["disposition"] != "unsupported":
                continue
            result = evaluate_offline_case(case)
            self.assertEqual(result["route"], "BLOCKED", case["id"])
            self.assertTrue(result["strict_pass"], case["id"])
            self.assertEqual(result["model_calls"], 0, case["id"])
            self.assertEqual(result["splunk_calls"], 0, case["id"])
            self.assertEqual(result["repair_attempts"], 0, case["id"])

    def test_live_call_budget_is_hard_capped(self) -> None:
        budget = LiveCallBudget(1)
        with patch("ollama_client.call_ollama_json", return_value={"ok": True}) as call:
            first = _live_call(
                budget=budget,
                model="synthetic-model",
                system="system",
                payload={"question": "synthetic"},
                role="planner",
                timeout=1,
            )
            self.assertEqual(first, {"ok": True})
            with self.assertRaises(ModelCallBudgetExceeded):
                _live_call(
                    budget=budget,
                    model="synthetic-model",
                    system="system",
                    payload={},
                    role="writer",
                    timeout=1,
                )
        call.assert_called_once()

    def test_live_reporting_preserves_raw_error_and_reports_effective_authority(self) -> None:
        case = next(
            item for item in self.adjudicated_corpus.cases
            if item["id"] == "challenge-106"
        )
        raw_plan = _reference_plan(case)
        raw_plan["analysis"]["measures"][0]["name"] = "latest"
        raw_plan["analysis"]["measures"][0]["function"] = "max"
        query_response = {
            "query": (
                "search index=challenge_dns "
                "| stats latest(_time) AS latest BY user | head 100"
            ),
            "earliest_time": "-7d",
            "latest_time": "now",
            "row_limit": 100,
        }
        responses = iter([
            {"analytical_plan": raw_plan},
            dict(query_response),
            dict(query_response),
        ])

        def fake_live_call(**kwargs):
            kwargs["budget"].take()
            return next(responses)

        with patch(
            "run_public_adversarial_spl_challenge._live_call",
            side_effect=fake_live_call,
        ):
            result = evaluate_live_case(
                case,
                budget=LiveCallBudget(3),
                timeout=1,
                endpoint="http://explicit.example:11434",
                role_map={
                    "planner": {"resolved_model": "planner-test"},
                    "writer": {"resolved_model": "writer-test"},
                    "repair": {"resolved_model": "writer-test"},
                },
            )

        self.assertFalse(result["strict_pass"])
        self.assertTrue(result["effective_strict_pass"])
        self.assertEqual(result["model_calls"], 3)
        self.assertIn("PLANNER_SEMANTIC_ERROR", result["model_failure_categories"])
        self.assertEqual(result["effective_model_failure_categories"], [])
        self.assertEqual(result["effective_planner_findings"], [])
        self.assertEqual(
            result["planner_authority_corrections"][0]["before"]["function"],
            "max",
        )
        self.assertEqual(
            result["planner_authority_corrections"][0]["after"]["function"],
            "latest",
        )

        summary = _aggregate_live_model_results([result])
        self.assertEqual(summary["raw_model_score"], {
            "cases": 1,
            "strict_pass": 0,
            "failed": 1,
        })
        self.assertEqual(summary["effective_product_score"]["strict_pass"], 1)
        self.assertEqual(summary["effective_product_score"]["failed"], 0)
        self.assertEqual(
            summary["planner_authority_corrections"],
            {"cases": ["challenge-106"], "case_count": 1, "correction_count": 1},
        )

    def test_unavailable_configured_node_produces_no_fake_model_failures(self) -> None:
        with patch(
            "run_public_adversarial_spl_challenge._live_preflight",
            return_value={"available": False, "reason": "synthetic_unavailable"},
        ), patch(
            "run_public_adversarial_spl_challenge._live_call",
            side_effect=AssertionError("model call forbidden after failed preflight"),
        ):
            report = run_benchmark(
                mode="live",
                slice_name="live_core",
                timeout=1,
                max_model_calls=42,
            )
        self.assertEqual(report["mode"], "live_unavailable")
        self.assertEqual(report["summary"]["model_calls"], 0)
        self.assertEqual(report["restoration_verdict"], "LIVE_INFRASTRUCTURE_UNAVAILABLE")
        self.assertFalse(report["live_configured_model_evidence"]["available"])
        self.assertTrue(all(
            item["live_status"] == (
                "LIVE_INFRASTRUCTURE_UNAVAILABLE"
                if item["route"] == "WRITER_PATH"
                else "NOT_MODEL_APPLICABLE"
            )
            for item in report["cases"]
        ))
        self.assertTrue(all(not item.get("model_failure_categories") for item in report["cases"]))

    def test_challenge_is_not_transitive_from_make_check(self) -> None:
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        start = makefile.index("check:\n")
        end = makefile.index("\ncheck-protected-access-trap:", start)
        recipe = makefile[start:end]
        self.assertNotIn("public-adversarial-spl-challenge", recipe)


if __name__ == "__main__":
    unittest.main()
