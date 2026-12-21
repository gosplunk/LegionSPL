from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import run_spl_domain_specialization_v1_1_parser_validation as runner


class ParserClassificationTests(unittest.TestCase):
    def _failed(self, text: str) -> dict:
        return {
            "status": "SPL_PARSE_FAILED",
            "reason_code": "SPL_PARSE_SYNTAX_REJECTED",
            "http_status": 400,
            "duration_ms": 2,
            "auth_kind": "basic",
            "messages": [{"type": "FATAL", "text": text}],
            "commands": [],
        }

    def test_validated(self) -> None:
        result = runner.classify_parser_result(
            "search index=x | stats count",
            {"status": "SPL_PARSE_PASSED", "reason_code": "SPL_PARSE_PASSED", "passed": True, "commands": ["search", "stats"]},
        )
        self.assertEqual(result["primary_status"], runner.SPLUNK_PARSE_VALIDATED)

    def test_macro_absence_is_environment_dependency(self) -> None:
        result = runner.classify_parser_result(
            "`synthetic_scope` | stats count",
            self._failed("The search specifies a macro 'synthetic_scope' that cannot be found."),
        )
        self.assertEqual(result["primary_status"], runner.SPLUNK_PARSE_ENVIRONMENT_DEPENDENCY)
        self.assertEqual(result["dependency_type"], "macro")
        self.assertEqual(result["dependency_object"], "synthetic_scope")

    def test_lookup_and_data_model_absence_are_environment_dependencies(self) -> None:
        lookup = runner.classify_parser_result(
            "search index=x | lookup synthetic_lookup key OUTPUT value",
            self._failed("The lookup synthetic_lookup does not exist."),
        )
        model = runner.classify_parser_result(
            "| tstats count from datamodel=Synthetic.Endpoint",
            self._failed("The data model Synthetic.Endpoint cannot be found."),
        )
        self.assertEqual(lookup["dependency_type"], "lookup")
        self.assertEqual(model["dependency_type"], "data_model")

    def test_unknown_app_command_is_not_syntax_defect(self) -> None:
        result = runner.classify_parser_result(
            "| app_specific_command field=x",
            self._failed("Unknown search command 'app_specific_command'."),
        )
        self.assertEqual(result["primary_status"], runner.SPLUNK_PARSE_COMMAND_UNAVAILABLE)

    def test_malformed_expression_is_syntax_rejection(self) -> None:
        result = runner.classify_parser_result(
            "search index=x | eval broken=(",
            self._failed("Error in 'eval' command: The expression is malformed."),
        )
        self.assertEqual(result["primary_status"], runner.SPLUNK_PARSE_SYNTAX_REJECTED)

    def test_auth_timeout_and_transport_are_distinct(self) -> None:
        auth = runner.classify_parser_result("search index=x", {"status": "SPL_PARSE_UNAVAILABLE", "reason_code": "SPL_PARSE_AUTH_REJECTED"})
        timeout = runner.classify_parser_result("search index=x", {"status": "SPL_PARSE_UNAVAILABLE", "reason_code": "SPL_PARSE_TIMEOUT"})
        transport = runner.classify_parser_result("search index=x", {"status": "SPL_PARSE_UNAVAILABLE", "reason_code": "SPL_PARSE_TRANSPORT:ConnectError"})
        self.assertEqual(auth["primary_status"], runner.SPLUNK_PARSE_AUTH_FAILURE)
        self.assertEqual(timeout["primary_status"], runner.SPLUNK_PARSE_TIMEOUT)
        self.assertEqual(transport["primary_status"], runner.SPLUNK_PARSE_TRANSPORT_FAILURE)

    def test_error_text_redacts_secret_sinks(self) -> None:
        safe = runner.safe_error_text("Authorization: Basic abc password=hunter token=xyz sessionKey=123")
        for value in ("abc", "hunter", "xyz", "123"):
            self.assertNotIn(value, safe)


class RetryAndSafetyTests(unittest.TestCase):
    @mock.patch.object(runner, "validate_spl_with_parser")
    def test_one_retry_only_for_transient_failure(self, parser: mock.Mock) -> None:
        parser.side_effect = [
            {"status": "SPL_PARSE_UNAVAILABLE", "reason_code": "SPL_PARSE_TIMEOUT"},
            {"status": "SPL_PARSE_PASSED", "reason_code": "SPL_PARSE_PASSED", "passed": True, "commands": ["search"]},
        ]
        result = runner.validate_with_retry("search index=x")
        self.assertEqual(result["retries"], 1)
        self.assertEqual(parser.call_count, 2)

    @mock.patch.object(runner, "validate_spl_with_parser")
    def test_syntax_failure_is_not_retried(self, parser: mock.Mock) -> None:
        parser.return_value = {"status": "SPL_PARSE_FAILED", "reason_code": "SPL_PARSE_SYNTAX_REJECTED", "messages": [{"type": "FATAL", "text": "malformed expression"}]}
        result = runner.validate_with_retry("search index=x | eval y=(")
        self.assertEqual(result["retries"], 0)
        self.assertEqual(parser.call_count, 1)

    @mock.patch.object(runner, "get_splunk_base_url", return_value="https://192.0.2.122:8089")
    def test_only_approved_parser_endpoint(self, _base: mock.Mock) -> None:
        metadata = runner.parser_endpoint_metadata()
        self.assertTrue(metadata["parse_only"])
        self.assertEqual(metadata["concurrency"], 1)

    @mock.patch.object(runner, "get_splunk_base_url", return_value="https://example.invalid:8089")
    def test_unapproved_parser_endpoint_rejected(self, _base: mock.Mock) -> None:
        with self.assertRaises(ValueError):
            runner.parser_endpoint_metadata()


class FamilyAndSummaryTests(unittest.TestCase):
    def test_advanced_family_detection(self) -> None:
        row = {
            "source_family": "macro_ratio_nested_case_multi_stage",
            "commands": ["search", "eval", "bin", "stats", "eventstats", "where"],
            "analytical_plan": {"analysis": {"ratios": [{"scale": 100}]}},
        }
        query = "`scope` | eval severity=case(x=1,case(y=2,\"a\",true(),\"b\"),true(),\"c\") | bin _time span=5m | stats count as total by _time | eventstats sum(total) as all | where total>all"
        families = runner.advanced_families(row, query)
        for expected in ("eval/case", "nested case", "eventstats", "ratio", "percentage", "macro", "macro ratio", "bin+stats", "multi-stage aggregation", "post-aggregation where"):
            self.assertIn(expected, families)

    def test_summary_keeps_denominators_explicit(self) -> None:
        base = {"objective": "PLAN_TO_SPL", "difficulty": "CORE", "quality_class": "GOLD_DETERMINISTIC", "command_tree_family": "tree", "semantic_plan_family": "plan", "source_family": "family", "advanced_families": []}
        rows = [
            {**base, "primary_status": runner.SPLUNK_PARSE_VALIDATED},
            {**base, "primary_status": runner.SPLUNK_PARSE_ENVIRONMENT_DEPENDENCY, "dependency_type": "macro"},
        ]
        summary = runner.build_summary(rows, [])
        self.assertEqual(summary["supervised"]["validated_percent_of_attempted"], 50.0)
        self.assertEqual(summary["supervised"]["environment_dependency_percent_of_attempted"], 50.0)
        self.assertEqual(summary["verdict"], "PASS_WITH_LIMITATIONS")

    def test_v1_1_integrity_and_source_counts(self) -> None:
        baseline = runner.verify_v1_1()
        self.assertEqual(baseline["counts"]["supervised"], 2162)
        self.assertEqual(len(runner.supervised_items()), 2162)
        public = runner.public_items()
        self.assertEqual(len(public), 200)
        self.assertTrue(all(item["objective"] == "SPL_LANGUAGE_MODELING" for item in public))

    @mock.patch.object(runner, "validate_with_retry")
    def test_campaign_uses_good_target_query_and_cache_omits_query(self, validate: mock.Mock) -> None:
        validate.return_value = {
            "primary_status": runner.SPLUNK_PARSE_VALIDATED,
            "parser_status": "SPL_PARSE_PASSED",
            "parser_reason_code": "SPL_PARSE_PASSED",
            "http_status": 200,
            "duration_ms": 1,
            "auth_kind": "basic",
            "parsed_commands": ["search"],
            "dependency_type": "",
            "dependency_object": "",
            "safe_error_summary": "accepted",
            "retries": 0,
        }
        item = {"scope": "supervised", "record_id": "repair-1", "query": "search index=good", "query_sha256": runner._sha256_bytes(b"search index=good"), "objective": "SPL_REPAIR", "difficulty": "ADVANCED", "quality_class": "SYNTHETIC_VALIDATED", "source_family": "repair", "command_tree_family": "tree", "semantic_plan_family": "plan", "local_validation_status": "PASS", "roundtrip_status": "ROUNDTRIP_SEMANTIC_EQUIVALENT", "advanced_families": []}
        with tempfile.TemporaryDirectory() as temp:
            cache = Path(temp) / "cache.jsonl"
            rows, _ = runner.run_campaign([item], cache_path=cache, source_manifest_sha256="abc", timeout_seconds=1)
            persisted = json.loads(cache.read_text().strip())
        validate.assert_called_once_with("search index=good", timeout_seconds=1)
        self.assertNotIn("query", persisted)
        self.assertEqual(rows[0]["primary_status"], runner.SPLUNK_PARSE_VALIDATED)


class GeneratedOverlayTests(unittest.TestCase):
    ROOT = Path(__file__).resolve().parents[2]
    OVERLAY = ROOT / "benchmarks/spl_domain_specialization_v1_1_parser_validation"
    MANIFEST = ROOT / "artifacts/benchmark/spl_domain_specialization_v1_1_parser_validation/spl_domain_specialization_v1_1_parser_validation_manifest.json"
    EXPECTED_MANIFEST_SHA256 = "5da334b99590e9c8427b30ecf7358b17f4a72e37b89baee4432b9a4bc77d0bb0"

    def setUp(self) -> None:
        self.manifest = json.loads(self.MANIFEST.read_text())

    def test_manifest_and_artifact_hashes(self) -> None:
        self.assertEqual(hashlib.sha256(self.MANIFEST.read_bytes()).hexdigest(), self.EXPECTED_MANIFEST_SHA256)
        self.assertEqual(len(self.manifest["artifacts"]), 9)
        for metadata in self.manifest["artifacts"].values():
            path = self.ROOT / metadata["path"]
            self.assertEqual(path.stat().st_size, metadata["bytes"])
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), metadata["sha256"])
        self.assertEqual(self.manifest["source_v1_1_manifest"]["sha256"], runner.EXPECTED_V1_1_MANIFEST_SHA256)

    def test_full_coverage_and_no_syntax_defects(self) -> None:
        summary = self.manifest["summary"]
        supervised = summary["supervised"]
        public = summary["public_language_modeling"]
        self.assertEqual(supervised["parser_attempted"], 2162)
        self.assertEqual(supervised["status_counts"][runner.SPLUNK_PARSE_SYNTAX_REJECTED], 0)
        self.assertEqual(sum(supervised["status_counts"].values()), 2162)
        self.assertEqual(public["parser_eligible"], 200)
        self.assertEqual(sum(public["status_counts"].values()), 200)
        self.assertEqual(set(summary["breakdowns"]["advanced_family"]), set(runner.ADVANCED_FAMILIES))

    def test_overlay_is_secret_free_and_non_executing(self) -> None:
        self.assertEqual(self.manifest["secret_boundary"]["status"], "PASS")
        self.assertEqual(self.manifest["secret_boundary"]["secret_value_matches"], 0)
        self.assertTrue(self.manifest["safe_parse_only"]["parse_only"])
        self.assertFalse(self.manifest["safe_parse_only"]["normal_search_execution"])
        self.assertFalse(self.manifest["safe_parse_only"]["event_results_requested"])
        self.assertEqual(self.manifest["cloud_model_calls"], 0)
        self.assertEqual(self.manifest["local_model_calls"], 0)
        self.assertFalse(self.manifest["model_weights_changed"])

    def test_v1_1_remains_unchanged(self) -> None:
        self.assertEqual(self.manifest["corpus_revision_outcome"], "V1_1_UNCHANGED_WITH_VALIDATION_OVERLAY")
        self.assertEqual(self.manifest["corrected_records"], 0)
        self.assertEqual(self.manifest["quarantined_records"], 0)
        self.assertEqual(self.manifest["final_retained_supervised"], 2162)
        self.assertEqual(self.manifest["final_roundtrip_percent"], 100.0)


if __name__ == "__main__":
    unittest.main()
