from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from build_spl_domain_specialization_v1 import _build_case
from build_spl_domain_specialization_v1_1 import (
    V1_DIR,
    _base_specs,
    _bind_timechart_target,
    _expected_contract,
    _expansion_specs,
    _timechart_roundtrip_specs,
    audit_original_roundtrip,
    verify_v1_baseline,
)
import spl_specialization_hardening as hardening
from spl_specialization_hardening import (
    ROUNDTRIP_REQUIREMENT_INVENTION,
    ROUNDTRIP_REQUIREMENT_LOSS,
    ROUNDTRIP_SEMANTIC_EQUIVALENT,
    TEACHER_DIGEST,
    TEACHER_ENDPOINT,
    TEACHER_MAX_CALLS,
    TEACHER_MODEL,
    assert_ingestion_path,
    attach_hardened_fingerprints,
    build_writer_input,
    command_tree_signature,
    compare_requirement_contracts,
    diversity_report,
    grouped_train_dev_split,
    ingest_security_content,
    is_production_shaped,
    production_shaped_errors,
    splunk_parser_validation,
    validate_nl_roundtrip,
    validate_public_checkout,
    validate_teacher_config,
)
from spl_specialization_schema import ROOT, assert_public_path


class RoundtripTests(unittest.TestCase):
    def test_production_extractor_roundtrip_semantic_equivalence(self) -> None:
        spec, _ = _base_specs()[2]
        question = (
            f"In index={spec.index} sourcetype={spec.sourcetype} during the last 30 days, "
            f"calculate sum of {spec.measure_field} by {spec.dimensions[0]}"
        )
        result = validate_nl_roundtrip(question, _expected_contract(spec))
        self.assertEqual(result["status"], ROUNDTRIP_SEMANTIC_EQUIVALENT)
        self.assertTrue(result["accepted"])
        self.assertEqual(result["validator_version"], "production_requirement_roundtrip_v1_1")

    def test_comparator_distinguishes_loss_and_invention(self) -> None:
        expected = {
            "dataset_locks": {"indexes": ["alpha"], "sourcetypes": ["alpha:event"]},
            "measures": [{"function": "count", "name": "events"}],
            "dimensions": ["host"],
            "time": {"earliest": "-30d", "latest": "now"},
            "required_outputs": ["host", "events"],
        }
        lost = {**expected, "dimensions": [], "required_outputs": ["events"]}
        invented = {**expected, "predicates": [{"semantic_role": "user", "operator": "eq", "value": "alice"}]}
        self.assertEqual(compare_requirement_contracts(expected, lost)["status"], ROUNDTRIP_REQUIREMENT_LOSS)
        self.assertEqual(compare_requirement_contracts(expected, invented)["status"], ROUNDTRIP_REQUIREMENT_INVENTION)

    def test_failed_original_is_quarantinable_without_edit(self) -> None:
        row = json.loads((V1_DIR / "pilot_supervised.jsonl").read_text().splitlines()[0])
        summary, failures = audit_original_roundtrip([row])
        self.assertEqual(summary["tested"], 1)
        self.assertEqual(summary["accepted"], 0)
        self.assertEqual(summary["requirement_loss"], 1)
        self.assertEqual(failures[0]["original_example_id"], row["example_id"])


class ProductionShapeAndMetricTests(unittest.TestCase):
    def _example(self, identifier: str, family: str, tree: str, semantic: str, workspace: str = "none") -> dict:
        item = {
            "example_id": identifier,
            "objective": "PLAN_TO_SPL",
            "natural_language": "Count events by host.",
            "analyst_contract": {"dataset_locks": {"indexes": ["alpha"], "sourcetypes": ["alpha:event"]}},
            "analytical_plan": {"analysis": {"output_fields": ["host", "events"]}},
            "workspace_context": {} if workspace == "none" else {"workspace_id": workspace},
            "retrieved_context": [],
            "semantic_roles": ["host"],
            "mutation": {},
            "source_family": family,
            "workspace_family": workspace,
            "paraphrase_group_id": f"p:{identifier}",
            "target_spl": f"search index=alpha sourcetype=alpha:event | stats count as events by host | table host events",
            "commands": ["search", "stats", "table"],
            "composition_depth": 3,
            "dedupe_fingerprint": {
                "exact_nl_sha256": f"nl:{identifier}",
                "normalized_nl_sha256": f"nnl:{identifier}",
                "exact_spl_sha256": f"spl:{identifier}",
                "normalized_spl_sha256": f"nspl:{identifier}",
                "normalized_command_tree_signature": tree,
                "hardened_semantic_plan_signature": semantic,
            },
        }
        item["writer_input"] = build_writer_input(item)
        return item

    def test_machine_testable_production_shape(self) -> None:
        item = self._example("a", "family-a", "tree-a", "semantic-a")
        self.assertTrue(is_production_shaped(item))
        item["writer_input"]["analyst_goal"] = "changed"
        self.assertIn("writer_goal_mismatch", production_shaped_errors(item))

    def test_objective_distribution_is_separate_from_difficulty(self) -> None:
        specs = [*_base_specs(), *_expansion_specs(), *_timechart_roundtrip_specs()]
        objectives = Counter(spec.objective for spec, _ in specs)
        self.assertEqual(
            objectives,
            Counter({
                "PLAN_TO_SPL": 1440,
                "SPL_REPAIR": 400,
                "WORKSPACE_GROUNDED_SPL": 300,
                "ADVANCED_SPL_COMPOSITION": 300,
                "DIRECT_NL_TO_SPL": 80,
            }),
        )
        self.assertEqual(len(specs), 2520)

    def test_timechart_semantic_role_uses_authoritative_workspace_binding(self) -> None:
        spec, _ = _timechart_roundtrip_specs()[0]
        bound, bindings = _bind_timechart_target(spec)
        self.assertEqual(bindings["bytes"], bound.measure_field)
        self.assertNotIn("sum(bytes)", bound.query)
        self.assertEqual(bound.workspace["semantic_mappings"]["bytes"], bound.measure_field)

    def test_structural_metric_names_do_not_alias_split_groups(self) -> None:
        item = self._example("a", "family-a", "tree-a", "semantic-a")
        report = diversity_report([item])
        self.assertIn("structural_spl_signature_count", report)
        self.assertIn("metric_versions", report)
        self.assertNotIn("split_group_key_count", report)
        self.assertEqual(report["metric_versions"]["structural_spl_signature_count"], "normalized_command_tree_v1_1")

    def test_template_renaming_does_not_change_command_tree(self) -> None:
        one = "search index=a sourcetype=a:event | stats sum(bytes) as total by host | table host total"
        two = "search index=b sourcetype=b:event | stats sum(octets) as amount by node | table node amount"
        self.assertEqual(command_tree_signature(one), command_tree_signature(two))

    def test_transitive_split_isolates_paraphrase_source_structure_and_workspace(self) -> None:
        rows = [
            self._example("a1", "source-a", "tree-a", "semantic-a", "workspace-a"),
            self._example("a2", "source-a", "tree-b", "semantic-b", "workspace-b"),
            self._example("b1", "source-b", "tree-a", "semantic-c", "workspace-c"),
            self._example("c1", "source-c", "tree-c", "semantic-d", "workspace-a"),
        ]
        for index in range(12):
            rows.append(self._example(f"z{index}", f"source-z{index}", f"tree-z{index}", f"semantic-z{index}"))
        train, dev, report = grouped_train_dev_split(rows, seed=19, dev_fraction=0.25)
        self.assertTrue(train)
        self.assertTrue(dev)
        self.assertEqual(report["status"], "PASS")
        self.assertTrue(all(value == 0 for value in report["overlap"].values()))


class BoundaryAndSourceTests(unittest.TestCase):
    def test_v1_hash_pins_and_counts(self) -> None:
        result = verify_v1_baseline()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["counts"]["supervised"], 2000)

    def test_protected_paths_are_blocked_before_access(self) -> None:
        with self.assertRaisesRegex(ValueError, "protected_training_source_blocked"):
            assert_public_path(ROOT / "benchmarks/protected_fake/secret.json")

    def test_unapproved_external_and_work_machine_paths_are_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "customer-export.json"
            path.write_text("{}")
            with self.assertRaisesRegex(ValueError, "external_training_source_blocked"):
                assert_ingestion_path(path)

    def _public_repo(self) -> tuple[tempfile.TemporaryDirectory, Path, str, str]:
        holder = tempfile.TemporaryDirectory()
        root = Path(holder.name)
        (root / "detections").mkdir()
        license_bytes = b"test Apache license fixture\n"
        (root / "LICENSE").write_bytes(license_bytes)
        (root / "detections" / "one.yml").write_text(
            "name: Safe Detection\nid: 11111111-1111-1111-1111-111111111111\nsearch: 'index=main | stats count by host'\n"
        )
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "add", "."], check=True)
        subprocess.run([
            "git", "-C", str(root), "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "commit", "-qm", "fixture",
        ], check=True)
        subprocess.run(["git", "-C", str(root), "remote", "add", "origin", "https://example.invalid/security_content.git"], check=True)
        revision = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        import hashlib
        license_hash = hashlib.sha256(license_bytes).hexdigest()
        return holder, root, revision, license_hash

    def test_public_source_hash_verification_and_default_bounded_ingestion(self) -> None:
        holder, root, revision, license_hash = self._public_repo()
        self.addCleanup(holder.cleanup)
        with mock.patch.object(hardening, "PUBLIC_SOURCE_REVISION", revision), \
             mock.patch.object(hardening, "PUBLIC_SOURCE_REPOSITORY", "https://example.invalid/security_content.git"), \
             mock.patch.object(hardening, "PUBLIC_SOURCE_LICENSE_SHA256", license_hash):
            report = validate_public_checkout(root)
            self.assertEqual(report["status"], "PASS")
            records, ingestion = ingest_security_content(root=root, limit=1)
            self.assertEqual(ingestion["accepted"], 1)
            self.assertTrue(ingestion["default_deny"])
            self.assertEqual(records[0]["objective"], "SPL_LANGUAGE_MODELING")

    def test_public_source_hash_mismatch_rejects(self) -> None:
        holder, root, revision, _ = self._public_repo()
        self.addCleanup(holder.cleanup)
        with mock.patch.object(hardening, "PUBLIC_SOURCE_REVISION", revision), \
             mock.patch.object(hardening, "PUBLIC_SOURCE_REPOSITORY", "https://example.invalid/security_content.git"), \
             mock.patch.object(hardening, "PUBLIC_SOURCE_LICENSE_SHA256", "0" * 64):
            report = validate_public_checkout(root)
            self.assertEqual(report["status"], "REJECT")
            self.assertIn("public_source_license_hash_mismatch", report["errors"])

    def test_teacher_endpoint_model_digest_and_budget_are_strict(self) -> None:
        validate_teacher_config(endpoint=TEACHER_ENDPOINT, model=TEACHER_MODEL, digest=TEACHER_DIGEST, call_count=TEACHER_MAX_CALLS)
        for endpoint in ("https://api.openai.com", "https://api.anthropic.com", "http://127.0.0.1:11434"):
            with self.assertRaisesRegex(ValueError, "teacher_endpoint_not_allowed"):
                validate_teacher_config(endpoint=endpoint, model=TEACHER_MODEL, digest=TEACHER_DIGEST)
        with self.assertRaisesRegex(ValueError, "teacher_call_budget_exceeded"):
            validate_teacher_config(endpoint=TEACHER_ENDPOINT, model=TEACHER_MODEL, digest=TEACHER_DIGEST, call_count=TEACHER_MAX_CALLS + 1)


class GeneratedArtifactTests(unittest.TestCase):
    ARTIFACT_DIR = ROOT / "benchmarks/spl_domain_specialization_v1_1"
    MANIFEST = ROOT / "artifacts/benchmark/spl_domain_specialization_v1_1/spl_domain_specialization_v1_1_manifest.json"

    def test_manifest_pinned_artifact_hashes(self) -> None:
        import hashlib
        manifest = json.loads(self.MANIFEST.read_text())
        self.assertEqual(manifest["experiment"], "SPL_DOMAIN_SPECIALIZATION_CORPUS_V1_1")
        for metadata in manifest["artifacts"].values():
            path = ROOT / metadata["path"]
            self.assertEqual(path.stat().st_size, metadata["bytes"])
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), metadata["sha256"])

    def test_retained_examples_are_roundtrip_and_production_shaped(self) -> None:
        rows = [json.loads(line) for line in (self.ARTIFACT_DIR / "hardened_supervised.jsonl").read_text().splitlines() if line.strip()]
        self.assertEqual(len(rows), 2162)
        self.assertTrue(all(item["roundtrip_status"] in {"ROUNDTRIP_EXACT", "ROUNDTRIP_SEMANTIC_EQUIVALENT"} for item in rows))
        self.assertTrue(all(is_production_shaped(item) for item in rows))
        self.assertEqual(len({item["dedupe_fingerprint"]["normalized_nl_sha256"] for item in rows}), len(rows))
        self.assertEqual(len({item["dedupe_fingerprint"]["normalized_spl_sha256"] for item in rows}), len(rows))

    def test_split_and_diversity_acceptance_metrics(self) -> None:
        split = json.loads((self.ARTIFACT_DIR / "split_integrity_report.json").read_text())
        diversity = json.loads((self.ARTIFACT_DIR / "structural_diversity.json").read_text())
        objective = json.loads((self.ARTIFACT_DIR / "objective_distribution.json").read_text())
        self.assertEqual(split["status"], "PASS")
        self.assertTrue(all(value == 0 for value in split["overlap"].values()))
        self.assertGreaterEqual(diversity["after"]["structural_spl_signature_count"], 300)
        self.assertGreaterEqual(diversity["after"]["semantic_plan_signature_count"], 175)
        self.assertGreaterEqual(diversity["advanced_coverage"]["timechart"], 100)
        quality = diversity["quality_metrics"]
        self.assertEqual(quality["full_normalized_spl_unique_percent"], 100.0)
        self.assertGreater(quality["command_tree"]["normalized_entropy"], 0.8)
        self.assertLess(quality["command_tree"]["largest_family_share_percent"], 5.0)
        self.assertGreater(quality["template_renaming_collision_rate_percent"], 0.0)
        self.assertEqual(objective["production_shaped_example_percent"], 100.0)
        self.assertAlmostEqual(sum(objective["normalized_exposure_percent"].values()), 100.0, places=2)
        self.assertEqual(set(objective["raw_exposure_counts"]), set(objective["recommended_sampling_weighting"]["multipliers"]))
        self.assertTrue(objective["plan_to_spl_dominant"])
        roundtrip = json.loads((self.ARTIFACT_DIR / "roundtrip_validation.json").read_text())
        self.assertEqual(roundtrip["retained_semantic_loss_count"], 0)
        self.assertEqual(roundtrip["retained_semantic_invention_count"], 0)
        self.assertEqual(sum(item["accepted"] for item in roundtrip["objective_outcomes"].values()), 2162)

    def test_public_pilot_is_language_only_and_license_pinned(self) -> None:
        rows = [json.loads(line) for line in (self.ARTIFACT_DIR / "hardened_language_modeling.jsonl").read_text().splitlines() if line.strip()]
        public = [item for item in rows if item.get("quality_class") == "GOLD_PUBLIC_VALIDATED"]
        self.assertEqual(len(public), 200)
        self.assertTrue(all(item["objective"] == "SPL_LANGUAGE_MODELING" for item in public))
        self.assertTrue(all(item["provenance"]["license"] == "Apache-2.0" for item in public))
        self.assertTrue(all(item["provenance"]["revision"] == hardening.PUBLIC_SOURCE_REVISION for item in public))
        report = json.loads((self.ARTIFACT_DIR / "public_source_ingestion_report.json").read_text())
        self.assertEqual(report["license_clean_ingestion_count"], 200)
        self.assertEqual(report["preserved_attribution_count"], 200)
        self.assertEqual(len(report["accepted_source_file_hashes"]), report["source_file_count"])
        self.assertTrue(report["source_file_sha256_aggregate"])

    def test_no_hidden_reasoning_or_cloud_calls(self) -> None:
        serialized = (self.ARTIFACT_DIR / "hardened_supervised.jsonl").read_text().casefold()
        for token in ("chain_of_thought", "hidden_thinking", "reasoning_content", "message.thinking"):
            self.assertNotIn(token, serialized)
        teacher = json.loads((self.ARTIFACT_DIR / "teacher_inference_report.json").read_text())
        self.assertEqual(teacher["cloud_calls"], 0)
        self.assertFalse(teacher["think"])
        self.assertLessEqual(teacher["total_local_endpoint_calls"], TEACHER_MAX_CALLS)


class ParserBehaviorTests(unittest.TestCase):
    def _rows(self) -> list[dict]:
        return [{"example_id": "a", "target_spl": "search index=a | head 1"}]

    @mock.patch("spl_specialization_hardening.validate_spl_with_parser")
    def test_parser_unavailable_is_reported_honestly(self, parser: mock.Mock) -> None:
        parser.return_value = {"available": False, "status": "SPL_PARSE_UNAVAILABLE", "reason_code": "SPL_PARSE_AUTH_MISSING"}
        report = splunk_parser_validation(self._rows(), sample_size=1)
        self.assertEqual(report["availability"], "NOT_AVAILABLE")
        self.assertEqual(report["result"], "NOT_RUN_ENDPOINT_UNAVAILABLE")

    @mock.patch("spl_specialization_hardening.validate_spl_with_parser")
    def test_parser_available_pass_is_recorded(self, parser: mock.Mock) -> None:
        parser.return_value = {"available": True, "status": "SPL_PARSE_PASSED", "passed": True}
        report = splunk_parser_validation(self._rows(), sample_size=1)
        self.assertEqual(report["availability"], "AVAILABLE")
        self.assertEqual(report["statuses"]["SPLUNK_PARSE_VALIDATED"], 1)


if __name__ == "__main__":
    unittest.main()
