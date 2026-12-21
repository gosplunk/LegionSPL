from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import build_spl_domain_specialization_v1 as build
from spl_specialization_schema import (
    EvaluationLeakageFirewall,
    SUPPORTED_OBJECTIVES,
    assert_public_path,
    training_example_json_schema,
    validate_training_example,
)


CORPUS_DIR = ROOT / "benchmarks/spl_domain_specialization_v1"
MANIFEST_PATH = ROOT / "artifacts/benchmark/spl_domain_specialization_v1/spl_domain_specialization_v1_manifest.json"


def load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class SplDomainSpecializationV1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        cls.examples = load_jsonl(CORPUS_DIR / "pilot_supervised.jsonl")

    def test_schema_and_supported_objectives(self):
        schema = training_example_json_schema()
        self.assertEqual(schema["title"], "TrainingExampleV1")
        self.assertEqual(
            SUPPORTED_OBJECTIVES,
            {
                "DIRECT_NL_TO_SPL", "PLAN_TO_SPL", "WORKSPACE_GROUNDED_SPL",
                "ADVANCED_SPL_COMPOSITION", "SPL_REPAIR", "SPL_LANGUAGE_MODELING",
            },
        )
        self.assertEqual(sum(bool(validate_training_example(row)) for row in self.examples), 0)

    def test_pilot_counts_mixture_and_validation(self):
        supervised = self.manifest["supervised"]
        self.assertEqual(supervised["count"], 2000)
        self.assertEqual(
            supervised["mixture"],
            {"ADVANCED": 700, "CORE": 400, "REPAIR": 400, "WORKSPACE": 500},
        )
        self.assertEqual(set(supervised["target_validation"].values()), {2000})
        self.assertEqual(sum(row["validator_results"]["production_gate"] for row in self.examples), 2000)
        self.assertTrue(all(row["target_response"]["tool_args"]["query"] == row["target_spl"] for row in self.examples))

    def test_advanced_and_repair_coverage(self):
        coverage = self.manifest["supervised"]["advanced_coverage"]
        for family in build.ADVANCED_FAMILIES:
            self.assertGreaterEqual(coverage[family], 33)
        repair = [row for row in self.examples if row["objective"] == "SPL_REPAIR"]
        self.assertEqual(len(repair), 400)
        self.assertEqual(set(self.manifest["repair"]["mutation_families"]), set(build.MUTATION_FAMILIES))
        self.assertTrue(all(row["validator_results"]["faulty_candidate"]["production_gate"] is False for row in repair))
        self.assertTrue(all(row["mutation"]["faulty_spl"] != row["target_spl"] for row in repair))

    def test_workspace_has_authority_and_distractors(self):
        workspaces = load_jsonl(CORPUS_DIR / "synthetic_workspace_v1.jsonl")
        self.assertEqual(len(workspaces), 100)
        self.assertTrue(all(row["authority"] == "SPL_SPECIALIZATION_V1_SYNTHETIC_WORKSPACE" for row in workspaces))
        self.assertTrue(all(row["distractors"]["indexes"] for row in workspaces))
        self.assertTrue(all(row["semantic_mappings"]["user"].startswith("spv1_") for row in workspaces))

    def test_leakage_firewall_and_evaluation_isolation(self):
        leakage = self.manifest["leakage_firewall"]
        self.assertEqual(leakage["status"], "PASS")
        self.assertEqual(leakage["examples_scanned"], 2000)
        self.assertEqual(leakage["renamed_benchmark_findings"], 0)
        firewall = EvaluationLeakageFirewall.from_public_evaluations(build.EVALUATION_PATHS)
        frozen = json.loads((ROOT / "benchmarks/writer_bakeoff_v1_corpus.json").read_text())["cases"][0]
        finding = firewall.scan(
            frozen["question"], frozen["oracle"]["reference_validation_query"], frozen["approved_plan"]
        )
        self.assertEqual(finding["status"], "REJECT")
        self.assertIn("EXACT_SPL_DUPLICATE", finding["findings"])

    def test_protected_path_guard_precedes_access(self):
        with self.assertRaisesRegex(ValueError, "protected_training_source_blocked"):
            assert_public_path(ROOT / "holdout/does-not-need-to-exist.json")
        with self.assertRaisesRegex(ValueError, "protected_training_source_blocked"):
            assert_public_path(ROOT / "protected_manifests/unread.json")

    def test_source_manifest_defaults_deny_and_pins_approved_hash(self):
        sources = json.loads((CORPUS_DIR / "source_manifest.json").read_text())
        self.assertEqual(build.validate_source_manifest(sources), [])
        approved = build.approved_training_sources(sources)
        self.assertEqual([row["name"] for row in approved], ["agent_smith_typed_spl_generator_v1"])
        placeholder = next(row for row in sources["sources"] if row["name"].startswith("future_"))
        self.assertIs(placeholder["training_allowed"], False)

    def test_grouped_split_has_no_structural_or_paraphrase_leakage(self):
        split = self.manifest["split"]
        self.assertEqual(split["train"] + split["dev"], 2000)
        self.assertEqual(split["paraphrase_group_overlap"], 0)
        self.assertEqual(split["structural_signature_overlap"], 0)

    def test_artifact_hashes_and_no_reasoning_content(self):
        for artifact in self.manifest["artifacts"].values():
            path = ROOT / artifact["path"]
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), artifact["sha256"])
        forbidden = ("chain_of_thought", "hidden_thinking", "reasoning_content", "message.thinking")
        encoded = json.dumps(self.examples).casefold()
        self.assertTrue(all(token not in encoded for token in forbidden))
        self.assertEqual(self.manifest["teacher"]["calls"], 0)
        self.assertEqual(self.manifest["generator"]["cloud_calls"], 0)

    def test_upstream_checkpoint_and_training_feasibility_are_metadata_only(self):
        upstream = self.manifest["upstream_checkpoint"]
        self.assertEqual(upstream["repository"], "ornith-ai/Ornith-1.5-35B-A3B")
        self.assertEqual(upstream["revision"], "10fbf86fed7ecee4a061f8b499a618f46001cac1")
        self.assertIs(upstream["weights_downloaded"], False)
        feasibility = self.manifest["training_feasibility"]
        self.assertEqual(feasibility["classification"], "MULTI_GPU_OR_LARGER_TRAINING_HOST_REQUIRED")
        self.assertIs(feasibility["lora_qlora_peft_used"], False)


if __name__ == "__main__":
    unittest.main()
