#!/usr/bin/env python3
"""Focused safety and methodology tests for composition bottleneck isolation."""

from __future__ import annotations

import inspect
import json
from pathlib import Path
import unittest

import run_composition_bottleneck_isolation_b3_v1 as experiment


class CompositionBottleneckIsolationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.public_cases = experiment.load_public_dev_cases()
        cls.packets, cls.knowledge = experiment.build_canonical_packets(cls.public_cases)
        cls.memory = experiment.read_jsonl(experiment.MEMORY_PATH)
        cls.definition, cls.audit, cls.mapping = experiment.corrected_coverage(
            cls.public_cases, cls.packets, cls.memory
        )

    def test_exact_frozen_identities(self) -> None:
        verified = experiment.verify_inputs()
        self.assertEqual(verified["git_head"], experiment.EXPECTED["git_head"])
        self.assertEqual(verified["prompt_output_sha256"], experiment.EXPECTED["writer_prompt"])
        self.assertEqual(experiment.sha256_file(experiment.DEV_PATH), experiment.EXPECTED["advanced_dev"])
        self.assertEqual(experiment.sha256_file(experiment.MEMORY_PATH), experiment.EXPECTED["memory"])
        self.assertEqual(experiment.sha256_file(experiment.SKILL_PATH), experiment.EXPECTED["skill"])
        self.assertEqual(experiment.sha256_file(experiment.PATTERN_PATH), experiment.EXPECTED["pattern"])
        self.assertEqual(experiment.sha256_file(experiment.WORKSPACE_PATH), experiment.EXPECTED["workspace"])

    def test_canonical_packets_are_full_no_sketch_no_memory(self) -> None:
        self.assertEqual(len(self.packets), 48)
        for packet in self.packets:
            payload = packet["payload"]
            self.assertIn("approved_plan", payload)
            self.assertIn("analyst_requirement_contract", payload)
            self.assertIn("verified_field_bindings", payload)
            self.assertIn("required_output_schema", payload)
            self.assertIn("retrieved_reference_data", payload)
            self.assertNotIn("composition_memory", payload)
            self.assertNotIn("composition_sketch", payload)
            self.assertFalse(experiment.contains_forbidden_payload_key(payload))
            collections = payload["retrieved_reference_data"]["collections"]
            self.assertEqual(len(collections["spl_skill_cards"]), 3)
            self.assertEqual(len(collections["validated_spl_patterns"]), 2)
            self.assertLessEqual(len(collections["workspace_intelligence"]), 5)

    def test_retrieval_query_is_production_safe(self) -> None:
        for case, packet in zip(self.public_cases, self.packets, strict=True):
            query = experiment.production_safe_retrieval_query(case, packet)
            value = json.loads(query)
            self.assertFalse(experiment.contains_forbidden_payload_key(value))
            self.assertNotIn("family", value)
            self.assertNotIn("id", value)

    def test_corrected_coverage_is_non_gold_and_deterministic(self) -> None:
        definition2, audit2, mapping2 = experiment.corrected_coverage(
            self.public_cases, self.packets, self.memory
        )
        self.assertEqual(self.definition, definition2)
        self.assertEqual(self.audit, audit2)
        self.assertEqual(self.mapping, mapping2)
        self.assertFalse(self.definition["compiler"])
        self.assertFalse(self.definition["family_specific_tuning"])
        self.assertNotEqual(self.mapping["covered_cases"], 0)
        self.assertEqual(self.audit["definition_sha256"], experiment.sha256_json(self.definition))
        self.assertFalse(self.mapping["contains_gold_spl"])
        self.assertFalse(self.mapping["contains_expected_commands"])
        serialized_rows = json.dumps(self.mapping["rows"], sort_keys=True).casefold()
        self.assertNotIn("gold_spl", serialized_rows)
        self.assertNotIn("expected_answer_commands", serialized_rows)
        self.assertNotIn("command_sequence", serialized_rows)
        self.assertNotIn("reference", serialized_rows)
        self.assertNotIn("oracle", serialized_rows)

    def test_mapping_top1_order_and_fingerprints(self) -> None:
        self.assertEqual(
            self.definition["top1_order"],
            [
                "semantic_operation_match_desc",
                "stage_interaction_match_desc",
                "workspace_compatibility_desc",
                "stable_record_id_asc",
            ],
        )
        for row in self.mapping["rows"]:
            self.assertRegex(row["fingerprint"], r"^[0-9a-f]{64}$")
            self.assertTrue(row["train_only_recipe_id"].startswith("b1-"))

    def test_confirmation_hash_only_from_public_manifest(self) -> None:
        source = inspect.getsource(experiment)
        self.assertNotIn("CONFIRMATION_PATH", source)
        self.assertNotIn("confirmation.jsonl).read", source)
        verified = experiment.verify_inputs()
        self.assertEqual(
            verified["confirmation"]["sha256_copied_from_public_manifest"],
            experiment.EXPECTED["advanced_confirmation"],
        )
        self.assertEqual(verified["confirmation"]["content_reads"], 0)
        self.assertFalse(verified["confirmation"]["case_ids_listed"])

    def test_protected_path_guard(self) -> None:
        for token in experiment.FORBIDDEN_PATH_TOKENS:
            with self.assertRaises(experiment.IsolationIntegrityError):
                experiment._assert_allowed_path(Path("/tmp") / token / "never-open")

    def test_no_forbidden_architecture_or_training_code(self) -> None:
        source = inspect.getsource(experiment)
        self.assertNotIn("import spl_program_sketch", source)
        self.assertNotIn("from spl_program_sketch", source)
        self.assertNotIn("import torch", source)
        self.assertNotIn("import transformers", source)
        self.assertNotIn("import peft", source)
        self.assertNotIn("def build_b3", source)
        self.assertNotIn("def run_b3", source)
        self.assertNotIn("b3_retrieval_index", source)

    def test_preregistered_gates_and_call_ceilings(self) -> None:
        self.assertEqual(
            experiment.ORACLE_APPLICATION_GATE["covered_subset_strict_acceptance_improvement_minimum"], 3
        )
        self.assertEqual(
            experiment.ORACLE_APPLICATION_GATE["covered_subset_mean_bounded_advanced_score_improvement_minimum"], 5.0
        )
        self.assertEqual(experiment.B3_DEV_GATE["strict_acceptance_gain_over_canonical_d0_minimum"], 4)
        self.assertEqual(experiment.PUBLIC48_GATE["total_minimum"], 40)
        self.assertEqual(experiment.PUBLIC48_GATE["tier_minimums"], {"1": 15, "2": 14, "3": 11})
        self.assertEqual(experiment.PUBLIC48_GATE["contract_minimum"], 263)
        self.assertEqual(experiment.PUBLIC48_GATE["outputs_exact"], 48)
        self.assertEqual(experiment.PUBLIC48_GATE["unsupported_inventions_exact"], 0)

    def test_model_route_is_exact(self) -> None:
        self.assertEqual(experiment.ENDPOINT, "http://192.0.2.173:11434")
        self.assertEqual(experiment.MODEL, "hf.co/ornith-ai/Ornith-1.5-35B-A3B-GGUF:Q4_K_M")
        self.assertEqual(
            experiment.MODEL_DIGEST,
            "e418857d056538b10aaffb08e62148e1841fed50ed8c0ba44b6d2de0036e332e",
        )

    def test_conditional_b3_absence_contract(self) -> None:
        registration = experiment.build_preregistration(
            experiment.verify_inputs(),
            self.packets,
            self.knowledge,
            experiment.sha256_json(self.definition),
            experiment.sha256_json(self.audit),
            experiment.sha256_json(self.mapping),
            int(self.mapping["covered_cases"]),
        )
        self.assertEqual(
            registration["oracle_application"]["on_fail"],
            "stop; do not implement B3 code, metadata, or index; mark all B3 results NOT_RUN",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
