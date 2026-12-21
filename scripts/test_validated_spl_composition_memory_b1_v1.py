#!/usr/bin/env python3
"""Focused no-model tests for Validated SPL Composition Memory B1."""

from __future__ import annotations

import copy
import unittest

import validated_spl_composition_memory_b1_v1 as memory


class ValidatedCompositionMemoryB1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.records, cls.report, cls.eligible = memory.build_memory()

    def test_expected_train_only_counts(self) -> None:
        self.assertEqual(1937, self.report["source"]["records"])
        self.assertEqual(1657, self.report["eligibility"]["eligible_records"])
        self.assertEqual(280, self.report["eligibility"]["excluded_records"])
        self.assertEqual(384, self.report["memory"]["record_count"])
        self.assertEqual(30, self.report["memory"]["family_count"])
        self.assertFalse(self.report["eligibility"]["evaluation_surface_used_for_derivation"])

    def test_deterministic_record_set(self) -> None:
        again, again_report, _again_eligible = memory.build_memory()
        self.assertEqual(memory.sha256_json(self.records), memory.sha256_json(again))
        self.assertEqual(memory.sha256_json(self.report), memory.sha256_json(again_report))

    def test_records_are_strict_and_generic(self) -> None:
        for record in self.records:
            memory.validate_record(record)
            generic = record["generic_example"]["spl"]
            self.assertNotRegex(generic, r"\bspv(?:11|1)_")
            self.assertEqual([], record["workspace_assumptions"]["objects_asserted_to_exist"])
            self.assertEqual("train", record["provenance"]["source_split"])
            self.assertFalse(record["training_eligibility"]["evaluation_surface_used_for_derivation"])
            witness = record["validation"]["generic_parse_witness"]
            if witness:
                self.assertIsNone(memory.PLACEHOLDER_RE.search(witness))

    def test_schema_rejects_unknown_fields(self) -> None:
        mutated = copy.deepcopy(self.records[0])
        mutated["unknown"] = True
        with self.assertRaises(memory.CompositionMemoryIntegrityError):
            memory.validate_record(mutated)

    def test_all_excluded_public_surfaces_are_clean(self) -> None:
        report = memory.contamination_report(self.records, self.eligible)
        self.assertEqual("PASS", report["status"])
        self.assertEqual(0, report["collision_count"])
        self.assertEqual(
            {
                "v1_1_dev",
                "writer_bakeoff_48",
                "advanced_composition_dev_48",
                "advanced_composition_confirmation_24",
            },
            set(report["excluded_public_evaluation_surfaces"]),
        )

    def test_retrieval_is_deterministic_and_gold_free(self) -> None:
        sketch = {
            "stages": [
                {"command": "search", "purpose": "preserve source"},
                {"command": "mvexpand", "purpose": "expand multivalue members"},
                {"command": "stats", "purpose": "aggregate by member"},
                {"command": "table", "purpose": "project final output"},
            ]
        }
        contract = {"required_outputs": ["tag", "events"]}
        first = memory.retrieve_memory(
            self.records,
            question="Split tags, expand membership, and aggregate affected events.",
            contract=contract,
            sketch=sketch,
        )
        second = memory.retrieve_memory(
            self.records,
            question="Split tags, expand membership, and aggregate affected events.",
            contract=contract,
            sketch=sketch,
        )
        self.assertEqual(first, second)
        self.assertEqual(4, len(first))
        self.assertTrue(all(not row["retrieval_trace"]["gold_or_reference_used"] for row in first))
        self.assertIn("multivalue", {row["family"] for row in first})


if __name__ == "__main__":
    unittest.main(verbosity=2)
