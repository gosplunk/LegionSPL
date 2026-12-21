#!/usr/bin/env python3
"""Focused integrity tests for SPLProgramSketch and the public A1 harness."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import unittest

import run_spl_program_sketch_a1_v1 as a1
from spl_program_sketch import (
    SCHEMA_VERSION,
    SPL_PROGRAM_SKETCH_JSON_SCHEMA,
    SPL_PROGRAM_SKETCH_SCHEMA_TEXT,
    SPLProgramSketchValidationError,
    validate_spl_program_sketch,
)


class SPLProgramSketchSchemaTests(unittest.TestCase):
    def sample(self) -> dict[str, object]:
        return {
            "schema_version": SCHEMA_VERSION,
            "stages": [
                {
                    "ordinal": 1,
                    "command": "search",
                    "purpose": "Preserve the approved source scope and predicates.",
                    "reads": [],
                    "writes": [],
                },
                {
                    "ordinal": 2,
                    "command": "stats",
                    "purpose": "Compute the requested aggregate by the required dimension.",
                    "reads": ["value", "host"],
                    "writes": ["metric"],
                },
                {
                    "ordinal": 3,
                    "command": "table",
                    "purpose": "Project the required output fields in contract order.",
                    "reads": ["host", "metric"],
                    "writes": ["host", "metric"],
                },
            ],
            "final_output_fields": ["host", "metric"],
            "invariants": ["Preserve approved source scope", "Do not invent fields"],
        }

    def test_valid_sketch_round_trips_to_typed_value(self) -> None:
        source = self.sample()
        sketch = validate_spl_program_sketch(source)
        self.assertEqual(sketch.to_dict(), source)
        self.assertEqual(sketch.stages[1].command, "stats")
        self.assertEqual(sketch.final_output_fields, ("host", "metric"))

    def test_rejects_unknown_keys_and_noncontiguous_stages(self) -> None:
        unknown = self.sample() | {"query": "search index=main"}
        with self.assertRaisesRegex(SPLProgramSketchValidationError, "unknown"):
            validate_spl_program_sketch(unknown)
        noncontiguous = self.sample()
        noncontiguous["stages"][1]["ordinal"] = 3  # type: ignore[index]
        with self.assertRaisesRegex(SPLProgramSketchValidationError, "expected:2"):
            validate_spl_program_sketch(noncontiguous)

    def test_rejects_executable_text_and_unapproved_commands(self) -> None:
        executable = self.sample()
        executable["stages"][1]["purpose"] = "stats count | table count"  # type: ignore[index]
        with self.assertRaisesRegex(SPLProgramSketchValidationError, "executable"):
            validate_spl_program_sketch(executable)
        command = self.sample()
        command["stages"][1]["command"] = "outputlookup"  # type: ignore[index]
        with self.assertRaisesRegex(SPLProgramSketchValidationError, "not_allowed"):
            validate_spl_program_sketch(command)

    def test_schema_is_strict_and_canonically_frozen(self) -> None:
        self.assertFalse(SPL_PROGRAM_SKETCH_JSON_SCHEMA["additionalProperties"])
        stage = SPL_PROGRAM_SKETCH_JSON_SCHEMA["properties"]["stages"]["items"]
        self.assertFalse(stage["additionalProperties"])
        self.assertEqual(
            SPL_PROGRAM_SKETCH_SCHEMA_TEXT,
            json.dumps(SPL_PROGRAM_SKETCH_JSON_SCHEMA, sort_keys=True, separators=(",", ":")),
        )


class PublicA1HarnessTests(unittest.TestCase):
    def test_exact_public_case_sets_and_call_budget(self) -> None:
        self.assertEqual(a1.TIER3_CASE_IDS, tuple(f"wb1-{number:03d}" for number in range(33, 49)))
        self.assertEqual(len(a1.SENTINEL_CASE_IDS), 8)
        self.assertEqual(len(set(a1.SENTINEL_CASE_IDS)), 8)
        self.assertTrue(set(a1.TIER3_CASE_IDS).isdisjoint(a1.SENTINEL_CASE_IDS))
        self.assertEqual(2 * len(a1.TIER3_CASE_IDS) + len(a1.SENTINEL_CASE_IDS), 40)
        self.assertEqual(a1.TOTAL_MODEL_CALLS, 40)

    def test_exact_ornith35_endpoint_digest_and_think_false(self) -> None:
        a1._configure_runner()
        self.assertEqual(a1.ENDPOINT, "http://192.0.2.173:11434")
        self.assertEqual(a1.MODEL_TAG, "hf.co/ornith-ai/Ornith-1.5-35B-A3B-GGUF:Q4_K_M")
        self.assertEqual(a1.MODEL_DIGEST, "e418857d056538b10aaffb08e62148e1841fed50ed8c0ba44b6d2de0036e332e")
        self.assertEqual(a1.runner.SERVING_PROFILE["thinking_control"], "disabled")
        self.assertIs(a1.runner.SERVING_PROFILE["top_level_think"], False)
        self.assertEqual(a1.runner.SERVING_PROFILE["max_concurrency"], 1)

    def test_cached_baseline_and_all_selected_inputs_are_hash_locked(self) -> None:
        self.assertEqual(hashlib.sha256(a1.BASELINE.read_bytes()).hexdigest(), a1.BASELINE_SHA256)
        self.assertEqual(
            hashlib.sha256(a1.BASELINE_MANIFEST.read_bytes()).hexdigest(),
            a1.BASELINE_MANIFEST_SHA256,
        )
        a1._configure_runner()
        model = {"resolved_model": a1.MODEL_TAG, "digest": a1.MODEL_DIGEST}
        packets, retrievals, baseline, replay = a1.verify_frozen_inputs(model=model)
        self.assertEqual(len(packets), 48)
        self.assertEqual(len(retrievals), 48)
        self.assertEqual(baseline["aggregate"]["tier_production_gate"]["3"], 11)
        self.assertEqual(replay["identity"]["embedding_calls"], 0)

    def test_gate_is_frozen_before_run_and_requires_gain_without_regression(self) -> None:
        self.assertTrue(a1.PREREGISTERED_GATE["frozen_before_live_calls"])
        self.assertEqual(a1.PREREGISTERED_GATE["tier3"]["candidate_production_gate_minimum"], 13)
        self.assertEqual(a1.PREREGISTERED_GATE["tier3"]["production_gate_delta_minimum"], 2)
        self.assertEqual(a1.PREREGISTERED_GATE["sentinels"]["case_level_regressions_maximum"], 0)
        tier3_baseline = {
            "production_gate": 11,
            "structural_semantic": 11,
            "contract_retention": {"retained": 86, "required": 87, "rate": 86 / 87},
            "unsupported_invention_count": 0,
            "parser": 16,
            "query_policy": 16,
            "output_schema": 16,
        }
        tier3 = {
            **tier3_baseline,
            "production_gate": 13,
            "structural_semantic": 13,
        }
        sentinel = {"production_gate": 8}
        route = {
            "sentinel_effective_input_matches": 8,
            "frozen_base_payload_matches": 24,
            "writer_prompt_matches": 24,
            "paired_tier3_sequence": True,
            "think_false_calls": 40,
            "model_digest_matches": 40,
            "endpoint_matches": 40,
        }
        calls = {
            "composition_sketch": 16,
            "writer": 24,
            "transport_success": 40,
            "structured_json_success": 40,
            "total": 40,
        }
        gate = a1.evaluate_gate(
            tier3=tier3,
            tier3_baseline=tier3_baseline,
            sentinel=sentinel,
            sentinel_regressions=[],
            route_integrity=route,
            call_audit=calls,
            valid_sketches=16,
            assignment_changed=False,
        )
        self.assertEqual(gate["decision"], "PASS")
        regressed = a1.evaluate_gate(
            tier3=tier3,
            tier3_baseline=tier3_baseline,
            sentinel={"production_gate": 7},
            sentinel_regressions=["wb1-001"],
            route_integrity=route,
            call_audit=calls,
            valid_sketches=16,
            assignment_changed=False,
        )
        self.assertEqual(regressed["decision"], "FAIL")

    def test_outputs_use_a_new_write_once_public_namespace(self) -> None:
        self.assertEqual(set(a1.OUTPUTS), {"results", "manifest"})
        self.assertEqual(len(set(a1.OUTPUTS.values())), 2)
        for path in a1.OUTPUTS.values():
            self.assertIn("artifacts/benchmark/spl_program_sketch_a1_v1", path.as_posix())
            if path.exists():
                self.assertTrue(path.is_file())

    def test_runner_contains_no_reviewer_repair_or_embedding_call_lane(self) -> None:
        source = Path(a1.__file__).read_text(encoding="utf-8")
        self.assertNotIn("repair_configuration(", source)
        self.assertNotIn("validator_feedback(", source)
        self.assertNotIn("embedding_model", source)
        self.assertIn('"planner": 0', source)
        self.assertIn('"reviewer": 0', source)
        self.assertIn('"repair": 0', source)
        self.assertIn('"embedding": 0', source)


if __name__ == "__main__":
    unittest.main()
