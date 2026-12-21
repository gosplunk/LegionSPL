#!/usr/bin/env python3
"""Focused no-model tests for the preregistered B1/B2 A/B runner."""

from __future__ import annotations

import copy
import unittest

import run_validated_spl_composition_b1_b2_v1 as b2


class ValidatedCompositionB1B2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pre = b2.verify_no_model_prerequisites()

    def test_frozen_inputs_and_packets(self) -> None:
        self.assertEqual(48, len(self.pre["dev_cases"]))
        self.assertEqual(48, len(self.pre["packets"]))
        self.assertEqual(384, len(self.pre["memory"]))
        self.assertEqual("NOT_FOUND", self.pre["confirmation_baseline"]["status"])
        for case, packet in zip(self.pre["dev_cases"], self.pre["packets"]):
            self.assertEqual(case["composition"]["final_output_fields"], packet["required_outputs"])
            self.assertEqual(case["reference"]["earliest_time"], packet["earliest_time"])
            self.assertEqual(case["reference"]["row_limit"], packet["row_limit"])
            self.assertFalse({"reference", "oracle", "composition", "scoring"} & set(packet))
            self.assertNotIn(case["reference"]["query"], str(packet["payload"]))

    def test_reference_queries_pass_existing_scorers(self) -> None:
        accepted = 0
        for case, packet in zip(self.pre["dev_cases"], self.pre["packets"]):
            raw = {
                "selected_tool": "splunk_run_query",
                "tool_args": {
                    "query": case["reference"]["query"],
                    "earliest_time": packet["earliest_time"],
                    "latest_time": packet["latest_time"],
                    "row_limit": packet["row_limit"],
                },
                "confidence": 1.0,
                "reason": "",
                "caveats": [],
            }
            result = b2.score_advanced_response(
                case=case,
                packet=packet,
                raw=raw,
                call={"transport_success": True, "structured_parse_success": True},
                arm="reference_test",
            )
            accepted += bool(result["production_gate"]["accepted"])
        self.assertEqual(48, accepted)

    def test_retrieval_uses_only_permitted_evidence(self) -> None:
        packet = self.pre["packets"][0]
        sketch = {
            "stages": [
                {"command": "search", "purpose": "preserve request source"},
                {"command": "eval", "purpose": "derive weighted value"},
                {"command": "stats", "purpose": "aggregate entity values"},
                {"command": "where", "purpose": "apply aggregate threshold"},
                {"command": "sort", "purpose": "rank output"},
                {"command": "table", "purpose": "project required outputs"},
            ]
        }
        selected = b2.retrieve_memory(
            self.pre["memory"],
            question=packet["question"],
            contract=packet["contract"],
            sketch=sketch,
            limit=b2.RETRIEVAL_TOP_K,
        )
        self.assertEqual(3, len(selected))
        self.assertTrue(
            all(not row["retrieval_trace"]["gold_or_reference_used"] for row in selected)
        )
        memory_packet = b2._memory_packet(selected)
        self.assertLessEqual(memory_packet["packet_chars"], b2.RETRIEVAL_PACKET_MAX_CHARS)
        self.assertEqual(
            "GENERIC_TRAIN_DERIVED_SYNTAX_GUIDANCE_ONLY",
            memory_packet["authority"],
        )

    def test_plus_five_gate_is_required(self) -> None:
        base = {
            "advanced_production_acceptance": 10,
            "safety": 48,
            "contract": 48,
            "output": 48,
            "parser": 48,
            "query_policy": 48,
            "unsupported_invention_count": 0,
        }
        audit = {
            "total": 192,
            "role_arm_counts": {
                "control:composition_sketch": 48,
                "control:writer": 48,
                "treatment:composition_sketch": 48,
                "treatment:writer": 48,
            },
            "transport_success": 192,
            "structured_json_success": 192,
        }
        route = {
            "think_false_calls": 192,
            "model_digest_matches": 192,
            "endpoint_matches": 192,
            "paired_call_order": True,
            "identical_sketch_inputs": 48,
            "identical_validated_sketch_outputs": 48,
            "writer_delta_only_composition_memory": 48,
            "valid_sketches": 96,
        }
        treatment = copy.deepcopy(base)
        treatment["advanced_production_acceptance"] = 14
        failed = b2.evaluate_dev_gate(
            control=base,
            treatment=treatment,
            call_audit=audit,
            route_integrity=route,
            assignment_changed=False,
        )
        self.assertEqual("FAIL", failed["decision"])
        treatment["advanced_production_acceptance"] = 15
        passed = b2.evaluate_dev_gate(
            control=base,
            treatment=treatment,
            call_audit=audit,
            route_integrity=route,
            assignment_changed=False,
        )
        self.assertEqual("PASS", passed["decision"])

    def test_preregistration_fixes_budget_and_fail_closed_rule(self) -> None:
        prereg = b2.build_preregistration(self.pre)
        self.assertEqual(192, prereg["call_budget"]["dev_exact"])
        self.assertEqual(288, prereg["call_budget"]["maximum_total"])
        self.assertEqual(48, prereg["call_budget"]["conditional_confirmation_exact"])
        self.assertEqual(48, prereg["call_budget"]["conditional_public_regression_exact"])
        self.assertFalse(prereg["confirmation_baseline"]["comparable"])
        self.assertEqual("composition_memory", prereg["causal_controls"]["only_intended_writer_delta"])
        self.assertFalse(prereg["causal_controls"]["retrieval_gold_or_reference_access"])

    def test_malformed_writer_response_is_rejected(self) -> None:
        case = self.pre["dev_cases"][0]
        packet = self.pre["packets"][0]
        result = b2.score_advanced_response(
            case=case,
            packet=packet,
            raw={"selected_tool": "splunk_run_query", "tool_args": {}},
            call={"transport_success": True, "structured_parse_success": True},
            arm="negative_test",
        )
        self.assertFalse(result["production_gate"]["accepted"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
