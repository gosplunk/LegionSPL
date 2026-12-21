#!/usr/bin/env python3
from __future__ import annotations

import unittest

from spl_prompt_packets import (
    bounded_rows,
    compact_field_bind,
    compact_planner_output,
    make_prompt_packet,
)
from spl_writer_prompt import (
    build_analytical_planner_system_prompt,
    build_query_planner_system_prompt,
    build_writer_system_prompt,
    build_writer_user_payload,
)
from inference_tasks import InferenceTaskTracker


class SplPromptPacketTests(unittest.TestCase):
    def test_packet_drops_only_optional_context_and_preserves_contract(self) -> None:
        contract = {"required_literals": [{"value": "POST", "required": True}]}
        packet = make_prompt_packet(
            "repair",
            "repair",
            {"question": "count POST", "analyst_requirement_contract": contract, "rag_context": "x" * 2000},
            optional_keys=("rag_context",),
            max_chars=400,
        )
        self.assertEqual(packet.payload["analyst_requirement_contract"], contract)
        self.assertNotIn("rag_context", packet.payload)
        self.assertTrue(packet.manifest["within_budget"])
        self.assertNotIn("POST", str(packet.manifest))

    def test_required_overage_is_observable_not_truncated(self) -> None:
        value = "required-" * 100
        packet = make_prompt_packet("planner", "system", {"question": value}, max_chars=100)
        self.assertEqual(packet.payload["question"], value)
        self.assertFalse(packet.manifest["within_budget"])

    def test_compact_planner_removes_runtime_echo_and_duplicate_status_plan(self) -> None:
        output = {
            "intent": "count",
            "analytical_plan": {"version": "1.1"},
            "analytical_plan_status": {"valid": True, "plan": {"version": "1.1"}},
            "_raw_text_preview": "secret model output",
        }
        compact = compact_planner_output(output)
        self.assertEqual(compact["analytical_plan"], {"version": "1.1"})
        self.assertNotIn("analytical_plan_status", compact)
        self.assertNotIn("_raw_text_preview", compact)

    def test_field_binding_projection_excludes_samples(self) -> None:
        projected = compact_field_bind(
            {
                "index_expr": 'index="web"',
                "sourcetype": "access_combined",
                "role_mappings": {"http_method": ["method"]},
                "raw_sample_snippet": "do-not-send",
                "interesting_field_examples": [{"sample": "do-not-send"}],
            }
        )
        self.assertIn("role_mappings", projected)
        self.assertNotIn("raw_sample_snippet", projected)
        self.assertNotIn("do-not-send", str(projected))

    def test_evidence_rows_are_bounded_in_three_dimensions(self) -> None:
        rows = [{f"field_{i}": "v" * 1000 for i in range(30)} for _ in range(30)]
        bounded = bounded_rows(rows, max_rows=5, max_fields=4, max_value_chars=20)
        self.assertEqual(len(bounded), 5)
        self.assertTrue(all(len(row) == 4 for row in bounded))
        self.assertTrue(all(len(str(value)) <= 20 for row in bounded for value in row.values()))

    def test_compact_writer_packet_has_one_semantic_handoff(self) -> None:
        payload = build_writer_user_payload(
            question="Count POST requests by host",
            planner_output={
                "intent": "web_count",
                "analytical_plan": {"analysis": {"output_fields": ["host", "request_count"]}},
                "analytical_plan_status": {"valid": True, "plan": {"duplicate": True}},
            },
            field_bind_output={
                "index_expr": 'index="web"',
                "role_mappings": {"http_method": ["method"]},
                "raw_sample_snippet": "raw-event",
            },
            analyst_requirement_contract={"required_literals": [{"value": "POST"}]},
            rag_context="[SOURCETYPE_CARDS] one compact card",
            compact=True,
        )
        self.assertIn("approved_plan", payload)
        self.assertIn("field_binding_context", payload)
        # Planner-proposed aliases are advisory when the request supplies no
        # literal output projection; they must not become mandatory columns.
        self.assertEqual(payload["advisory_output_schema"], ["host", "request_count"])
        self.assertNotIn("required_output_schema", payload)
        self.assertNotIn("planner_output", payload)
        self.assertNotIn("raw-event", str(payload))
        self.assertNotIn("analytical_plan_status", str(payload))
        self.assertLess(len(build_writer_system_prompt(intent="web_count", compact=True)), 4500)

    def test_tracker_records_non_content_metrics(self) -> None:
        tracker = InferenceTaskTracker()
        task_id = tracker.begin(role="planner", model="local", node_id="node-a")
        tracker.finish(
            task_id,
            success=True,
            metrics={"prompt_eval_count": 123, "packet_hash": "abc", "total_chars": 456},
        )
        row = tracker.snapshot()["recent"][0]
        self.assertEqual(row["metrics"]["prompt_eval_count"], 123)
        self.assertNotIn("prompt", row)

    def test_planner_primary_contract_names_required_typed_handoff_once(self) -> None:
        prompt = build_analytical_planner_system_prompt(
            "Return strict JSON keys including analytical_plan."
        )
        self.assertIn("analytical_plan key is required", prompt)
        self.assertIn("semantic_role exactly", prompt)
        self.assertIn("datasets.filters.semantic_role", prompt)
        self.assertIn("omit filters.field", prompt)
        self.assertIn("never emit sourcetypes arrays", prompt)
        self.assertNotIn("even if the legacy", prompt)
        self.assertIn("analytical_plan", build_query_planner_system_prompt())


if __name__ == "__main__":
    unittest.main()
