"""Native routing, role ownership, and final-response regression controls."""
from __future__ import annotations

import os
import time
import unittest
from unittest import mock

import langgraph_multi_model_soc as graph
import runtime_config as runtime


class NativeRuntimeBoundariesTests(unittest.TestCase):
    def test_nested_graph_scope_keeps_http_routing_and_deadline_snapshot(self):
        from scripts.investigation_context import DEADLINE
        with mock.patch.object(runtime, "get_model_assignment", return_value="first"):
            with runtime.investigation_model_assignments() as outer:
                deadline = DEADLINE.get()
                with mock.patch.object(runtime, "get_model_assignment", return_value="changed") as getter:
                    with runtime.investigation_model_assignments() as inner:
                        self.assertEqual(inner, outer)
                        self.assertTrue(all(inner[key] == "first" for key in runtime.MODEL_ASSIGNMENT_KEYS))
                        self.assertEqual(DEADLINE.get(), deadline)
                    getter.assert_not_called()

    def test_total_deadline_is_shared_across_package_and_script_imports(self):
        import scripts.runtime_config as packaged_runtime
        from scripts.investigation_context import DEADLINE
        token = DEADLINE.set(time.monotonic() + 0.5)
        try:
            self.assertLessEqual(runtime.bound_investigation_timeout(180), 0.5)
            self.assertLessEqual(packaged_runtime.bound_investigation_timeout(180), 0.5)
            expired = DEADLINE.set(time.monotonic() - 1)
            try:
                with self.assertRaises(TimeoutError):
                    packaged_runtime.bound_investigation_timeout(180)
            finally:
                DEADLINE.reset(expired)
        finally:
            DEADLINE.reset(token)

    def test_mcp_initialization_failure_never_dispatches_tool(self):
        import minimal_question_to_answer as minimal
        with mock.patch.object(minimal, "_mcp_headers", return_value={}), mock.patch.object(
            minimal, "mcp_call", return_value=(401, {})
        ) as call, mock.patch.object(minimal.time, "sleep"):
            with self.assertRaisesRegex(RuntimeError, "failed after 2 attempts"):
                minimal._run_mcp_tool("splunk_run_query", {}, max_attempts=2)
        self.assertEqual([c.args[2]["method"] for c in call.call_args_list], ["initialize", "initialize"])

    def test_mcp_ambiguous_execution_timeout_is_never_retried(self):
        import minimal_question_to_answer as minimal
        import httpx
        with mock.patch.object(minimal, "_mcp_headers", return_value={}), mock.patch.object(
            minimal, "mcp_call", side_effect=[(200, {"result": {}}), httpx.ReadTimeout("lost response")]
        ) as call:
            with self.assertRaises(minimal.MCPRequestTimeout) as raised:
                minimal._run_mcp_tool("splunk_run_query", {}, max_attempts=3)
        self.assertEqual(call.call_count, 2)
        self.assertEqual(raised.exception.attempts, 1)
        self.assertTrue(minimal.get_mcp_timeout_events()[-1]["execution_may_have_started"])

    def test_mcp_explicit_tool_error_is_not_repeated(self):
        import minimal_question_to_answer as minimal
        with mock.patch.object(minimal, "_mcp_headers", return_value={}), mock.patch.object(
            minimal, "mcp_call", side_effect=[(200, {"result": {}}), (200, {"result": {"isError": True}})]
        ) as call:
            with self.assertRaisesRegex(RuntimeError, "execution failure"):
                minimal._run_mcp_tool("splunk_run_query", {}, max_attempts=3)
        self.assertEqual(call.call_count, 2)

    def test_missing_terminal_stream_never_reexecutes_graph(self):
        app = mock.Mock()
        app.stream.return_value = iter([("updates", {"run_tool": {"rows": [1]}})])
        with self.assertRaisesRegex(RuntimeError, "stream_missing_terminal_state"):
            graph._invoke_multi_model_graph(app, {"question": "test"}, progress_cb=lambda *args: None)
        app.invoke.assert_not_called()

    def test_intermediate_values_are_not_a_terminal_state(self):
        app = mock.Mock()
        partial = {"question": "test", "stage_logs": [], "splunk_data": {"structured": {"results": []}}}
        app.stream.return_value = iter([("values", partial)])
        with self.assertRaisesRegex(RuntimeError, "stream_missing_terminal_state") as raised:
            graph._invoke_multi_model_graph(app, {"question": "test"}, progress_cb=lambda *args: None)
        self.assertEqual(raised.exception.last_state, partial)
        app.invoke.assert_not_called()

    def test_disconnected_ui_stops_before_graph_submission(self):
        app = mock.Mock()
        with self.assertRaises(BrokenPipeError):
            graph._invoke_multi_model_graph(app, {"question": "test"}, progress_cb=mock.Mock(side_effect=BrokenPipeError()))
        app.invoke.assert_not_called()
        app.stream.assert_not_called()

    def test_next_run_sees_updated_writer_and_current_run_keeps_its_snapshot(self):
        def invoke(*args, **kwargs):
            before = graph._runtime_model("OLLAMA_MODEL_QUERY_WRITER", "stale-import-model")
            os.environ["OLLAMA_MODEL_QUERY_WRITER"] = "next-writer"
            after = graph._runtime_model("OLLAMA_MODEL_QUERY_WRITER", "stale-import-model")
            return {"output": {"observed": [before, after]}}

        env = {"OLLAMA_MODEL_QUERY_WRITER": "selected-writer", "AGTSMITH_MODEL_PROFILE": ""}
        with mock.patch.dict(os.environ, env), mock.patch.object(runtime, "parse_env_file", return_value=([], {})), mock.patch.object(
            graph, "build_graph", return_value=object()
        ), mock.patch.object(graph, "_invoke_multi_model_graph", side_effect=invoke):
            first = graph.run_multi_model_soc("question")["result"]
            second = graph.run_multi_model_soc("question")["result"]
        self.assertEqual(first["observed"], ["selected-writer", "selected-writer"])
        self.assertEqual(second["observed"], ["next-writer", "next-writer"])
        self.assertEqual(first["effective_model_assignments"]["OLLAMA_MODEL_QUERY_WRITER"], "selected-writer")

    def test_stream_backend_error_preserves_last_candidate_and_terminal_receipt(self):
        import json
        import tempfile
        from pathlib import Path
        partial = {"raw_writer_output": {"tool_args": {"query": "search index=foo | stats count"}},
                   "final_plan": {"selected_tool": "splunk_run_query"}, "stage_logs": []}
        failure = RuntimeError("bounded_backend_failure")
        failure.terminal_metadata = {"backend_status_code": 400, "execution_may_have_started": True}
        def stream(*args, **kwargs):
            yield "values", partial
            raise failure
        app = mock.Mock()
        app.stream.side_effect = stream
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(graph, "build_graph", return_value=app):
            with self.assertRaisesRegex(RuntimeError, "bounded_backend_failure") as raised:
                graph.run_multi_model_soc("Count events in index=foo", write_artifact=True,
                    artifact_dir=directory, progress_cb=lambda *args: None)
            receipt = json.loads(Path(raised.exception.terminal_artifact).read_text())["result"]
        self.assertFalse(receipt["supported"])
        self.assertEqual(receipt["execution_status"], "error")
        self.assertEqual(receipt["terminal_metadata"]["backend_status_code"], 400)
        self.assertEqual(receipt["candidate_provenance"]["raw_writer_output"], partial["raw_writer_output"])
        self.assertEqual(raised.exception.last_state, partial)
        app.invoke.assert_not_called()

    def test_evidence_profiles_use_their_explicit_configured_roles(self):
        env = {"OLLAMA_MODEL_EVIDENCE_REVIEWER": "evidence-role", "OLLAMA_MODEL_SECURITY_REVIEWER": "security-role", "AGTSMITH_MODEL_PROFILE": ""}
        from investigation_evidence import build_evidence_packet
        packet = build_evidence_packet('Observed records', {'selected_tool': 'splunk_run_query',
            'query_args': {}, 'execution_status': 'complete', 'supported': True,
            'spl_results_preview': [{'host': 'fixture'}], 'rows_returned': 1})
        with mock.patch.dict(os.environ, env), mock.patch.object(runtime, "parse_env_file", return_value=([], {})), runtime.investigation_model_assignments(), mock.patch.object(graph, '_call_ollama_json', return_value={key: [] for key in
            ('interpretations', 'hypotheses', 'gaps', 'limitations', 'attack_candidates', 'pivot_requests')}) as security:
            graph.analyst_evidence_review_node({'question': 'Explain returned application errors',
                'validation_ok': True, 'investigation_evidence': packet})
            graph.security_evidence_review_node({'question': 'Investigate observed authentication records',
                'validation_ok': True, 'investigation_evidence': packet})
        self.assertEqual([call.kwargs['model'] for call in security.call_args_list], ['evidence-role', 'security-role'])
        self.assertEqual(security.call_args.kwargs['model'], 'security-role')
        self.assertEqual(security.call_args.kwargs['call_role'], 'security_reviewer')
        self.assertIn('response_schema', security.call_args.kwargs)
        self.assertTrue(security.call_args.kwargs['strict_response'])

    def test_summary_uses_shared_terminal_validated_client_and_model_default_thinking(self):
        with mock.patch.object(graph, "call_ollama_json", return_value={"summary": "Final evidence."}) as call:
            self.assertEqual(graph._summarize_with_timeout(prompt="evidence packet", model="summary-role"), "Final evidence.")
        self.assertEqual(call.call_args.kwargs["model"], "summary-role")
        self.assertEqual(call.call_args.kwargs["call_role"], "final_summary")
        self.assertEqual(call.call_args.kwargs["thinking_control"], "default")
        self.assertGreater(call.call_args.kwargs["generation_options"]["num_predict"], 512)

    def test_summary_role_budget_is_effective_and_legacy_override_is_explicit(self):
        with mock.patch.dict(os.environ, {"OLLAMA_FINAL_SUMMARY_NUM_PREDICT": "4096", "OLLAMA_SUMMARY_MAX_PREDICT_TOKENS": ""}):
            self.assertEqual(graph._summary_generation_options()["num_predict"], 4096)
            with mock.patch.dict(os.environ, {"OLLAMA_SUMMARY_MAX_PREDICT_TOKENS": "1024"}):
                self.assertEqual(graph._summary_generation_options()["num_predict"], 1024)
            with mock.patch.dict(os.environ, {"OLLAMA_SUMMARY_MAX_PREDICT_TOKENS": "0"}):
                with self.assertRaisesRegex(ValueError, "invalid_summary_generation_budget"):
                    graph._summary_generation_options()

    def test_installed_stack_does_not_claim_accuracy_validation(self):
        state = runtime.model_assignment_readiness({}, list(runtime.DEFAULT_MODEL_ASSIGNMENTS.values()))
        self.assertTrue(state["complete"])
        self.assertFalse(state["accuracy_validated"])
        self.assertEqual(state["assessment"], "assignment_and_installation_only")

    def test_agentic_json_calls_use_shared_runtime_boundary(self):
        import langgraph_agentic_soc as agentic
        with mock.patch.object(agentic, "call_ollama_json", return_value={"approved": True}) as call:
            answer = agentic._call_ollama_json(model="assigned", system_prompt="review", user_payload={}, call_role="evidence_reviewer")
        self.assertTrue(answer["approved"])
        self.assertEqual(call.call_args.kwargs["model"], "assigned")
        self.assertEqual(call.call_args.kwargs["call_role"], "evidence_reviewer")

    def test_agentic_summary_failure_never_switches_to_unassigned_model(self):
        import langgraph_agentic_soc as agentic
        with mock.patch.object(agentic, "_call_ollama_json", return_value={"summary": ""}), mock.patch.object(
            agentic, "summarize_with_ollama"
        ) as fallback:
            result = agentic.summarize_node({"question": "test", "trajectory": [], "last_result": {}})
        fallback.assert_not_called()
        self.assertTrue(result["last_result"]["summary_fallback_used"])


if __name__ == "__main__":
    unittest.main()
