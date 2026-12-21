#!/usr/bin/env python3
"""Unit tests for review_profile routing across question types."""

from __future__ import annotations

import importlib
import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

DEFAULT_INDEX_QUESTION = "Which indexes have data in the last hour?"
# This fixture deliberately supplies no applicable authentication evidence.
FAILED_LOGIN_QUESTION = "Show Windows failed login activity in the last 24 hours"
OPERATIONAL_QUESTION = "Show top source IPs in apache access logs in the last 24 hours"
DEFAULT_MODEL_SECURITY = "hf.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q8_0-GGUF:latest"
DEFAULT_MODEL_ANALYST = "TechyShishy/ministral-3:3b-reasoning-2512-q4_K_M"


def _ensure_real_routing_modules() -> None:
    """Reload routing modules when earlier UI layout tests installed stubs."""
    for module_name in ("minimal_question_to_answer", "langgraph_minimal_flow"):
        module = sys.modules.get(module_name)
        if module is not None and not getattr(module, "__file__", None):
            del sys.modules[module_name]
    import langgraph_minimal_flow  # noqa: WPS433
    import minimal_question_to_answer  # noqa: WPS433

    importlib.reload(langgraph_minimal_flow)
    importlib.reload(minimal_question_to_answer)


class IndexQuestionRoutingTests(unittest.TestCase):
    def setUp(self) -> None:
        _ensure_real_routing_modules()
        from langgraph_minimal_flow import determine_splunk_tool
        from minimal_question_to_answer import map_question_to_template, template_to_query_args
        from question_intelligence import infer_time_window

        self.determine_splunk_tool = determine_splunk_tool
        self.map_question_to_template = map_question_to_template
        self.template_to_query_args = template_to_query_args
        self.infer_time_window = infer_time_window

    def test_default_index_question_maps_to_top_indexes_intent(self) -> None:
        template = self.map_question_to_template(DEFAULT_INDEX_QUESTION)
        self.assertEqual(template.intent, "top_indexes")

    def test_default_index_question_uses_run_query_not_get_indexes(self) -> None:
        template = self.map_question_to_template(DEFAULT_INDEX_QUESTION)
        tool, reason, _meta, _mode = self.determine_splunk_tool(DEFAULT_INDEX_QUESTION, template.intent)
        self.assertEqual(tool, "splunk_run_query")
        self.assertIn("time_bounded", reason)

    def test_default_index_question_builds_stats_spl_with_last_hour(self) -> None:
        template = self.map_question_to_template(DEFAULT_INDEX_QUESTION)
        args = self.template_to_query_args(template, DEFAULT_INDEX_QUESTION, apply_environment=False)
        query = str(args.get("query", ""))
        self.assertIn("tstats", query.lower())
        self.assertIn("by index", query.lower())
        self.assertTrue(query.lower().startswith("| tstats "))
        self.assertEqual(args.get("earliest_time"), "-1h")
        self.assertEqual(args.get("latest_time"), "now")
        self.assertEqual(self.infer_time_window(DEFAULT_INDEX_QUESTION), ("-1h", "now"))

    def test_how_many_indexes_uses_distinct_index_count_not_event_total(self) -> None:
        question = "how many indexes do I have in this splunk environment?"
        template = self.map_question_to_template(question)
        self.assertEqual(template.intent, "top_indexes")
        tool, reason, _, _ = self.determine_splunk_tool(question, template.intent)
        self.assertEqual(tool, "splunk_get_indexes")
        self.assertIn("index_inventory", reason)
        args = self.template_to_query_args(template, question, apply_environment=False)
        query = str(args.get("query", "")).lower()
        self.assertIn("dc(index)", query)
        self.assertNotRegex(query, r"\|\s*stats\s+count\s*$")

    def test_misspelled_indexes_access_question_maps_to_top_indexes_not_failed_login(self) -> None:
        """Regression: "idexes" (typo) + "access to" must not fall through to
        the security/auth-failure template just because it is first in TEMPLATES."""
        for question in (
            "Which idexes do I have access to?",
            "what indexs do i have access to",
            "which indices do i have access to",
        ):
            template = self.map_question_to_template(question)
            self.assertEqual(template.intent, "top_indexes", msg=question)
            tool, _reason, _meta, _mode = self.determine_splunk_tool(question, template.intent)
            self.assertEqual(tool, "splunk_get_indexes", msg=question)

    def test_sourcetype_data_last_hour_routes_to_sourcetype_volume_not_index(self) -> None:
        question = "What sourcetypes have data in the last hour?"
        template = self.map_question_to_template(question)
        self.assertEqual(template.intent, "index_sourcetype_volume")
        tool, reason, _meta, _mode = self.determine_splunk_tool(question, template.intent)
        self.assertEqual(tool, "splunk_run_query")
        self.assertIn("event_search", reason)
        args = self.template_to_query_args(template, question, apply_environment=False)
        query = str(args.get("query", "")).lower()
        self.assertIn("by sourcetype", query)
        self.assertNotIn("by index", query)
        self.assertEqual(args.get("earliest_time"), "-1h")

    def test_internal_sourcetype_data_question_scopes_to_internal_index(self) -> None:
        question = "What sourcetypes have data in _internal in the last hour?"
        template = self.map_question_to_template(question)
        self.assertEqual(template.intent, "internal_sourcetypes")
        args = self.template_to_query_args(template, question, apply_environment=False)
        query = str(args.get("query", "")).lower()
        self.assertIn("index=_internal", query)
        self.assertIn("by sourcetype", query)

    def test_splunkd_volume_does_not_apply_host_filter(self) -> None:
        question = "Show splunkd volume in _internal for the last 24 hours"
        template = self.map_question_to_template(question)
        self.assertEqual(template.intent, "internal_splunkd_health")
        args = self.template_to_query_args(template, question, apply_environment=True)
        query = str(args.get("query", ""))
        self.assertIn("sourcetype=splunkd", query)
        self.assertNotIn("host IN (splunkd)", query)
        self.assertIn("by host component", query)

    def test_hosts_with_data_last_hour_routes_to_host_activity_summary(self) -> None:
        question = "Which hosts have data in the last hour?"
        template = self.map_question_to_template(question)
        self.assertEqual(template.intent, "host_activity_summary")
        tool, _reason, _meta, _mode = self.determine_splunk_tool(question, template.intent)
        self.assertEqual(tool, "splunk_run_query")

    def test_list_sourcetypes_with_events_uses_stats_not_metadata_hosts(self) -> None:
        question = "List sourcetypes with events in the last hour"
        template = self.map_question_to_template(question)
        args = self.template_to_query_args(template, question, apply_environment=False)
        query = str(args.get("query", "")).lower()
        self.assertIn("stats count by sourcetype", query)
        self.assertNotIn("metadata type=hosts", query)


class ReviewProfileRoutingIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        _ensure_real_routing_modules()
        import langgraph_multi_model_soc as mm

        self.mm = mm

    def test_time_explicit_inventory_executes_live_instead_of_profile(self) -> None:
        from analyst_requirements import build_analyst_requirement_contract

        structured = {
            "results": [{"index": "main", "count": 5}],
            "total_rows": 1,
            "source": "environment_profile_index_activity",
            "profile_window": "-1h",
        }
        state = {
            "question": DEFAULT_INDEX_QUESTION,
            "analyst_requirement_contract": build_analyst_requirement_contract(DEFAULT_INDEX_QUESTION).to_dict(),
            "validation_ok": True,
            "final_plan": {
                "selected_tool": "splunk_run_query",
                "intent": "top_indexes",
                "tool_args": {
                    "query": "search (index=* NOT index=_*) | stats count as count by index | fields index count",
                    "earliest_time": "-1h",
                    "latest_time": "now",
                    "row_limit": 20,
                },
            },
        }
        with patch.object(
            self.mm,
            "profile_inventory_structured_results",
            return_value=structured,
        ) as profile, patch.object(
            self.mm,
            "run_splunk_query_args",
            return_value={"structured": {"results": [{"index": "live", "count": 9}], "total_rows": 1}},
        ) as live, patch("semantic_candidate_select.reserve_query", return_value=(True, {})):
            result = self.mm.run_tool_node(state)

        profile.assert_not_called()
        live.assert_called_once()
        self.assertEqual(result["splunk_data"]["structured"]["results"], [{"index": "live", "count": 9}])

    def _run_with_fake_ollama(
        self,
        question: str,
        *,
        planner_intent: str | None = None,
        expect_security: bool = False,
        expect_writer_model: bool = True,
    ) -> tuple[dict, list[tuple[str, str]], list[dict]]:
        progress_events: list[dict] = []
        roles_called: list[str] = []
        role_model_calls: list[tuple[str, str]] = []
        role_models = {
            "OLLAMA_MODEL_QUERY_PLANNER": DEFAULT_MODEL_ANALYST,
            "OLLAMA_MODEL_QUERY_PLANNER_FALLBACK": "fixture-planner-fallback",
            "OLLAMA_MODEL_QUERY_WRITER": "fixture-writer",
            "OLLAMA_MODEL_QUERY_REPAIR": "fixture-writer",
            "OLLAMA_MODEL_ANALYST_REVIEWER": DEFAULT_MODEL_ANALYST,
            "OLLAMA_MODEL_SECURITY_REVIEWER": DEFAULT_MODEL_SECURITY,
            "OLLAMA_MODEL_PEER_REVIEWER": "fixture-peer",
            "OLLAMA_MODEL_PEER_REVIEWER_2": "fixture-peer-2",
            "OLLAMA_MODEL_EVIDENCE_REVIEWER": DEFAULT_MODEL_ANALYST,
            "OLLAMA_MODEL_FINAL_SUMMARY": DEFAULT_MODEL_ANALYST,
        }
        expected_role_models = {
            "planner": DEFAULT_MODEL_ANALYST, "planner_repair": DEFAULT_MODEL_ANALYST,
            "writer": "fixture-writer", "analyst_reviewer": DEFAULT_MODEL_ANALYST,
            "security_reviewer": DEFAULT_MODEL_SECURITY, "peer_reviewer": "fixture-peer",
            "peer_reviewer_2": "fixture-peer-2", "evidence_reviewer": DEFAULT_MODEL_ANALYST,
            "security_relevance_peer": DEFAULT_MODEL_ANALYST,
            "final_summary": DEFAULT_MODEL_ANALYST,
        }

        def fake_ollama(
            *,
            model: str,
            system_prompt: str,
            user_payload: dict,
            **_telemetry: object,
        ) -> dict:
            role = str(_telemetry.get("call_role", ""))
            role_model_calls.append((role, model))
            self.assertIn(role, expected_role_models, f"unexpected model role: {role}")
            self.assertEqual(model, expected_role_models[role])
            roles_called.append(role)
            if role == "security_relevance_peer":
                return {"verdict": "operational" if question == OPERATIONAL_QUESTION else "uncertain"}
            if role in {"planner", "planner_repair"}:
                from minimal_question_to_answer import map_question_to_template

                tpl = map_question_to_template(question)
                intent = planner_intent or tpl.intent
                return {
                    "intent": intent,
                    "intent_summary": intent,
                    "selected_tool": "splunk_run_query",
                    "search_strategy_summary": "test plan",
                    "likely_indexes": [],
                    "likely_sourcetypes": [],
                    "likely_fields": [],
                    "constraints": ["read_only_only"],
                    "tool_args": {"earliest_time": "-24h", "latest_time": "now", "row_limit": 50},
                    "confidence": 0.9,
                    "reason": "test",
                    "caveats": [],
                }
            if role == "writer":
                from minimal_question_to_answer import map_question_to_template, template_to_query_args

                tpl = map_question_to_template(question)
                args = template_to_query_args(tpl, question)
                return {
                    "selected_tool": "splunk_run_query",
                    "tool_args": args,
                    "confidence": 0.9,
                    "reason": "test",
                    "caveats": [],
                }
            if role == "analyst_reviewer":
                return {
                    "approved": True,
                    "confidence": 0.9,
                    "issues": [],
                    "revised_tool_args": user_payload.get("writer_output", {}).get("tool_args", {}),
                    "rationale": "spl ok",
                    "caveats": [],
                }
            if role in {"security_reviewer", "peer_reviewer", "peer_reviewer_2"}:
                return {
                    "approved": True,
                    "confidence": 0.9,
                    "issues": [],
                    "improvements": [],
                    "revised_selected_tool": "splunk_run_query",
                    "revised_tool_args": user_payload.get("writer_output", {}).get("tool_args", {}),
                    "rationale": "security ok",
                    "caveats": [],
                }
            if role == "evidence_reviewer":
                return {
                    "confidence": 0.8,
                    "evidence_quality": "good",
                    "key_findings": ["rows_returned=1"],
                    "anomalies": [],
                    "gaps": [],
                    "recommendation": "continue",
                }
            if role == "final_summary":
                return "- finding one\n- finding two\n- finding three\n- finding four"
            raise AssertionError(f"unexpected model invocation: {model} / {role}")

        def progress_cb(*args, **kwargs) -> None:
            node = str(args[0] if args else "")
            pct = int(args[1] if len(args) > 1 else 0)
            label = str(args[2] if len(args) > 2 else "")
            title = str(args[3] if len(args) > 3 else "")
            skipped = bool(args[4] if len(args) > 4 else False)
            phase = str(args[5] if len(args) > 5 else "enter")
            duration_ms = args[6] if len(args) > 6 else None
            progress_events.append(
                {
                    "node": node,
                    "pct": pct,
                    "label": label,
                    "title": title,
                    "skipped": skipped,
                    "phase": phase,
                    "duration_ms": duration_ms,
                }
            )

        def fake_splunk(args: dict, **_kwargs: object) -> dict:
            query = str(args.get("query", "")).casefold()
            if "clientip" in query:
                row = {
                    "clientip": "192.0.2.10",
                    "status": "200",
                    "method": "GET",
                    "count": "5",
                }
            else:
                row = {"index": "main", "count": "5"}
            return {"structured": {"results": [row], "total_rows": 1, "truncated": False}, "raw": ""}

        # Dispatch the fake through the actual role boundary. Prompt prose may
        # mention evidence in a writer instruction and is not a role identifier.
        with self.assertRaisesRegex(AssertionError, "unexpected model role"):
            fake_ollama(model="fixture-unknown", system_prompt="writer", user_payload={}, call_role="unknown")
        role_model_calls.clear()
        with patch.object(self.mm, "RAG_ENABLED", False), patch.object(
            self.mm, "_runtime_model", side_effect=lambda key, default: role_models[key]), patch.object(
            self.mm, "_call_ollama_json", side_effect=fake_ollama
        ), patch.object(
            self.mm,
            "run_splunk_query_args",
            side_effect=fake_splunk,
        ), patch(
            "security_relevance_peer.call_ollama_json", side_effect=fake_ollama,
        ), patch(
            "minimal_question_to_answer.run_splunk_query_args", side_effect=fake_splunk,
        ), patch(
            "httpx.Client.send", side_effect=AssertionError("Offline routing test attempted HTTP"),
        ) as sync_http, patch(
            "httpx.AsyncClient.send", side_effect=AssertionError("Offline routing test attempted HTTP"),
        ) as async_http, patch.object(
            self.mm,
            "_summarize_with_timeout",
            side_effect=AssertionError("summary model should not run"),
        ):
            app = self.mm.build_graph()
            result = self.mm._invoke_multi_model_graph(
                app,
                {"question": question},
                progress_cb=progress_cb,
            )
            sync_http.assert_not_called()
            async_http.assert_not_called()

        # Check outside product exception handlers too: a mock assertion must
        # never be masked by a legitimate model-unavailability fallback.
        for role, model in role_model_calls:
            self.assertIn(role, expected_role_models)
            self.assertEqual(model, expected_role_models[role])
        self.assertEqual("writer" in roles_called, expect_writer_model)
        self.assertEqual("security_reviewer" in roles_called, expect_security)
        return result, role_model_calls, progress_events

    def test_index_question_metadata_profile_skips_security(self) -> None:
        result, _models, progress_events = self._run_with_fake_ollama(
            DEFAULT_INDEX_QUESTION, expect_writer_model=False,
        )
        self.assertEqual(result["planner_output"]["analytical_plan_execution"]["compiler_route_selected"],
                         "deterministic_compiler")
        self.assertIn("stats count as count by index", result["writer_output"]["tool_args"]["query"])
        output = result.get("output", {}) if isinstance(result.get("output"), dict) else {}
        self.assertEqual(output.get("review_profile"), "metadata")
        self.assertIn("security_review", output.get("skipped_nodes") or result.get("skipped_nodes") or [])
        self.assertEqual(result.get("security_review_duration_ms", 0), 0)
        workflow_models = [
            str(entry.get("model", ""))
            for entry in (output.get("model_workflow") or [])
            if isinstance(entry, dict)
        ]
        self.assertFalse(any("Foundation-Sec" in model for model in workflow_models))
        skipped_security_events = [
            event for event in progress_events if event.get("node") == "security_review" and event.get("skipped")
        ]
        self.assertTrue(skipped_security_events)

    def test_unproved_failed_login_source_does_not_call_writer_or_security_model(self) -> None:
        result, role_model_calls, _events = self._run_with_fake_ollama(
            FAILED_LOGIN_QUESTION,
            expect_security=False, expect_writer_model=False,
        )
        output = result.get("output", {}) if isinstance(result.get("output"), dict) else {}
        self.assertEqual(output.get("review_profile"), "security")
        self.assertNotEqual(output.get('execution_status'), 'complete')
        self.assertFalse(result.get('validation_ok', False))
        self.assertFalse({'writer', 'security_reviewer', 'evidence_reviewer'} &
                         {role for role, _model in role_model_calls})

    def test_unproven_operational_scope_does_not_review_nonexecuted_evidence(self) -> None:
        result, role_model_calls, _events = self._run_with_fake_ollama(
            OPERATIONAL_QUESTION,
            expect_writer_model=False,
        )
        output = result.get("output", {}) if isinstance(result.get("output"), dict) else {}
        self.assertEqual(output.get("review_profile"), "operational")
        self.assertIn("security_review", output.get("skipped_nodes") or [])
        evidence_output = output.get("evidence_reviewer_output") or {}
        self.assertFalse(result.get("validation_ok", False))
        self.assertNotIn(evidence_output.get("source", ""),
                         {"analyst_evidence_reviewer_model", "analyst_evidence_reviewer_model_fallback"})
        self.assertFalse({'writer', 'analyst_reviewer', 'security_reviewer', 'evidence_reviewer'} &
                         {role for role, _model in role_model_calls})

    def test_grounded_native_authentication_runs_configured_specialist_after_actual_search(self) -> None:
        from scripts.tests.test_investigation_acceptance_oracle import AbsoluteOracle

        class RecordedNativeOracle(AbsoluteOracle):
            def __init__(self):
                super().__init__()
                self.boundary_order = []

            def evaluate(self, args):
                result = super().evaluate(args)
                self.boundary_order.append(('search', len(self.returned_ids)))
                return result

            def model(self, **kwargs):
                self.boundary_order.append(('model', kwargs['call_role'], kwargs['model'],
                    (kwargs.get('context_manifest') or {}).get('purpose')))
                return super().model(**kwargs)

        with TemporaryDirectory() as directory, patch.dict(os.environ, {
            'AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH': str(Path(directory)/'semantic.json')}):
            scenario = RecordedNativeOracle()
            state = scenario.run('Show failed authentication activity and explain its security significance.')
        self.assertEqual(scenario.returned_ids, ['rare-failure-outside-initial-50'])
        self.assertEqual(state['output']['execution_status'], 'complete')
        analysis = state['output']['investigation']['analysis']
        self.assertEqual(analysis['status'], 'complete')
        specialist = [(position, call) for position, call in enumerate(scenario.boundary_order)
                      if call[0] == 'model' and call[3] == 'security_evidence_analysis']
        self.assertEqual(len(specialist), 1)
        position, call = specialist[0]
        self.assertEqual(call[1:3], ('security_reviewer', 'fixture-configured-security-specialist'))
        query_reviews = [(index, event) for index, event in enumerate(scenario.boundary_order)
                         if event[0] == 'model' and event[1] == 'security_reviewer' and event[3] is None]
        self.assertEqual(len(query_reviews), 1)
        self.assertLess(query_reviews[0][0], position)
        self.assertTrue(any(event[0] == 'search' and event[1] == 1
                            for event in scenario.boundary_order[:position]))
        facts = {fact['id'] for fact in state['output']['investigation']['evidence']['facts']}
        self.assertTrue(analysis['interpretations'])
        self.assertTrue(all(set(row['evidence_refs']) <= facts for row in analysis['interpretations']))

    def test_authorized_operational_evidence_uses_analyst_reviewer(self) -> None:
        from analyst_execution_gate import require_analyst_query_authorized
        question = "Sum bytes for HTTP requests in index=fixture sourcetype=fixture_http"
        args = {"query": "search index=fixture sourcetype=fixture_http | stats sum(bytes) as total_bytes",
                "earliest_time": "-24h", "latest_time": "now", "row_limit": 100}
        require_analyst_query_authorized(question, args)
        state = {"question": question, "validation_ok": True, "review_profile": "operational",
                 "final_plan": {"selected_tool": "splunk_run_query", "tool_args": args},
                 "splunk_data": {"structured": {"results": [{"total_bytes": 3}], "total_rows": 1}}}
        from investigation_evidence import build_evidence_packet
        state['investigation_evidence'] = build_evidence_packet(question, {'selected_tool': 'splunk_run_query',
            'query_args': args, 'execution_status': 'complete', 'supported': True,
            'spl_results_preview': [{'total_bytes': 3}], 'rows_returned': 1, 'total_rows': 1})
        from scripts.tests.specialist_provider_fixture import unit_interpretation
        with patch.object(self.mm, "_call_ollama_json",
                          side_effect=lambda **kwargs: unit_interpretation(kwargs['user_payload'])) as model:
            result = self.mm.evidence_review_node(state)
        model.assert_called_once()
        self.assertEqual(result["evidence_review_output"]["source"], "typed_operational_evidence_analysis")
        self.assertEqual(result['investigation_analysis']['kind'], 'operational')

    def test_numeric_analysis_does_not_inherit_inventory_template_profile(self) -> None:
        from investigation_progress import classify_review_profile
        cases = [
            ("Sum bytes in index=fixture", "operational"),
            ("Average duration in index=fixture", "operational"),
            ("Sum bytes for suspicious process activity in index=fixture", "security"),
            ("Which indexes have data in the last hour?", "metadata"),
            ("Show available indexes", "metadata"),
        ]
        for question, expected in cases:
            with self.subTest(question=question):
                self.assertEqual(classify_review_profile(question, template_intent="top_indexes"), expected)

    def test_inventory_cannot_silently_exclude_internal_indexes(self) -> None:
        state = {"question": DEFAULT_INDEX_QUESTION, "validation_ok": True,
                 "final_plan": {"selected_tool": "splunk_run_query", "intent": "top_indexes",
                    "tool_args": {"query": "search index=* NOT index=_* | stats count by index",
                                  "earliest_time": "-1h", "latest_time": "now", "row_limit": 20}}}
        with patch.object(self.mm, "run_splunk_query_args") as execute:
            result = self.mm.run_tool_node(state)
        execute.assert_not_called()
        self.assertFalse(result["validation_ok"])



if __name__ == "__main__":
    unittest.main()
