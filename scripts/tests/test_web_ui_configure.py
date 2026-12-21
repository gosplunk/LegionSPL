#!/usr/bin/env python3
"""Static and API tests for the Configuration settings workspace."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import urljoin

SCRIPTS_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS_ROOT))

_layout_spec = importlib.util.spec_from_file_location(
    "test_web_ui_layout",
    SCRIPTS_ROOT / "tests" / "test_web_ui_layout.py",
)
_layout_mod = importlib.util.module_from_spec(_layout_spec)
assert _layout_spec.loader is not None
_layout_spec.loader.exec_module(_layout_mod)
with mock.patch.dict(sys.modules):
    _layout_mod._install_stub_modules()
    sys.modules.pop('web_ui_server', None)
    import web_ui_server as wus  # noqa: E402


class ConfigurePageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.html = wus._configure_page_body_rendered()

    def test_failed_investigation_exposes_only_typed_native_dispatch_receipt(self) -> None:
        exc = TimeoutError("native timeout")
        exc.investigation_id = "run-test"
        exc.actual_model_calls = []
        receipt = {"total_dispatched": 1, "retained": 1, "dropped": 0,
                   "calls": [{"tool": "splunk_run_query", "query_sha256": "a" * 64,
                              "query_chars": 40, "row_limit": 10, "status": "timeout"}]}
        exc.actual_mcp_dispatches = receipt
        payload = wus._public_error_payload(exc)
        self.assertEqual(payload["actual_mcp_dispatches"], receipt)
        self.assertEqual(payload["investigation_id"], "run-test")
        self.assertEqual(payload["code"], "TIMEOUT")
        self.assertNotIn("query", payload["actual_mcp_dispatches"]["calls"][0])
        exc.actual_mcp_dispatches = ["malformed ledger"]
        self.assertEqual(wus._public_error_payload(exc)["actual_mcp_dispatches"], {})

    def test_timeout_reporting_does_not_assert_splunk_or_credentials_without_evidence(self) -> None:
        payload = wus._public_error_payload(TimeoutError("investigation_timeout_budget_exhausted"))
        self.assertEqual(payload["code"], "TIMEOUT")
        self.assertEqual(payload["timeout_component"], "investigation")
        self.assertNotIn("stored correctly", payload["hint"])
        self.assertNotIn("warming", payload["hint"])

    def test_malformed_and_clipped_model_responses_are_not_model_unavailability(self) -> None:
        from ollama_client import OllamaResponseError
        for reason in ("ollama_output_budget_exhausted", "ollama_input_context_exhausted", "incomplete_ollama_response"):
            with self.subTest(reason=reason):
                payload = wus._public_error_payload(OllamaResponseError(reason))
                self.assertEqual(payload["code"], "MODEL_RESPONSE_INVALID")
                self.assertEqual(payload["response_failure_reason"], reason)
        self.assertEqual(wus._public_error_payload(ValueError("expected_json_object_received_array"))["code"], "MODEL_RESPONSE_INVALID")

    def test_explicit_model_save_updates_runtime_and_clears_stale_profile(self) -> None:
        values = {"OLLAMA_MODEL_QUERY_WRITER": "selected-writer"}
        body = json.dumps({"values": values}).encode()
        handler = object.__new__(wus.Handler)
        handler.headers = {"Content-Length": str(len(body))}
        handler.rfile = io.BytesIO(body)
        handler._require_ops_role = mock.Mock(return_value=True)
        handler._json = mock.Mock()
        current = {"values": {"AGTSMITH_MODEL_PROFILE": "QUALITY", "OLLAMA_MODEL_QUERY_WRITER": "stale-writer", "OLLAMA_MODEL_QUERY_REPAIR": "stale-writer"}}
        with mock.patch.dict(os.environ, {"OLLAMA_MODEL_QUERY_WRITER": "inherited-stale", "AGTSMITH_MODEL_PROFILE": "QUALITY"}), mock.patch.object(
            wus, "_config_snapshot", return_value=current
        ), mock.patch.object(wus, "_auto_detect_splunk_web_url", return_value=""), mock.patch.object(
            wus, "_discover_ollama_models", return_value=["selected-writer"]
        ), mock.patch.object(wus, "write_env_file") as save, mock.patch.object(
            wus, "_validate_runtime_config", return_value={}
        ), mock.patch.object(wus, "_maybe_trigger_environment_profile_bootstrap", return_value="ready"):
            handler._api_config_runtime_post()
            self.assertEqual(os.environ["OLLAMA_MODEL_QUERY_WRITER"], "selected-writer")
            self.assertEqual(os.environ["OLLAMA_MODEL_QUERY_REPAIR"], "selected-writer")
            self.assertEqual(os.environ["AGTSMITH_MODEL_PROFILE"], "")
        self.assertEqual(save.call_args.args[0]["OLLAMA_MODEL_QUERY_WRITER"], "selected-writer")
        self.assertEqual(save.call_args.args[0]["AGTSMITH_MODEL_PROFILE"], "")

    def test_thinking_config_api_persists_controls_and_rejects_invalid_before_write(self) -> None:
        import scripts.runtime_config as runtime
        for value in ("disabled", "invalid"):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, {}, clear=True):
                path = Path(directory) / "ui.env"
                path.write_text("OLLAMA_REPAIR_THINKING_CONTROL=disabled\n")
                body = json.dumps({"values": {"OLLAMA_WRITER_THINKING_CONTROL": value}}).encode()
                handler = object.__new__(wus.Handler)
                handler.headers = {"Content-Length": str(len(body))}; handler.rfile = io.BytesIO(body)
                handler._require_ops_role = mock.Mock(return_value=True); handler._json = mock.Mock()
                with mock.patch.object(wus, "write_env_file", runtime.write_env_file), mock.patch.object(wus, "UI_ENV_PATH", path), mock.patch.object(runtime, "UI_ENV_PATH", path), mock.patch.object(
                    wus, "_config_snapshot", return_value={"values": {}}
                ), mock.patch.object(wus, "_auto_detect_splunk_web_url", return_value=""), mock.patch.object(
                    wus, "_discover_ollama_models", return_value=[]
                ), mock.patch.object(wus, "_validate_runtime_config", return_value={}), mock.patch.object(
                    wus, "_maybe_trigger_environment_profile_bootstrap", return_value="ready"
                ):
                    handler._api_config_runtime_post()
                _, saved = runtime.parse_env_file(path)
                if value == "disabled":
                    self.assertEqual(handler._json.call_args.args[0], 200)
                    self.assertEqual(saved["OLLAMA_WRITER_THINKING_CONTROL"], "disabled")
                    self.assertEqual(os.environ["OLLAMA_WRITER_THINKING_CONTROL"], "disabled")
                    # Ordinary partial configuration saves preserve other role controls.
                    runtime.write_env_file({"OLLAMA_HOST": "http://configured:11434"}, path)
                    self.assertEqual(runtime.parse_env_file(path)[1]["OLLAMA_WRITER_THINKING_CONTROL"], "disabled")
                else:
                    self.assertEqual(handler._json.call_args.args[0], 400)
                    self.assertNotIn("OLLAMA_WRITER_THINKING_CONTROL", saved)
                self.assertEqual(saved["OLLAMA_REPAIR_THINKING_CONTROL"], "disabled")

    def test_configuration_displays_effective_roles_and_honest_availability(self) -> None:
        self.assertIn("...(data.effective_model_assignments || {})", self.html)
        self.assertIn("Inference and SPL accuracy were not tested.", self.html)
        self.assertIn('id="cfg-saved-availability"', self.html)

    def test_outcomes_distinguish_complete_empty_incomplete_refused_and_unknown(self) -> None:
        cases = [
            ({"supported": True, "execution_status": "complete", "rows_returned": 1}, "complete", True),
            ({"supported": True, "execution_status": "complete", "rows_returned": 0}, "complete", True),
            ({"supported": False, "execution_status": "not_executed", "rows_returned": 0}, "not_answered", False),
            ({"supported": False, "semantic_clarification": {"question": "Which data?"}}, "clarification", False),
            ({"supported": True, "execution_status": "incomplete", "rows_returned": 5}, "incomplete", False),
            ({"supported": False, "execution_status": "error"}, "error", False),
            ({"supported": True, "rows_returned": 0}, "unverified", False),
        ]
        for result, code, success in cases:
            with self.subTest(code=code, result=result):
                outcome = wus._investigation_result_outcome(result)
                self.assertEqual(outcome["code"], code)
                self.assertEqual(outcome["success"], success)
                if result.get("rows_returned") == 0:
                    self.assertNotIn("No Hits", outcome["label"])

    def test_inference_node_registry_is_an_advanced_simple_setup_extension(self) -> None:
        self.assertIn('id="cfg-inference-nodes"', self.html)
        self.assertIn('id="cfg-node-add"', self.html)
        self.assertIn('id="cfg-node-save"', self.html)
        self.assertIn('/api/config/inference-nodes', self.html)
        self.assertIn('Telemetry token', self.html)
        self.assertIn('Verify TLS', self.html)
        self.assertIn('Ollama and telemetry are tested independently.', self.html)
        self.assertIn('token: String(card.querySelector', self.html)
        self.assertNotIn('telemetry.token}', self.html)

    def test_sections_are_direct_and_one_primary_save_replaces_wizard(self) -> None:
        start = self.html.index('<nav id="cfg-lane-nav"')
        sidebar = self.html[start:self.html.index("</nav>", start)]
        elements = _layout_mod._PageElements(sidebar).elements
        links = [urljoin("/configure", attrs["href"]) for tag, attrs in elements if tag == "a"]
        self.assertEqual(links, [f"/configure?section={section}" for section in
                                 ("connections", "models", "environment", "advanced")])
        self.assertNotIn("hidden", elements[0][1])
        for marker in ('id="cfg-lane-nav"', 'id="cfg-sticky-footer"',
                       'id="cfg-save"', 'id="cfg-draft-state"', 'id="cfg-ui-tag"',
                       'class="cfg-workspace"', 'id="connect"', 'id="models"',
                       'id="validate"', 'id="ground"', 'id="cfg-validation-status"',
                       'id="cfg-ground-status"', 'Use recommended stack',
                       'Advanced environment settings', 'Save changes'):
            self.assertIn(marker, self.html, msg=f"missing {marker}")
        for obsolete in ('id="cfg-progress-rail"', 'id="cfg-progress-ring"',
                         'id="cfg-save-exit"', 'id="cfg-back-models"',
                         'id="cfg-back-validate"', 'id="cfg-back-ground"',
                         'Step 1 of 4', 'What’s next', 'Save and exit'):
            self.assertNotIn(obsolete, self.html)
        self.assertEqual(self.html.count('id="cfg-save"'), 1)
        # Switching sections keeps the mounted controls and exposes exact repair targets.
        self.assertIn("walkPushRoute(tab.href);", self.html)
        self.assertIn("control.focus({preventScroll:true})", self.html)
        self.assertIn("parent.tagName === 'DETAILS'", self.html)

    def test_connect_uses_approved_service_card_composition(self) -> None:
        self.assertEqual(self.html.count('class="cfg-service-icon'), 3)
        self.assertIn('aria-labelledby="cfg-hec-heading"', self.html)
        self.assertIn('class="cfg-service-icon cfg-provider-brand"', self.html)
        self.assertIn('aria-labelledby="cfg-ollama-heading"', self.html)
        self.assertIn('class="cfg-service-content"', self.html)
        self.assertIn('class="cfg-service-content splunk"', self.html)
        self.assertIn('id="cfg-ollama-model-preview"', self.html)
        self.assertIn('>Splunk Search Connection</h3>', self.html)
        self.assertIn('>Splunk Companion App</h3>', self.html)
        self.assertIn('Optional case workspace', self.html)

    def test_synthetic_bookmark_preserves_ops_gate_and_settings_destination(self) -> None:
        from ollama_log_stream import role_allowed

        for role, status in (("admin", 200), ("ops", 200), ("analyst", 403)):
            with self.subTest(role=role):
                handler = object.__new__(wus.Handler)
                handler.path = "/configure?section=synthetic"
                handler._require_auth = mock.Mock(return_value=True)
                handler._ops_role = mock.Mock(return_value=role)
                handler._html = mock.Mock()
                with mock.patch.object(wus, "_first_run_setup_required", return_value=False), \
                     mock.patch.object(wus, "role_allowed", role_allowed):
                    handler.do_GET()
                (code, html), page = handler._html.call_args
                self.assertEqual(code, status)
                if status == 403:
                    self.assertNotIn('id="cfg-hec-token"', html)
                    continue
                self.assertEqual(page["nav_active"], "settings")
                self.assertEqual(page["nav_active_href"], handler.path)
                self.assertEqual(page["title"], "Synthetic Data")
                lanes = [attrs["data-cfg-lane"] for _, attrs in _layout_mod._PageElements(html).elements
                         if "data-cfg-lane" in attrs]
                self.assertEqual(lanes, ["synthetic-hec"])

    def test_synthetic_hec_settings_are_separate_and_masked(self) -> None:
        html = wus._configure_page_body_rendered(synthetic_hec=True)
        ids = {attrs["id"]: attrs for _, attrs in _layout_mod._PageElements(html).elements if "id" in attrs}
        self.assertIn("hidden", ids["cfg-lane-nav"])
        self.assertIn("cfg-lane-hidden", ids["connect"]["class"].split())
        self.assertNotIn("cfg-lane-hidden", ids["synthetic-hec"]["class"].split())
        self.assertIn("<h1>Synthetic Data</h1>", html)
        self.assertEqual(ids["cfg-hec-token"]["type"], "password")
        for field in ("environment", "endpoint", "index", "save", "test", "send-event", "remove"):
            self.assertIn("cfg-hec-" + field, ids)
        self.assertIn("'hec-test-event'", html)

    def test_optional_splunk_addresses_remain_available_in_collapsed_disclosure(self) -> None:
        before = self.html[:self.html.index('id="cfg-connection-options"')]
        disclosure = self.html[self.html.index('id="cfg-connection-options"'):self.html.index('id="cfg-inference-nodes"')]
        self.assertNotIn('id="cfg-splunk-base"', before)
        self.assertNotIn('id="cfg-splunk-web"', before)
        self.assertIn('id="cfg-splunk-base"', disclosure)
        self.assertIn('id="cfg-splunk-web"', disclosure)
        self.assertIn('Optional addresses and connection options', disclosure)
        self.assertNotIn('id="cfg-connection-options" open', self.html)

    def test_detected_recommended_models_fill_only_blank_draft_roles(self) -> None:
        script = self.html[self.html.index("<script>") :]
        self.assertIn('function cfgAutoAssignDetectedDefaults', script)
        self.assertIn('cfgRenderAutoAssignmentNotice(autoAssignment.applied)', script)
        self.assertIn("Recommended stack ready. The tested Legion model stack", script)
        self.assertIn("cfgApplyFamilySpec(data.model_role_families || [])", script)
        self.assertIn("OLLAMA_MODEL_ANALYST_REVIEWER:'cfg-model-analyst'", script)
        self.assertIn("cfgRenderModelCompare(autoAssignment.values, data.ollama_available_models, data.expected_models || [])", script)
        # Applying recommendations remains explicit; ordinary load must preserve blanks.
        load = script[script.index("async function cfgLoad(){"):script.index("async function cfgValidate(")]
        self.assertNotIn("cfgAutoAssignDetectedDefaults", load)
        self.assertNotIn("await cfgValidate", load)

    def test_per_stage_table_uses_independent_current_inputs_and_pickers(self) -> None:
        family_grid_start = self.html.find('id="cfg-family-grid"')
        advanced_start = self.html.find('id="cfg-model-advanced"')
        self.assertGreater(family_grid_start, 0)
        self.assertGreater(advanced_start, family_grid_start)
        family_area = self.html[family_grid_start:advanced_start]
        self.assertNotIn("cfg-model-picks", family_area)
        script = self.html[self.html.index("<script>") :]
        self.assertIn("data-stage-picker", script)
        self.assertIn("cfg-stage-selector", script)
        self.assertIn("data-stage-details=", script)
        self.assertIn("document.createElement('select')", script)
        self.assertNotIn("data-use-recommended=", script)

    def test_configure_script_brace_balance(self) -> None:
        start = self.html.index("<script>")
        end = self.html.index("</script>", start)
        script = self.html[start + len("<script>") : end]
        self.assertEqual(script.count("{"), script.count("}"))

    def test_ground_exposes_structured_stages_and_live_log_controls(self) -> None:
        for marker in (
            'id="cfg-env-stage-list"',
            'id="cfg-env-latest-activity"',
            'id="cfg-env-log-details"',
            'id="cfg-env-log-state"',
            'id="cfg-env-log-latest"',
            'id="cfg-environment-summary"',
            'Discovery progress',
            'function cfgRenderEnvStages',
            'function cfgInitEnvLogViewer',
            'function cfgScrollEnvLogToLatest',
            "cfgEnvLogFollow = atBottom",
        ):
            self.assertIn(marker, self.html, msg=f"missing {marker}")

    def test_copy_controls_support_lan_http_fallback(self) -> None:
        script = self.html[self.html.index("<script>") :]
        self.assertIn("async function cfgCopyText", script)
        self.assertIn("document.execCommand('copy')", script)
        self.assertIn("await cfgCopyText(button.dataset.pull)", script)
        self.assertIn("await cfgCopyText(commands)", script)
        self.assertNotIn("await cfgCopyText(tokenValue)", script)
        self.assertNotIn("Reveal token", script)

    def test_config_snapshot_includes_configure_ui_tag(self) -> None:
        snapshot = wus._config_snapshot()
        self.assertIn("configure_ui_tag", snapshot)
        self.assertTrue(str(snapshot["configure_ui_tag"]).startswith("configure-ui"))


class ConfigureApiSnapshotTests(unittest.TestCase):
    def test_structured_ground_progress_transitions_after_field_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "refresh.json"
            with mock.patch.object(wus, "ENV_PROFILE_REFRESH_STATE", state_path):
                wus._set_env_refresh_state("in_progress", "Starting Data Domains build.", 3, "starting")
                wus._update_env_refresh_progress(
                    {
                        "stage": "learn_fields",
                        "status": "complete",
                        "detail": "Sourcetype field inventory is complete.",
                        "current": 226,
                        "total": 226,
                        "metrics": {"index_count": 12, "sourcetype_count": 226, "field_count": 4821},
                    }
                )
                field_state = json.loads(state_path.read_text(encoding="utf-8"))
                wus._update_env_refresh_progress(
                    {
                        "stage": "learn_index_fields",
                        "status": "running",
                        "detail": "Learning index-specific fields (1 of 240).",
                        "current": 1,
                        "total": 240,
                    }
                )
                next_state = json.loads(state_path.read_text(encoding="utf-8"))

        field_row = next(row for row in next_state["stages"] if row["id"] == "learn_fields")
        next_row = next(row for row in next_state["stages"] if row["id"] == "learn_index_fields")
        self.assertEqual(field_state["overall_percent"], 42)
        self.assertEqual(field_row["status"], "complete")
        self.assertEqual(next_state["current_stage"], "learn_index_fields")
        self.assertEqual(next_row["status"], "running")
        self.assertEqual(next_row["current"], 1)
        self.assertGreaterEqual(next_state["overall_percent"], field_state["overall_percent"])
        self.assertEqual(next_state["live_metrics"]["sourcetype_count"], 226)

    def test_ground_progress_parser_tracks_guidance_and_finalization(self) -> None:
        structured = wus._env_refresh_event_for_line(
            '[data-domains-progress] {"stage":"learn_fields","status":"complete","detail":"done","current":226,"total":226}'
        )
        self.assertEqual(structured["stage"], "learn_fields")
        guidance = wus._env_refresh_event_for_line("[spl-domain-patterns-build] building SPL domain pattern oracle")
        self.assertEqual(guidance["stage"], "build_search_guidance")
        self.assertEqual(guidance["status"], "running")
        final = wus._env_refresh_event_for_line("[env-profile-refresh] complete")
        self.assertEqual(final["stage"], "finalize")
        self.assertEqual(wus._env_refresh_percent("finalize", "complete"), 100)

    def test_ground_failure_retains_real_stage_and_percent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "refresh.json"
            with mock.patch.object(wus, "ENV_PROFILE_REFRESH_STATE", state_path):
                wus._set_env_refresh_state("in_progress", "Starting Data Domains build.", 3, "starting")
                wus._update_env_refresh_progress(
                    {
                        "stage": "learn_index_fields",
                        "status": "running",
                        "detail": "Inspecting index fields.",
                        "current": 120,
                        "total": 240,
                    }
                )
                before = json.loads(state_path.read_text(encoding="utf-8"))
                wus._fail_env_refresh("Index-specific field inventory failed.", returncode=2)
                failed = json.loads(state_path.read_text(encoding="utf-8"))

        self.assertEqual(failed["state"], "error")
        self.assertEqual(failed["failure"]["stage_id"], "learn_index_fields")
        self.assertEqual(failed["overall_percent"], before["overall_percent"])
        self.assertLess(failed["overall_percent"], 100)

    def test_installed_defaults_autofill_blank_roles_without_replacing_custom_roles(self) -> None:
        values = {"OLLAMA_MODEL_QUERY_PLANNER": "custom-planner"}
        installed = list(dict.fromkeys(wus.DEFAULT_MODEL_ASSIGNMENTS.values())) + ["custom-planner"]
        filled = wus._autofill_model_assignments(values, installed)
        self.assertEqual(filled["OLLAMA_MODEL_QUERY_PLANNER"], "custom-planner")
        self.assertEqual(filled["OLLAMA_MODEL_ANALYST_REVIEWER"], "custom-planner")
        self.assertEqual(filled["OLLAMA_MODEL_QUERY_WRITER"], wus.DEFAULT_MODEL_ASSIGNMENTS["OLLAMA_MODEL_QUERY_WRITER"])

    def test_snapshot_model_stack_keys(self) -> None:
        snapshot = wus._config_snapshot()
        self.assertIn("model_stack", snapshot)
        self.assertIn("expected_models", snapshot)
        self.assertIn("effective_model_assignments", snapshot)
        self.assertIn("model_assignment_readiness", snapshot)
        self.assertIn("model_role_families", snapshot)
        self.assertIn("recommended_model_assignments", snapshot)
        self.assertIsInstance(snapshot["expected_models"], list)
        self.assertEqual(snapshot["recommended_model_assignments"], wus.DEFAULT_MODEL_ASSIGNMENTS)

    def test_models_completeness_and_validation_use_same_effective_assignments(self) -> None:
        values = {
            "OLLAMA_HOST": "http://ollama.test:11434",
            "OLLAMA_MODEL_QUERY_PLANNER": wus.DEFAULT_MODEL_ASSIGNMENTS["OLLAMA_MODEL_QUERY_PLANNER"],
            "OLLAMA_MODEL_QUERY_PLANNER_FALLBACK": wus.DEFAULT_MODEL_ASSIGNMENTS["OLLAMA_MODEL_QUERY_PLANNER_FALLBACK"],
            "OLLAMA_MODEL_QUERY_WRITER": wus.DEFAULT_MODEL_ASSIGNMENTS["OLLAMA_MODEL_QUERY_WRITER"],
            "OLLAMA_MODEL_PEER_REVIEWER": wus.DEFAULT_MODEL_ASSIGNMENTS["OLLAMA_MODEL_PEER_REVIEWER"],
            "OLLAMA_MODEL_SECURITY_REVIEWER": wus.DEFAULT_MODEL_ASSIGNMENTS["OLLAMA_MODEL_SECURITY_REVIEWER"],
            "EDGE_LLM_ENABLED": "0",
        }
        installed = list(dict.fromkeys(wus.DEFAULT_MODEL_ASSIGNMENTS.values()))
        payload = {"models": [{"name": model} for model in installed]}
        with mock.patch.object(wus, "_http_json", return_value=(200, payload)), mock.patch.object(
            wus, "_auto_detect_splunk_web_url", return_value=""
        ), mock.patch('scripts.model_stack_validation.validate_stack_roles', return_value=[{
            'role': 'OLLAMA_MODEL_QUERY_WRITER',
            'role_output_contract': {'status': 'unknown'}, 'task_accuracy': {'status': 'unknown'}}]) as role_check:
            validation = wus._validate_runtime_config(values)
        role_check.assert_called_once()
        self.assertEqual(validation['model_role_validation'][0]['role_output_contract']['status'], 'unknown')
        self.assertEqual(validation['model_role_validation'][0]['task_accuracy']['status'], 'unknown')
        model_check = next(check for check in validation["checks"] if check["name"] == "model_assignments")
        self.assertEqual(model_check["status"], "ok")
        self.assertNotIn("OLLAMA_MODEL_ANALYST_REVIEWER", model_check.get("missing_assignments", []))
        self.assertEqual(validation["model_assignment_readiness"]["ready_family_count"], 4)
        self.assertTrue(validation["model_assignment_readiness"]["complete"])

    def test_ui_does_not_hardcode_recommended_model_names(self) -> None:
        html = wus._configure_page_body_rendered()
        for model in wus.DEFAULT_MODEL_ASSIGNMENTS.values():
            self.assertNotIn(f"OLLAMA_MODEL_QUERY_PLANNER: '{model}'", html)

    def test_generated_connectivity_command_masks_bearer_token(self) -> None:
        checks = wus._validation_connectivity_checks(
            {"OLLAMA_HOST": "http://ollama.test:11434", "SPLUNK_MCP_URL": "http://mcp.test:8000", "SPLUNK_LAB_BEARER_TOKEN": "top-secret-token"}
        )
        rendered = "\n".join(str(value) for value in checks.values())
        self.assertNotIn("top-secret-token", rendered)
        self.assertIn("********", rendered)


if __name__ == "__main__":
    unittest.main()
