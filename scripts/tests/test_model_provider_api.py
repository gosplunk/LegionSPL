"""Actual provider/settings handlers with isolated configuration and deterministic probes."""
from contextlib import ExitStack, contextmanager
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

import scripts.runtime_config as runtime
from inference_nodes import InferenceNode, NodeRegistry
with mock.patch.dict(sys.modules):
    from scripts.tests.test_config_health_api import wus


class ProviderApiTests(unittest.TestCase):
    @contextmanager
    def fixture(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, {}, clear=True), ExitStack() as stack:
            root = Path(directory)
            path = root / "ui.env"
            registry = NodeRegistry(root / "nodes.json", root / "secrets.json")
            registry.save([InferenceNode("local", "Local", True, "http://local:11434"),
                InferenceNode("a", "vLLM A", True, provider_type="openai_compatible", base_url="https://fixture-a/prefix/v1", api_key_secret_ref="secret:provider-a"),
                InferenceNode("b", "vLLM B", True, provider_type="openai_compatible", base_url="http://fixture-b/v1")], {"provider-a": "saved-api-secret"})
            runtime.write_env_file({"OLLAMA_HOST": "http://local:11434", "OLLAMA_MODEL_QUERY_WRITER": "legacy-writer", "REGEX_SME_MODE": "inherit"}, path)
            for target, name, value in ((runtime, "UI_ENV_PATH", path), (wus, "UI_ENV_PATH", path),
                (wus, "get_model_assignment", runtime.get_model_assignment), (wus, "get_runtime_setting", runtime.get_runtime_setting),
                (wus, "get_ollama_host", runtime.get_ollama_host), (wus, "write_env_file", runtime.write_env_file)):
                stack.enter_context(mock.patch.object(target, name, value))
            stack.enter_context(mock.patch("inference_nodes.NodeRegistry", return_value=registry))
            stack.enter_context(mock.patch.object(wus, "NodeRegistry", return_value=registry))
            stack.enter_context(mock.patch.object(wus, "_config_snapshot", side_effect=lambda: {"values": runtime.parse_env_file(path)[1]}))
            stack.enter_context(mock.patch.object(wus, "_auto_detect_splunk_web_url", return_value=""))
            stack.enter_context(mock.patch.object(wus, "_environment_profile_bootstrap_state", return_value="ready"))
            health = stack.enter_context(mock.patch.object(wus, "_CONFIG_HEALTH"))
            health.get.return_value = {"hosts": [], "checks": [], "checking": True}
            stack.enter_context(mock.patch.object(wus, "get_inference_node_manager"))
            yield path, registry

    def handler(self, payload):
        body = json.dumps(payload).encode()
        handler = object.__new__(wus.Handler)
        handler.headers = {"Content-Length": str(len(body))}
        handler.rfile = io.BytesIO(body)
        handler._read_json_body = mock.Mock(return_value=payload)
        handler._require_ops_role = mock.Mock(return_value=True)
        handler._require_admin_role = mock.Mock(return_value=True)
        handler._json = mock.Mock()
        return handler

    def test_model_save_preserves_unrelated_fields_and_rejects_conflicting_assignments(self):
        key = "OLLAMA_MODEL_QUERY_WRITER"
        original = {"connection_id": "local", "model_id": "legacy-writer"}
        updated = {"connection_id": "b", "model_id": "served-writer"}
        with self.fixture() as (path, registry):
            before = runtime.parse_env_file(path)[1]
            request = {"scope": "models", "values": {}, "role_assignments": {key: updated},
                       "previous_assignments": {key: original}}
            snapshot = {"values": before, "role_assignments": {key: original}}
            with mock.patch.object(wus, "_config_snapshot", return_value=snapshot):
                handler = self.handler(request)
                handler._api_config_runtime_post()
                self.assertEqual(handler._json.call_args.args[0], 200)
            saved = runtime.parse_env_file(path)[1]
            self.assertEqual(before.items() - saved.items(), set())
            self.assertEqual(set(saved) - set(before), {"MODEL_ROLE_ASSIGNMENTS"})
            self.assertEqual(json.loads(saved["MODEL_ROLE_ASSIGNMENTS"]), {key: updated})
            snapshot = {"values": saved, "role_assignments": {key: updated}}
            with mock.patch.object(wus, "_config_snapshot", return_value=snapshot):
                handler = self.handler(request)
                handler._api_config_runtime_post()
                self.assertEqual(handler._json.call_args.args[0], 409)
            self.assertEqual(runtime.parse_env_file(path)[1], saved)

    def test_ask_only_save_checks_prior_choice_and_updates_one_setting(self):
        from scripts import ask_model_settings
        old = {"connection_id": "local", "model_id": "preferred:1"}
        new = {"connection_id": "local", "model_id": "installed:2"}
        with self.fixture() as (path, registry):
            before = runtime.parse_env_file(path)[1]
            payload = {"scope": "models", "ask_model": new, "previous_ask_model": old}
            with mock.patch.object(wus, "_config_snapshot", return_value={"ask_model": old, "values": before}), \
                    mock.patch.object(ask_model_settings, "assignment_update", return_value=json.dumps(new)) as validate:
                handler = self.handler(payload)
                handler._api_config_runtime_post()
                self.assertEqual(handler._json.call_args.args[0], 200)
                validate.assert_called_once_with(new)
            after = runtime.parse_env_file(path)[1]
            self.assertEqual(after, {**before, ask_model_settings.ASSIGNMENT_KEY: json.dumps(new)})
            with mock.patch.object(wus, "_config_snapshot", return_value={"ask_model": new, "values": after}):
                handler = self.handler(payload)
                handler._api_config_runtime_post()
                self.assertEqual(handler._json.call_args.args[0], 409)
            self.assertEqual(runtime.parse_env_file(path)[1], after)

    def test_walkthrough_scopes_update_only_the_requested_section(self):
        for scope, values in (
            ("splunk_connection", {"SPLUNK_MCP_URL": "https://fixture:8089/services/mcp", "SPLUNK_LAB_BEARER_TOKEN": "new-token"}),
            ("environment", {"ENV_PROFILE_AUTO_REFRESH_ENABLED": "1", "ENV_PROFILE_REFRESH_INTERVAL_MINUTES": "240"}),
        ):
            with self.subTest(scope=scope), self.fixture() as (path, registry):
                before = runtime.parse_env_file(path)[1]
                before_registry = registry.registry_path.read_bytes()
                handler = self.handler({"scope": scope, "values": values})
                handler._api_config_runtime_post()
                self.assertEqual(handler._json.call_args.args[0], 200)
                self.assertEqual(runtime.parse_env_file(path)[1], {**before, **values})
                self.assertEqual(before_registry, registry.registry_path.read_bytes())

    def test_scoped_save_rejects_cross_section_fields_and_token_reuse(self):
        with self.fixture() as (path, registry):
            runtime.write_env_file({"SPLUNK_MCP_URL": "https://original/mcp", "SPLUNK_LAB_BEARER_TOKEN": "existing-token"}, path)
            original = path.read_bytes()
            for scope, values in (
                ("splunk_connection", {"SPLUNK_MCP_URL": "https://other/mcp", "SPLUNK_LAB_BEARER_TOKEN": wus.TOKEN_MASK_SENTINEL}),
                ("environment", {"OLLAMA_MODEL_QUERY_WRITER": "other"}),
            ):
                handler = self.handler({"scope": scope, "values": values})
                handler._api_config_runtime_post()
                self.assertEqual(handler._json.call_args.args[0], 400)
                self.assertEqual(path.read_bytes(), original)

    def test_named_pair_save_activates_distinct_connections_with_same_model(self):
        with self.fixture() as (path, registry):
            pairs = {"OLLAMA_MODEL_QUERY_WRITER": {"connection_id": "a", "model_id": "org/same-model"},
                     "OLLAMA_MODEL_QUERY_REPAIR": {"connection_id": "b", "model_id": "org/same-model"}}
            handler = self.handler({"values": {"REGEX_SME_MODE": "inherit"}, "role_assignments": pairs})
            handler._api_config_runtime_post()
            status, result = handler._json.call_args.args
            self.assertEqual(status, 200)
            self.assertEqual(result["model_activation"]["status"], "active")
            self.assertEqual(result["active_role_assignments"]["OLLAMA_MODEL_QUERY_WRITER"]["connection_id"], "a")
            self.assertEqual(result["active_role_assignments"]["OLLAMA_MODEL_QUERY_REPAIR"]["connection_id"], "b")
            self.assertEqual(result["active_role_assignments"]["REGEX_SME_MODEL"]["connection_id"], "a")
            self.assertNotIn("saved-api-secret", json.dumps(result))
            saved = runtime.parse_env_file(path)[1]
            self.assertEqual(saved["OLLAMA_MODEL_QUERY_WRITER"], "legacy-writer")
            self.assertEqual(json.loads(saved["MODEL_ROLE_ASSIGNMENTS"]), pairs)
            self.assertEqual(wus._model_activation_snapshot(saved)["model_activation"]["status"], "active")

    def test_unknown_explicit_assignment_rejected_without_changing_configuration(self):
        with self.fixture() as (path, _):
            before = path.read_bytes()
            handler = self.handler({"values": {"REGEX_SME_MODE": "explicit"}, "role_assignments": {
                "REGEX_SME_MODEL": {"connection_id": "missing", "model_id": "specialist"}}})
            handler._api_config_runtime_post()
            self.assertEqual(handler._json.call_args.args[0], 400)
            self.assertEqual(path.read_bytes(), before)

    def test_synthetic_check_retains_key_privately_and_does_not_persist(self):
        with self.fixture() as (path, registry):
            before = {p: p.read_bytes() for p in (path, registry.registry_path, registry.secrets_path)}
            row = registry.get("a").public_dict()
            handler = self.handler({"action": "test", "connection": row, "model_id": "org/manual"})
            result = {key: {"status": "pass", "detail": "synthetic"} for key in ("connectivity", "generation", "structured_output")}
            result.update(discovery={"status": "fail", "detail": "discovery_unavailable"}, models=[])
            with mock.patch("scripts.model_provider_transport.qualify_connection", return_value=result) as qualify:
                handler._api_config_model_providers_post()
            connection, model = qualify.call_args.args
            self.assertEqual(connection["api_key"], "saved-api-secret")
            self.assertEqual(model, "org/manual")
            status, response = handler._json.call_args.args
            self.assertEqual(status, 200)
            self.assertEqual(response["checks"]["generation"]["status"], "pass")
            self.assertEqual(response["checks"]["discovery"]["status"], "error")
            self.assertNotIn("saved-api-secret", json.dumps(response))
            for file, contents in before.items():
                self.assertEqual(file.read_bytes(), contents)

    def test_probe_failure_never_echoes_credentials_or_exception_body(self):
        with self.fixture() as (_, registry):
            handler = self.handler({"action": "test", "connection": registry.get("a").public_dict(), "model_id": "org/model"})
            with mock.patch("scripts.model_provider_transport.qualify_connection", side_effect=RuntimeError("saved-api-secret:private-response")):
                handler._api_config_model_providers_post()
            status, response = handler._json.call_args.args
            self.assertEqual(status, 500)
            self.assertNotIn("saved-api-secret", json.dumps(response))
            self.assertNotIn("private-response", json.dumps(response))

    def test_saved_named_runtime_mismatch_does_not_claim_active(self):
        with self.fixture() as (path, registry):
            saved = {**runtime.parse_env_file(path)[1], "MODEL_ROLE_ASSIGNMENTS": json.dumps({"OLLAMA_MODEL_QUERY_WRITER": {"connection_id": "a", "model_id": "same"}})}
            runtime.write_env_file(saved, path)
            with mock.patch.dict(os.environ, {"MODEL_ROLE_ASSIGNMENTS": json.dumps({"OLLAMA_MODEL_QUERY_WRITER": {"connection_id": "b", "model_id": "same"}})}):
                state = wus._model_activation_snapshot(saved)
            self.assertEqual(state["model_activation"]["status"], "mismatch")
            self.assertEqual(state["active_role_assignments"]["OLLAMA_MODEL_QUERY_WRITER"]["connection_id"], "b")

    def test_raw_mapping_key_cannot_bypass_connection_validation(self):
        with self.fixture() as (path, _):
            before = path.read_bytes()
            handler = self.handler({"values": {"MODEL_ROLE_ASSIGNMENTS": json.dumps({
                "OLLAMA_MODEL_QUERY_PLANNER": {"connection_id": "missing", "model_id": "same"}})}})
            handler._api_config_runtime_post()
            self.assertEqual(handler._json.call_args.args[0], 400)
            self.assertEqual(path.read_bytes(), before)

    def test_connection_migration_reads_current_roles_under_shared_lock(self):
        with self.fixture() as (path, registry):
            ownership = []
            def snapshot():
                ownership.append(registry._lock._is_owned())
                return {"values": runtime.parse_env_file(path)[1]}
            handler = self.handler({"action": "save", "connections": [node.public_dict() for node in registry.list()]})
            with mock.patch.object(wus, "_config_snapshot", side_effect=snapshot):
                handler._api_config_model_providers_post()
            self.assertTrue(ownership[0], "Concurrent role saves must not be overwritten by a stale migration snapshot")
            self.assertEqual(handler._json.call_args.args[0], 200)

    def test_existing_enabled_edge_helper_remains_in_health_snapshot(self):
        with self.fixture(), mock.patch.object(wus, "get_edge_llm_enabled", return_value=True), \
             mock.patch.object(wus, "get_edge_llm_host", return_value="http://edge:11434"), \
             mock.patch.object(wus, "get_edge_llm_model", return_value="edge-model"), \
             mock.patch.object(wus, "_environment_profile_summary", return_value={}):
            snapshot = wus._saved_health_snapshot()
            edge = snapshot["provider_roles"]["EDGE_LLM_MODEL"]
            self.assertEqual(edge["model"], "edge-model")
            self.assertEqual(snapshot["provider_connections"][edge["connection_id"]]["endpoint"], "http://edge:11434")

    def test_ops_never_claims_compatible_residency_even_with_stale_node_metrics(self):
        with self.fixture() as (_, registry):
            manager = wus.get_inference_node_manager.return_value
            manager.registry.primary.return_value = registry.get("a")
            manager.node_state.return_value = {"node": registry.get("a").public_dict(),
                "ollama": {"reachable": True, "models_loaded": [{"name": "stale", "size_vram": 100}]},
                "snapshot": {"compute": {"accelerators": [{"vram_used_mib": 1000, "vram_total_mib": 2000, "utilization_pct": 90}]}}}
            handler = self.handler({})
            with mock.patch.object(wus.TASK_TRACKER, "snapshot", return_value={"active": []}):
                handler._api_runtime_ops_summary()
            result = handler._json.call_args.args[1]
            self.assertEqual(result["connection_state"], "endpoint_managed")
            self.assertIsNone(result["models_loaded"])
            self.assertIsNone(result["gpu_vram_used_gb"])
            self.assertFalse(result["keep_warm_available"])

    def test_runtime_rail_uses_effective_dedicated_regex_model(self):
        with mock.patch.object(wus, "_config_snapshot", return_value={
            "values": {"REGEX_SME_MODE": "explicit", "REGEX_SME_MODEL": "legacy-regex"},
            "effective_model_assignments": {},
            "active_role_assignments": {"REGEX_SME_MODEL": {"connection_id": "a", "model_id": "org/dedicated-regex"}},
        }), mock.patch.object(wus, "get_edge_llm_enabled", return_value=False):
            regex = next(row for row in wus._analyst_runtime_models_payload() if row["role"] == "regex_sme")
        self.assertEqual(regex["model"], "org/dedicated-regex")


if __name__ == "__main__":
    unittest.main()
