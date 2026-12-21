"""Runner presets use existing transports; edits never forward a retained key."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from inference_nodes import InferenceNode, InferenceNodeManager, NodeRegistry, RUNNER_PROVIDERS
import scripts.runtime_config as runtime
from scripts.model_provider_settings import apply_role_edits, save_connections, validate_connection_role_edits
from scripts.tests import test_model_provider_api as api_fixture
wus = api_fixture.wus


class RunnerSchemaTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.registry = NodeRegistry(self.root / "nodes.json", self.root / "secrets.json")
        self.registry.save([
            InferenceNode("local", "Local", True, "http://local:11434"),
            InferenceNode("remote", "vLLM in name only", True, provider_type="openai_compatible", base_url="https://remote/v1", api_key_secret_ref="secret:provider-remote", model_ids=("org/model",)),
        ], {"provider-remote": "saved-private-key"})
        self.values = apply_role_edits({"OLLAMA_HOST": "http://local:11434", "REGEX_SME_MODE": "inherit"}, {
            "OLLAMA_MODEL_QUERY_WRITER": {"connection_id": "remote", "model_id": "org/model"}}, registry=self.registry)

    def tearDown(self):
        self.tmp.cleanup()

    def test_missing_runner_migrates_by_transport_without_guessing(self):
        payload = json.loads(self.registry.registry_path.read_text())
        for node in payload["nodes"]:
            node.pop("runner", None)
        self.registry.registry_path.write_text(json.dumps(payload))
        self.assertEqual(self.registry.get("local").public_dict()["runner"], "ollama")
        self.assertEqual(self.registry.get("remote").public_dict()["runner"], "openai_compatible")
        self.assertNotIn("saved-private-key", json.dumps([n.public_dict() for n in self.registry.list()]))

    def test_cleared_endpoint_never_reuses_saved_or_legacy_url(self):
        row = self.registry.get("local").public_dict()
        row["base_url"] = ""
        self.assertEqual(row["ollama"]["url"], "http://local:11434")
        before = {path: path.read_bytes() for path in (self.registry.registry_path, self.registry.secrets_path)}
        with self.assertRaisesRegex(ValueError, "base_url is required"):
            self.registry.prepare_connection(row)
        with self.assertRaisesRegex(ValueError, "base_url is required"):
            self.registry.save_connections([row, self.registry.get("remote").public_dict()])
        for path, contents in before.items():
            self.assertEqual(path.read_bytes(), contents)
        del row["base_url"]
        self.assertEqual(self.registry.prepare_connection(row)[0].endpoint, "http://local:11434")

    def test_presets_round_trip_keep_existing_transport(self):
        row = self.registry.get("remote").public_dict()
        for runner in ("vllm", "llama_cpp", "lm_studio", "localai", "openai_compatible"):
            with self.subTest(runner=runner):
                row["runner"] = runner
                self.registry.save_connections([self.registry.get("local").public_dict(), row])
                loaded = self.registry.get("remote")
                self.assertEqual(loaded.runner_name, runner)
                self.assertEqual(loaded.provider_type, "openai_compatible")
                self.assertEqual(self.registry.prepare_connection(row)[1], "saved-private-key")
        row["runner"] = "bedrock"
        with self.assertRaisesRegex(ValueError, "Runner"):
            self.registry.prepare_connection(row)

    def test_named_presets_have_only_existing_transport_capabilities(self):
        self.assertEqual(set(RUNNER_PROVIDERS), {"ollama", "vllm", "llama_cpp", "lm_studio", "localai", "openai_compatible"})
        for runner in ("llama_cpp", "lm_studio", "localai"):
            with self.subTest(runner=runner):
                row = {**self.registry.get("remote").public_dict(), "runner": runner}
                node, secret = self.registry.prepare_connection(row)
                self.assertEqual(node.provider_type, "openai_compatible")
                self.assertEqual(secret, "saved-private-key")
                self.assertEqual(node.endpoint, "https://remote/v1")
                self.assertEqual(node.model_ids, ("org/model",))
                self.registry.save_connections([self.registry.get("local").public_dict(), row])
                with mock.patch("inference_nodes.probe_ollama_host") as ollama_probe, mock.patch("inference_nodes.httpx.Client") as http:
                    state = InferenceNodeManager(self.registry).refresh_node("remote")
                ollama_probe.assert_not_called()
                http.assert_not_called()
                self.assertFalse(state["ollama"]["supported"])
                self.assertFalse(state["telemetry"]["supported"])
                self.assertIsNone(state["snapshot"])
                with self.assertRaisesRegex(ValueError, "transport type do not match"):
                    self.registry.prepare_connection({**row, "provider_type": "ollama", "api_key_action": "clear"})

    def test_new_runner_labels_do_not_qualify_endpoint_or_reuse_other_preset_proof(self):
        from scripts.model_provider_health import qualification_for, remember_qualification
        connection = {"connection_id": "remote", "provider": "openai_compatible", "runner": "openai_compatible",
                      "endpoint": "https://remote/v1", "api_key": "saved-private-key", "verify_tls": True}
        proof = {"generation": {"status": "pass"}, "structured_output": {"status": "pass"}}
        remember_qualification(connection, "runner-specific-test", proof)
        for runner in ("llama_cpp", "lm_studio", "localai"):
            with self.subTest(runner=runner):
                self.assertEqual(qualification_for({**connection, "runner": runner}, "runner-specific-test"), {})

    def test_new_presets_use_shared_wire_contract_and_reject_unsupported_schema(self):
        import httpx
        import ollama_client
        from scripts.tests import test_model_provider_transport as wire
        from scripts import model_provider_transport as transport
        harness = wire.ProviderTransportTests()
        harness.setUp()
        self.addCleanup(harness.doCleanups)
        for runner in ("llama_cpp", "lm_studio", "localai"):
            connection = {**wire.CONNECTION, "runner": runner}
            with self.subTest(runner=runner):
                with mock.patch("scripts.model_provider_config.resolve_role_assignment", return_value=connection), harness.client(lambda request: httpx.Response(200, json=wire.completion())), mock.patch.object(ollama_client, "bounded_http_client") as ollama_http:
                    result = ollama_client.call_ollama_json(model="unused-legacy-tag", system_prompt="synthetic", user_payload={}, call_role="writer", response_schema=wire.SCHEMA, thinking_control="default")
                ollama_http.assert_not_called()
                self.assertTrue(result["ok"])
                self.assertEqual(result["_model_id"], wire.CONNECTION["model"])
                payload = json.loads(harness.requests[-1].content)
                self.assertEqual(payload["response_format"]["json_schema"]["schema"], wire.SCHEMA)
                self.assertTrue(str(harness.requests[-1].url).endswith("/v1/chat/completions"))
                with harness.client(lambda request: httpx.Response(400, text="unsupported")), self.assertRaisesRegex(transport.ProviderError, "structured_output_unsupported"):
                    harness.call(connection=connection)
                with harness.client(lambda request: httpx.Response(200, json=wire.completion('{"ok":"not-a-boolean"}'))), self.assertRaisesRegex(transport.ProviderError, "contract_invalid"):
                    harness.call(connection=connection)

    def test_generic_connections_keep_identity_when_name_and_url_resemble_new_runners(self):
        for label in ("llama.cpp", "LM Studio", "LocalAI", "vLLM"):
            with self.subTest(label=label):
                row = {**self.registry.get("remote").public_dict(), "display_name": label, "base_url": "https://lm-studio.local/v1", "api_key_action": "clear"}
                row.pop("runner")
                self.assertEqual(self.registry.prepare_connection(row)[0].runner_name, "openai_compatible")

    def test_retaining_key_for_changed_url_or_transport_rejected_without_write(self):
        row = self.registry.get("remote").public_dict()
        original = {p: p.read_bytes() for p in (self.registry.registry_path, self.registry.secrets_path)}
        for updates in ({"base_url": "https://different/v1"}, {"provider_type": "ollama", "runner": "ollama"}):
            with self.subTest(updates=updates), self.assertRaisesRegex(ValueError, "Replace or clear"):
                self.registry.prepare_connection({**row, **updates, "api_key_action": "retain"})
        for path, content in original.items():
            self.assertEqual(path.read_bytes(), content)

    def test_changed_endpoint_explicit_replace_or_clear_uses_only_explicit_credentials(self):
        row = {**self.registry.get("remote").public_dict(), "base_url": "https://different/prefix/v1"}
        self.assertEqual(self.registry.prepare_connection({**row, "api_key_action": "clear"})[1], "")
        self.assertEqual(self.registry.prepare_connection({**row, "api_key_action": "replace", "api_key": "new-private-key"})[1], "new-private-key")
        self.assertEqual(self.registry.resolve_secret("secret:provider-remote"), "saved-private-key")

    def test_role_impacts_report_runner_and_endpoint_changes_without_network(self):
        rows = [n.public_dict() for n in self.registry.list()]
        rows[1].update(runner="vllm", base_url="https://offline-new/v1", api_key_action="clear")
        nodes, _ = self.registry.prepare_connections(rows)
        with mock.patch("scripts.model_provider_transport.discover_connection") as discovery:
            impacts = validate_connection_role_edits(self.values, nodes, registry=self.registry)
        discovery.assert_not_called()
        impacted = {item["role"]: item for item in impacts}
        self.assertIn("OLLAMA_MODEL_QUERY_WRITER", impacted)
        self.assertIn("REGEX_SME_MODEL", impacted)
        self.assertEqual(impacted["OLLAMA_MODEL_QUERY_WRITER"]["changed"], ["endpoint", "runner"])
        self.assertTrue(impacted["REGEX_SME_MODEL"]["recheck_required"])

    def test_removing_catalogued_assigned_model_names_affected_roles_and_keeps_state(self):
        rows = [n.public_dict() for n in self.registry.list()]
        rows[1]["model_ids"] = ["other"]
        env_path = self.root / "ui.env"
        runtime.write_env_file(self.values, env_path)
        original = {p: p.read_bytes() for p in (env_path, self.registry.registry_path, self.registry.secrets_path)}
        with self.assertRaisesRegex(ValueError, "SPL Writer.*Regex / REX Specialist"):
            save_connections(rows, self.values, registry=self.registry, env_path=env_path, write_env=runtime.write_env_file)
        for path, content in original.items():
            self.assertEqual(path.read_bytes(), content)

    def test_unlisted_manual_assignment_is_not_rejected_due_to_discovery_absence(self):
        values = apply_role_edits(self.values, {"OLLAMA_MODEL_QUERY_WRITER": {"connection_id": "remote", "model_id": "manual/exact-id"}}, registry=self.registry)
        rows = [n.public_dict() for n in self.registry.list()]
        rows[1].update(model_ids=[], runner="vllm")
        nodes, _ = self.registry.prepare_connections(rows)
        impacts = validate_connection_role_edits(values, nodes, registry=self.registry)
        self.assertTrue(impacts)
        self.assertEqual(json.loads(values["MODEL_ROLE_ASSIGNMENTS"])["OLLAMA_MODEL_QUERY_WRITER"]["model_id"], "manual/exact-id")


class RunnerApiTests(unittest.TestCase):
    fixture = api_fixture.ProviderApiTests.fixture
    handler = api_fixture.ProviderApiTests.handler

    def test_discover_calls_only_discovery_and_never_picks_first_model(self):
        with self.fixture() as (path, registry):
            before = {p: p.read_bytes() for p in (path, registry.registry_path, registry.secrets_path)}
            row = {**registry.get("a").public_dict(), "runner": "vllm"}
            handler = self.handler({"action": "discover", "connection": row})
            discovered = {"connectivity": {"status": "pass"}, "discovery": {"status": "pass"}, "models": ["first-id", "second-id"]}
            with mock.patch("scripts.model_provider_transport.discover_connection", return_value=discovered) as discover, mock.patch("scripts.model_provider_transport.qualify_connection") as qualify:
                handler._api_config_model_providers_post()
            self.assertEqual(discover.call_count, 1)
            qualify.assert_not_called()
            status, response = handler._json.call_args.args
            self.assertEqual(status, 200)
            self.assertEqual(response["model_ids"], ["first-id", "second-id"])
            self.assertEqual(response["evidence"], "discovery_only")
            self.assertEqual(response["checks"]["generation"]["status"], "skipped")
            self.assertEqual(response["checks"]["structured_output"]["status"], "skipped")
            self.assertNotIn("saved-api-secret", json.dumps(response))
            for path, content in before.items():
                self.assertEqual(path.read_bytes(), content)

    def test_probes_can_repair_removed_draft_catalog_but_save_remains_strict(self):
        from dataclasses import replace
        for action in ("discover", "test"):
            with self.subTest(action=action), self.fixture() as (path, registry):
                registry.save([replace(node, model_ids=("assigned-id",)) if node.id == "a" else node for node in registry.list()])
                values = runtime.parse_env_file(path)[1]
                values["MODEL_ROLE_ASSIGNMENTS"] = json.dumps({"OLLAMA_MODEL_QUERY_WRITER": {"connection_id": "a", "model_id": "assigned-id"}})
                runtime.write_env_file(values, path)
                before = {file: file.read_bytes() for file in (path, registry.registry_path, registry.secrets_path)}
                row = {**registry.get("a").public_dict(), "model_ids": []}
                handler = self.handler({"action": action, "connection": row, "model_id": "manual-test-id"})
                result = {"connectivity": {"status": "pass"}, "discovery": {"status": "pass"}, "models": ["assigned-id"]}
                with mock.patch("scripts.model_provider_transport.discover_connection", return_value=result) as discover, mock.patch("scripts.model_provider_transport.qualify_connection", return_value=result) as qualify:
                    handler._api_config_model_providers_post()
                status, response = handler._json.call_args.args
                self.assertEqual(status, 200)
                self.assertEqual(discover.call_count, 1 if action == "discover" else 0)
                self.assertEqual(qualify.call_count, 1 if action == "test" else 0)
                warnings = {impact["label"]: impact.get("warning") for impact in response["affected_roles"]}
                self.assertIn("removed", warnings["SPL Writer"])
                self.assertIn("removed", warnings["Regex / REX Specialist"])
                rows = [row if node.id == "a" else node.public_dict() for node in registry.list()]
                save = self.handler({"action": "save", "connections": rows})
                save._api_config_model_providers_post()
                self.assertEqual(save._json.call_args.args[0], 400)
                self.assertIn("SPL Writer", save._json.call_args.args[1]["error"])
                for file, contents in before.items():
                    self.assertEqual(file.read_bytes(), contents)

    def test_generation_requires_explicit_nonblank_model(self):
        for model in (None, "", "   "):
            with self.subTest(model=model), self.fixture() as (_, registry):
                handler = self.handler({"action": "test", "connection": registry.get("a").public_dict(), "model_id": model})
                with mock.patch("scripts.model_provider_transport.discover_connection") as discover, mock.patch("scripts.model_provider_transport.qualify_connection") as qualify:
                    handler._api_config_model_providers_post()
                discover.assert_not_called()
                qualify.assert_not_called()
                self.assertEqual(handler._json.call_args.args[0], 400)

    def test_discovery_and_generation_never_forward_retained_key_to_edited_endpoint(self):
        for action in ("discover", "test"):
            with self.subTest(action=action), self.fixture() as (_, registry):
                row = {**registry.get("a").public_dict(), "base_url": "https://other/v1", "api_key_action": "retain"}
                handler = self.handler({"action": action, "connection": row, "model_id": "chosen-id"})
                with mock.patch("scripts.model_provider_transport.discover_connection") as discover, mock.patch("scripts.model_provider_transport.qualify_connection") as qualify:
                    handler._api_config_model_providers_post()
                discover.assert_not_called()
                qualify.assert_not_called()
                status, response = handler._json.call_args.args
                self.assertEqual(status, 400)
                self.assertIn("Replace or clear", response["error"])
                self.assertNotIn("saved-api-secret", json.dumps(response))

    def test_cleared_endpoint_blocks_discovery_and_generation_before_network(self):
        for action in ("discover", "test"):
            with self.subTest(action=action), self.fixture() as (path, registry):
                before = {file: file.read_bytes() for file in (path, registry.registry_path, registry.secrets_path)}
                row = {**registry.get("local").public_dict(), "base_url": ""}
                handler = self.handler({"action": action, "connection": row, "model_id": "chosen-id"})
                with mock.patch("scripts.model_provider_transport.discover_connection") as discover, mock.patch("scripts.model_provider_transport.qualify_connection") as qualify:
                    handler._api_config_model_providers_post()
                discover.assert_not_called()
                qualify.assert_not_called()
                self.assertEqual(handler._json.call_args.args[0], 400)
                self.assertIn("base_url is required", handler._json.call_args.args[1]["error"])
                for file, contents in before.items():
                    self.assertEqual(file.read_bytes(), contents)

    def test_generation_uses_explicit_second_model_id_exactly(self):
        with self.fixture() as (_, registry):
            row = {**registry.get("a").public_dict(), "runner": "vllm", "model_ids": ["first-id", "org/second-id"]}
            handler = self.handler({"action": "test", "connection": row, "model_id": "org/second-id"})
            with mock.patch("scripts.model_provider_transport.qualify_connection", return_value={"models": ["first-id", "org/second-id"]}) as qualify:
                handler._api_config_model_providers_post()
            self.assertEqual(qualify.call_args.args[1], "org/second-id")
            self.assertEqual(qualify.call_args.args[0]["runner"], "vllm")
            self.assertEqual(handler._json.call_args.args[0], 200)


if __name__ == "__main__":
    unittest.main()
