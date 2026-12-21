"""Provider settings persistence and health tests use isolated state and no inference."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from inference_nodes import InferenceNode, NodeRegistry
import scripts.runtime_config as runtime
from scripts.model_provider_settings import apply_role_edits, public_connections, save_connections
from scripts.model_provider_health import assess_provider_health, connection_fingerprint, qualification_for, remember_qualification


class ProviderSettingsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.env_path = self.root / "ui.env"
        self.registry = NodeRegistry(self.root / "nodes.json", self.root / "secrets.json")
        self.registry.save([
            InferenceNode("local", "Local Ollama", True, "http://local:11434"),
            InferenceNode("compatible", "Compatible", True, provider_type="openai_compatible", base_url="http://private/v1", api_key_secret_ref="secret:provider-compatible", model_ids=("org/exact-model",)),
        ], {"provider-compatible": "secret-test-key"})
        self.values = {"OLLAMA_HOST": "http://local:11434", "OLLAMA_MODEL_QUERY_WRITER": "old-writer:latest", "REGEX_SME_MODE": "inherit", "UNRELATED_SETTING": "retained"}
        runtime.write_env_file(self.values, self.env_path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_first_compatible_provider_leaves_implicit_localhost_unsaved_and_unassigned(self):
        registry = NodeRegistry(self.root / "fresh-nodes.json", self.root / "fresh-secrets.json")
        env_path = self.root / "fresh.env"
        rows = [dict(id="lab", runner="vllm", provider_type="openai_compatible", display_name="Lab", base_url="http://lab/v1")]
        with patch.dict(os.environ, {}, clear=True), patch("inference_nodes.UI_ENV_PATH", env_path), patch.object(runtime, "UI_ENV_PATH", env_path):
            implicit = registry.primary().id
            for _ in range(2):
                values = runtime.parse_env_file(env_path)[1]
                save_connections(rows, values, registry=registry, env_path=env_path, write_env=runtime.write_env_file, implicit_provider_id=implicit)
                self.assertEqual([n.id for n in registry.list()], ["lab"])
                self.assertEqual(json.loads(runtime.parse_env_file(env_path)[1]["MODEL_ROLE_ASSIGNMENTS"]), {})

    def test_provider_save_migrates_once_retains_old_values_and_credentials(self):
        rows = [node.public_dict() for node in self.registry.list()]
        with patch.dict(os.environ, {}, clear=True):
            save_connections(rows, self.values, registry=self.registry, env_path=self.env_path, write_env=runtime.write_env_file)
            first = runtime.parse_env_file(self.env_path)[1]
            save_connections(rows, first, registry=self.registry, env_path=self.env_path, write_env=runtime.write_env_file)
            second = runtime.parse_env_file(self.env_path)[1]
        self.assertEqual(first, second)
        self.assertEqual(first["OLLAMA_MODEL_QUERY_WRITER"], "old-writer:latest")
        self.assertEqual(first["UNRELATED_SETTING"], "retained")
        self.assertEqual(json.loads(first["MODEL_ROLE_ASSIGNMENTS"])["OLLAMA_MODEL_QUERY_WRITER"], {"connection_id": "local", "model_id": "old-writer:latest"})
        self.assertEqual(self.registry.resolve_secret("secret:provider-compatible"), "secret-test-key")
        self.assertNotIn("secret-test-key", json.dumps(public_connections(first, registry=self.registry)))

    def test_failed_env_save_restores_registry_secrets_env_and_active_mapping(self):
        before = {p: p.read_bytes() for p in (self.registry.registry_path, self.registry.secrets_path, self.env_path)}
        rows = [node.public_dict() for node in self.registry.list()]
        rows[1].update(base_url="http://changed/v1", api_key_action="replace", api_key="replacement")
        def fail_write(values, path):
            path.write_text("PARTIAL=write\n")
            raise OSError("simulated-write-failure")
        with patch.dict(os.environ, {"MODEL_ROLE_ASSIGNMENTS": "previous-runtime"}):
            with self.assertRaisesRegex(OSError, "simulated-write-failure"):
                save_connections(rows, self.values, registry=self.registry, env_path=self.env_path, write_env=fail_write)
            self.assertEqual(os.environ["MODEL_ROLE_ASSIGNMENTS"], "previous-runtime")
        for path, contents in before.items():
            self.assertEqual(path.read_bytes(), contents)

    def test_delete_assigned_connection_rejects_before_any_write(self):
        rows = [self.registry.get("compatible").public_dict()]
        before = self.registry.registry_path.read_bytes()
        with self.assertRaisesRegex(ValueError, "Reassign affected roles"):
            save_connections(rows, self.values, registry=self.registry, env_path=self.env_path, write_env=runtime.write_env_file)
        self.assertEqual(self.registry.registry_path.read_bytes(), before)

    def test_exact_pair_edit_preserves_legacy_rollback_and_inherit_ignores_regex_pair(self):
        values = apply_role_edits(self.values, {
            "OLLAMA_MODEL_QUERY_WRITER": {"connection_id": "compatible", "model_id": "org/exact-model"},
            "REGEX_SME_MODEL": {"connection_id": "unavailable", "model_id": "should-be-ignored"},
        }, registry=self.registry)
        self.assertEqual(values["OLLAMA_MODEL_QUERY_WRITER"], self.values["OLLAMA_MODEL_QUERY_WRITER"])
        self.assertNotIn("REGEX_SME_MODEL", json.loads(values["MODEL_ROLE_ASSIGNMENTS"]))
        self.assertEqual(runtime.resolve_effective_model_assignments(values)["OLLAMA_MODEL_QUERY_WRITER"], "org/exact-model")

    def test_compatible_models_never_become_ollama_pull_targets(self):
        values = apply_role_edits(self.values, {"OLLAMA_MODEL_QUERY_WRITER": {"connection_id": "compatible", "model_id": "org/exact-model"}}, registry=self.registry)
        with patch("inference_nodes.NodeRegistry", return_value=self.registry):
            self.assertNotIn("org/exact-model", runtime.expected_ollama_models(values))
            self.assertNotIn("org/exact-model", runtime.model_stack_summary(values)["core_tags"])

    def test_dangling_assignment_does_not_block_adding_replacement_connection(self):
        values = {**self.values, "MODEL_ROLE_ASSIGNMENTS": json.dumps({
            "OLLAMA_MODEL_QUERY_WRITER": {"connection_id": "missing", "model_id": "exact"}})}
        rows = [node.public_dict() for node in self.registry.list()]
        rows.append(dict(id="replacement", display_name="Replacement", provider_type="openai_compatible",
                         base_url="http://replacement/v1", model_ids=["exact"]))
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True):
            path = Path(directory) / "ui.env"
            runtime.write_env_file(values, path)
            save_connections(rows, values, registry=self.registry, env_path=path, write_env=runtime.write_env_file)
            self.assertIsNotNone(self.registry.get("replacement"))
            saved = runtime.parse_env_file(path)[1]
            self.assertEqual(json.loads(saved["MODEL_ROLE_ASSIGNMENTS"])["OLLAMA_MODEL_QUERY_WRITER"]["connection_id"], "missing")

    def test_full_role_save_and_connection_url_edit_preserve_legacy_fallback_list(self):
        from scripts.model_provider_config import migrate_role_assignments, resolve_role_assignment
        from scripts.model_provider_settings import public_pairs, role_descriptors
        values = {**self.values, "OLLAMA_MODEL_QUERY_PLANNER_FALLBACK": "first:1, second:2"}
        runtime.write_env_file(values, self.env_path)
        pairs = public_pairs(role_descriptors(values, registry=self.registry))
        edited = apply_role_edits(values, pairs, registry=self.registry)
        role = resolve_role_assignment("planner_fallback", edited, registry=self.registry)
        self.assertTrue(role["legacy_fallback_list"])
        self.assertEqual(role["model"], "first:1, second:2")
        rows = [node.public_dict() for node in self.registry.list()]
        rows[0]["base_url"] = "http://moved:11434/proxy"
        with patch.dict(os.environ, {}, clear=True):
            save_connections(rows, edited, registry=self.registry, env_path=self.env_path, write_env=runtime.write_env_file)
        saved = runtime.parse_env_file(self.env_path)[1]
        role = resolve_role_assignment("planner_fallback", saved, registry=self.registry)
        self.assertEqual(role["connection_id"], "local")
        self.assertEqual(role["endpoint"], "http://moved:11434/proxy")
        self.assertTrue(role["legacy_fallback_list"])
        self.assertEqual(saved["OLLAMA_HOST"], "http://local:11434")
        self.assertEqual(saved["OLLAMA_MODEL_QUERY_PLANNER_FALLBACK"], "first:1, second:2")
        self.assertEqual(migrate_role_assignments(saved, registry=self.registry), saved)

    def test_compatible_comma_model_id_never_becomes_legacy_fallback_list(self):
        from scripts.model_provider_config import resolve_role_assignment
        original = "org/native,model"
        values = {**self.values, "OLLAMA_MODEL_QUERY_PLANNER_FALLBACK": original}
        edited = apply_role_edits(values, {"OLLAMA_MODEL_QUERY_PLANNER_FALLBACK": {
            "connection_id": "compatible", "model_id": original}}, registry=self.registry)
        role = resolve_role_assignment("planner_fallback", edited, registry=self.registry)
        self.assertFalse(role["legacy_fallback_list"])
        self.assertEqual(role["model"], original)

    def test_named_fallback_freeze_distinguishes_exact_id_from_legacy_list(self):
        from scripts.model_provider_config import resolve_role_assignment
        legacy = "first:1,second:2"
        values = {**self.values, "OLLAMA_MODEL_QUERY_PLANNER_FALLBACK": legacy}
        for model, is_list in ((legacy, True), ("exact,new-id", False)):
            with self.subTest(model=model):
                edited = apply_role_edits(values, {"OLLAMA_MODEL_QUERY_PLANNER_FALLBACK": {
                    "connection_id": "local", "model_id": model}}, registry=self.registry)
                runtime.write_env_file(edited, self.env_path)
                with patch.dict(os.environ, {}, clear=True), patch.object(runtime, "UI_ENV_PATH", self.env_path), patch("inference_nodes.NodeRegistry", return_value=self.registry):
                    with runtime.investigation_model_assignments():
                        role = resolve_role_assignment("planner_fallback")
                        self.assertEqual(role["legacy_fallback_list"], is_list)
                        self.assertEqual(role["model"], model)


class ProviderHealthTests(unittest.TestCase):
    def setUp(self):
        self.connection = dict(connection_id="connection-a", provider="openai_compatible", endpoint="http://fixture/v1", api_key="fixture-private", verify_tls=True, enabled=True)
        self.proof = {"generation": {"status": "pass"}, "structured_output": {"status": "pass"}}

    def test_qualification_bound_to_url_key_model_and_connection(self):
        remember_qualification(self.connection, "org/model", self.proof)
        self.assertEqual(qualification_for(self.connection, "org/model"), self.proof)
        self.assertEqual(qualification_for(self.connection, "other-model"), {})
        for key, replacement in (("endpoint", "http://other/v1"), ("api_key", "other-key"), ("connection_id", "connection-b"), ("provider", "ollama"), ("verify_tls", False)):
            with self.subTest(key=key):
                self.assertEqual(qualification_for({**self.connection, key: replacement}, "org/model"), {})
        self.assertNotIn("fixture-private", connection_fingerprint(self.connection, "org/model"))

    def test_runner_change_invalidates_generic_qualification(self):
        remember_qualification(self.connection, "runner-proof", self.proof)
        self.assertEqual(qualification_for({**self.connection, "runner": "openai_compatible"}, "runner-proof"), self.proof)
        self.assertEqual(qualification_for({**self.connection, "runner": "vllm"}, "runner-proof"), {})

    def test_qualification_expiration(self):
        with patch("scripts.model_provider_health.time.monotonic", return_value=100):
            remember_qualification(self.connection, "expire", self.proof)
        with patch("scripts.model_provider_health.time.monotonic", return_value=221):
            self.assertEqual(qualification_for(self.connection, "expire"), {})

    def assess(self, connections, roles, discover):
        with ThreadPoolExecutor(max_workers=3) as pool, patch("scripts.model_provider_transport.discover_connection", side_effect=discover):
            service = SimpleNamespace(_pool=pool, budget=1, mcp_probe=lambda values: {"status": "pass", "message": "OK", "control": "cfg-splunk-mcp"})
            return assess_provider_health(service, {"provider_connections": connections, "provider_roles": roles,
                "values": {"ENV_PROFILE_AUTO_REFRESH_ENABLED": "0"}, "environment": {"ready": True}})

    def test_duplicate_model_id_health_is_bound_to_connection(self):
        second = {**self.connection, "connection_id": "connection-b", "endpoint": "http://second/v1"}
        roles = {"OLLAMA_MODEL_QUERY_WRITER": {"connection_id": "connection-a", "model": "shared-id"},
                 "OLLAMA_MODEL_QUERY_REPAIR": {"connection_id": "connection-b", "model": "shared-id"}}
        def discover(connection, timeout):
            return {"connectivity": {"status": "pass"}, "discovery": {"status": "pass"},
                    "models": ["shared-id"] if connection["connection_id"] == "connection-a" else []}
        result = self.assess({"connection-a": self.connection, "connection-b": second}, roles, discover)
        states = {row["key"]: row["status"] for row in result["models"]}
        self.assertEqual(states["OLLAMA_MODEL_QUERY_WRITER"], "available")
        self.assertEqual(states["OLLAMA_MODEL_QUERY_REPAIR"], "missing")
        self.assertNotIn("fixture-private", json.dumps(result))

    def test_metadata_includes_discovered_and_missing_assigned_models_without_secrets(self):
        roles = {"OLLAMA_MODEL_QUERY_WRITER": {"connection_id": "connection-a", "model": "granite4:3b"}}
        result = self.assess({"connection-a": self.connection}, roles,
                             lambda connection, timeout: {"connectivity": {"status": "pass"},
                                                          "discovery": {"status": "pass"}, "models": ["gemma3:4b"]})
        self.assertEqual(result["model_library_metadata"]["granite4:3b"]["family"], "granite")
        self.assertEqual(result["model_library_metadata"]["gemma3:4b"]["family"], "gemma")
        self.assertEqual(result["models"][0]["status"], "missing")
        self.assertNotIn("fixture-private", json.dumps(result))

    def test_manual_generation_qualification_allows_unavailable_discovery(self):
        remember_qualification(self.connection, "manual-model", self.proof)
        roles = {"OLLAMA_MODEL_QUERY_WRITER": {"connection_id": "connection-a", "model": "manual-model"}}
        result = self.assess({"connection-a": self.connection}, roles,
                             lambda connection, timeout: {"connectivity": {"status": "unknown"}, "discovery": {"status": "fail"}, "models": []})
        self.assertEqual(result["models"][0]["status"], "available")
        self.assertFalse(result["accuracy_validated"])


if __name__ == "__main__":
    unittest.main()
