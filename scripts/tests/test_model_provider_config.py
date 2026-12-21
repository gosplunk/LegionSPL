from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import runtime_config as runtime
from inference_nodes import InferenceNode, InferenceNodeManager, NodeRegistry, stable_legacy_node_id
from model_provider_config import effective_role_assignments, freeze_role_assignments, migrate_role_assignments, migration_connections, parse_role_assignments, resolve_role_assignment
from scripts.investigation_context import PROVIDERS


class ModelProviderConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.registry = NodeRegistry(self.root / "nodes.json", self.root / "secrets.json")
        self.registry.save([
            InferenceNode("ollama", "Local", True, "http://local:11434"),
            InferenceNode("vllm-a", "vLLM A", True, provider_type="openai_compatible", base_url="https://gateway/prefix/v1", api_key_secret_ref="secret:provider-vllm-a", model_ids=("org/model",)),
            InferenceNode("vllm-b", "vLLM B", True, provider_type="openai_compatible", base_url="http://second/v1"),
        ], {"provider-vllm-a": "private-api-key"})
        self.values = {"OLLAMA_HOST": "http://local:11434", "OLLAMA_MODEL_QUERY_WRITER": "legacy:latest"}

    def tearDown(self):
        self.tmp.cleanup()

    def test_registry_change_invalidates_cached_ops_state(self):
        manager = InferenceNodeManager(self.registry)
        manager._states["ollama"].ollama = {"reachable": True, "models_loaded": [{"name": "old"}]}
        rows = [node.public_dict() for node in self.registry.list()]
        rows[0].update(provider_type="openai_compatible", runner="openai_compatible", base_url="http://new/v1")
        self.registry.save_connections(rows)
        manager.reload()
        self.assertEqual(manager._states["ollama"].ollama, {})
        self.assertIsNone(manager._states["ollama"].snapshot)

    def mappings(self, **pairs):
        return {**self.values, "MODEL_ROLE_ASSIGNMENTS": json.dumps(pairs)}

    def test_legacy_and_repeatable_migration_preserve_rollback(self):
        before = effective_role_assignments(self.values, registry=self.registry)
        migrated = migrate_role_assignments(self.values, registry=self.registry)
        self.assertEqual(migrated, migrate_role_assignments(migrated, registry=self.registry))
        after = effective_role_assignments(migrated, registry=self.registry)
        for key in before:
            self.assertEqual((before[key]["provider"], before[key]["endpoint"], before[key]["model"]),
                             (after[key]["provider"], after[key]["endpoint"], after[key]["model"]))
        self.assertEqual(migrated["OLLAMA_MODEL_QUERY_WRITER"], "legacy:latest")
        self.assertEqual(migrated["OLLAMA_HOST"], self.values["OLLAMA_HOST"])
        self.assertEqual(after["REGEX_SME_MODEL"]["mode"], "inherit")

    def test_same_native_id_on_two_connections_stays_distinct(self):
        values = self.mappings(OLLAMA_MODEL_QUERY_WRITER={"connection_id": "vllm-a", "model_id": "org/model"},
                               OLLAMA_MODEL_QUERY_REPAIR={"connection_id": "vllm-b", "model_id": "org/model"})
        writer = resolve_role_assignment("writer", values, registry=self.registry)
        repair = resolve_role_assignment("repair", values, registry=self.registry)
        self.assertEqual(writer["model"], "org/model")
        self.assertNotEqual(writer["connection_id"], repair["connection_id"])
        self.assertNotIn("api_key", writer)
        self.assertEqual(runtime.resolve_effective_model_assignments(values)["OLLAMA_MODEL_QUERY_WRITER"], "org/model")

    def test_regex_inherits_connection_and_explicit_never_falls_back(self):
        values = self.mappings(OLLAMA_MODEL_QUERY_WRITER={"connection_id": "vllm-a", "model_id": "org/model"})
        inherited = resolve_role_assignment("regex_sme", values, registry=self.registry)
        self.assertEqual((inherited["connection_id"], inherited["model"], inherited["mode"]), ("vllm-a", "org/model", "inherit"))
        values["REGEX_SME_MODE"] = "explicit"
        values["MODEL_ROLE_ASSIGNMENTS"] = json.dumps({"REGEX_SME_MODEL": {"connection_id": "missing", "model_id": "model"}})
        with self.assertRaisesRegex(ValueError, "model_connection_missing"):
            resolve_role_assignment("regex_sme", values, registry=self.registry)

    def test_credentials_round_trip_retain_replace_clear_and_mask(self):
        row = self.registry.get("vllm-a").public_dict()
        self.assertNotIn("private-api-key", json.dumps(row))
        self.assertNotIn("api_key_secret_ref", row)
        self.assertEqual(self.registry.prepare_connection(row)[1], "private-api-key")
        row.update(api_key_action="replace", api_key="replacement-key")
        self.assertEqual(self.registry.prepare_connection(row)[1], "replacement-key")
        self.assertEqual(self.registry.resolve_secret("secret:provider-vllm-a"), "private-api-key")
        rows = [n.public_dict() for n in self.registry.list()]
        rows[1] = row
        self.registry.save_connections(rows)
        self.assertEqual(self.registry.resolve_secret("secret:provider-vllm-a"), "replacement-key")
        row.update(api_key_action="clear", api_key="")
        rows[1] = row
        self.registry.save_connections(rows)
        self.assertEqual(self.registry.prepare_connection(row)[1], "")
        self.assertFalse(self.registry.get("vllm-a").public_dict()["api_key_configured"])
        self.assertEqual(self.registry.secrets_path.stat().st_mode & 0o777, 0o600)
        self.assertTrue(self.registry.registry_path.with_suffix(".json.pre-providers").exists())

    def test_reject_invalid_urls_and_assigned_connection_deletion(self):
        row = self.registry.get("vllm-a").public_dict()
        for url in ("http://name:secret@host/v1", "https://host?secret=oops", "file:///x", "http://host:bad/v1"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                self.registry.prepare_connection({**row, "base_url": url})
        with self.assertRaisesRegex(ValueError, "Reassign affected roles"):
            self.registry.save_connections([], assigned_connection_ids={"vllm-a"})
        self.assertIsNotNone(self.registry.get("vllm-a"))

    def test_compatible_node_never_calls_ollama_or_residency(self):
        with patch("inference_nodes.probe_ollama_host") as probe, patch("inference_nodes.httpx.Client") as http:
            state = InferenceNodeManager(self.registry).refresh_node("vllm-a")
        probe.assert_not_called()
        http.assert_not_called()
        self.assertFalse(state["ollama"]["supported"])
        self.assertFalse(state["telemetry"]["supported"])
        self.assertIsNone(state["snapshot"])

    def test_role_schema_closed_and_bad_connection_does_not_substitute(self):
        for raw in ('[]', '{bad', '{"writer":{"model_id":"m"}}', '{"unknown":{"connection_id":"a","model_id":"m"}}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                parse_role_assignments(raw)
        values = self.mappings(OLLAMA_MODEL_QUERY_WRITER={"connection_id": "missing", "model_id": "model"})
        with self.assertRaisesRegex(ValueError, "model_connection_missing"):
            resolve_role_assignment("writer", values, registry=self.registry)

    def test_frozen_run_keeps_old_credentials_endpoints_and_models_private(self):
        values = self.mappings(OLLAMA_MODEL_QUERY_WRITER={"connection_id": "vllm-a", "model_id": "org/model"})
        env_path = self.root / "ui.env"
        env_path.write_text("\n".join(f"{key}={value}" for key, value in values.items()))
        with patch.object(runtime, "UI_ENV_PATH", env_path), patch.dict(os.environ, {}, clear=True), patch("inference_nodes.NodeRegistry", return_value=self.registry):
            with runtime.investigation_model_assignments() as public:
                before = resolve_role_assignment("writer", include_secret=True)
                self.registry.save_connections([{**node.public_dict(), **({"base_url": "http://changed/v1", "api_key_action": "replace", "api_key": "new-key"} if node.id == "vllm-a" else {})} for node in self.registry.list()])
                after = resolve_role_assignment("writer", include_secret=True)
                self.assertEqual(before, after)
                self.assertEqual(before["api_key"], "private-api-key")
                self.assertNotIn("private-api-key", json.dumps(public))
                self.assertEqual(resolve_role_assignment("regex_sme")["endpoint"], before["endpoint"])
            self.assertIsNone(PROVIDERS.get())
            self.assertEqual(resolve_role_assignment("writer", include_secret=True)["api_key"], "new-key")

    def test_transaction_replace_failure_restores_registry_and_secrets(self):
        original_registry = self.registry.registry_path.read_bytes()
        original_secrets = self.registry.secrets_path.read_bytes()
        real_replace = os.replace
        calls = []
        def fail_second(source, destination):
            calls.append(destination)
            if len(calls) == 2:
                raise OSError("simulated_disk_failure")
            return real_replace(source, destination)
        rows = [node.public_dict() for node in self.registry.list()]
        rows[1].update(api_key_action="replace", api_key="new-key")
        with patch("inference_nodes.os.replace", side_effect=fail_second):
            with self.assertRaisesRegex(OSError, "simulated_disk_failure"):
                self.registry.save_connections(rows)
        self.assertEqual(self.registry.registry_path.read_bytes(), original_registry)
        self.assertEqual(self.registry.secrets_path.read_bytes(), original_secrets)

    def test_legacy_regex_endpoint_materialized_for_migration(self):
        values = {**self.values, "REGEX_SME_MODE": "explicit", "REGEX_SME_HOST": "http://regex:11434", "REGEX_SME_MODEL": "regex:1"}
        nodes = migration_connections(values, registry=self.registry)
        regex_id = stable_legacy_node_id("http://regex:11434")
        self.assertIn(regex_id, [node.id for node in nodes])
        self.registry.save(nodes)
        migrated = migrate_role_assignments(values, registry=self.registry)
        self.assertEqual(resolve_role_assignment("regex_sme", migrated, registry=self.registry)["endpoint"], "http://regex:11434")

    def test_broken_conditional_role_freezes_but_only_fails_when_invoked(self):
        values = self.mappings(REGEX_SME_MODEL={"connection_id": "missing", "model_id": "specialist"})
        values["REGEX_SME_MODE"] = "explicit"
        snapshot = freeze_role_assignments(values, registry=self.registry)
        token = PROVIDERS.set(snapshot)
        try:
            self.assertEqual(resolve_role_assignment("writer")["model"], "legacy:latest")
            with self.assertRaisesRegex(ValueError, "model_connection_missing"):
                resolve_role_assignment("regex_sme")
        finally:
            PROVIDERS.reset(token)

    def test_invalid_connection_payload_types_reject(self):
        row = self.registry.get("vllm-a").public_dict()
        for updates in ({"model_ids": "abc"}, {"model_ids": [5]}, {"id": 123}, {"display_name": []}, {"enabled": "false"}, {"verify_tls": 1}, {"api_key": []}):
            with self.subTest(updates=updates), self.assertRaises(ValueError):
                self.registry.prepare_connection({**row, **updates})

    def test_migration_preserves_missing_explicit_connection_for_repair(self):
        pair = {"connection_id": "missing", "model_id": "native/model"}
        values = self.mappings(OLLAMA_MODEL_QUERY_WRITER=pair)
        migrated = migrate_role_assignments(values, registry=self.registry)
        self.assertEqual(json.loads(migrated["MODEL_ROLE_ASSIGNMENTS"])["OLLAMA_MODEL_QUERY_WRITER"], pair)

    def test_comma_separated_legacy_fallback_remains_a_fallback_list(self):
        values = {**self.values, "OLLAMA_MODEL_QUERY_PLANNER_FALLBACK": "first:1,second:2"}
        migrated = migrate_role_assignments(values, registry=self.registry)
        self.assertIn("OLLAMA_MODEL_QUERY_PLANNER_FALLBACK", json.loads(migrated["MODEL_ROLE_ASSIGNMENTS"]))
        role = resolve_role_assignment("planner_fallback", migrated, registry=self.registry)
        self.assertTrue(role["assignment_explicit"])
        self.assertTrue(role["legacy_fallback_list"])
        self.assertEqual(role["model"], "first:1,second:2")

    def test_legacy_public_urls_strip_credentials_query_and_fragment(self):
        node = InferenceNode("old", "Old", True, "http://user:private@host:11434/path?key=secret#fragment")
        public = node.public_dict()
        self.assertEqual(public["base_url"], "http://host:11434/path")
        self.assertEqual(public["ollama"]["url"], "http://host:11434/path")
        self.assertNotIn("private", json.dumps(public))
        self.assertNotIn("secret", json.dumps(public))

    def test_legacy_profile_migration_preserves_effective_writer_and_repair(self):
        values = {**self.values, "AGTSMITH_MODEL_PROFILE": "CONSTRAINED",
                  "OLLAMA_MODEL_QUERY_WRITER": "stale-writer", "OLLAMA_MODEL_QUERY_REPAIR": "stale-repair"}
        env_path = self.root / "profile.env"
        runtime.write_env_file(values, env_path)
        with patch.dict(os.environ, {}, clear=True), patch.object(runtime, "UI_ENV_PATH", env_path):
            before = {key: runtime.get_model_assignment(key) for key in ("OLLAMA_MODEL_QUERY_WRITER", "OLLAMA_MODEL_QUERY_REPAIR")}
        migrated = migrate_role_assignments(values, registry=self.registry)
        for key, model in before.items():
            self.assertEqual(resolve_role_assignment(key, migrated, registry=self.registry)["model"], model)
            self.assertEqual(json.loads(migrated["MODEL_ROLE_ASSIGNMENTS"])[key]["model_id"], runtime.CONSTRAINED_MODEL_QUERY_WRITER)
            self.assertEqual(migrated[key], values[key])
        self.assertEqual(migrated["AGTSMITH_MODEL_PROFILE"], "CONSTRAINED")

    def test_explicit_pair_beats_named_profile_during_migration(self):
        values = {**self.mappings(OLLAMA_MODEL_QUERY_WRITER={"connection_id": "vllm-a", "model_id": "org/exact"}),
                  "AGTSMITH_MODEL_PROFILE": "CONSTRAINED", "OLLAMA_MODEL_QUERY_REPAIR": "stale-repair"}
        migrated = migrate_role_assignments(values, registry=self.registry)
        writer = resolve_role_assignment("writer", migrated, registry=self.registry)
        repair = resolve_role_assignment("repair", migrated, registry=self.registry)
        self.assertEqual((writer["connection_id"], writer["model"]), ("vllm-a", "org/exact"))
        self.assertEqual(repair["model"], runtime.CONSTRAINED_MODEL_QUERY_WRITER)


if __name__ == "__main__":
    unittest.main()
