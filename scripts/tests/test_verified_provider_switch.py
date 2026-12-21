"""Isolated provider switch transaction. Model output contracts have their own wire tests."""
import json
import os
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import tempfile
import unittest
from unittest.mock import patch

from inference_nodes import InferenceNode, NodeRegistry
import scripts.runtime_config as runtime
from scripts.config_health import ConfigHealthService
from scripts.model_provider_config import ASSIGNMENTS_KEY, freeze_role_assignments, resolve_role_assignment
from scripts.model_provider_settings import (
    SwitchConflict, apply_role_edits, public_pairs, role_descriptors, save_connections,
    switch_revision, switch_roles, verify_and_switch,
)


class VerifiedSwitchTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.env = root / "ui.env"
        self.registry = NodeRegistry(root / "registry.json", root / "secrets.json")
        self.old = InferenceNode("primary", "Primary Ollama", True, "http://old:11434",
                                 api_key_secret_ref="secret:provider-primary")
        self.other = InferenceNode("other", "Other", True, "http://unrelated:11434")
        self.registry.save([self.old, self.other], {"provider-primary": "OLD_PRIVATE_KEY"})
        self.other = self.registry.get("other")
        self.writer = "OLLAMA_MODEL_QUERY_WRITER"
        self.fallback = "OLLAMA_MODEL_QUERY_PLANNER_FALLBACK"
        self.values = {"OLLAMA_HOST": self.old.endpoint, "REGEX_SME_MODE": "inherit",
                       self.writer: "Writer:Exact", self.fallback: "first:1,second:2",
                       ASSIGNMENTS_KEY: json.dumps({"OLLAMA_MODEL_FINAL_SUMMARY":
                                {"connection_id": "other", "model_id": "unrelated"}}), "UNRELATED_CONFIG": "keep"}
        runtime.write_env_file(self.values, self.env)
        env_patch = patch.dict(os.environ, {}, clear=True)
        env_patch.start()
        self.addCleanup(env_patch.stop)
        path_patch = patch.object(runtime, "UI_ENV_PATH", self.env)
        path_patch.start()
        self.addCleanup(path_patch.stop)
        self.wire = {"id": "primary", "display_name": "Primary vLLM", "runner": "vllm",
                     "provider_type": "openai_compatible", "base_url": "https://new/proxy"}
        self.request = {"connection": self.wire, "expected_revision": self.snapshot()["connection_setup"]["switch_revision"]}
        self.served = list(dict.fromkeys(r["current_model"] for r in self.snapshot()["connection_setup"]["switch_roles"]["primary"]))
        self.verification = {"checks": {phase: {"status": "pass", "message": "verified"}
                                       for phase in ("generation", "role_checks")}, "failures": []}

    def snapshot(self):
        values = runtime.parse_env_file(self.env)[1]
        roles = role_descriptors(values, registry=self.registry)
        rev = ConfigHealthService.version({"nodes": [n.public_dict() for n in self.registry.list()],
                 "keys": [self.registry.resolve_secret(n.api_key_secret_ref) for n in self.registry.list()]})
        return {"role_assignments": public_pairs(roles),
                "active_role_assignments": public_pairs(role_descriptors(registry=self.registry)),
                "connection_setup": {"switch_revision": switch_revision(rev, values, roles),
                "switch_roles": switch_roles(roles), "provider_ids": [n.id for n in self.registry.list()]}, "values": values}

    def files(self):
        return {p.name: p.read_bytes() for p in self.env.parent.iterdir() if p.is_file()}

    def run_switch(self, *, request=None, verifier=None, write=runtime.write_env_file, discovery=None):
        discovered = {"connectivity": {"status": "pass"}, "discovery": {"status": "pass"}, "models": self.served}
        with patch("scripts.model_provider_transport.discover_connection", return_value=discovery or discovered) as probe, \
             patch("scripts.model_provider_switch.verify_switch_roles", side_effect=verifier or (lambda *a: self.verification)) as verify:
            result = verify_and_switch(request or self.request, registry=self.registry,
                                       snapshot=self.snapshot, env_path=self.env, write_env=write)
        return result, probe, verify

    def test_matching_ids_commit_once_preserve_inheritance_order_unrelated_and_frozen_routing(self):
        frozen = freeze_role_assignments(self.values, registry=self.registry)
        result, probe, verify = self.run_switch()
        self.assertEqual(result["state"], "switched")
        self.assertTrue(all(phase["status"] == "pass" for phase in result["checks"].values()))
        self.assertEqual(probe.call_args.args[0]["api_key"], "")
        self.assertEqual(probe.call_args.args[0]["endpoint"], self.wire["base_url"])
        self.assertEqual(self.registry.get("other"), self.other)
        roles = verify.call_args.args[1]
        self.assertIn("REGEX_SME_MODEL", {row["role"] for row in roles})
        self.assertEqual({r["current_model"] for r in roles if r["role"] == self.fallback}, {"first:1","second:2"})
        saved = self.snapshot()["values"]
        self.assertEqual(saved.items() - {item for item in saved.items() if item[0] == ASSIGNMENTS_KEY},
                         self.values.items() - {(ASSIGNMENTS_KEY, self.values[ASSIGNMENTS_KEY])})
        pairs = json.loads(saved[ASSIGNMENTS_KEY])
        self.assertNotIn("REGEX_SME_MODEL", pairs)
        self.assertEqual(pairs[self.fallback]["fallback_model_ids"], ["first:1","second:2"])
        self.assertEqual(pairs["OLLAMA_MODEL_FINAL_SUMMARY"], {"connection_id":"other","model_id":"unrelated"})
        self.assertEqual(frozen[self.writer]["endpoint"], self.old.endpoint)
        self.assertEqual(frozen[self.writer]["api_key"], "OLD_PRIVATE_KEY")
        fresh = freeze_role_assignments(saved, registry=self.registry)
        self.assertEqual(fresh[self.writer]["endpoint"], self.wire["base_url"])
        self.assertEqual(fresh[self.writer]["api_key"], "")
        self.assertEqual(fresh["REGEX_SME_MODEL"]["model"], fresh[self.writer]["model"])
        self.assertEqual(fresh["REGEX_SME_MODEL"]["mode"], "inherit")
        # A subsequent full Models save must preserve the ordered fallback chain.
        values = apply_role_edits(saved, public_pairs(role_descriptors(saved, registry=self.registry)), registry=self.registry)
        self.assertEqual(json.loads(values[ASSIGNMENTS_KEY]), pairs)

    def test_mapping_keeps_exact_matches_and_requires_explicit_choices(self):
        before = self.files()
        self.served.remove("Writer:Exact")
        self.served.remove("second:2")
        self.served += ["new/writer", "org/comma,id"]
        self.wire.update(api_key_action="replace", api_key="NEW_PRIVATE_KEY")
        result, probe, verify = self.run_switch()
        self.assertEqual(result["state"], "mapping_required")
        self.assertEqual(self.files(), before)
        self.assertEqual(result["checks"]["generation"]["status"], "skipped")
        self.assertEqual(probe.call_args.args[0]["api_key"], "NEW_PRIVATE_KEY")
        verify.assert_not_called()
        self.assertNotIn("PRIVATE_KEY", json.dumps(result))
        for row in result["roles"]:
            self.assertEqual(row["model_id"], row["current_model"] if row["current_model"] in self.served else "")
        choices = {row["mapping_key"]: "new/writer" for row in result["roles"]
                   if not row["inherits_from"] and not row["model_id"]}
        choices[self.fallback+"#2"] = "org/comma,id"
        result, _, _ = self.run_switch(request={**self.request, "mapping": choices})
        self.assertEqual(result["state"], "switched")
        values = self.snapshot()["values"]
        self.assertEqual(resolve_role_assignment("regex_sme", values, registry=self.registry)["model"], "new/writer")
        self.assertEqual(json.loads(values[ASSIGNMENTS_KEY])[self.fallback]["fallback_model_ids"], ["first:1", "org/comma,id"])
        self.assertEqual(self.registry.resolve_secret(self.registry.get("primary").api_key_secret_ref), "NEW_PRIVATE_KEY")

    def test_failed_endpoint_credential_contract_and_save_preserve_all_files(self):
        before = self.files()
        self.wire.update(api_key_action="replace", api_key="NEW_PRIVATE_KEY")
        for phase in ("endpoint", "credential", "contract", "save"):
            with self.subTest(phase=phase):
                if phase in {"endpoint", "credential"}:
                    result, _, verify = self.run_switch(discovery={"connectivity": {"status": "pass" if phase=="credential" else "fail"},
                                "discovery": {"status": "fail", "detail": phase}, "models": []})
                    verify.assert_not_called()
                    self.assertEqual(result["checks"]["generation"]["status"], "skipped")
                elif phase == "contract":
                    def fail(*args):
                        return {"checks": {"generation":{"status":"pass"},"role_checks":{"status":"error"}},
                                "failures": [{"role": self.writer, "model_id": "Writer:Exact", "reason":"invalid_writer_output"}]}
                    result, _, _ = self.run_switch(verifier=fail)
                    self.assertEqual(result["failures"][0]["role"], self.writer)
                else:
                    def fail_write(updates, path):
                        runtime.write_env_file(updates, path)
                        raise OSError("disk full")
                    with self.assertRaises(OSError):
                        self.run_switch(write=fail_write)
                if phase != "save":
                    self.assertEqual(result["state"], "failed")
                self.assertEqual(self.files(), before)
                self.assertNotIn(ASSIGNMENTS_KEY, os.environ)

    def test_concurrent_changes_and_stale_retry_are_refused(self):
        for mutation in ("role", "controls", "credentials"):
            with self.subTest(mutation=mutation):
                runtime.write_env_file(self.values, self.env)
                self.registry.save([self.old, self.other], {"provider-primary": "OLD_PRIVATE_KEY"})
                self.request["expected_revision"] = self.snapshot()["connection_setup"]["switch_revision"]
                def edit_during_verification(*args):
                    if mutation == "role":
                        runtime.write_env_file({self.writer: "parallel-edit"}, self.env)
                    elif mutation == "controls":
                        runtime.write_env_file({"OLLAMA_WRITER_NUM_PREDICT": "220"}, self.env)
                    else:
                        self.registry.save([self.old,self.other], {"provider-primary": "ROTATED"})
                    return self.verification
                with self.assertRaises(SwitchConflict):
                    self.run_switch(verifier=edit_during_verification)
                self.assertEqual(self.registry.get("primary").runner_name, "ollama")
                with self.assertRaises(SwitchConflict):
                    self.run_switch()
                self.env.unlink()

    def test_failed_role_check_does_not_publish_stale_serving_status(self):
        def failed_after_edit(*args):
            runtime.write_env_file({self.writer: "parallel-writer"}, self.env)
            return {"checks": {"role_checks":{"status":"error"}}, "failures":[{"role": self.writer}]}
        with self.assertRaises(SwitchConflict):
            self.run_switch(verifier=failed_after_edit)
        self.assertEqual(self.registry.get("primary").runner_name, "ollama")
        self.assertEqual(runtime.parse_env_file(self.env)[1][self.writer], "parallel-writer")

    def test_active_investigation_stays_on_frozen_route_while_another_request_switches(self):
        with patch("inference_nodes.NodeRegistry", return_value=self.registry):
            with runtime.investigation_model_assignments():
                before = resolve_role_assignment("writer", include_secret=True)
                with ThreadPoolExecutor(max_workers=1) as requests:
                    result, _, _ = requests.submit(self.run_switch).result(timeout=10)
                self.assertEqual(result["state"], "switched")
                self.assertEqual(resolve_role_assignment("writer", include_secret=True), before)
                self.assertEqual(before["api_key"], "OLD_PRIVATE_KEY")
            with runtime.investigation_model_assignments():
                fresh = resolve_role_assignment("writer", include_secret=True)
                self.assertEqual((fresh["runner"], fresh["endpoint"], fresh["api_key"]),
                                 ("vllm", self.wire["base_url"], ""))

    def test_failed_commit_readback_restores_config_and_secret(self):
        before = self.files()
        real_snapshot = self.snapshot
        def read():
            if self.registry.get("primary").runner_name == "vllm":
                raise OSError("Could not read committed settings")
            return real_snapshot()
        with patch.object(self, "snapshot", side_effect=read):
            with self.assertRaises(OSError):
                self.run_switch()
        self.assertEqual(self.files(), before)
        self.assertNotIn(ASSIGNMENTS_KEY, os.environ)

    def test_generic_save_cannot_replace_assigned_runner(self):
        before = self.files()
        with self.assertRaisesRegex(ValueError, "Verify and switch"):
            save_connections([{**self.wire, "api_key_action":"clear"}, self.other.public_dict()], self.values,
                             registry=self.registry, env_path=self.env, write_env=runtime.write_env_file)
        self.assertEqual(self.files(), before)
