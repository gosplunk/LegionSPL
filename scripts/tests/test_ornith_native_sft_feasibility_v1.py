#!/usr/bin/env python3
"""No-host safety tests for the Ornith native-SFT feasibility probe."""
from __future__ import annotations

import json
import re
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from ornith_native_sft_design import (
    FORBIDDEN_INPUT_KEYS,
    load_examples,
    load_tensor_inventory,
    production_user_content,
    sha256_file,
    sha256_json,
    training_writer_input,
)
from ornith_native_sft_feasibility import (
    CONFIG_PATH,
    EXPECTED_LOADED_TENSORS,
    EXPECTED_TRAINABLE_FINGERPRINT,
    EXPECTED_TRAINABLE_PARAMETERS,
    EXPECTED_UPSTREAM_TENSORS,
    PROBE_ARTIFACT_ROOT,
    OptimizerStepProhibited,
    ProbeCounters,
    ProbeSafetyError,
    apply_freeze_map_to_loaded_model,
    assert_download_gate,
    assert_probe_output_path,
    assert_zero_optimizer_steps,
    classify_training_host,
    compare_tensor_hashes,
    discover_training_host,
    expected_freeze_map,
    guarded_single_backward,
    load_probe_config,
    materialization_inventory,
    partition_upstream_inventory,
    prohibit_optimizer_steps,
    read_json,
)


class FakeParameter:
    def __init__(self, size: int) -> None:
        self._size = size
        self.requires_grad = True

    def numel(self) -> int:
        return self._size

    def requires_grad_(self, value: bool) -> "FakeParameter":
        self.requires_grad = bool(value)
        return self


class FakeModel:
    def __init__(self) -> None:
        self.parameters = {}
        for name, meta in load_tensor_inventory().items():
            if name.startswith("mtp."):
                continue
            size = 1
            for dimension in meta["shape"]:
                size *= int(dimension)
            self.parameters[name] = FakeParameter(size)

    def named_parameters(self):
        return self.parameters.items()


class HostAndAccessSafetyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.config = load_probe_config()

    def test_no_explicit_training_host_is_configured(self) -> None:
        discovery = discover_training_host(self.config, environ={})
        self.assertEqual(discovery.status, "NOT_CONFIGURED")
        self.assertIsNone(discovery.hostname)

    def test_training_host_uses_only_explicit_allowlisted_environment_key(self) -> None:
        discovery = discover_training_host(
            self.config,
            environ={"UNRELATED_HOST": "gpu.example", "AGTSMITH_SFT_TRAINING_HOST": "h100-train-01"},
        )
        self.assertEqual(discovery.status, "CONFIGURED_UNINVENTORIED")
        self.assertEqual(discovery.hostname, "h100-train-01")
        with self.assertRaises(ProbeSafetyError):
            discover_training_host(
                self.config,
                environ={"AGTSMITH_SFT_TRAINING_HOST": "invalid host; command"},
            )

    def test_project_host_inventory_classifies_unsuitable(self) -> None:
        self.assertEqual(classify_training_host({"gpus": [], "system_ram_gib": 8}), "TRAINING_HOST_UNSUITABLE")

    def test_suitable_hardware_classification(self) -> None:
        inventory = {
            "gpus": [{"vram_gib": 80} for _ in range(4)],
            "system_ram_gib": 384,
            "local_nvme_total_gib": 2048,
        }
        self.assertEqual(classify_training_host(inventory), "TRAINING_HOST_SUITABLE")

    def test_weight_download_is_blocked_without_host(self) -> None:
        discovery = discover_training_host(self.config, environ={})
        destination = Path(self.config["storage_layout"]["base"])
        with self.assertRaisesRegex(ProbeSafetyError, "not explicitly configured"):
            assert_download_gate(
                self.config,
                discovery,
                None,
                "LICENSE_DECLARATION_ONLY",
                destination,
            )

    def test_base_checkpoint_path_is_immutable(self) -> None:
        base = Path(self.config["storage_layout"]["base"])
        with self.assertRaisesRegex(ProbeSafetyError, "immutable base"):
            assert_probe_output_path(self.config, base / "new-shard.safetensors")
        assert_probe_output_path(self.config, Path(self.config["storage_layout"]["probe"]) / "state")

    def test_protected_path_denied_before_io(self) -> None:
        with patch.object(Path, "read_text", side_effect=AssertionError("filesystem touched")):
            with self.assertRaisesRegex(ProbeSafetyError, "denied before filesystem access"):
                read_json(Path("artifacts/protected/spl_specialization_holdout_v1/cases.jsonl"))


class NoStepGuardTests(unittest.TestCase):
    def test_dummy_optimizer_step_is_blocked(self) -> None:
        class FakeOptimizer:
            def step(self):
                return "original"

        fake_torch = types.ModuleType("torch")
        fake_torch.optim = types.SimpleNamespace(Optimizer=FakeOptimizer)
        counters = ProbeCounters()
        with patch.dict(sys.modules, {"torch": fake_torch}):
            with self.assertRaises(OptimizerStepProhibited):
                with prohibit_optimizer_steps(counters):
                    FakeOptimizer().step()
        self.assertEqual(counters.optimizer_steps, 1)
        self.assertEqual(FakeOptimizer().step(), "original")

    def test_zero_optimizer_step_hard_gate(self) -> None:
        assert_zero_optimizer_steps(ProbeCounters())
        with self.assertRaises(OptimizerStepProhibited):
            assert_zero_optimizer_steps(ProbeCounters(optimizer_steps=1))

    def test_only_one_dummy_backward_after_stage_a(self) -> None:
        class FakeLoss:
            def __init__(self):
                self.calls = 0

            def backward(self):
                self.calls += 1

        loss = FakeLoss()
        counters = ProbeCounters()
        with self.assertRaisesRegex(ProbeSafetyError, "Stage A"):
            guarded_single_backward(loss, counters, False)
        guarded_single_backward(loss, counters, True)
        self.assertEqual(loss.calls, 1)
        with self.assertRaisesRegex(ProbeSafetyError, "second backward"):
            guarded_single_backward(loss, counters, True)


class FreezeAndTensorAccountingTests(unittest.TestCase):
    def test_metadata_tensor_partition(self) -> None:
        partition = partition_upstream_inventory()
        self.assertEqual(partition["total_names"], EXPECTED_UPSTREAM_TENSORS)
        self.assertEqual(partition["expected_loaded_count"], EXPECTED_LOADED_TENSORS)
        self.assertEqual(partition["external_mtp_count"], 785)
        self.assertEqual(partition["mtp_parameters"], 844_640_768)

    def test_metadata_freeze_map_identity(self) -> None:
        freeze = expected_freeze_map()
        self.assertEqual(freeze["trainable_parameters"], EXPECTED_TRAINABLE_PARAMETERS)
        self.assertEqual(freeze["trainable_name_fingerprint"], EXPECTED_TRAINABLE_FINGERPRINT)
        self.assertEqual(len(freeze["router_names"]), 40)
        self.assertFalse(set(freeze["router_names"]) & set(freeze["trainable_names"]))

    def test_freeze_map_applies_to_realistic_named_parameter_interface(self) -> None:
        model = FakeModel()
        result = apply_freeze_map_to_loaded_model(model)
        self.assertEqual(result["trainable_parameters"], EXPECTED_TRAINABLE_PARAMETERS)
        self.assertEqual(result["router_trainable_count"], 0)
        self.assertEqual(result["missing"], [])
        self.assertEqual(result["unexpected"], [])
        for name, parameter in model.named_parameters():
            if name.endswith(".mlp.gate.weight"):
                self.assertFalse(parameter.requires_grad)

    def test_mtp_materialization_name_inventory_is_complete(self) -> None:
        partition = partition_upstream_inventory()
        result = materialization_inventory(
            partition["expected_loaded_names"], partition["external_mtp_names"]
        )
        self.assertTrue(result["complete"])
        self.assertEqual(result["materialized_count"], 1811)
        self.assertEqual(result["missing"], [])
        self.assertEqual(result["unexpected"], [])
        self.assertEqual(result["overlap"], [])

    def test_parameter_identity_comparator(self) -> None:
        before = {"router": "a", "embedding": "b"}
        self.assertEqual(compare_tensor_hashes(before, dict(before))["change_count"], 0)
        self.assertEqual(compare_tensor_hashes(before, {"router": "x", "embedding": "b"})["changed"], ["router"])


class DataAndPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = load_examples(
            "benchmarks/spl_domain_specialization_v1_1/hardened_train.jsonl"
        )

    def test_gold_and_validator_hints_remain_out_of_inputs(self) -> None:
        for row in self.rows:
            projected = training_writer_input(row["writer_input"])
            text = production_user_content(projected)
            self.assertNotIn(row["target_spl"], text)
            self.assertNotIn("validator_findings", text)
            self.assertFalse(set(projected) & FORBIDDEN_INPUT_KEYS)

    def test_existing_assistant_only_mask_proof_is_complete(self) -> None:
        proof = json.loads(
            (ROOT / "artifacts/spl_specialization_sft_design_v1/loss_mask_spec.json").read_text()
        )
        self.assertEqual(proof["expected_each"], 2162)
        for key in (
            "chat_template_boundary_exact",
            "prompt_fully_masked",
            "assistant_fully_active",
            "tool_args_query_target",
            "validator_findings_absent",
            "final_response_only",
        ):
            self.assertEqual(proof["aggregate_proof"][key], 2162)

    def test_generic_coding_suite_is_official_public_and_frozen(self) -> None:
        suite = json.loads((PROBE_ARTIFACT_ROOT / "generic_coding_preservation_suite.json").read_text())
        core = dict(suite)
        expected = core.pop("freeze_content_sha256")
        self.assertEqual(sha256_json(core), expected)
        self.assertEqual(suite["source"], "openai/openai_humaneval")
        self.assertEqual(suite["source_license"], "MIT")
        self.assertEqual(suite["task_count"], 50)
        self.assertEqual(len(set(suite["task_ids"])), 50)
        self.assertEqual(suite["training_use"], "DENIED")
        self.assertIn("official", suite["gold_source"])

    def test_development_policy_is_frozen_and_protected_surfaces_excluded(self) -> None:
        policy = json.loads((PROBE_ARTIFACT_ROOT / "development_surface_policy.json").read_text())
        core = dict(policy)
        expected = core.pop("policy_content_sha256")
        self.assertEqual(sha256_json(core), expected)
        self.assertTrue(policy["frozen_before_optimizer_steps"])
        self.assertEqual(policy["holdout_intermediate_evaluations"], 0)
        self.assertIn("public writer bakeoff Tier 1: 16 cases", policy["direct_nl_mapping"])
        self.assertIn("public writer bakeoff Tier 2: 16 cases", policy["workspace_mapping"])
        self.assertEqual(policy["v1_1_dev_gap"]["DIRECT_NL_TO_SPL"], 0)
        self.assertEqual(policy["v1_1_dev_gap"]["WORKSPACE_GROUNDED_SPL"], 0)


class ArtifactSecurityTests(unittest.TestCase):
    def test_feasibility_manifest_hashes_all_artifacts(self) -> None:
        manifest = json.loads((PROBE_ARTIFACT_ROOT / "feasibility_manifest.json").read_text())
        self.assertFalse(manifest["full_checkpoint_download_attempted"])
        self.assertFalse(manifest["full_checkpoint_downloaded"])
        self.assertEqual(manifest["model_weight_loads"], 0)
        self.assertEqual(manifest["optimizer_steps"], 0)
        self.assertEqual(manifest["protected_case_content_reads"], 0)
        self.assertFalse(manifest["peft_lora_qlora_adapters"])
        for name, expected in manifest["artifacts"].items():
            self.assertEqual(sha256_file(PROBE_ARTIFACT_ROOT / name), expected, name)

    def test_no_model_weight_files_on_project_host(self) -> None:
        self.assertEqual(list(PROBE_ARTIFACT_ROOT.rglob("*.safetensors")), [])

    def test_artifact_secret_scan(self) -> None:
        patterns = (
            re.compile(r"SPLUNK_LAB_BEARER_TOKEN\s*=", re.I),
            re.compile(r"authorization\s*:\s*basic\s+[A-Za-z0-9+/=]+", re.I),
            re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
            re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"),
        )
        findings = []
        for path in PROBE_ARTIFACT_ROOT.glob("*.json"):
            text = path.read_text(errors="replace")
            for pattern in patterns:
                if pattern.search(text):
                    findings.append((path.name, pattern.pattern))
        self.assertEqual(findings, [])

    def test_probe_source_has_no_optimizer_construction_or_adapter_import(self) -> None:
        paths = (
            ROOT / "scripts/ornith_native_sft_feasibility.py",
            ROOT / "scripts/run_ornith_native_sft_feasibility_v1.py",
            ROOT / "scripts/build_ornith_native_sft_feasibility_v1.py",
        )
        text = "\n".join(path.read_text() for path in paths)
        self.assertNotRegex(text, r"torch\.optim\.(?:Adam|AdamW|SGD)\s*\(")
        self.assertNotRegex(text, r"(?:from|import)\s+peft\b")
        self.assertNotIn("snapshot_download(", text)


if __name__ == "__main__":
    unittest.main()
