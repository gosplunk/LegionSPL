#!/usr/bin/env python3
"""Focused safety and determinism tests for native-SFT design scaffolding."""
from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from ornith_native_sft_design import (
    CORPUS_MANIFEST_SHA256,
    DESIGN_ROOT,
    FORBIDDEN_INPUT_KEYS,
    SAMPLING_SEED,
    STRATEGIES,
    DesignSafetyError,
    LocalOrnithTokenizer,
    OrnithChatTemplate,
    assert_training_source,
    build_training_view_record,
    canonical_json,
    design_run_id,
    deterministic_schedule,
    iter_examples,
    load_examples,
    load_tensor_inventory,
    production_user_content,
    sha256_file,
    sha256_json,
    strategy_accounting,
    training_writer_input,
)

TOKEN_STACK_AVAILABLE = bool(importlib.util.find_spec("tokenizers") and importlib.util.find_spec("jinja2"))


class TrainingSourcePolicyTests(unittest.TestCase):
    def test_only_train_and_dev_are_allowed(self) -> None:
        train = assert_training_source(
            "benchmarks/spl_domain_specialization_v1_1/hardened_train.jsonl"
        )
        dev = assert_training_source(
            "benchmarks/spl_domain_specialization_v1_1/hardened_dev.jsonl"
        )
        self.assertEqual(train.name, "hardened_train.jsonl")
        self.assertEqual(dev.name, "hardened_dev.jsonl")
        with self.assertRaises(DesignSafetyError):
            assert_training_source(
                "benchmarks/spl_domain_specialization_v1_1/hardened_supervised.jsonl"
            )

    def test_protected_reference_is_denied_before_resolve_or_io(self) -> None:
        with patch.object(Path, "resolve", side_effect=AssertionError("filesystem touched")):
            with self.assertRaisesRegex(DesignSafetyError, "denied before filesystem access"):
                assert_training_source(
                    "artifacts/protected/spl_specialization_holdout_v1/cases.jsonl"
                )

    def test_eval21_reference_is_denied_before_resolve_or_io(self) -> None:
        with patch.object(Path, "resolve", side_effect=AssertionError("filesystem touched")):
            with self.assertRaises(DesignSafetyError):
                assert_training_source("artifacts/eval21/cases.jsonl")


class TrainingViewSafetyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = {
            split: load_examples(
                f"benchmarks/spl_domain_specialization_v1_1/hardened_{split}.jsonl"
            )
            for split in ("train", "dev")
        }

    def test_all_sources_have_expected_counts(self) -> None:
        self.assertEqual(len(self.rows["train"]), 1937)
        self.assertEqual(len(self.rows["dev"]), 225)

    def test_gold_and_validator_data_are_absent_from_every_input(self) -> None:
        for row in self.rows["train"] + self.rows["dev"]:
            projected = training_writer_input(row["writer_input"])
            rendered = production_user_content(projected)
            self.assertNotIn(row["target_spl"], rendered, row["example_id"])
            keys = set()

            def walk(value: object) -> None:
                if isinstance(value, dict):
                    for key, item in value.items():
                        keys.add(str(key))
                        walk(item)
                elif isinstance(value, list):
                    for item in value:
                        walk(item)

            walk(projected)
            self.assertFalse(keys & FORBIDDEN_INPUT_KEYS, row["example_id"])
            self.assertNotIn("validator_findings", canonical_json(projected), row["example_id"])

    def test_repair_keeps_faulty_candidate_but_not_answer_hints(self) -> None:
        row = next(row for row in self.rows["train"] if row["objective"] == "SPL_REPAIR")
        repair = training_writer_input(row["writer_input"])["repair_context"]
        self.assertEqual(set(repair), {"faulty_candidate"})
        self.assertNotEqual(repair["faulty_candidate"], row["target_spl"])

    def test_target_is_production_native_tool_args_query(self) -> None:
        for row in self.rows["train"] + self.rows["dev"]:
            target = row["target_response"]
            self.assertEqual(target["selected_tool"], "splunk_run_query")
            self.assertEqual(target["tool_args"]["query"], row["target_spl"])
            self.assertEqual(
                set(target), {"selected_tool", "tool_args", "confidence", "reason", "caveats"}
            )

    @unittest.skipUnless(TOKEN_STACK_AVAILABLE, "actual tokenizer/Jinja stack unavailable")
    def test_actual_chat_template_and_assistant_only_loss(self) -> None:
        row = self.rows["train"][0]
        record = build_training_view_record(row, OrnithChatTemplate(), LocalOrnithTokenizer())
        self.assertTrue(record.prompt_text.endswith("<think>\n\n</think>\n\n"))
        self.assertEqual(
            record.full_text, record.prompt_text + record.target_json + "<|im_end|>\n"
        )
        self.assertTrue(all(label == -100 for label in record.labels[: record.prompt_tokens]))
        self.assertTrue(all(label != -100 for label in record.labels[record.prompt_tokens :]))
        self.assertEqual(record.active_loss_tokens, record.assistant_target_tokens)
        self.assertNotIn("<think>", record.target_json)
        self.assertIn('"tool_args":{', record.target_json)
        self.assertIn('"query":', record.target_json)


class SamplingAndFreezeMapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.train = load_examples(
            "benchmarks/spl_domain_specialization_v1_1/hardened_train.jsonl"
        )
        cls.inventory = load_tensor_inventory()

    def test_sampling_is_deterministic_and_no_replacement(self) -> None:
        first, first_meta = deterministic_schedule(self.train, SAMPLING_SEED)
        second, second_meta = deterministic_schedule(self.train, SAMPLING_SEED)
        self.assertEqual(first, second)
        self.assertEqual(first_meta, second_meta)
        self.assertEqual(len(first), 1937)
        self.assertEqual(len(set(first)), 1937)
        self.assertEqual(
            first_meta["schedule_sha256"],
            "f794613ed6f5347c5b1441920e0a5f0acefa6955dd14ce1559cbd88f82bb91d6",
        )

    def test_trainable_parameter_accounting_is_exact(self) -> None:
        expected = {
            "FULL_NATIVE_SFT": 35_107_181_936,
            "SELECTIVE_NATIVE_UPPER_BLOCKS": 3_362_253_888,
            "SELECTIVE_NATIVE_MOE": 3_235_913_728,
            "SELECTIVE_NATIVE_TOP_BLOCKS_PLUS_MOE": 6_596_070_464,
        }
        for strategy in STRATEGIES:
            self.assertEqual(
                strategy_accounting(self.inventory, strategy)["trainable_parameters"],
                expected[strategy],
            )

    def test_recommended_freeze_map_is_router_frozen(self) -> None:
        item = strategy_accounting(self.inventory, "SELECTIVE_NATIVE_UPPER_BLOCKS")
        self.assertFalse(item["router_trainable"])
        self.assertEqual(item["trainable_transformer_blocks"], [36, 37, 38, 39])
        self.assertEqual(item["trainable_routed_expert_instances"], 1024)
        self.assertIn("model.language_model.norm.weight", item["trainable_module_names"])
        self.assertNotIn("lm_head.weight", item["trainable_module_names"])
        self.assertNotIn(
            "model.language_model.layers.39.mlp.gate.weight", item["trainable_module_names"]
        )

    def test_freeze_map_and_run_id_hashing_are_deterministic(self) -> None:
        item_a = strategy_accounting(self.inventory, "SELECTIVE_NATIVE_UPPER_BLOCKS")
        item_b = strategy_accounting(self.inventory, "SELECTIVE_NATIVE_UPPER_BLOCKS")
        self.assertEqual(item_a["freeze_map_sha256"], item_b["freeze_map_sha256"])
        kwargs = {
            "training_view_hash": "a" * 64,
            "strategy": "SELECTIVE_NATIVE_UPPER_BLOCKS",
            "module_fingerprint": item_a["trainable_module_fingerprint"],
            "hyperparameter_fingerprint": sha256_json({"learning_rate": 5e-6}),
            "seed": SAMPLING_SEED,
        }
        self.assertEqual(design_run_id(**kwargs), design_run_id(**kwargs))


class PolicyArtifactTests(unittest.TestCase):
    def load(self, name: str) -> dict:
        return json.loads((DESIGN_ROOT / name).read_text())

    def test_checkpoint_policy_is_precommitted_and_blind(self) -> None:
        policy = self.load("checkpoint_selection_policy.json")
        self.assertTrue(policy["frozen_before_optimizer_steps"])
        self.assertFalse(policy["holdout_used"])
        self.assertEqual(policy["eligible_steps"], [0, 40, 80, 120, 160, 200, 243])
        self.assertEqual(policy["hard_gates"]["public_unsupported_inventions"], 0)
        self.assertIn("earliest optimizer step", policy["lexicographic_ranking_after_hard_gates"])

    def test_holdout_policy_allows_no_intermediate_access(self) -> None:
        policy = self.load("holdout_blindness_policy.json")
        self.assertEqual(policy["case_content_reads_during_design"], 0)
        self.assertEqual(policy["intermediate_evaluations_allowed"], 0)
        self.assertEqual(policy["final_post_specialization_evaluations_allowed"], 1)
        for use in (
            "training_process",
            "training_validation",
            "checkpoint_selection",
            "hyperparameter_selection",
            "prompt_tuning",
            "RAG_tuning",
        ):
            self.assertEqual(policy["access_matrix"][use], "DENIED")

    def test_first_experiment_is_no_adapter_no_training_design(self) -> None:
        spec = self.load("first_experiment_spec.json")
        self.assertTrue(spec["do_not_execute_in_design_session"])
        self.assertEqual(spec["optimizer_steps_performed"], 0)
        self.assertEqual(spec["configuration"]["strategy"], "SELECTIVE_NATIVE_UPPER_BLOCKS")
        self.assertEqual(spec["configuration"]["holdout_evaluations"], 0)
        self.assertEqual(spec["configuration"]["maximum_optimizer_steps"], 243)

    def test_manifest_hashes_every_required_design_artifact(self) -> None:
        manifest = self.load("sft_design_manifest.json")
        self.assertFalse(manifest["model_training_performed"])
        self.assertFalse(manifest["model_weights_changed"])
        self.assertFalse(manifest["lora_qlora_peft_or_adapters"])
        self.assertEqual(manifest["protected_holdout_case_content_reads"], 0)
        for name, expected in manifest["artifacts"].items():
            self.assertEqual(sha256_file(DESIGN_ROOT / name), expected, name)

    def test_corpus_manifest_identity(self) -> None:
        path = ROOT / "artifacts/benchmark/spl_domain_specialization_v1_1/spl_domain_specialization_v1_1_manifest.json"
        self.assertEqual(sha256_file(path), CORPUS_MANIFEST_SHA256)


if __name__ == "__main__":
    unittest.main()
