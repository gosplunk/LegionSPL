#!/usr/bin/env python3
"""Build the immutable Ornith native-SFT design V1 artifacts; never train."""
from __future__ import annotations

import hashlib
import json
import math
import subprocess
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Mapping, Sequence

from ornith_native_sft_design import (
    CHAT_TEMPLATE_SHA256,
    CORPUS_MANIFEST_SHA256,
    DESIGN_ROOT,
    MODEL_REPOSITORY,
    MODEL_REVISION,
    OBJECTIVE_TARGET_SHARES,
    PARSER_OVERLAY_MANIFEST_SHA256,
    ROOT,
    SAMPLING_SEED,
    STRATEGIES,
    TOKENIZER_JSON_SHA256,
    UPSTREAM_METADATA_ROOT,
    WRITER_PROMPT_SHA256,
    LocalOrnithTokenizer,
    OrnithChatTemplate,
    build_training_view_record,
    canonical_json,
    cross_tab,
    design_run_id,
    deterministic_schedule,
    length_summary,
    load_examples,
    load_tensor_inventory,
    sha256_bytes,
    sha256_file,
    sha256_json,
    static_memory_model,
    strategy_accounting,
    training_writer_input,
)

CORPUS_MANIFEST = ROOT / "artifacts/benchmark/spl_domain_specialization_v1_1/spl_domain_specialization_v1_1_manifest.json"
PARSER_MANIFEST = ROOT / "artifacts/benchmark/spl_domain_specialization_v1_1_parser_validation/spl_domain_specialization_v1_1_parser_validation_manifest.json"
REQUIRED_ARTIFACTS = (
    "model_architecture_audit.json",
    "training_strategy_comparison.json",
    "training_memory_model.json",
    "framework_compatibility.json",
    "training_data_cross_tab.json",
    "token_length_analysis.json",
    "training_view_spec.json",
    "loss_mask_spec.json",
    "sampling_strategy.json",
    "checkpoint_selection_policy.json",
    "development_eval_policy.json",
    "holdout_blindness_policy.json",
    "moe_router_monitoring.json",
    "quantization_deployment_plan.json",
    "first_experiment_spec.json",
)


def write_json(name: str, payload: Mapping[str, Any]) -> Path:
    path = DESIGN_ROOT / name
    path.write_text(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def package_evidence() -> dict[str, Any]:
    return {
        "python": "3.11.14",
        "pytorch": "2.9.1",
        "cuda_runtime": "12.8",
        "transformers": "5.8.1",
        "accelerate": "1.12.0",
        "deepspeed": "0.18.3",
        "trl": "0.27.2",
        "tokenizers": "0.22.1",
        "safetensors": "0.6.2",
        "jinja2": "3.1.6",
        "wheel_sha256": {
            "transformers-5.8.1-py3-none-any.whl": "5340fb95962162cdfdae5cc91d7f8fedd92ed75216c1154c5e1f590fcf56dd0e",
            "accelerate-1.12.0-py3-none-any.whl": "3e2091cd341423207e2f084a6654b1efcd250dc326f2a37d6dde446e07cabb11",
            "trl-0.27.2-py3-none-any.whl": "05fbaa257d5d55bc659d8470c4d189eb046c18332d34dbe679e595bd5d6553cc",
            "tokenizers-0.22.1-cp39-abi3-manylinux_2_17_aarch64.manylinux2014_aarch64.whl": "19d2962dd28bc67c1f205ab180578a78eef89ac60ca7ef7cbe9635a46a56422a",
        },
    }


def memory_payload(accounting: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    dynamic = {
        "FULL_NATIVE_SFT": {
            "activation_checkpointed_activations_gib_range": [48, 96],
            "router_and_telemetry_buffers_gib_range": [8, 16],
            "temporary_kernel_and_all_gather_gib_range": [32, 64],
            "recommended_gpu": "16x H100 80GB; 8x H100 80GB is a probe-only minimum",
            "gpu_peak_range_gib_at_recommended_sharding": [45, 55],
            "cpu_ram": "768 GiB recommended; 512 GiB minimum without CPU offload",
            "nvme": "4 TiB local NVMe for base, sharded optimizer resume state, and checkpoints",
            "hardware_class": "LARGE_MULTI_GPU_REQUIRED",
        },
        "SELECTIVE_NATIVE_UPPER_BLOCKS": {
            "activation_checkpointed_activations_gib_range": [16, 32],
            "router_and_telemetry_buffers_gib_range": [4, 8],
            "temporary_kernel_and_all_gather_gib_range": [12, 24],
            "recommended_gpu": "4x H100 80GB",
            "gpu_peak_range_gib_at_recommended_sharding": [37, 47],
            "cpu_ram": "384 GiB recommended; 256 GiB minimum",
            "nvme": "2 TiB local NVMe",
            "hardware_class": "MULTI_GPU_REQUIRED",
        },
        "SELECTIVE_NATIVE_MOE": {
            "activation_checkpointed_activations_gib_range": [14, 28],
            "router_and_telemetry_buffers_gib_range": [4, 8],
            "temporary_kernel_and_all_gather_gib_range": [12, 24],
            "recommended_gpu": "4x H100 80GB",
            "gpu_peak_range_gib_at_recommended_sharding": [36, 45],
            "cpu_ram": "384 GiB recommended; 256 GiB minimum",
            "nvme": "2 TiB local NVMe",
            "hardware_class": "MULTI_GPU_REQUIRED",
        },
        "SELECTIVE_NATIVE_TOP_BLOCKS_PLUS_MOE": {
            "activation_checkpointed_activations_gib_range": [24, 48],
            "router_and_telemetry_buffers_gib_range": [4, 10],
            "temporary_kernel_and_all_gather_gib_range": [16, 32],
            "recommended_gpu": "4x H100 80GB",
            "gpu_peak_range_gib_at_recommended_sharding": [51, 64],
            "cpu_ram": "512 GiB recommended; 384 GiB minimum",
            "nvme": "2 TiB local NVMe",
            "hardware_class": "MULTI_GPU_REQUIRED",
        },
    }
    strategies: dict[str, Any] = {}
    for strategy in STRATEGIES:
        item = accounting[strategy]
        static = static_memory_model(item["loadable_parameters"], item["trainable_parameters"])
        extra = dynamic[strategy]
        low = static["static_subtotal_gib"] + sum(
            extra[key][0]
            for key in (
                "activation_checkpointed_activations_gib_range",
                "router_and_telemetry_buffers_gib_range",
                "temporary_kernel_and_all_gather_gib_range",
            )
        )
        high = static["static_subtotal_gib"] + sum(
            extra[key][1]
            for key in (
                "activation_checkpointed_activations_gib_range",
                "router_and_telemetry_buffers_gib_range",
                "temporary_kernel_and_all_gather_gib_range",
            )
        )
        strategies[strategy] = {
            **static,
            **extra,
            "estimated_cluster_training_memory_gib_range": [round(low, 3), round(high, 3)],
            "estimate_scope": "BF16 resident weights and gradients; FP32 master weights and Adam moments; microbatch=1; sequence=4096; gradient checkpointing",
        }
    return {
        "schema_version": "ornith_native_sft_memory_model_v1",
        "parameter_source": "pinned safetensors HTTP range headers; no tensor payload downloaded",
        "checkpoint_payload_parameters": 35_951_822_704,
        "transformers_loadable_parameters_excluding_ignored_mtp": 35_107_181_936,
        "ignored_but_export_preserved_mtp_parameters": 844_640_768,
        "units": "GiB (2^30 bytes)",
        "optimizer_model": "BF16 trainable weights + BF16 gradients + FP32 master + two FP32 Adam moments",
        "strategies": strategies,
        "caveat": "Activation and temporary-kernel ranges require confirmation by a no-step feasibility probe on the final GPU/kernel stack.",
    }


def main() -> None:
    DESIGN_ROOT.mkdir(parents=True, exist_ok=True)
    if sha256_file(CORPUS_MANIFEST) != CORPUS_MANIFEST_SHA256:
        raise SystemExit("V1.1 manifest hash mismatch")
    if sha256_file(PARSER_MANIFEST) != PARSER_OVERLAY_MANIFEST_SHA256:
        raise SystemExit("parser overlay manifest hash mismatch")

    rows_by_split = {
        split: load_examples(f"benchmarks/spl_domain_specialization_v1_1/hardened_{split}.jsonl")
        for split in ("train", "dev")
    }
    if {key: len(value) for key, value in rows_by_split.items()} != {"train": 1937, "dev": 225}:
        raise SystemExit("unexpected V1.1 split counts")

    template = OrnithChatTemplate()
    tokenizer = LocalOrnithTokenizer()
    token_values: dict[str, dict[str, list[int]]] = defaultdict(lambda: defaultdict(list))
    view_digest = hashlib.sha256()
    loss_proof = Counter()
    objective_split = {
        split: dict(sorted(Counter(str(row["objective"]) for row in rows).items()))
        for split, rows in rows_by_split.items()
    }
    for split, rows in rows_by_split.items():
        for row in rows:
            record = build_training_view_record(row, template, tokenizer)
            view_digest.update(f"{split}:{record.digest}\n".encode("utf-8"))
            groups = ("all", f"split:{split}", f"objective:{record.objective}", f"split_objective:{split}:{record.objective}")
            for group in groups:
                token_values[group]["prompt"].append(record.prompt_tokens)
                token_values[group]["target_json"].append(record.target_json_tokens)
                token_values[group]["assistant_target_including_eos"].append(record.assistant_target_tokens)
                token_values[group]["total"].append(record.total_tokens)
            loss_proof["examples"] += 1
            loss_proof["chat_template_boundary_exact"] += int(
                record.full_text == record.prompt_text + record.target_json + "<|im_end|>\n"
            )
            loss_proof["prompt_fully_masked"] += int(
                all(label == -100 for label in record.labels[: record.prompt_tokens])
            )
            loss_proof["assistant_fully_active"] += int(
                all(label != -100 for label in record.labels[record.prompt_tokens :])
            )
            loss_proof["tool_args_query_target"] += int(
                row["target_response"]["tool_args"]["query"] == row["target_spl"]
            )
            projected = training_writer_input(row["writer_input"])
            loss_proof["validator_findings_absent"] += int(
                "validator_findings" not in canonical_json(projected)
            )
            loss_proof["final_response_only"] += int(
                "<think>" not in record.target_json and "</think>" not in record.target_json
            )
    training_view_hash = view_digest.hexdigest()
    token_stats = {
        group: {field: length_summary(values) for field, values in sorted(fields.items())}
        for group, fields in sorted(token_values.items())
    }
    max_total = token_stats["all"]["total"]["max"]

    inventory = load_tensor_inventory()
    accounting = {strategy: strategy_accounting(inventory, strategy) for strategy in STRATEGIES}
    parameter_summary = json.loads((UPSTREAM_METADATA_ROOT / "safetensors_parameter_summary.json").read_text())
    config = json.loads((UPSTREAM_METADATA_ROOT / "config.json").read_text())
    hub = json.loads((UPSTREAM_METADATA_ROOT / "huggingface_model_api.json").read_text())
    source_hashes = {
        name: sha256_file(UPSTREAM_METADATA_ROOT / name)
        for name in (
            "config.json",
            "tokenizer_config.json",
            "chat_template.jinja",
            "tokenizer.json",
            "model.safetensors.index.json",
            "safetensors_tensor_inventory.json",
            "safetensors_parameter_summary.json",
            "modeling_qwen3_5_moe.py",
            "configuration_qwen3_5_moe.py",
            "writer_system_prompt.txt",
        )
    }
    model_architecture = {
        "schema_version": "ornith_model_architecture_audit_v1",
        "repository": hub.get("id"),
        "requested_revision": MODEL_REVISION,
        "resolved_revision": hub.get("sha"),
        "identity_verified": hub.get("id") == MODEL_REPOSITORY and hub.get("sha") == MODEL_REVISION,
        "gated": hub.get("gated"),
        "private": hub.get("private"),
        "library_name": hub.get("library_name"),
        "license": {
            "declared": "MIT",
            "evidence": ["Hugging Face license:mit tag", "README front matter license: mit"],
            "standalone_license_file_at_revision": "HTTP_404",
            "limitation": "The pinned repository declares MIT but its README license_link resolves to a missing LICENSE file.",
        },
        "architecture_class": config["architectures"][0],
        "model_type": config["model_type"],
        "dtype": config["dtype"],
        "checkpoint_payload_parameters": parameter_summary["total_parameters"],
        "transformers_loadable_parameters": accounting["FULL_NATIVE_SFT"]["loadable_parameters"],
        "text_generation_path_parameters": 34_660_610_688,
        "vision_parameters": parameter_summary["parameters_by_area"]["vision"],
        "mtp_checkpoint_parameters_ignored_by_transformers": parameter_summary["parameters_by_area"]["other"],
        "checkpoint_total_size_bytes": 71_903_645_408,
        "transformer_text_blocks": 40,
        "layer_types": {
            "linear_attention": 30,
            "full_attention": 10,
            "pattern": "three linear-attention blocks then one full-attention block",
            "top_four_blocks": {"indices": [36, 37, 38, 39], "types": ["linear_attention", "linear_attention", "linear_attention", "full_attention"]},
        },
        "mtp_draft_blocks": 1,
        "module_names": {
            "root": "model",
            "language_model": "model.language_model",
            "decoder_blocks": "model.language_model.layers.{0..39}",
            "linear_attention": "model.language_model.layers.N.linear_attn",
            "full_attention": "model.language_model.layers.N.self_attn",
            "routed_experts": ["model.language_model.layers.N.mlp.experts.gate_up_proj", "model.language_model.layers.N.mlp.experts.down_proj"],
            "router_gate": "model.language_model.layers.N.mlp.gate.weight",
            "shared_expert": "model.language_model.layers.N.mlp.shared_expert.{gate_proj,up_proj,down_proj}.weight",
            "shared_expert_gate": "model.language_model.layers.N.mlp.shared_expert_gate.weight",
            "normalization": ["model.language_model.layers.N.input_layernorm.weight", "model.language_model.layers.N.post_attention_layernorm.weight", "model.language_model.norm.weight"],
            "embedding": "model.language_model.embed_tokens.weight",
            "lm_head": "lm_head.weight",
            "vision": "model.visual.*",
            "mtp_extra_checkpoint_tensors": "mtp.*",
        },
        "moe": {
            "routed_experts_per_block": 256,
            "active_experts_per_token": 8,
            "routed_expert_intermediate_size": 512,
            "shared_experts_per_block": 1,
            "shared_expert_intermediate_size": 512,
            "router_class": "Qwen3_5MoeTopKRouter",
            "router_operation": "FP32 softmax over 256 logits, top-k=8, selected probabilities renormalized",
            "expert_tensor_layout": "packed nn.Parameter tensors with expert dimension first",
            "load_balancing_function": "load_balancing_loss_func",
            "router_aux_loss_checkpoint_coefficient": config["text_config"]["router_aux_loss_coef"],
            "output_router_logits_checkpoint_default": config["text_config"]["output_router_logits"],
            "router_z_loss": "NOT_IMPLEMENTED",
            "other_stabilization": ["top-k probability renormalization", "gated shared expert"],
        },
        "training_flags": {
            "supports_gradient_checkpointing": True,
            "no_split_modules": ["Qwen3_5MoeDecoderLayer", "Qwen3_5MoeVisionBlock"],
            "use_cache": config["text_config"]["use_cache"],
            "attention_dropout": config["text_config"]["attention_dropout"],
        },
        "metadata_only_audit": True,
        "full_weight_downloaded": False,
        "safetensors_access": "range headers only; tensor payload bytes not fetched",
        "source_hashes": source_hashes,
    }
    write_json("model_architecture_audit.json", model_architecture)

    comparison_details = {
        "FULL_NATIVE_SFT": {
            "status": "NOT_RECOMMENDED_FOR_FIRST_EXPERIMENT",
            "scope": "all Transformers-loadable parameters; MTP tensors are not represented by the HF model and remain export-only",
            "quality_potential": "highest capacity but no evidence all layers need movement",
            "risk": "highest forgetting, router drift, unsupervised vision parameters, and overfit risk on 1,937 examples",
            "hardware_class": "LARGE_MULTI_GPU_REQUIRED",
        },
        "SELECTIVE_NATIVE_UPPER_BLOCKS": {
            "status": "RECOMMENDED",
            "scope": "blocks 36-39 except routers, plus final RMSNorm; embeddings/lm_head/vision/MTP frozen",
            "quality_potential": "one complete hybrid-attention cadence can adapt SPL composition while preserving lower representations and routing gates",
            "risk": "expert specialization and hidden-state-induced routing drift remain possible",
            "hardware_class": "MULTI_GPU_REQUIRED",
        },
        "SELECTIVE_NATIVE_MOE": {
            "status": "NOT_RECOMMENDED",
            "scope": "all MoE parameters including router gates in blocks 36-39; attention and norms frozen",
            "quality_potential": "expert capacity adapts but composition attention path cannot",
            "risk": "direct router updates with checkpoint aux coefficient zero; little memory advantage over upper blocks",
            "hardware_class": "MULTI_GPU_REQUIRED",
        },
        "SELECTIVE_NATIVE_TOP_BLOCKS_PLUS_MOE": {
            "status": "NOT_RECOMMENDED_FOR_FIRST_EXPERIMENT",
            "scope": "upper blocks 36-39 except routers plus expert/shared-expert parameters in blocks 32-35; final norm; routers frozen",
            "quality_potential": "more expert capacity than upper-only",
            "risk": "twice the trainable experts without routing evidence; greater overfit and memory risk",
            "hardware_class": "MULTI_GPU_REQUIRED",
        },
    }
    strategy_payload = {
        "schema_version": "ornith_native_strategy_comparison_v1",
        "denominator": "35,107,181,936 Transformers-loadable parameters",
        "strategies": {
            strategy: {**comparison_details[strategy], **{k: v for k, v in accounting[strategy].items() if k != "trainable_module_names"}}
            for strategy in STRATEGIES
        },
        "recommended_strategy": "SELECTIVE_NATIVE_UPPER_BLOCKS",
        "recommended_router_decision": "ROUTER_FROZEN",
        "expert_row_selection": "all 256 packed expert rows in each selected block; no holdout-derived or route-derived expert selection",
        "scientific_reason": "Blocks 36-39 form exactly one complete 3-linear/1-full attention cycle. Freezing routers, embeddings, lm_head, lower layers, vision, and MTP bounds forgetting while retaining native attention, shared-expert, and routed-expert capacity.",
    }
    write_json("training_strategy_comparison.json", strategy_payload)
    memory = memory_payload(accounting)
    write_json("training_memory_model.json", memory)

    framework = {
        "schema_version": "ornith_framework_compatibility_v1",
        "pinned_versions": package_evidence(),
        "primary_stack": "PyTorch 2.9.1 (CUDA 12.8 build) + Transformers 5.8.1 + Accelerate 1.12.0 FSDP2 + custom assistant-only collator",
        "attention_implementation": "SDPA for the first probe; do not add FlashAttention until parity is demonstrated",
        "installation_policy": "Build a fully hash-locked wheelhouse from official PyPI/PyTorch indexes, verify all hashes, scan dependencies, and install offline on the training host; no training packages were installed into the project environment in this design task.",
        "compatibility": {
            "transformers": {
                "status": "SOURCE_VERIFIED",
                "evidence": ["Qwen3_5MoeForConditionalGeneration exists", "gradient checkpointing supported", "router logits and auxiliary loss exposed", "model card requires Transformers >=5.8.1"],
            },
            "accelerate_fsdp2": {
                "status": "SOURCE_VERIFIED_REQUIRES_WEIGHT_LEVEL_PROBE",
                "evidence": ["Accelerate 1.12.0 implements fsdp_version=2", "requires PyTorch >=2.6", "FSDP2 sharded/full state-dict paths exist"],
                "wrap_class": "Qwen3_5MoeDecoderLayer",
                "reshard_after_forward": True,
                "cpu_offload": False,
            },
            "deepspeed_zero3": {
                "status": "PLAUSIBLE_NOT_PRIMARY",
                "evidence": "ZeRO-3 can shard packed expert parameters/states, but no architecture-specific expert parallelism or save/reload probe was performed.",
            },
            "trl_sfttrainer": {
                "status": "NOT_PRIMARY",
                "evidence": "TRL 0.27.2 supports assistant_only_loss generally but explicitly rejects it for VLM classification; this checkpoint declares a conditional-generation VLM architecture. The native chat template also lacks generation mask tags.",
            },
        },
        "moe_sharding": {
            "storage": "FSDP2 shards routed-expert tensors, routers, shared experts, dense layers, gradients, and optimizer state",
            "execution": "not expert parallel: each wrapped decoder block is all-gathered and top-k expert execution is replicated per rank",
            "limitation": "No all-to-all expert parallelism; packed expert tensors prevent simple per-expert requires_grad without reparameterization or gradient masking.",
        },
        "checkpointing": {
            "intermediate": "FSDP2 SHARDED_STATE_DICT with latest optimizer-resume state only",
            "selected": "consolidated upstream-compatible Safetensors + config + tokenizer + pinned chat template",
            "mandatory_probe": "load, forward-only loss/mask check, save, reload, and hash/freeze-map verification before optimizer authorization",
        },
        "optimizer": {
            "recommended": "fused AdamW with FP32 master weights/moments and BF16 forward/gradients",
            "adamw_bf16_state": "not recommended because low-precision moments reduce quality margin",
            "eight_bit": "technically non-adapter, but not first-choice due quantized-state stability risk on sparse expert gradients",
        },
        "gradient_checkpointing": {
            "full_native": "required; estimated 35-60% activation reduction at 20-35% throughput cost",
            "selective_strategies": "enabled on trainable upper blocks; lower frozen path retains no parameter-gradient graph",
            "moe_compatibility": "source class derives from GradientCheckpointingLayer and use_cache=false",
        },
    }
    write_json("framework_compatibility.json", framework)

    ctab = cross_tab(rows_by_split)
    ctab.update(
        {
            "corpus_manifest_sha256": CORPUS_MANIFEST_SHA256,
            "split_counts": {key: len(value) for key, value in rows_by_split.items()},
            "objective_split_counts": objective_split,
            "critical_dev_limitation": "V1.1 dev has zero DIRECT_NL_TO_SPL and zero WORKSPACE_GROUNDED_SPL examples; use the frozen public 48-case benchmark for those preservation dimensions without changing V1.1.",
        }
    )
    write_json("training_data_cross_tab.json", ctab)

    length_analysis = {
        "schema_version": "ornith_token_length_analysis_v1",
        "model_repository": MODEL_REPOSITORY,
        "revision": MODEL_REVISION,
        "tokenizer_class": "Qwen2Tokenizer / tokenizers Tokenizer.from_file",
        "tokenizer_json_sha256": TOKENIZER_JSON_SHA256,
        "analysis_tokenizers_version": "0.22.1",
        "analysis_tokenizers_wheel_sha256": "19d2962dd28bc67c1f205ab180578a78eef89ac60ca7ef7cbe9635a46a56422a",
        "analysis_jinja2_version": "3.1.5",
        "chat_template_sha256": CHAT_TEMPLATE_SHA256,
        "writer_prompt_sha256": WRITER_PROMPT_SHA256,
        "percentile_method": "nearest-rank",
        "examples_tokenized": sum(len(rows) for rows in rows_by_split.values()),
        "statistics": token_stats,
        "selected_max_sequence_length": 4096,
        "examples_over_4096": sum(1 for value in token_values["all"]["total"] if value > 4096),
        "max_headroom_tokens": 4096 - max_total,
        "truncation_policy": "REJECT; no current example needs truncation. If future view exceeds 4096, compact only non-authoritative retrieved context under a separately versioned policy; never truncate contract/plan/scope/outputs/workspace truth.",
        "packing": False,
    }
    write_json("token_length_analysis.json", length_analysis)

    training_view_spec = {
        "schema_version": "ornith_training_view_v1",
        "source_allowlist": [
            "benchmarks/spl_domain_specialization_v1_1/hardened_train.jsonl",
            "benchmarks/spl_domain_specialization_v1_1/hardened_dev.jsonl",
        ],
        "source_manifest_sha256": CORPUS_MANIFEST_SHA256,
        "source_counts": {key: len(value) for key, value in rows_by_split.items()},
        "writer_prompt_sha256": WRITER_PROMPT_SHA256,
        "chat_template_sha256": CHAT_TEMPLATE_SHA256,
        "tokenizer_json_sha256": TOKENIZER_JSON_SHA256,
        "system": "exact frozen compact production writer system prompt",
        "user": "exact call_ollama_json envelope: Return strict JSON only. No prose. + indented JSON writer_input projection",
        "writer_input_keys": ["analyst_goal", "analyst_requirement_contract", "analytical_plan", "bindings", "environment_scope", "repair_context", "required_outputs", "retrieved_context", "workspace_evidence"],
        "objective_serialization": {
            "DIRECT_NL_TO_SPL": "same production packet; gold only in assistant",
            "PLAN_TO_SPL": "same production packet with authoritative plan",
            "WORKSPACE_GROUNDED_SPL": "same production packet with workspace evidence/scope",
            "ADVANCED_SPL_COMPOSITION": "same production packet with full contract/plan",
            "SPL_REPAIR": "same production packet plus faulty_candidate only; target-derived validator findings excluded",
        },
        "assistant": "canonical strict JSON target with selected_tool, tool_args.query/earliest_time/latest_time/row_limit, confidence, reason, caveats",
        "tools_argument": "ABSENT: current production call_ollama_json does not pass native tool definitions; response remains production JSON rather than chat-template XML tool calls",
        "template_tool_behavior_audit": "If tools are supplied, the upstream template injects JSON schemas in <tools> and serializes assistant tool calls as <tool_call><function=...>; not used by this writer contract.",
        "gold_exclusion": "target_spl, target_response, validators, parser result, semantic result, and gold command lists are excluded from input",
        "repair_projection": "faulty_candidate retained; validator_findings removed",
        "thinking": "enable_thinking=false; empty think-control scaffold belongs to masked prompt; assistant target is final JSON only",
        "training_view_sha256": training_view_hash,
        "records_materialized": False,
        "immutability": "view hash covers actual input_ids and labels in source order",
    }
    write_json("training_view_spec.json", training_view_spec)

    loss_mask = {
        "schema_version": "ornith_assistant_only_loss_mask_v1",
        "construction": "render system+user with add_generation_prompt=true and enable_thinking=false; mask every resulting token; append canonical assistant JSON and <|im_end|>; activate only appended tokens",
        "prompt_label": -100,
        "assistant_labels": "input token ids",
        "include_assistant_eos_in_loss": True,
        "empty_think_scaffold": "present because it is canonical think=false generation prompt; entirely masked",
        "chain_of_thought": "FINAL_RESPONSE_ONLY",
        "aggregate_proof": dict(sorted(loss_proof.items())),
        "expected_each": sum(len(rows) for rows in rows_by_split.values()),
        "training_view_sha256": training_view_hash,
    }
    write_json("loss_mask_spec.json", loss_mask)

    schedule, schedule_meta = deterministic_schedule(rows_by_split["train"])
    sampling = {
        "schema_version": "ornith_sampling_strategy_v1",
        **schedule_meta,
        "loss_reduction": "mean assistant-token cross entropy per example, then objective multiplier, then batch mean",
        "physical_duplication": False,
        "logical_replacement_sampling": False,
        "expected_exposures_per_epoch": schedule_meta["counts"],
        "advanced_weighting": "no separate difficulty multiplier; cross-tab proves advanced exposure spans objectives and double-weighting is not justified",
        "audit_verdict": "Existing full-corpus multipliers were not copied. Weights are recalculated from the actual 1,937-row train split; DIRECT is 2.42125x and REPAIR is 1.383571x.",
    }
    write_json("sampling_strategy.json", sampling)

    candidate_steps = [0, 40, 80, 120, 160, 200, 243]
    checkpoint_policy = {
        "schema_version": "ornith_checkpoint_selection_v1",
        "frozen_before_optimizer_steps": True,
        "eligible_steps": candidate_steps,
        "hard_gates": {
            "public_48_total": ">=40/48",
            "public_tier_1": ">=15/16",
            "public_tier_2": ">=14/16",
            "public_tier_3": ">=11/16",
            "public_contract_retention": ">=263/266",
            "public_output_correctness": "48/48",
            "public_unsupported_inventions": 0,
            "v1_1_dev_production_acceptance": ">= step-0 baseline",
            "v1_1_dev_contract_retention": ">= step-0 baseline",
            "v1_1_dev_unsupported_inventions": "<= step-0 baseline and target 0",
            "v1_1_dev_policy_parser_schema": "no new failure versus step 0; zero syntax rejection required",
            "generic_code_preservation": "no more than 2 percentage-point absolute regression on a pre-registered public suite",
            "router_health": "all router/expert stop gates pass",
        },
        "lexicographic_ranking_after_hard_gates": [
            "highest V1.1 dev production acceptance",
            "highest public Tier 3 acceptance",
            "highest public 48 total acceptance",
            "highest V1.1 dev contract retention",
            "lowest V1.1 dev assistant-only NLL",
            "earliest optimizer step",
        ],
        "specialization_go_gate": "A post-step checkpoint must improve V1.1 dev acceptance or public Tier 3 while passing every hard gate; otherwise select step 0 and declare no-go.",
        "training_loss_only_selection": False,
        "holdout_used": False,
    }
    write_json("checkpoint_selection_policy.json", checkpoint_policy)

    development_eval = {
        "schema_version": "ornith_development_eval_policy_v1",
        "surfaces": [
            {"name": "V1.1 dev", "cases": 225, "purpose": "in-distribution specialization; objectives present: PLAN, REPAIR, ADVANCED"},
            {"name": "Frozen public writer bakeoff", "cases": 48, "purpose": "Tier 1/2/3, workspace, contract, output, invention preservation"},
            {"name": "Existing public deterministic/regression suites", "purpose": "requirements, analytical-plan authority, parser/policy, product invariants"},
            {"name": "Pre-registered public generic coding preservation suite", "status": "MUST_BE_FROZEN_DURING_FEASIBILITY_PROBE", "purpose": "general coding forgetting gate; repository currently lacks one"},
        ],
        "explicitly_excluded": "all sealed/protected evaluation material",
        "evaluation_cadence": candidate_steps,
        "baseline": {"public_total": "40/48", "tier_1": "15/16", "tier_2": "14/16", "tier_3": "11/16", "contract": "263/266", "outputs": "48/48", "inventions": 0},
        "limitations": [
            "V1.1 dev has no DIRECT_NL_TO_SPL or WORKSPACE_GROUNDED_SPL rows",
            "No repository-native general coding preservation suite exists yet",
        ],
        "preservation_data": "Do not add generic training data in experiment 1. V1.1 preserves production NL/contracts/workspace behavior but not broad coding; add preservation data only in a separately approved future data phase if measured regression requires it.",
    }
    write_json("development_eval_policy.json", development_eval)

    holdout_policy = {
        "schema_version": "ornith_sft_holdout_blindness_policy_v1",
        "case_content_reads_during_design": 0,
        "access_matrix": {
            "training_process": "DENIED",
            "training_validation": "DENIED",
            "checkpoint_selection": "DENIED",
            "hyperparameter_selection": "DENIED",
            "prompt_tuning": "DENIED",
            "RAG_tuning": "DENIED",
            "final_selected_quantized_checkpoint_evaluation": "ALLOWED_ONCE",
        },
        "intermediate_evaluations_allowed": 0,
        "final_post_specialization_evaluations_allowed": 1,
        "builder_enforcement": "lexical protected-marker rejection before filesystem resolution plus exact V1.1 source allowlist",
        "safe_metadata_used": ["user-supplied aggregate baseline", "seal file SHA-256 only"],
        "case_questions_used": 0,
        "gold_spl_used": 0,
        "workspace_definitions_used": 0,
        "individual_outputs_used": 0,
        "failed_cases_used": 0,
        "case_validator_evidence_used": 0,
    }
    write_json("holdout_blindness_policy.json", holdout_policy)

    router_monitoring = {
        "schema_version": "ornith_moe_router_monitoring_v1",
        "architecture_state": {
            "router_aux_loss_implemented": True,
            "router_aux_loss_coefficient": 0.0,
            "router_logits_default": False,
            "router_z_loss": "absent",
            "first_experiment_router": "frozen",
            "important": "Frozen gate weights do not freeze routing assignments because upstream hidden states in trainable blocks can move.",
        },
        "baseline": "record step-0 metrics on V1.1 dev and public 48 only",
        "telemetry": [
            "selected expert utilization per block (256 experts, top-k 8)",
            "normalized assignment entropy and probability entropy",
            "load coefficient of variation, Gini, top-8 load share, max/ideal load",
            "Jensen-Shannon divergence from step-0 assignment distribution",
            "router max-probability and top-1/top-8 margin saturation",
            "built-in load_balancing_loss_func value for monitoring only",
            "experts selected and experts receiving nonzero gradients over each 40-step window",
            "gradient norms by trainable block/shared expert/routed expert; router gradient must remain zero",
            "relative weight drift for trainable attention/shared/routed expert groups",
            "diagnostic logsumexp-squared proxy only; no built-in z-loss exists",
        ],
        "collection": {"train_interval_steps": 20, "fixed_dev_interval_steps": 40, "router_logits": "enable only for telemetry passes", "raw_prompts_or_tokens_logged": False},
        "hard_stop_conditions": [
            "any router parameter receives a gradient or changes hash",
            "aggregate expert-assignment JS divergence >0.10 for two evaluations or any block >0.20",
            "normalized routing entropy falls >0.15 from step 0 for two evaluations",
            "load CV exceeds 1.5x step 0 or top-8 load share rises >0.15 absolute for two evaluations",
            "active expert count falls >20% versus step 0 on the same fixed evaluation tokens",
            "more than 20% of experts selected in trainable blocks receive no gradient across a 40-step window",
            "built-in auxiliary load-balancing diagnostic exceeds 2x step 0 for two evaluations",
            "public contract/output/invention gate fails",
        ],
        "privacy": "aggregate per-expert metrics only; no prompt text, SPL, token ids, credentials, or raw router traces in artifacts",
    }
    write_json("moe_router_monitoring.json", router_monitoring)

    llama_commit = (UPSTREAM_METADATA_ROOT / "llama_cpp_commit.txt").read_text().strip()
    quantization = {
        "schema_version": "ornith_quantization_deployment_plan_v1",
        "canonical_checkpoint": "consolidated BF16 Safetensors + Transformers config/tokenizer/chat template",
        "pipeline": ["selected BF16 checkpoint", "public development evaluation", "materialize full upstream tensor set", "convert to BF16 GGUF", "build public-data importance matrix", "quantize Q4_K_M", "public BF16-vs-Q4 parity gate", "one final sealed evaluation"],
        "frozen_tensor_export": "Overlay selected trained tensors onto the pinned upstream checkpoint while preserving every frozen tensor and the 844,640,768 MTP parameters byte-identically; verify the 1,811-name inventory and freeze-map hashes.",
        "llama_cpp": {
            "commit": llama_commit,
            "converter": "convert_hf_to_gguf.py at pinned commit",
            "converter_sha256": sha256_file(UPSTREAM_METADATA_ROOT / "convert_hf_to_gguf.py"),
            "qwen_converter_sha256": sha256_file(UPSTREAM_METADATA_ROOT / "llama_cpp_conversion_qwen.py"),
            "runtime_qwen35moe_sha256": sha256_file(UPSTREAM_METADATA_ROOT / "llama_cpp_src_models_qwen35moe.cpp"),
            "architecture_registration": ["Qwen3_5MoeForConditionalGeneration", "Qwen3_5MoeForCausalLM"],
            "gguf_architecture": "QWEN35MOE / qwen35moe",
            "quantizer": "llama-quantize at the same commit",
            "quantizer_source_sha256": sha256_file(UPSTREAM_METADATA_ROOT / "quantize.cpp"),
            "q4_k_m_supported": True,
        },
        "current_inference_evidence": {"ollama_version": "0.33.3", "architecture": "qwen35moe", "parameter_count": 35_505_251_456, "blocks": 41, "experts": 256, "active_experts": 8, "quantization": "Q4_K_M"},
        "importance_matrix_source": "deterministic approved V1.1 train/public-development calibration subset only; never protected data",
        "parity_gate": {
            "public_48": "Q4 must retain BF16 total/Tier1/Tier2/Tier3, 48/48 output correctness, >=263/266 contract, and 0 inventions",
            "v1_1_dev": "Q4 production acceptance may lose at most 1/225 versus BF16; no new parser/policy/schema failures",
            "router": "aggregate routing-health metrics remain within the same stop thresholds",
            "failure_action": "repair conversion/quantization and repeat public parity; do not consume final evaluation",
        },
        "final_format": {"quantization": "Q4_K_M", "think": False, "num_ctx": 16384, "num_predict": 4096, "temperature": 0, "seed": 17, "concurrency": 1, "keep_alive": "10m", "writer_prompt_sha256": WRITER_PROMPT_SHA256},
        "execution_performed": False,
    }
    write_json("quantization_deployment_plan.json", quantization)

    first_accounting = accounting["SELECTIVE_NATIVE_UPPER_BLOCKS"]
    first_config = {
        "strategy": "SELECTIVE_NATIVE_UPPER_BLOCKS",
        "trainable": ["model.language_model.layers.36-39 except *.mlp.gate.weight", "model.language_model.norm.weight"],
        "frozen": ["blocks 0-35", "all router gates", "embedding", "lm_head", "vision", "MTP"],
        "hardware": "4x H100 80GB, NVLink/NVSwitch preferred; 384 GiB RAM; 2 TiB NVMe",
        "framework": framework["primary_stack"],
        "data": "V1.1 train=1,937; dev=225; no other training data",
        "sampling": {"algorithm": schedule_meta["algorithm"], "seed": SAMPLING_SEED, "target_effective_shares": OBJECTIVE_TARGET_SHARES, "loss_multipliers": schedule_meta["objective_loss_multipliers"]},
        "sequence_length": 4096,
        "packing": False,
        "truncation": "reject",
        "precision": "BF16 compute/gradients; FP32 master weights and moments",
        "optimizer": "fused AdamW",
        "learning_rate": 5e-6,
        "scheduler": "cosine decay to 5e-7",
        "warmup_steps": 12,
        "weight_decay": 0.01,
        "gradient_clip_norm": 1.0,
        "gradient_checkpointing": True,
        "microbatch_per_gpu": 1,
        "gradient_accumulation_steps": 2,
        "world_size": 4,
        "global_batch_examples": 8,
        "epochs": 1.0,
        "maximum_optimizer_steps": 243,
        "evaluation_and_checkpoint_steps": candidate_steps,
        "router_telemetry_steps": list(range(0, 244, 20)),
        "router": "frozen; output logits enabled only for telemetry evaluation",
        "holdout_evaluations": 0,
    }
    hyperparameter_fingerprint = sha256_json(first_config)
    run_id = design_run_id(
        training_view_hash=training_view_hash,
        strategy=first_config["strategy"],
        module_fingerprint=first_accounting["trainable_module_fingerprint"],
        hyperparameter_fingerprint=hyperparameter_fingerprint,
        seed=SAMPLING_SEED,
    )
    first_experiment = {
        "schema_version": "ornith_first_bounded_native_sft_experiment_v1",
        "do_not_execute_in_design_session": True,
        "optimizer_steps_performed": 0,
        "run_id": run_id,
        "model": {"repository": MODEL_REPOSITORY, "revision": MODEL_REVISION},
        "corpus_manifest_sha256": CORPUS_MANIFEST_SHA256,
        "training_view_sha256": training_view_hash,
        "trainable_module_fingerprint": first_accounting["trainable_module_fingerprint"],
        "hyperparameter_fingerprint": hyperparameter_fingerprint,
        "trainable_parameters": first_accounting["trainable_parameters"],
        "trainable_percent": first_accounting["trainable_percent"],
        "trainable_routed_expert_instances": first_accounting["trainable_routed_expert_instances"],
        "configuration": first_config,
        "preconditions": [
            "run a no-backward/no-step full-weight FSDP2 load/forward/save/reload feasibility probe",
            "record step-0 V1.1 dev/public 48/router metrics",
            "freeze a public general-coding preservation suite and its step-0 baseline",
            "verify all frozen parameter hashes and router hashes before first step",
        ],
        "checkpoint_selection_policy": "checkpoint_selection_policy.json",
        "stop_gates": "moe_router_monitoring.json plus public and catastrophic-forgetting hard gates",
        "success": "at least one post-step checkpoint improves V1.1 dev acceptance or public Tier 3 while every hard gate passes",
        "failure": "select step 0 and do not run the final sealed evaluation",
    }
    write_json("first_experiment_spec.json", first_experiment)

    status = subprocess.run(
        ["git", "-c", f"safe.directory={ROOT}", "status", "--short"], cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout
    git_head = subprocess.run(
        ["git", "-c", f"safe.directory={ROOT}", "rev-parse", "HEAD"], cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout.strip()
    artifact_hashes = {name: sha256_file(DESIGN_ROOT / name) for name in REQUIRED_ARTIFACTS}
    manifest = {
        "schema_version": "ornith_native_sft_design_manifest_v1",
        "design_verdict": "PASS_WITH_LIMITATIONS",
        "specialization_feasibility": "MORE_FEASIBILITY_WORK_REQUIRED",
        "next_recommendation": "RUN_NATIVE_SFT_FEASIBILITY_PROBE",
        "foundation": "ORNITH_1_5_35B_A3B",
        "model_repository": MODEL_REPOSITORY,
        "model_revision": MODEL_REVISION,
        "corpus_manifest_sha256": CORPUS_MANIFEST_SHA256,
        "parser_overlay_manifest_sha256": PARSER_OVERLAY_MANIFEST_SHA256,
        "training_view_sha256": training_view_hash,
        "recommended_strategy": "SELECTIVE_NATIVE_UPPER_BLOCKS",
        "run_id": run_id,
        "artifacts": artifact_hashes,
        "git_head": git_head,
        "dirty_worktree_status_sha256": sha256_bytes(status.encode("utf-8")),
        "dirty_worktree_entry_count": len(status.splitlines()),
        "reproducibility_note": "Dirty worktree preserved; no reset, clean, stash, or unrelated-file mutation.",
        "protected_holdout_case_content_reads": 0,
        "holdout_intermediate_evaluations": 0,
        "model_training_performed": False,
        "model_weights_changed": False,
        "lora_qlora_peft_or_adapters": False,
        "production_changes": False,
        "full_weight_downloaded": False,
        "limitations": [
            "weight-level FSDP2 load/save compatibility remains to be verified on the target multi-GPU host",
            "V1.1 dev omits DIRECT_NL_TO_SPL and WORKSPACE_GROUNDED_SPL objectives",
            "repository lacks a frozen public general-coding preservation suite",
            "upstream declares MIT but the pinned LICENSE link returns 404",
            "activation/kernel memory estimates require hardware measurement",
        ],
    }
    write_json("sft_design_manifest.json", manifest)
    print(json.dumps({
        "status": "PASS_WITH_LIMITATIONS",
        "artifacts": len(REQUIRED_ARTIFACTS) + 1,
        "training_view_sha256": training_view_hash,
        "design_manifest_sha256": sha256_file(DESIGN_ROOT / "sft_design_manifest.json"),
        "run_id": run_id,
        "protected_holdout_case_content_reads": 0,
        "model_weights_changed": False,
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
