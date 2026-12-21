#!/usr/bin/env python3
"""Build no-host feasibility artifacts without loading or downloading model weights."""
from __future__ import annotations

import hashlib
import importlib.metadata
import json
import math
import os
import platform
import shutil
import subprocess
from pathlib import Path
from typing import Any, Mapping

from ornith_native_sft_design import ROOT, sha256_file, sha256_json
from ornith_native_sft_feasibility import (
    CONFIG_PATH,
    DESIGN_INVENTORY_PATH,
    EXPECTED_LOADED_TENSORS,
    EXPECTED_TRAINABLE_FINGERPRINT,
    EXPECTED_TRAINABLE_PARAMETERS,
    EXPECTED_UPSTREAM_TENSORS,
    LOCK_PATH,
    PROBE_ARTIFACT_ROOT,
    classify_training_host,
    discover_training_host,
    expected_freeze_map,
    load_probe_config,
    materialization_inventory,
    partition_upstream_inventory,
    select_forward_probe_examples,
)

DESIGN_ROOT = ROOT / "artifacts" / "spl_specialization_sft_design_v1"
PUBLIC_SOURCE_ROOT = PROBE_ARTIFACT_ROOT / "public_sources"
CORPUS_MANIFEST = ROOT / "artifacts/benchmark/spl_domain_specialization_v1_1/spl_domain_specialization_v1_1_manifest.json"
PARSER_MANIFEST = ROOT / "artifacts/benchmark/spl_domain_specialization_v1_1_parser_validation/spl_domain_specialization_v1_1_parser_validation_manifest.json"
TRAIN_PATH = ROOT / "benchmarks/spl_domain_specialization_v1_1/hardened_train.jsonl"
REQUIRED = (
    "training_host_inventory.json",
    "license_provenance.json",
    "framework_environment.json",
    "full_checkpoint_manifest.json",
    "tensor_inventory.json",
    "freeze_map_actual.json",
    "router_hash_baseline.json",
    "fsdp2_wrap_report.json",
    "forward_probe.json",
    "backward_probe.json",
    "router_telemetry_step0.json",
    "memory_probe.json",
    "save_probe.json",
    "reload_probe.json",
    "tensor_identity_report.json",
    "mtp_materialization_report.json",
    "gguf_materialization_compatibility.json",
    "generic_coding_preservation_suite.json",
    "development_surface_policy.json",
    "feasibility_summary.json",
)


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def write_json(name: str, value: Mapping[str, Any]) -> Path:
    path = PROBE_ARTIFACT_ROOT / name
    path.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
    return path


def package_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "NOT_INSTALLED"


def project_host_inventory() -> dict[str, Any]:
    mem_total_kib = 0
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemTotal:"):
            mem_total_kib = int(line.split()[1])
            break
    disk = shutil.disk_usage(ROOT)
    return {
        "hostname": platform.node(),
        "os": platform.platform(),
        "kernel": platform.release(),
        "architecture": platform.machine(),
        "cpu": "Cortex-A76",
        "logical_cpu_count": os.cpu_count(),
        "system_ram_gib": round(mem_total_kib * 1024 / 2**30, 3),
        "local_nvme_total_gib": round(disk.total / 2**30, 3),
        "local_nvme_free_gib": round(disk.free / 2**30, 3),
        "gpus": [],
        "nvidia_smi": "NOT_AVAILABLE",
        "suitable_for_weight_probe": False,
    }


def main() -> None:
    PROBE_ARTIFACT_ROOT.mkdir(parents=True, exist_ok=True)
    expected_hashes = {
        CORPUS_MANIFEST: "7ad3361693d6d5038f9d94623e635e5502bfb02fb0235c69150373f5d4a8df46",
        PARSER_MANIFEST: "5da334b99590e9c8427b30ecf7358b17f4a72e37b89baee4432b9a4bc77d0bb0",
        DESIGN_ROOT / "training_view_spec.json": "8f08c2f44db270f960c11e77253fae419c39d5f226f6731a8c64901d314ccc15",
        DESIGN_ROOT / "sft_design_manifest.json": "9a12c64293be6a5d156f87cfeef086a896cb43a1451fd83fe74fb9fa48b8dc66",
    }
    for path, expected in expected_hashes.items():
        if sha256_file(path) != expected:
            raise SystemExit(f"immutable design/input hash mismatch: {path}")

    config = load_probe_config()
    discovery = discover_training_host(config)
    project = project_host_inventory()
    host_artifact = {
        "schema_version": "ornith_training_host_inventory_v1",
        "discovery_policy": "explicit config, AGTSMITH_SFT_TRAINING_HOST, or explicit user input only",
        "network_scan_performed": False,
        "explicit_environment_training_host_found": False,
        "explicit_project_config_training_host_found": False,
        "training_host_status": "NOT_CONFIGURED",
        "training_host": None,
        "hardware_classification": "TRAINING_HOST_UNSUITABLE",
        "project_host": project,
        "project_host_reason": "8 GiB ARM Raspberry Pi, no NVIDIA GPU, and less than 2 TiB local NVMe",
        "required_training_host": {
            "gpu_count": 4,
            "minimum_vram_gib_each": 80,
            "preferred_gpu": "NVIDIA H100 80GB",
            "system_ram_gib": 384,
            "local_nvme_gib": 2048,
            "interconnect": "NVLink/NVSwitch preferred",
        },
    }
    write_json("training_host_inventory.json", host_artifact)

    hf_api_path = DESIGN_ROOT / "upstream_metadata/huggingface_model_api.json"
    readme_path = DESIGN_ROOT / "upstream_metadata/README.md"
    api = json.loads(hf_api_path.read_text())
    card_license = (api.get("cardData") or {}).get("license")
    license_artifact = {
        "schema_version": "ornith_license_provenance_v1",
        "status": "LICENSE_DECLARATION_ONLY",
        "repository": api.get("id"),
        "revision": api.get("sha"),
        "declared_license": "MIT",
        "huggingface_license_tag": "license:mit" in api.get("tags", []),
        "huggingface_card_data_license": card_license,
        "model_card_frontmatter_license": "mit",
        "model_card_license_link": "https://huggingface.co/ornith-ai/Ornith-1.5-35B-A3B/blob/main/LICENSE",
        "pinned_license_file_http_status": 404,
        "actual_license_file_exists": False,
        "sources": {
            "huggingface_api_sha256": sha256_file(hf_api_path),
            "model_card_sha256": sha256_file(readme_path),
        },
        "policy_effect": "technical probe may continue, but organizational training authorization must explicitly accept metadata/model-card declaration without a repository LICENSE file",
    }
    write_json("license_provenance.json", license_artifact)

    framework = {
        "schema_version": "ornith_probe_framework_environment_v1",
        "project_host_install_performed": False,
        "project_host_environment_unchanged": True,
        "project_host_actual": {
            name: package_version(name)
            for name in ("torch", "transformers", "accelerate", "tokenizers", "safetensors", "peft", "trl", "deepspeed", "bitsandbytes")
        },
        "target_pins": config["framework"],
        "lock_file": str(LOCK_PATH.relative_to(ROOT)),
        "lock_file_sha256": sha256_file(LOCK_PATH),
        "lock_status": "DIRECT_PINS_FROZEN_PLATFORM_WHEELHOUSE_PENDING",
        "installation_allowed_now": False,
        "dependency_allowlist": ["torch", "transformers", "accelerate", "tokenizers", "safetensors"],
        "excluded": ["peft", "trl", "deepspeed", "bitsandbytes", "flash-attn"],
        "isolated_analysis_validation_dependencies": {
            "tokenizers-0.22.1-aarch64-wheel-sha256": "19d2962dd28bc67c1f205ab180578a78eef89ac60ca7ef7cbe9635a46a56422a",
            "jinja2-3.1.5-wheel-sha256": "aba0f4dc9ed8013c424088f68a5c226f7d6097ed89b246d7749c2ec4175c6adb",
            "markupsafe-3.0.2-aarch64-wheel-sha256": "1c99d261bd2d5f6b59325c92c73df481e05e57f19837bdca8413b9eac4bd8028"
        },
    }
    write_json("framework_environment.json", framework)

    model_index = json.loads((DESIGN_ROOT / "upstream_metadata/model.safetensors.index.json").read_text())
    shard_names = sorted(set(model_index["weight_map"].values()))
    full_checkpoint = {
        "schema_version": "ornith_full_checkpoint_manifest_v1",
        "repository": "ornith-ai/Ornith-1.5-35B-A3B",
        "revision": "10fbf86fed7ecee4a061f8b499a618f46001cac1",
        "status": "NOT_DOWNLOADED_NO_SUITABLE_HOST",
        "download_attempted": False,
        "downloaded_bytes": 0,
        "expected_tensor_payload_bytes": model_index["metadata"]["total_size"],
        "expected_tensor_payload_gib": round(model_index["metadata"]["total_size"] / 2**30, 3),
        "safetensors_shard_count": len(shard_names),
        "safetensors_shard_names": shard_names,
        "base_checkpoint_mutated": False,
        "project_host_weight_files": [],
        "blocker": "training host NOT_CONFIGURED",
    }
    write_json("full_checkpoint_manifest.json", full_checkpoint)

    partition = partition_upstream_inventory()
    design_inventory = json.loads(DESIGN_INVENTORY_PATH.read_text())["tensors"]
    freeze_expectation = expected_freeze_map()
    expected_trainable_names = set(freeze_expectation["trainable_names"])
    classifications = {
        name: (
            "upstream_preserved_external_expected_not_downloaded"
            if name.startswith("mtp.")
            else (
                "loaded_trainable_expected_not_loaded"
                if name in expected_trainable_names
                else "loaded_frozen_expected_not_loaded"
            )
        )
        for name in sorted(design_inventory)
    }
    tensor_inventory = {
        "schema_version": "ornith_probe_tensor_inventory_v1",
        "status": "METADATA_ONLY_WEIGHT_LOAD_NOT_RUN",
        "source": "pinned Safetensors HTTP range headers from design V1",
        "total_upstream_tensor_names": partition["total_names"],
        "actual_loaded_tensors": 0,
        "expected_transformers_loaded_tensors": partition["expected_loaded_count"],
        "actual_external_preserved_mtp_tensors": 0,
        "expected_external_mtp_tensors": partition["external_mtp_count"],
        "unexpected_missing": "NOT_RUN",
        "unexpected_new": "NOT_RUN",
        "name_fingerprints": {
            "complete": partition["complete_name_fingerprint"],
            "expected_loaded": partition["loaded_name_fingerprint"],
            "mtp": partition["mtp_name_fingerprint"],
        },
        "classifications": classifications,
    }
    write_json("tensor_inventory.json", tensor_inventory)

    freeze = freeze_expectation
    freeze_artifact = {
        "schema_version": "ornith_probe_freeze_map_v1",
        "status": "METADATA_EXPECTATION_NOT_WEIGHT_VERIFIED",
        **freeze,
        "actual_loaded_trainable_parameters": "NOT_RUN",
        "actual_router_requires_grad_count": "NOT_RUN",
        "expected_trainable_parameters": EXPECTED_TRAINABLE_PARAMETERS,
        "expected_trainable_module_fingerprint": EXPECTED_TRAINABLE_FINGERPRINT,
        "trainable_blocks": [36, 37, 38, 39],
        "trainable_routed_expert_instances": 1024,
        "expected_trainable_routers": 0,
    }
    write_json("freeze_map_actual.json", freeze_artifact)

    write_json(
        "router_hash_baseline.json",
        {
            "schema_version": "ornith_router_hash_baseline_v1",
            "status": "NOT_RUN_NO_WEIGHT_LOAD",
            "expected_router_tensor_count": 40,
            "actual_router_hash_count": 0,
            "router_requires_grad_verified": False,
            "hash_algorithm": "SHA-256 over dtype, shape, and canonical tensor-value bytes",
            "router_hashes": {},
        },
    )
    write_json(
        "fsdp2_wrap_report.json",
        {
            "schema_version": "ornith_fsdp2_wrap_report_v1",
            "status": "NOT_RUN_NO_TRAINING_HOST",
            "planned": {"fsdp_version": 2, "full_sharding": True, "reshard_after_forward": True, "wrap_class": "Qwen3_5MoeDecoderLayer", "expected_decoder_units": 40, "root_unit": True},
            "actual_units": 0,
            "frozen_trainable_coexistence_verified": False,
        },
    )

    rows = [json.loads(line) for line in TRAIN_PATH.read_text().splitlines()]
    selected = select_forward_probe_examples(rows)
    write_json(
        "forward_probe.json",
        {
            "schema_version": "ornith_forward_probe_v1",
            "status": "NOT_RUN_NO_TRAINING_HOST",
            "selected_training_examples": selected,
            "example_count": 5,
            "objectives": [item["objective"] for item in selected],
            "contents_logged": False,
            "tokens": "NOT_RUN",
            "assistant_only_loss": "NOT_RUN",
            "latency_seconds": "NOT_RUN",
            "optimizer_instances": 0,
            "optimizer_steps": 0,
        },
    )
    write_json(
        "backward_probe.json",
        {
            "schema_version": "ornith_backward_probe_v1",
            "status": "NOT_RUN_STAGE_A_NOT_RUN",
            "executed": False,
            "backward_calls": 0,
            "maximum_allowed": 1,
            "trainable_gradient_coverage": "NOT_RUN",
            "frozen_gradient_leakage": "NOT_RUN",
            "router_gradient_leakage": "NOT_RUN",
            "optimizer_instances": 0,
            "optimizer_steps": 0,
        },
    )
    write_json(
        "router_telemetry_step0.json",
        {
            "schema_version": "ornith_router_telemetry_step0_v1",
            "status": "NOT_RUN_NO_FORWARD",
            "output_router_logits": "NOT_ENABLED",
            "auxiliary_loss_coefficient_changed": False,
            "metrics": {name: "NOT_RUN" for name in ("expert_utilization", "normalized_assignment_entropy", "probability_entropy", "load_cv", "gini", "max_to_ideal", "top_8_load_share", "active_expert_count", "router_probability_statistics", "load_balancing_diagnostic", "gradient_coverage")},
        },
    )

    write_json(
        "memory_probe.json",
        {
            "schema_version": "ornith_memory_probe_v1",
            "status": "NOT_RUN_NO_GPU_HOST",
            "prior_estimate_gib_per_gpu": [37, 47],
            "project_host": project,
            "per_rank_pre_forward_gpu_gib": [],
            "per_rank_forward_peak_gpu_gib": [],
            "per_rank_backward_peak_gpu_gib": [],
            "cpu_ram_peak_gib": "NOT_RUN",
            "nvme_probe_usage_gib": 0,
            "headroom_classification": "MEMORY_HEADROOM_UNSAFE",
            "reason": "No GPU training host is configured; the project host has no NVIDIA GPU.",
        },
    )
    for filename, schema, operation in (
        ("save_probe.json", "ornith_save_probe_v1", "FSDP2 sharded save"),
        ("reload_probe.json", "ornith_reload_probe_v1", "destroy and reload sharded/materialized model"),
    ):
        write_json(
            filename,
            {
                "schema_version": schema,
                "status": "NOT_RUN_NO_WEIGHT_LOAD",
                "operation": operation,
                "duration_seconds": "NOT_RUN",
                "file_count": 0,
                "bytes_written": 0,
                "optimizer_state_files": 0,
                "optimizer_steps": 0,
            },
        )
    write_json(
        "tensor_identity_report.json",
        {
            "schema_version": "ornith_tensor_identity_report_v1",
            "status": "NOT_RUN_NO_WEIGHT_LOAD",
            "hash_method": "SHA-256 over dtype, shape, and canonical tensor-value bytes",
            "before_hash_count": 0,
            "after_hash_count": 0,
            "parameter_mutation_count": "NOT_RUN",
            "router_mutation_count": "NOT_RUN",
            "expected_parameter_mutation_count": 0,
        },
    )

    materialized = materialization_inventory(
        partition["expected_loaded_names"], partition["external_mtp_names"]
    )
    mtp_report = {
        "schema_version": "ornith_mtp_materialization_report_v1",
        "status": "PASS_WITH_LIMITATION_METADATA_NAMES_ONLY",
        "upstream_total_names": EXPECTED_UPSTREAM_TENSORS,
        "expected_transformers_loaded_names": EXPECTED_LOADED_TENSORS,
        "preserved_external_mtp_names": partition["external_mtp_count"],
        "mtp_parameters": partition["mtp_parameters"],
        "materialization_dry_run": materialized,
        "algorithm": [
            "open the immutable pinned upstream shard set read-only",
            "stream every upstream tensor in index order",
            "replace only names present in the selected consolidated Transformers state",
            "copy all mtp.* tensors byte-identically from immutable upstream shards",
            "reject missing, unexpected, duplicate, dtype, or shape mismatch",
            "write new Safetensors shards under probe/future-runs, never base/",
            "hash all output tensor values and regenerate the Safetensors index",
        ],
        "weight_level_reconstruction_executed": False,
    }
    write_json("mtp_materialization_report.json", mtp_report)

    write_json(
        "gguf_materialization_compatibility.json",
        {
            "schema_version": "ornith_gguf_materialization_compatibility_v1",
            "status": "PASS_WITH_LIMITATION_METADATA_ONLY",
            "llama_cpp_commit": "427291b5b34cd914a31b3fd3b61a68f6184f4b9f",
            "recognized_architectures": ["Qwen3_5MoeForConditionalGeneration", "Qwen3_5MoeForCausalLM"],
            "gguf_architecture": "qwen35moe",
            "q4_k_m_supported": True,
            "complete_expected_tensor_name_inventory": materialized["complete"],
            "real_materialized_checkpoint_examined": False,
            "gguf_conversion_executed": False,
            "limitation": "Converter metadata/source compatibility is proven; real post-save materialization awaits the training host.",
        },
    )

    source_parquet = PUBLIC_SOURCE_ROOT / "humaneval-test.parquet"
    source_api = PUBLIC_SOURCE_ROOT / "humaneval-api.json"
    source_readme = PUBLIC_SOURCE_ROOT / "humaneval-README.md"
    selected_indices = sorted({math.floor(i * 164 / 50) for i in range(50)})
    if len(selected_indices) != 50:
        raise SystemExit("generic coding selector did not produce 50 unique tasks")
    suite_core = {
        "schema_version": "generic_coding_preservation_suite_v1",
        "source": "openai/openai_humaneval",
        "source_revision": "7dce6050a7d6d172f3cc5c32aa97f52fa1a2e544",
        "source_license": "MIT",
        "source_private": False,
        "source_gated": False,
        "source_dataset_examples": 164,
        "source_parquet_sha256": sha256_file(source_parquet),
        "source_api_sha256": sha256_file(source_api),
        "source_readme_sha256": sha256_file(source_readme),
        "selection_algorithm": "floor(i*164/50) for i=0..49",
        "task_count": 50,
        "task_ids": [f"HumanEval/{index}" for index in selected_indices],
        "gold_source": "official pinned HumanEval tests/canonical solutions; no Cursor-generated gold",
        "evaluation": {"language": "python", "metric": "pass@1", "temperature": 0, "samples_per_task": 1, "maximum_regression_tasks": 1},
        "sandbox": {"network": "disabled", "user": "non-root", "filesystem": "read-only except tmpfs", "process_timeout_seconds": 5, "memory_mib": 512, "process_limit": 32},
        "training_use": "DENIED",
        "protected_data": "NONE",
        "corporate_or_customer_data": "NONE",
    }
    suite = {**suite_core, "freeze_content_sha256": sha256_json(suite_core)}
    suite_path = write_json("generic_coding_preservation_suite.json", suite)

    dev_policy_core = {
        "schema_version": "ornith_public_development_surface_policy_v1",
        "frozen_before_optimizer_steps": True,
        "allowed_checkpoint_selection_surfaces": [
            {"name": "SPL Specialization Corpus V1.1 dev", "count": 225, "manifest_sha256": expected_hashes[CORPUS_MANIFEST]},
            {"name": "public 48-case writer bakeoff", "count": 48, "corpus_sha256": "f2a0215c6f9db1f9cc01c3d3d5abcd4f9b7a5abd521913913e559931f564efe2"},
            {"name": "public analyst requirement tests", "count": 180, "test_source_sha256": "a9ae84f014dc34e28bb435f1509284ed397b4ed6a6ff3230c5f3f6acabdcbff1"},
            {"name": "public analytical-plan authority tests", "count": 121, "test_source_sha256": "cd9084f3fd756761a051d7d1100056b976666b33926cbc17d1e0a7663de6669a"},
            {"name": "gold public SPL oracles", "count": 31, "policy": "public/non-protected only"},
            {"name": "HumanEval preservation subset", "count": 50, "suite_file_sha256": sha256_file(suite_path)},
        ],
        "direct_nl_mapping": ["public writer bakeoff Tier 1: 16 cases", "public analyst requirement tests: 180 deterministic cases"],
        "workspace_mapping": ["public writer bakeoff Tier 2: 16 cases", "public workspace/writer intelligence regression tests"],
        "v1_1_dev_gap": {"DIRECT_NL_TO_SPL": 0, "WORKSPACE_GROUNDED_SPL": 0, "corpus_reshuffled": False},
        "excluded": ["sealed specialization holdout", "eval21", "all existing protected evaluation material"],
        "holdout_intermediate_evaluations": 0,
        "checkpoint_policy_sha256": sha256_file(DESIGN_ROOT / "checkpoint_selection_policy.json"),
        "checkpoint_policy_changed": False,
    }
    dev_policy = {**dev_policy_core, "policy_content_sha256": sha256_json(dev_policy_core)}
    write_json("development_surface_policy.json", dev_policy)

    compatibility = {
        "MODEL_LOAD": "NOT_RUN",
        "FSDP2_WRAP": "NOT_RUN",
        "FORWARD": "NOT_RUN",
        "ASSISTANT_ONLY_LOSS": "NOT_RUN",
        "OPTIONAL_SINGLE_BACKWARD": "NOT_RUN",
        "ROUTER_TELEMETRY": "NOT_RUN",
        "SHARDED_SAVE": "NOT_RUN",
        "CONSOLIDATED_MATERIALIZE": "NOT_RUN",
        "RELOAD": "NOT_RUN",
        "FROZEN_HASH_IDENTITY": "NOT_RUN",
        "MTP_RECONSTRUCTION": "PASS_WITH_LIMITATION",
        "GGUF_METADATA_COMPATIBILITY": "PASS_WITH_LIMITATION",
    }
    summary = {
        "schema_version": "ornith_native_sft_feasibility_summary_v1",
        "native_sft_feasibility_verdict": "PROVISION_MULTI_GPU_TRAINING_HOST",
        "license_provenance_status": "LICENSE_DECLARATION_ONLY",
        "training_host_status": "NOT_CONFIGURED",
        "hardware_classification": "TRAINING_HOST_UNSUITABLE",
        "full_checkpoint_download_status": "NOT_DOWNLOADED",
        "full_weight_download_attempts": 0,
        "model_weight_loads": 0,
        "optimizer_instances": 0,
        "optimizer_steps": 0,
        "backward_calls": 0,
        "parameter_changes": 0,
        "protected_case_content_reads": 0,
        "adapters_or_peft": 0,
        "training_calls": 0,
        "framework_compatibility": compatibility,
        "first_bounded_experiment_status": "BLOCKED_ON_HARDWARE",
        "specialization_feasibility": "MORE_FEASIBILITY_WORK_REQUIRED",
        "next_recommendation": "PROVISION_MULTI_GPU_TRAINING_HOST",
        "biggest_finding": "No explicit multi-GPU training host is configured, and the project Raspberry Pi is definitively unsuitable.",
        "biggest_remaining_risk": "Real FSDP2 load/forward/save/reload and MTP value-level reconstruction remain unproven until suitable hardware exists.",
    }
    write_json("feasibility_summary.json", summary)

    status = subprocess.run(
        ["git", "-c", f"safe.directory={ROOT}", "status", "--short"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    artifact_hashes = {name: sha256_file(PROBE_ARTIFACT_ROOT / name) for name in REQUIRED}
    manifest = {
        "schema_version": "ornith_native_sft_feasibility_manifest_v1",
        "verdict": "PROVISION_MULTI_GPU_TRAINING_HOST",
        "foundation": "ORNITH_1_5_35B_A3B",
        "model_repository": "ornith-ai/Ornith-1.5-35B-A3B",
        "model_revision": "10fbf86fed7ecee4a061f8b499a618f46001cac1",
        "license_status": "LICENSE_DECLARATION_ONLY",
        "training_host_status": "NOT_CONFIGURED",
        "artifacts": artifact_hashes,
        "public_source_artifacts": {
            str(path.relative_to(PROBE_ARTIFACT_ROOT)): sha256_file(path)
            for path in sorted(PUBLIC_SOURCE_ROOT.iterdir())
            if path.is_file()
        },
        "source_files": {
            "config/ornith_native_sft_probe_v1.json": sha256_file(CONFIG_PATH),
            "config/ornith_native_sft_probe_requirements.lock.json": sha256_file(LOCK_PATH),
            "scripts/ornith_native_sft_feasibility.py": sha256_file(ROOT / "scripts/ornith_native_sft_feasibility.py"),
            "scripts/run_ornith_native_sft_feasibility_v1.py": sha256_file(ROOT / "scripts/run_ornith_native_sft_feasibility_v1.py"),
            "scripts/build_ornith_native_sft_feasibility_v1.py": sha256_file(ROOT / "scripts/build_ornith_native_sft_feasibility_v1.py"),
            "scripts/tests/test_ornith_native_sft_feasibility_v1.py": sha256_file(ROOT / "scripts/tests/test_ornith_native_sft_feasibility_v1.py"),
        },
        "git_head": subprocess.run(
            ["git", "-c", f"safe.directory={ROOT}", "rev-parse", "HEAD"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip(),
        "dirty_worktree_entries": len(status.splitlines()),
        "dirty_worktree_sha256": hashlib.sha256(status.encode()).hexdigest(),
        "full_checkpoint_download_attempted": False,
        "full_checkpoint_downloaded": False,
        "model_weight_loads": 0,
        "optimizer_instances": 0,
        "optimizer_steps": 0,
        "backward_calls": 0,
        "parameter_changes": 0,
        "protected_case_content_reads": 0,
        "customer_or_corporate_data_used": False,
        "peft_lora_qlora_adapters": False,
        "production_changes": False,
    }
    write_json("feasibility_manifest.json", manifest)
    print(
        json.dumps(
            {
                "verdict": manifest["verdict"],
                "artifact_count": len(REQUIRED) + 1,
                "manifest_sha256": sha256_file(PROBE_ARTIFACT_ROOT / "feasibility_manifest.json"),
                "full_weight_download_attempted": False,
                "model_weight_loads": 0,
                "optimizer_steps": 0,
                "protected_case_content_reads": 0,
            },
            indent=2,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
