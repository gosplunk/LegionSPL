#!/usr/bin/env python3
"""Fail-closed helpers for the Ornith native-SFT weight-level probe.

The module is safe to import on the project host: PyTorch and Transformers are
loaded lazily only after explicit host, hardware, license, and storage gates.
No optimizer is constructed anywhere in this module.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import socket
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Mapping, MutableMapping, Sequence

from ornith_native_sft_design import (
    CORPUS_MANIFEST_SHA256,
    MODEL_REPOSITORY,
    MODEL_REVISION,
    PARSER_OVERLAY_MANIFEST_SHA256,
    ROOT,
    DesignSafetyError,
    canonical_json,
    load_tensor_inventory,
    parameter_count,
    sha256_json,
    strategy_trainable,
)

CONFIG_PATH = ROOT / "config" / "ornith_native_sft_probe_v1.json"
LOCK_PATH = ROOT / "config" / "ornith_native_sft_probe_requirements.lock.json"
DESIGN_INVENTORY_PATH = (
    ROOT
    / "artifacts"
    / "spl_specialization_sft_design_v1"
    / "upstream_metadata"
    / "safetensors_tensor_inventory.json"
)
PROBE_ARTIFACT_ROOT = ROOT / "artifacts" / "spl_native_sft_feasibility_v1"
TRAINING_HOST_ENV = "AGTSMITH_SFT_TRAINING_HOST"
EXPECTED_TRAINABLE_PARAMETERS = 3_362_253_888
EXPECTED_TRAINABLE_FINGERPRINT = "e7a3c53e858539f7e9f4b5124617dbfcd6ac6f1a3d5048022129f4d4bb954ee7"
EXPECTED_UPSTREAM_TENSORS = 1811
EXPECTED_EXTERNAL_MTP_TENSORS = 785
EXPECTED_LOADED_TENSORS = 1026
PROTECTED_MARKERS = ("holdout", "eval21", "/protected/")
HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


class ProbeSafetyError(RuntimeError):
    """A hard feasibility-probe safety gate failed."""


class OptimizerStepProhibited(ProbeSafetyError):
    """Probe mode never permits optimizer.step()."""


@dataclass
class ProbeCounters:
    optimizer_instances: int = 0
    optimizer_steps: int = 0
    backward_calls: int = 0


@dataclass(frozen=True)
class TrainingHostDiscovery:
    status: str
    source: str
    hostname: str | None
    configuration: Mapping[str, Any] | None


def _deny_protected_reference(value: str | Path) -> None:
    normalized = "/" + str(value).replace("\\", "/").casefold().lstrip("/")
    if any(marker in normalized for marker in PROTECTED_MARKERS):
        raise ProbeSafetyError("protected evaluation reference denied before filesystem access")


def read_json(path: Path) -> dict[str, Any]:
    _deny_protected_reference(path)
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ProbeSafetyError(f"expected JSON object: {path}")
    return value


def load_probe_config(path: Path = CONFIG_PATH) -> dict[str, Any]:
    resolved = path.resolve(strict=True)
    if resolved != CONFIG_PATH.resolve(strict=True):
        raise ProbeSafetyError("only the versioned probe config is accepted")
    config = read_json(resolved)
    if config.get("schema_version") != "ornith_native_sft_probe_config_v1":
        raise ProbeSafetyError("unsupported probe configuration")
    safety = config.get("safety") or {}
    if safety.get("optimizer_step_allowed") is not False:
        raise ProbeSafetyError("optimizer steps must be disabled")
    if safety.get("optimizer_construction_allowed") is not False:
        raise ProbeSafetyError("optimizer construction must be disabled")
    if int(safety.get("protected_case_reads_allowed", -1)) != 0:
        raise ProbeSafetyError("protected case read budget must be zero")
    return config


def discover_training_host(
    config: Mapping[str, Any], environ: Mapping[str, str] | None = None
) -> TrainingHostDiscovery:
    """Use only explicit config or one explicit environment variable; no discovery."""
    configured = config.get("training_host")
    if configured is not None:
        if not isinstance(configured, Mapping):
            raise ProbeSafetyError("training_host must be null or an object")
        hostname = str(configured.get("hostname", "")).strip()
        if not HOST_RE.fullmatch(hostname):
            raise ProbeSafetyError("invalid explicit training hostname")
        return TrainingHostDiscovery("CONFIGURED", "config", hostname, dict(configured))
    env = dict(os.environ if environ is None else environ)
    candidate = str(env.get(TRAINING_HOST_ENV, "")).strip()
    if candidate:
        if not HOST_RE.fullmatch(candidate):
            raise ProbeSafetyError("invalid environment training hostname")
        return TrainingHostDiscovery("CONFIGURED_UNINVENTORIED", TRAINING_HOST_ENV, candidate, None)
    return TrainingHostDiscovery("NOT_CONFIGURED", "none", None, None)


def classify_training_host(inventory: Mapping[str, Any]) -> str:
    gpus = inventory.get("gpus")
    if not isinstance(gpus, Sequence) or isinstance(gpus, (str, bytes)):
        return "TRAINING_HOST_UNSUITABLE"
    gpu_count = len(gpus)
    minimum_vram = min((float(gpu.get("vram_gib", 0)) for gpu in gpus if isinstance(gpu, Mapping)), default=0)
    ram = float(inventory.get("system_ram_gib", 0))
    nvme = float(inventory.get("local_nvme_total_gib", 0))
    if gpu_count >= 4 and minimum_vram >= 80 and ram >= 384 and nvme >= 2048:
        return "TRAINING_HOST_SUITABLE"
    if gpu_count >= 4 and minimum_vram >= 80 and ram >= 256 and nvme >= 1024:
        return "TRAINING_HOST_BORDERLINE"
    return "TRAINING_HOST_UNSUITABLE"


def assert_download_gate(
    config: Mapping[str, Any],
    discovery: TrainingHostDiscovery,
    host_inventory: Mapping[str, Any] | None,
    license_status: str,
    destination: Path,
) -> None:
    """Prevent model download unless every explicit gate is satisfied."""
    if discovery.status != "CONFIGURED" or host_inventory is None:
        raise ProbeSafetyError("full checkpoint download blocked: suitable host not explicitly configured")
    if classify_training_host(host_inventory) != "TRAINING_HOST_SUITABLE":
        raise ProbeSafetyError("full checkpoint download blocked: hardware gate failed")
    if license_status not in {"LICENSE_PROVENANCE_CONFIRMED", "LICENSE_DECLARATION_ONLY"}:
        raise ProbeSafetyError("full checkpoint download blocked: license status unresolved")
    if socket.gethostname() != discovery.hostname:
        raise ProbeSafetyError("download must execute directly on the explicit training host")
    if socket.gethostname() == "rpi5":
        raise ProbeSafetyError("full checkpoint download on project Raspberry Pi is prohibited")
    base = Path(str((config.get("storage_layout") or {}).get("base", "")))
    if not base.is_absolute() or destination.resolve(strict=False) != base.resolve(strict=False):
        raise ProbeSafetyError("download destination must equal the configured immutable base path")
    if str(destination).startswith(str(ROOT)):
        raise ProbeSafetyError("base checkpoint cannot be stored inside the project repository")


def assert_probe_output_path(config: Mapping[str, Any], path: Path) -> None:
    base = Path(str((config.get("storage_layout") or {}).get("base", ""))).resolve(strict=False)
    candidate = path.resolve(strict=False)
    if candidate == base or base in candidate.parents:
        raise ProbeSafetyError("probe writes into immutable base checkpoint are prohibited")


def partition_upstream_inventory(
    inventory: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    tensors = dict(load_tensor_inventory() if inventory is None else inventory)
    mtp = sorted(name for name in tensors if name.startswith("mtp."))
    loaded = sorted(name for name in tensors if not name.startswith("mtp."))
    if len(tensors) != EXPECTED_UPSTREAM_TENSORS:
        raise ProbeSafetyError("upstream tensor-count mismatch")
    if len(mtp) != EXPECTED_EXTERNAL_MTP_TENSORS or len(loaded) != EXPECTED_LOADED_TENSORS:
        raise ProbeSafetyError("loaded/MTP tensor partition mismatch")
    return {
        "total_names": len(tensors),
        "expected_loaded_names": loaded,
        "external_mtp_names": mtp,
        "expected_loaded_count": len(loaded),
        "external_mtp_count": len(mtp),
        "loaded_name_fingerprint": sha256_json(loaded),
        "mtp_name_fingerprint": sha256_json(mtp),
        "complete_name_fingerprint": sha256_json(sorted(tensors)),
        "mtp_parameters": sum(parameter_count(tensors[name]) for name in mtp),
        "expected_loaded_parameters": sum(parameter_count(tensors[name]) for name in loaded),
    }


def expected_freeze_map(
    inventory: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    tensors = dict(load_tensor_inventory() if inventory is None else inventory)
    loaded = {name: meta for name, meta in tensors.items() if not name.startswith("mtp.")}
    trainable = sorted(
        name for name in loaded if strategy_trainable(name, "SELECTIVE_NATIVE_UPPER_BLOCKS")
    )
    frozen = sorted(set(loaded) - set(trainable))
    trainable_parameters = sum(parameter_count(loaded[name]) for name in trainable)
    fingerprint = sha256_json(trainable)
    if trainable_parameters != EXPECTED_TRAINABLE_PARAMETERS:
        raise ProbeSafetyError("metadata trainable parameter count changed")
    if fingerprint != EXPECTED_TRAINABLE_FINGERPRINT:
        raise ProbeSafetyError("metadata trainable fingerprint changed")
    routers = sorted(name for name in loaded if name.endswith(".mlp.gate.weight"))
    if any(name in set(trainable) for name in routers):
        raise ProbeSafetyError("router appeared in trainable freeze-map set")
    return {
        "status": "METADATA_EXPECTATION_NOT_WEIGHT_VERIFIED",
        "trainable_names": trainable,
        "frozen_names": frozen,
        "router_names": routers,
        "trainable_tensor_count": len(trainable),
        "frozen_tensor_count": len(frozen),
        "trainable_parameters": trainable_parameters,
        "frozen_parameters": sum(parameter_count(loaded[name]) for name in frozen),
        "trainable_percentage": round(
            100 * trainable_parameters / sum(parameter_count(meta) for meta in loaded.values()), 6
        ),
        "trainable_name_fingerprint": fingerprint,
        "frozen_name_fingerprint": sha256_json(frozen),
        "freeze_map_fingerprint": sha256_json(
            {name: name in set(trainable) for name in sorted(loaded)}
        ),
    }


def apply_freeze_map_to_loaded_model(model: Any) -> dict[str, Any]:
    """Apply and verify the approved scope against a real loaded model."""
    expected = expected_freeze_map()
    expected_names = set(expected["trainable_names"]) | set(expected["frozen_names"])
    actual_parameters = dict(model.named_parameters())
    missing = sorted(expected_names - set(actual_parameters))
    unexpected = sorted(set(actual_parameters) - expected_names)
    if missing or unexpected:
        raise ProbeSafetyError(
            f"loaded named-parameter inventory mismatch: missing={len(missing)} unexpected={len(unexpected)}"
        )
    trainable_parameters = 0
    trainable_names: list[str] = []
    for name, parameter in actual_parameters.items():
        trainable = strategy_trainable(name, "SELECTIVE_NATIVE_UPPER_BLOCKS")
        parameter.requires_grad_(trainable)
        if trainable:
            trainable_names.append(name)
            trainable_parameters += int(parameter.numel())
    trainable_names.sort()
    router_trainable = sum(
        int(bool(actual_parameters[name].requires_grad)) for name in expected["router_names"]
    )
    result = {
        "status": "WEIGHT_VERIFIED",
        "total_loaded_parameters": sum(int(p.numel()) for p in actual_parameters.values()),
        "trainable_parameters": trainable_parameters,
        "trainable_tensor_count": len(trainable_names),
        "trainable_name_fingerprint": sha256_json(trainable_names),
        "router_trainable_count": router_trainable,
        "missing": missing,
        "unexpected": unexpected,
    }
    if trainable_parameters != EXPECTED_TRAINABLE_PARAMETERS:
        raise ProbeSafetyError("real loaded trainable parameter count mismatch")
    if result["trainable_name_fingerprint"] != EXPECTED_TRAINABLE_FINGERPRINT:
        raise ProbeSafetyError("real loaded trainable fingerprint mismatch")
    if router_trainable:
        raise ProbeSafetyError("one or more routers are trainable")
    return result


def materialization_inventory(
    loaded_names: Sequence[str], preserved_mtp_names: Sequence[str]
) -> dict[str, Any]:
    upstream = set(load_tensor_inventory())
    loaded = set(loaded_names)
    mtp = set(preserved_mtp_names)
    overlap = sorted(loaded & mtp)
    materialized = loaded | mtp
    missing = sorted(upstream - materialized)
    unexpected = sorted(materialized - upstream)
    return {
        "materialized_count": len(materialized),
        "loaded_count": len(loaded),
        "preserved_mtp_count": len(mtp),
        "overlap": overlap,
        "missing": missing,
        "unexpected": unexpected,
        "complete": not overlap and not missing and not unexpected,
        "materialized_name_fingerprint": sha256_json(sorted(materialized)),
    }


def select_forward_probe_examples(rows: Sequence[Mapping[str, Any]], seed: int = 1701) -> list[dict[str, str]]:
    """Choose one V1.1 train row per objective without exposing its content."""
    objectives = (
        "PLAN_TO_SPL",
        "ADVANCED_SPL_COMPOSITION",
        "SPL_REPAIR",
        "WORKSPACE_GROUNDED_SPL",
        "DIRECT_NL_TO_SPL",
    )
    selected: list[dict[str, str]] = []
    for objective in objectives:
        candidates = [row for row in rows if row.get("objective") == objective]
        if not candidates:
            raise ProbeSafetyError(f"missing probe objective: {objective}")
        row = min(
            candidates,
            key=lambda item: hashlib.sha256(
                f"{seed}:{item['example_id']}".encode("utf-8")
            ).hexdigest(),
        )
        selected.append(
            {
                "objective": objective,
                "example_id": str(row["example_id"]),
                "record_sha256": sha256_json(row),
            }
        )
    return selected


def tensor_value_sha256(tensor: Any, chunk_elements: int = 4_194_304) -> str:
    """Canonical value hash for a real tensor, copied to CPU in bounded chunks."""
    digest = hashlib.sha256()
    digest.update(str(tensor.dtype).encode("ascii"))
    digest.update(canonical_json(list(tensor.shape)).encode("ascii"))
    flat = tensor.detach().contiguous().view(-1)
    for offset in range(0, int(flat.numel()), chunk_elements):
        chunk = flat[offset : offset + chunk_elements].cpu().contiguous()
        digest.update(chunk.view(dtype=__import__("torch").uint8).numpy().tobytes())
    return digest.hexdigest()


def hash_loaded_model_parameters(model: Any) -> dict[str, str]:
    return {
        name: tensor_value_sha256(parameter)
        for name, parameter in sorted(model.named_parameters())
    }


def compare_tensor_hashes(before: Mapping[str, str], after: Mapping[str, str]) -> dict[str, Any]:
    names = set(before) | set(after)
    changed = sorted(name for name in names if before.get(name) != after.get(name))
    return {"compared": len(names), "changed": changed, "change_count": len(changed)}


@contextmanager
def prohibit_optimizer_steps(counters: ProbeCounters) -> Iterator[None]:
    """Patch PyTorch's base optimizer step to fail closed for the probe."""
    import torch

    original = torch.optim.Optimizer.step

    def blocked_step(*args: Any, **kwargs: Any) -> None:
        counters.optimizer_steps += 1
        raise OptimizerStepProhibited("optimizer.step() is prohibited in feasibility probe mode")

    torch.optim.Optimizer.step = blocked_step
    try:
        yield
    finally:
        torch.optim.Optimizer.step = original


def guarded_single_backward(loss: Any, counters: ProbeCounters, stage_a_passed: bool) -> None:
    if not stage_a_passed:
        raise ProbeSafetyError("backward requires a clean Stage A pass")
    if counters.backward_calls >= 1:
        raise ProbeSafetyError("a second backward is prohibited")
    counters.backward_calls += 1
    loss.backward()


def wrap_model_fsdp2(model: Any) -> dict[str, Any]:
    """Wrap each real decoder layer and then the root using PyTorch FSDP2."""
    import torch
    from torch.distributed.fsdp import MixedPrecisionPolicy, fully_shard

    policy = MixedPrecisionPolicy(
        param_dtype=torch.bfloat16,
        reduce_dtype=torch.bfloat16,
        output_dtype=torch.bfloat16,
        cast_forward_inputs=True,
    )
    layers = model.model.language_model.layers
    units: list[dict[str, Any]] = []
    for index, layer in enumerate(layers):
        fully_shard(layer, mp_policy=policy, reshard_after_forward=True)
        units.append(
            {
                "module": f"model.language_model.layers.{index}",
                "parameters": sum(int(p.numel()) for p in layer.parameters()),
            }
        )
    fully_shard(model, mp_policy=policy, reshard_after_forward=True)
    return {
        "fsdp_version": 2,
        "reshard_after_forward": True,
        "decoder_units": units,
        "root_wrapped": True,
        "unit_count": len(units) + 1,
    }


def assert_zero_optimizer_steps(counters: ProbeCounters) -> None:
    if counters.optimizer_steps != 0:
        raise OptimizerStepProhibited(
            f"optimizer step count must be zero, observed {counters.optimizer_steps}"
        )
