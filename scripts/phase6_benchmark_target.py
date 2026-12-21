#!/usr/bin/env python3
"""Target declaration helpers for the Phase 6 promotion benchmark.

The benchmark controller may be a different machine from the Ollama inference
target.  This module deliberately treats remote hardware as *unknown* unless
it is reported through the registered node-agent telemetry contract; Ollama's
model allocation fields are not physical-GPU evidence.
"""

from __future__ import annotations

import os
import platform
import socket
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from inference_telemetry import OllamaProvider
from runtime_config import is_local_ollama_host, resolve_effective_model_assignments

SIX_GIB_MIN_MIB = 5_500
SIX_GIB_MAX_MIB = 7_000

BENCHMARK_TARGET_UNAVAILABLE = "BENCHMARK_TARGET_UNAVAILABLE"
REMOTE_TARGET_TELEMETRY_REQUIRED = "REMOTE_TARGET_TELEMETRY_REQUIRED"
TARGET_MODELS_REQUIRED = "TARGET_MODELS_REQUIRED"
TARGET_NOT_REPRESENTATIVE = "TARGET_NOT_REPRESENTATIVE"
TARGET_HARDWARE_READY = "TARGET_HARDWARE_READY"


def _memory_total_bytes() -> int | None:
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        return None
    return None


def _cpu_label() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.lower().startswith(("model name", "hardware", "model")) and ":" in line:
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def controller_declaration() -> dict[str, Any]:
    """Read controller-only properties; never reuse them for a remote target."""
    return {
        "hostname": socket.gethostname() or "unknown",
        "os": platform.platform() or "unknown",
        "architecture": platform.machine() or "unknown",
        "cpu": _cpu_label(),
        "ram_total_bytes": _memory_total_bytes(),
    }


def normalize_endpoint(value: str) -> str:
    return str(value or "").strip().rstrip("/")


def expected_models() -> dict[str, str]:
    return resolve_effective_model_assignments()


def model_availability(installed_models: list[dict[str, Any]], assignments: dict[str, str] | None = None) -> dict[str, str]:
    installed = {
        str(row.get("name") or row.get("model") or "").strip()
        for row in installed_models
        if isinstance(row, dict) and str(row.get("name") or row.get("model") or "").strip()
    }
    required = assignments or expected_models()
    return {
        role: "AVAILABLE" if str(tag).strip() in installed else "MISSING"
        for role, tag in required.items()
    }


def _registered_snapshot(endpoint: str) -> tuple[dict[str, Any] | None, str]:
    """Use only an explicitly registered telemetry agent matching the endpoint."""
    try:
        from inference_nodes import InferenceNodeManager, NodeRegistry

        registry = NodeRegistry()
        node = next(
            (candidate for candidate in registry.list(include_disabled=False) if candidate.ollama_url == endpoint),
            None,
        )
        if node is None or not node.telemetry_url:
            return None, "not_configured"
        state = InferenceNodeManager(registry=registry).refresh_node(node.id)
        snapshot = state.get("snapshot") if isinstance(state, dict) else None
        if isinstance(snapshot, dict):
            return snapshot, f"registered_node_agent:{node.id}"
        return None, "registered_telemetry_unavailable"
    except Exception as exc:
        return None, f"registered_telemetry_error:{type(exc).__name__}"


def _local_hardware_snapshot() -> tuple[dict[str, Any] | None, str]:
    try:
        from inference_telemetry import NvidiaProvider

        gpu = NvidiaProvider().collect()
    except Exception as exc:
        return None, f"local_gpu_probe_error:{type(exc).__name__}"
    return {
        "node": {
            "id": "controller-local",
            "hostname": socket.gethostname() or "unknown",
            "os": platform.system().lower() or "unknown",
            "architecture": platform.machine() or "unknown",
            "cpu": _cpu_label(),
            "ram_total_bytes": _memory_total_bytes(),
        },
        "compute": {"accelerators": gpu.get("accelerators", []) if isinstance(gpu, dict) else []},
    }, "controller_local_nvidia_smi"


def _gpu_declaration(snapshot: dict[str, Any] | None) -> list[dict[str, Any]]:
    compute = snapshot.get("compute", {}) if isinstance(snapshot, dict) else {}
    accelerators = compute.get("accelerators", []) if isinstance(compute, dict) else []
    rows: list[dict[str, Any]] = []
    for row in accelerators if isinstance(accelerators, list) else []:
        if not isinstance(row, dict):
            continue
        rows.append(
            {
                "provider": str(row.get("provider") or "unknown"),
                "name": str(row.get("name") or "unknown"),
                "physical_vram_mib": row.get("vram_total_mib"),
                "driver": row.get("driver_version"),
            }
        )
    return rows


def _qualification(
    *,
    reachable: bool,
    endpoint_is_local: bool,
    hardware_snapshot: dict[str, Any] | None,
    availability: dict[str, str],
) -> tuple[str, str]:
    if not reachable:
        return BENCHMARK_TARGET_UNAVAILABLE, "Ollama endpoint did not respond; no localhost substitution occurred."
    if hardware_snapshot is None:
        if endpoint_is_local:
            return TARGET_NOT_REPRESENTATIVE, "Local inference target has no trusted NVIDIA hardware declaration."
        return REMOTE_TARGET_TELEMETRY_REQUIRED, "Remote Ollama is reachable, but physical target hardware is not registered telemetry."
    gpus = _gpu_declaration(hardware_snapshot)
    nvidia = [row for row in gpus if row["provider"].casefold() == "nvidia"]
    if not nvidia:
        return TARGET_NOT_REPRESENTATIVE, "No NVIDIA accelerator was reported by the target telemetry source."
    qualifying = [
        row for row in nvidia
        if isinstance(row.get("physical_vram_mib"), (int, float))
        and SIX_GIB_MIN_MIB <= float(row["physical_vram_mib"]) <= SIX_GIB_MAX_MIB
    ]
    if not qualifying:
        return TARGET_NOT_REPRESENTATIVE, "Target NVIDIA physical VRAM is not in the intended ~6 GB class."
    missing = [role for role, status in availability.items() if status != "AVAILABLE"]
    if missing:
        return TARGET_MODELS_REQUIRED, "Configured model tags are missing: " + ", ".join(sorted(missing))
    return TARGET_HARDWARE_READY, "Registered telemetry proves a ~6 GB NVIDIA target and configured model availability."


def inspect_inference_target(endpoint: str, *, target_requested: bool) -> dict[str, Any]:
    """Create an audit-safe target declaration without performing inference."""
    normalized = normalize_endpoint(endpoint)
    parsed = urlparse(normalized)
    endpoint_is_local = bool(parsed.hostname and is_local_ollama_host(normalized))
    if not target_requested:
        return {
            "ollama_endpoint": normalized,
            "target_requested": False,
            "identity": "not_requested",
            "hardware_telemetry_source": "not_requested",
            "hardware": "unknown",
            "model_availability": {},
            "qualification": {"status": "OFFLINE_ROUTING_ONLY", "reason": "No live inference target was requested."},
        }

    ollama = OllamaProvider(normalized, timeout=6.0).collect()
    installed = ollama.get("installed_models", []) if isinstance(ollama, dict) else []
    availability = model_availability(installed if isinstance(installed, list) else [])
    snapshot: dict[str, Any] | None
    source: str
    if endpoint_is_local:
        snapshot, source = _local_hardware_snapshot()
    else:
        snapshot, source = _registered_snapshot(normalized)
    status, reason = _qualification(
        reachable=bool(ollama.get("reachable")) if isinstance(ollama, dict) else False,
        endpoint_is_local=endpoint_is_local,
        hardware_snapshot=snapshot,
        availability=availability,
    )
    node = snapshot.get("node", {}) if isinstance(snapshot, dict) else {}
    compute = snapshot.get("compute", {}) if isinstance(snapshot, dict) else {}
    cpu = compute.get("cpu", {}) if isinstance(compute, dict) else {}
    return {
        "ollama_endpoint": normalized,
        "target_requested": True,
        "identity": {
            "node_id": str(node.get("id") or "unknown") if isinstance(node, dict) else "unknown",
            "hostname": str(node.get("hostname") or "unknown") if isinstance(node, dict) else "unknown",
            "os": str(node.get("os") or "unknown") if isinstance(node, dict) else "unknown",
            # Node-agent v1 snapshots can provide logical core count but not a
            # CPU model or physical RAM total.  Preserve that distinction
            # rather than filling remote fields from the controller.
            "cpu": (
                _cpu_label()
                if endpoint_is_local
                else (f"{cpu.get('logical_cores')} logical cores" if isinstance(cpu, dict) and cpu.get("logical_cores") else "unknown")
            ),
            "ram_total_bytes": _memory_total_bytes() if endpoint_is_local else None,
        },
        "hardware_telemetry_source": source,
        "hardware": {"accelerators": _gpu_declaration(snapshot)},
        "ollama": {
            "reachable": bool(ollama.get("reachable")) if isinstance(ollama, dict) else False,
            "version": str(ollama.get("version") or "") if isinstance(ollama, dict) else "",
            "models_loaded": ollama.get("models_loaded", []) if isinstance(ollama, dict) else [],
            "models_installed": int(ollama.get("models_installed", 0) or 0) if isinstance(ollama, dict) else 0,
        },
        "model_availability": availability,
        "qualification": {"status": status, "reason": reason},
    }
