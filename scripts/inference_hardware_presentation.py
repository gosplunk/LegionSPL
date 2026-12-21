"""Conservative, network-free hardware presentation for normalized node telemetry.

This adapter describes evidence. It does not select models, estimate capacity,
probe devices, persist manual values, or alter inference scheduling. The existing
collector currently detects CPU and NVIDIA devices; other normalized device kinds
are supported for explicitly supplied telemetry, not claimed as detected locally.
"""
from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import math
from urllib.parse import urlsplit

SCHEMA_VERSION = 1
_MAX_ENDPOINTS = 128
_MAX_DEVICES = 64


def _obj(value):
    return value if isinstance(value, dict) else {}


def _text(value, limit=256):
    return str(value or "")[:limit]


def _number(value):
    if isinstance(value, bool):
        return None
    try:
        number = float(value)
        return number if math.isfinite(number) and number >= 0 else None
    except (TypeError, ValueError):
        return None


def _freshness(row, stamp):
    supplied = _obj(_obj(row.get("telemetry")).get("freshness"))
    state = supplied.get("state")
    if state in {"live", "delayed", "stale", "offline", "unavailable"}:
        return {"state": state, "source_timestamp": _text(supplied.get("source_timestamp") or stamp),
                "age_seconds": _number(supplied.get("age_seconds"))}
    try:
        parsed = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
        if not parsed.tzinfo:
            parsed = parsed.replace(tzinfo=timezone.utc)
        age = max(0, (datetime.now(timezone.utc) - parsed).total_seconds())
        state = "live" if age <= 5 else "delayed" if age <= 15 else "stale" if age <= 60 else "offline"
        return {"state": state, "source_timestamp": _text(stamp), "age_seconds": round(age, 3)}
    except (ValueError, TypeError):
        return {"state": "unavailable", "source_timestamp": "", "age_seconds": None}


def _locality(node):
    # This describes the address relative to the Legion server/container, not
    # physical host identity. Two endpoints can be on one host or different hosts.
    try:
        host = urlsplit(node.get("base_url") or _obj(node.get("ollama")).get("url") or "").hostname
        if not host:
            return "unknown"
        if host.lower() == "localhost":
            return "loopback"
        try:
            return "loopback" if ipaddress.ip_address(host).is_loopback else "network"
        except ValueError:
            return "network"
    except ValueError:
        return "unknown"


def _device(row, index, source):
    vendor = _text(row.get("manufacturer") or row.get("vendor") or row.get("provider")).lower()
    vendor = {"nvidia-smi": "nvidia", "rocm": "amd", "amdgpu": "amd", "level_zero": "intel"}.get(vendor, vendor)
    vendor = vendor if vendor in {"nvidia", "amd", "intel", "apple"} else "unknown"
    declared_type = _text(row.get("device_type") or row.get("type")).lower()
    memory_type = _text(row.get("memory_type")).lower()
    # The normalized NVIDIA collector's provider is evidence for a discrete GPU.
    # A model/device name substring is never used to identify a manufacturer.
    kind = ("npu" if declared_type == "npu" else "integrated_gpu" if declared_type in {"integrated", "integrated_gpu"}
            else "apple_silicon" if vendor == "apple" and memory_type == "unified"
            else "discrete_gpu" if declared_type in {"gpu", "discrete", "discrete_gpu"} or (vendor == "nvidia" and memory_type not in {"shared", "unified"})
            else "shared_memory" if memory_type in {"shared", "unified"}
            else "unknown")
    if kind == "npu":
        usable = row.get("runtime_supported") is True
    else:
        usable = row.get("runtime_supported") if isinstance(row.get("runtime_supported"), bool) else None
    memory_type = (memory_type if memory_type in {"dedicated", "shared", "unified"}
                   else "dedicated" if kind == "discrete_gpu" and row.get("vram_total_mib") is not None else "unknown")
    return {"index": _text(row.get("index", index), 64), "name": _text(row.get("name") or "Unidentified device"),
            "manufacturer": vendor, "device_type": kind, "memory_type": memory_type,
            "memory_total_mib": _number(row.get("memory_total_mib", row.get("vram_total_mib"))),
            "memory_used_mib": _number(row.get("memory_used_mib", row.get("vram_used_mib"))),
            "runtime_supported": usable, "source": source,
            "icon_key": "npu" if kind == "npu" else kind if kind != "discrete_gpu" else
                        {"nvidia": "gpu_nvidia", "amd": "gpu_amd", "intel": "gpu_intel"}.get(vendor, "gpu")}


def _host(row, node):
    snapshot = _obj(row.get("snapshot"))
    compute = _obj(snapshot.get("compute"))
    source = "manual" if compute.get("source") == "manual" else "telemetry" if snapshot else "unavailable"
    devices = [_device(item, index, source) for index, item in enumerate(compute.get("accelerators", [])[:_MAX_DEVICES])
               if isinstance(item, dict)] if isinstance(compute.get("accelerators"), list) else []
    cpu = _obj(compute.get("cpu"))
    execution_evidence = _obj(compute.get("execution"))
    execution_mode = execution_evidence.get("mode") if execution_evidence.get("source") in {"telemetry", "manual", "runtime"} else None
    execution_mode = execution_mode if execution_mode in {"cpu_only", "gpu", "hybrid_cpu_gpu", "npu"} else "unknown"
    # CPU availability plus a GPU is not evidence of hybrid inference. Likewise,
    # a missing NVIDIA collector is not evidence of CPU-only inference.
    usable_devices = [device for device in devices if device["device_type"] != "npu" or device["runtime_supported"]]
    kinds = {device["device_type"] for device in usable_devices}
    kind = ("hybrid" if execution_mode == "hybrid_cpu_gpu" else "cpu" if execution_mode == "cpu_only"
            else "multi_gpu" if len([d for d in usable_devices if d["device_type"] in {"discrete_gpu", "integrated_gpu", "apple_silicon"}]) > 1
            else next(iter(kinds)) if len(kinds) == 1 else "mixed" if kinds else "unknown")
    icon = "hybrid" if kind == "hybrid" else "multi_gpu" if kind == "multi_gpu" else "cpu" if kind == "cpu" else usable_devices[0]["icon_key"] if len(usable_devices) == 1 else "unknown"
    locality = _locality(node)
    badges = []
    gpus = sum(d["device_type"] in {"discrete_gpu", "integrated_gpu", "apple_silicon"} for d in usable_devices)
    if gpus > 1:
        badges.append({"kind": "count", "label": f"{gpus} GPUs"})
    if locality == "network":
        badges.append({"kind": "remote", "label": "Network endpoint"})
    if source == "manual":
        badges.append({"kind": "source", "label": "Manually specified"})
    if execution_mode == "hybrid_cpu_gpu":
        badges.append({"kind": "execution", "label": "CPU + GPU offload"})
    if any(d["device_type"] == "npu" and not d["runtime_supported"] for d in devices):
        badges.append({"kind": "unsupported", "label": "NPU runtime support unconfirmed"})
    fresh = _freshness(row, snapshot.get("timestamp"))
    telemetry = _obj(row.get("telemetry"))
    if telemetry.get("reachable") is False and snapshot:
        fresh["state"] = "offline"
    return {"connection_id": _text(node.get("id") or node.get("connection_id"), 128),
            "display_name": _text(node.get("display_name") or node.get("id") or "Inference endpoint"),
            "provider_type": _text(node.get("provider_type") or node.get("provider") or "unknown", 64),
            "runner": _text(node.get("runner") or node.get("provider_type") or "unknown", 64),
            "enabled": node.get("enabled", True) is not False,
            "hardware_kind": kind, "icon_key": icon, "source": source,
            "source_label": "Manually specified" if source == "manual" else "Node telemetry" if source == "telemetry" else "Hardware not reported",
            "freshness": fresh, "remote": locality == "network" if locality != "unknown" else None,
            "locality": locality, "badges": badges, "devices": devices,
            "cpu": {"available": cpu.get("available") is True, "logical_cores": _number(cpu.get("logical_cores"))},
            "memory": {"aggregation": "per_device_only", "devices": [{"index": d["index"], "type": d["memory_type"], "total_mib": d["memory_total_mib"]} for d in devices]},
            "execution": {"mode": execution_mode, "source": _text(execution_evidence.get("source")) if execution_mode != "unknown" else "unavailable"},
            "availability": "reported" if source != "unavailable" and fresh["state"] not in {"offline", "unavailable"} else "stale" if snapshot else "unavailable"}


def summarize_inference_hardware(payload, connections=None):
    """Return bounded public UI data without credentials, raw URLs or log text.

    ``connections`` accepts the existing public NodeRegistry list. Unobserved or
    disabled endpoints stay visible; they never acquire invented hardware. This
    is a pure presentation adapter: no HTTP, subprocesses, writes or providers.
    """
    rows = _obj(payload).get("nodes", [])
    rows = rows if isinstance(rows, list) else []
    by_id = {}
    for row in rows[:_MAX_ENDPOINTS]:
        if not isinstance(row, dict):
            continue
        node = _obj(row.get("node"))
        cid = _text(node.get("id") or node.get("connection_id"), 128)
        if cid and cid not in by_id:
            by_id[cid] = (row, node)
    connections = connections if isinstance(connections, list) else []
    for node in connections[:_MAX_ENDPOINTS]:
        if not isinstance(node, dict):
            continue
        cid = _text(node.get("id") or node.get("connection_id"), 128)
        if cid and cid not in by_id and len(by_id) < _MAX_ENDPOINTS:
            by_id[cid] = ({}, node)
    hosts = [_host(row, node) for row, node in by_id.values()]
    return {"schema_version": SCHEMA_VERSION, "endpoint_count": len(hosts),
            "independent_endpoints": len(hosts) > 1, "hosts": hosts,
            "notes": ["Endpoints are independent; host identity and shared capacity are not inferred.",
                      "Memory is reported per device and is never automatically pooled.",
                      "Hardware presence does not prove runtime support or model residency."]}
