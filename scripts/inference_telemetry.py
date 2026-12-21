#!/usr/bin/env python3
"""Cross-platform, normalized telemetry collectors for inference nodes.

This module contains no controller or UI policy.  It runs on the machine that
owns Ollama and returns a versioned, OS-neutral snapshot.
"""

from __future__ import annotations

import ctypes
import json
import os
import platform
import shlex
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import httpx

from ollama_log_stream import infer_level, redact_secrets, utc_now_iso

SCHEMA_VERSION = 1
TELEMETRY_VERSION = "1.0.0"
MAX_LOG_LINE_CHARS = 16_384
MAX_RECENT_LOG_LINES = 2_000


def safe_float(value: Any) -> float | None:
    text = str(value or "").strip()
    if not text or text.upper() in {"N/A", "[N/A]", "NOT SUPPORTED", "UNKNOWN"}:
        return None
    try:
        return float(text)
    except (TypeError, ValueError):
        return None


def _run(argv: list[str], timeout: float = 6.0) -> tuple[int, str, str]:
    """Run a fixed provider command. argv is constructed from local config only."""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except FileNotFoundError:
        return 127, "", f"command_not_found:{argv[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"


def normalize_ollama_payloads(
    version_payload: Any,
    tags_payload: Any,
    ps_payload: Any,
    *,
    reachable: bool = True,
    detail: str = "ok",
) -> dict[str, Any]:
    tags = tags_payload.get("models", []) if isinstance(tags_payload, dict) else []
    loaded_source = ps_payload.get("models") if isinstance(ps_payload, dict) else None
    loaded_known = bool(reachable) and isinstance(loaded_source, list) and all(
        isinstance(row, dict) and isinstance(row.get("name") or row.get("model"), str)
        and bool((row.get("name") or row.get("model")).strip()) for row in loaded_source
    )
    installed: list[dict[str, Any]] = []
    for row in tags if isinstance(tags, list) else []:
        if not isinstance(row, dict):
            continue
        name = str(row.get("name") or row.get("model") or "").strip()
        if name:
            installed.append({"name": name, "size_bytes": row.get("size")})
    loaded: list[dict[str, Any]] = []
    for row in loaded_source if isinstance(loaded_source, list) else []:
        if not isinstance(row, dict):
            continue
        name = str(row.get("name") or row.get("model") or "").strip()
        if not name:
            continue
        loaded.append(
            {
                "name": name,
                "size_bytes": row.get("size"),
                "size_vram_bytes": row.get("size_vram"),
                "expires_at": row.get("expires_at"),
            }
        )
    version = str(version_payload.get("version", "")) if isinstance(version_payload, dict) else ""
    return {
        "reachable": bool(reachable),
        "version": version,
        "models_installed": len(installed),
        "installed_models": installed,
        "models_loaded": loaded,
        "models_loaded_known": loaded_known,
        "models_loaded_checked_at": utc_now_iso() if loaded_known else "",
        "detail": str(detail or ""),
    }


class OllamaProvider:
    def __init__(self, url: str = "http://127.0.0.1:11434", timeout: float = 5.0) -> None:
        self.url = str(url or "").strip().rstrip("/")
        self.timeout = max(0.2, min(float(timeout), 30.0))

    def collect(self) -> dict[str, Any]:
        if not self.url:
            return normalize_ollama_payloads({}, {}, {}, reachable=False, detail="not_configured")
        try:
            with httpx.Client(timeout=self.timeout) as client:
                version = client.get(f"{self.url}/api/version")
                tags = client.get(f"{self.url}/api/tags")
                loaded = client.get(f"{self.url}/api/ps")
            reachable = any(resp.status_code == 200 for resp in (version, tags, loaded))
            detail = "ok" if version.status_code == 200 else f"version_http_{version.status_code}"
            return normalize_ollama_payloads(
                version.json() if version.status_code == 200 else {},
                tags.json() if tags.status_code == 200 else {},
                loaded.json() if loaded.status_code == 200 else {},
                reachable=reachable,
                detail=detail,
            )
        except Exception as exc:
            return normalize_ollama_payloads(
                {}, {}, {}, reachable=False, detail=f"{type(exc).__name__}:{exc}"
            )


def parse_nvidia_smi_csv(text: str) -> list[dict[str, Any]]:
    accelerators: list[dict[str, Any]] = []
    for line in str(text or "").splitlines():
        parts = [part.strip() for part in line.split(",")]
        if len(parts) < 9:
            continue
        raw_index = parts[0]
        accelerators.append(
            {
                "provider": "nvidia",
                "index": int(raw_index) if raw_index.isdigit() else raw_index,
                "name": parts[1],
                "utilization_pct": safe_float(parts[2]),
                "memory_utilization_pct": safe_float(parts[3]),
                "vram_used_mib": safe_float(parts[4]),
                "vram_total_mib": safe_float(parts[5]),
                "temperature_c": safe_float(parts[6]),
                "power_draw_w": safe_float(parts[7]),
                "uuid": parts[8] or None,
            }
        )
    return accelerators


class NvidiaProvider:
    QUERY_FIELDS = (
        "index,name,utilization.gpu,utilization.memory,memory.used,memory.total,"
        "temperature.gpu,power.draw,uuid"
    )

    def __init__(self, command: list[str] | None = None, timeout: float = 5.0) -> None:
        self.command = list(command or self._detect_command())
        self.timeout = timeout

    @staticmethod
    def _detect_command() -> list[str]:
        configured = os.getenv("AGTSMITH_NODE_NVIDIA_SMI", "").strip()
        if configured:
            return shlex.split(configured)
        found = shutil.which("nvidia-smi")
        if found:
            return [found]
        if os.name == "nt":
            candidate = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "NVIDIA Corporation" / "NVSMI" / "nvidia-smi.exe"
            if candidate.is_file():
                return [str(candidate)]
        return ["nvidia-smi"]

    def collect(self) -> dict[str, Any]:
        executable = self.command[0] if self.command else "nvidia-smi"
        if not (shutil.which(executable) or Path(executable).is_file()):
            return {"available": False, "provider": "none", "reason": "nvidia_smi_not_found", "accelerators": []}
        code, stdout, stderr = _run(
            [*self.command, f"--query-gpu={self.QUERY_FIELDS}", "--format=csv,noheader,nounits"],
            timeout=self.timeout,
        )
        if code != 0:
            return {
                "available": False,
                "provider": "nvidia",
                "reason": redact_secrets((stderr or stdout or f"exit_{code}")[:300]),
                "accelerators": [],
            }
        rows = parse_nvidia_smi_csv(stdout)
        return {
            "available": bool(rows),
            "provider": "nvidia" if rows else "none",
            "reason": "" if rows else "no_gpu_rows",
            "accelerators": rows,
        }


def _linux_cpu_totals(path: str = "/proc/stat") -> tuple[int, int] | None:
    try:
        fields = Path(path).read_text(encoding="utf-8").splitlines()[0].split()
    except (OSError, UnicodeError, IndexError):
        return None
    if len(fields) < 5 or fields[0] != "cpu":
        return None
    try:
        values = [int(value) for value in fields[1:]]
    except ValueError:
        return None
    idle = values[3] + (values[4] if len(values) > 4 else 0)
    return sum(values), idle


def _windows_cpu_totals() -> tuple[int, int] | None:
    if os.name != "nt":
        return None

    class FILETIME(ctypes.Structure):
        _fields_ = [("low", ctypes.c_uint32), ("high", ctypes.c_uint32)]

    idle = FILETIME()
    kernel = FILETIME()
    user = FILETIME()
    try:
        ok = ctypes.windll.kernel32.GetSystemTimes(  # type: ignore[attr-defined]
            ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)
        )
    except Exception:
        return None
    if not ok:
        return None

    def value(item: FILETIME) -> int:
        return (int(item.high) << 32) | int(item.low)

    return value(kernel) + value(user), value(idle)


class CpuProvider:
    def __init__(self, os_name: str | None = None, sample_interval: float = 0.08) -> None:
        self.os_name = str(os_name or platform.system()).strip().lower()
        self.sample_interval = max(0.01, min(float(sample_interval), 0.25))

    def collect(self) -> dict[str, Any]:
        reader: Callable[[], tuple[int, int] | None]
        provider: str
        if self.os_name == "linux":
            reader, provider = _linux_cpu_totals, "linux_proc_stat"
        elif self.os_name == "windows":
            reader, provider = _windows_cpu_totals, "windows_get_system_times"
        else:
            return {"available": False, "provider": "none", "utilization_pct": None, "logical_cores": os.cpu_count(), "reason": "unsupported_os"}
        first = reader()
        if first is None:
            return {"available": False, "provider": provider, "utilization_pct": None, "logical_cores": os.cpu_count(), "reason": "cpu_counters_unavailable"}
        time.sleep(self.sample_interval)
        second = reader()
        if second is None or second[0] <= first[0]:
            return {"available": False, "provider": provider, "utilization_pct": None, "logical_cores": os.cpu_count(), "reason": "cpu_sample_unavailable"}
        total_delta = second[0] - first[0]
        idle_delta = max(0, second[1] - first[1])
        utilization = max(0.0, min(100.0, 100.0 * (total_delta - idle_delta) / total_delta))
        return {
            "available": True,
            "provider": provider,
            "utilization_pct": round(utilization, 1),
            "logical_cores": os.cpu_count() or 1,
            "reason": "",
        }


@dataclass(frozen=True)
class LogProviderConfig:
    mode: str = "auto"
    path: str = ""
    systemd_unit: str = "ollama.service"
    docker_container: str = "ollama"


class LogProvider:
    """Locally configured, bounded Ollama log reader used by the node agent."""

    def __init__(self, config: LogProviderConfig | None = None) -> None:
        self.config = config or LogProviderConfig()
        self.mode, self.detail = self._resolve()

    @staticmethod
    def _default_windows_paths() -> list[Path]:
        candidates: list[Path] = []
        local = os.getenv("LOCALAPPDATA", "").strip()
        if local:
            candidates.extend([Path(local) / "Ollama" / "server.log", Path(local) / "Ollama" / "app.log"])
        return candidates

    def _resolve(self) -> tuple[str, str]:
        mode = self.config.mode.strip().lower() or "auto"
        configured_path = Path(self.config.path).expanduser() if self.config.path else None
        if mode == "file" and configured_path and configured_path.is_file():
            return "file", str(configured_path)
        if mode in {"windows_file", "auto"} and os.name == "nt":
            for candidate in ([configured_path] if configured_path else []) + self._default_windows_paths():
                if candidate and candidate.is_file():
                    return "windows_file", str(candidate)
        if mode in {"systemd", "auto"} and shutil.which("journalctl"):
            code, _out, _err = _run(["journalctl", "-u", self.config.systemd_unit, "-n", "1", "--no-pager"], timeout=3)
            if code == 0:
                return "systemd", self.config.systemd_unit
        if mode in {"docker", "auto"} and shutil.which("docker"):
            code, _out, _err = _run(["docker", "inspect", self.config.docker_container], timeout=3)
            if code == 0:
                return "docker", self.config.docker_container
        if configured_path and configured_path.is_file():
            return "file", str(configured_path)
        return "unavailable", "no_supported_ollama_log_source"

    def command(self, *, tail: int = 200, follow: bool = False) -> list[str] | None:
        tail = max(0, min(int(tail), MAX_RECENT_LOG_LINES))
        if self.mode == "systemd":
            cmd = ["journalctl", "-u", self.detail, "-n", str(tail), "--output=cat", "--no-pager"]
            if follow:
                cmd.insert(3, "-f")
            return cmd
        if self.mode == "docker":
            return ["docker", "logs", *( ["-f"] if follow else []), "--tail", str(tail), self.detail]
        return None

    def recent(self, *, tail: int = 200, level: str = "", grep: str = "") -> list[dict[str, Any]]:
        tail = max(0, min(int(tail), MAX_RECENT_LOG_LINES))
        lines: list[str] = []
        if self.mode in {"file", "windows_file"}:
            try:
                with Path(self.detail).open("r", encoding="utf-8", errors="replace") as handle:
                    lines = handle.readlines()[-tail:]
            except OSError:
                lines = []
        else:
            command = self.command(tail=tail, follow=False)
            if command:
                code, stdout, _stderr = _run(command, timeout=8)
                if code == 0:
                    lines = stdout.splitlines()
        entries: list[dict[str, Any]] = []
        wanted_level = str(level or "").strip().lower()
        wanted_grep = str(grep or "").strip().lower()
        for raw in lines:
            line = redact_secrets(str(raw).rstrip("\r\n")[:MAX_LOG_LINE_CHARS])
            entry_level = infer_level(line)
            if wanted_level and wanted_level != "all" and entry_level != wanted_level:
                continue
            if wanted_grep and wanted_grep not in line.lower():
                continue
            entries.append({"line": line, "level": entry_level, "ts": utc_now_iso()})
        return entries[-tail:]

    def status(self) -> dict[str, Any]:
        return {"available": self.mode != "unavailable", "provider": self.mode, "detail": self.detail}


def build_snapshot(
    *,
    node_id: str,
    display_name: str = "",
    ollama_provider: OllamaProvider | None = None,
    gpu_provider: NvidiaProvider | None = None,
    cpu_provider: CpuProvider | None = None,
    log_provider: LogProvider | None = None,
) -> dict[str, Any]:
    ollama = (ollama_provider or OllamaProvider()).collect()
    gpu = (gpu_provider or NvidiaProvider()).collect()
    cpu = (cpu_provider or CpuProvider()).collect()
    logs = (log_provider or LogProvider()).status()
    now = utc_now_iso()
    return {
        "schema_version": SCHEMA_VERSION,
        "telemetry_version": TELEMETRY_VERSION,
        "node": {
            "id": str(node_id),
            "display_name": str(display_name or node_id),
            "hostname": platform.node(),
            "os": platform.system().lower() or "unknown",
            "os_release": platform.release(),
            "architecture": platform.machine().lower() or "unknown",
        },
        "ollama": ollama,
        "compute": {
            "cpu": cpu,
            "accelerators_available": bool(gpu.get("available")),
            "accelerator_provider": gpu.get("provider", "none"),
            "accelerator_reason": gpu.get("reason", ""),
            "accelerators": gpu.get("accelerators", []),
        },
        "logs": logs,
        "timestamp": now,
    }


def validate_snapshot(snapshot: Any) -> tuple[bool, str]:
    if not isinstance(snapshot, dict):
        return False, "snapshot_not_object"
    if snapshot.get("schema_version") != SCHEMA_VERSION:
        return False, "unsupported_schema_version"
    for key in ("node", "ollama", "compute", "logs"):
        if not isinstance(snapshot.get(key), dict):
            return False, f"missing_{key}"
    node_id = str(snapshot["node"].get("id", "")).strip()
    if not node_id:
        return False, "missing_node_id"
    accelerators = snapshot["compute"].get("accelerators", [])
    if not isinstance(accelerators, list):
        return False, "accelerators_not_array"
    if not str(snapshot.get("timestamp", "")).strip():
        return False, "missing_timestamp"
    # Round-trip verifies the controller can safely serialize the normalized contract.
    try:
        json.dumps(snapshot, allow_nan=False)
    except (TypeError, ValueError):
        return False, "snapshot_not_json_safe"
    return True, "ok"
