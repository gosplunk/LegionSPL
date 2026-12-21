from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from inference_telemetry import (
    CpuProvider,
    LogProvider,
    LogProviderConfig,
    NvidiaProvider,
    OllamaProvider,
    build_snapshot,
    normalize_ollama_payloads,
    parse_nvidia_smi_csv,
    validate_snapshot,
)


class StaticProvider:
    def __init__(self, payload):
        self.payload = payload

    def collect(self):
        return self.payload


class InferenceTelemetryTests(unittest.TestCase):
    def test_ollama_version_tags_and_ps_normalize(self):
        payload = normalize_ollama_payloads(
            {"version": "0.11.4"},
            {"models": [{"name": "granite4:3b", "size": 12}]},
            {"models": [{"name": "granite4:3b", "size": 12, "size_vram": 8, "expires_at": "soon"}]},
        )
        self.assertTrue(payload["reachable"])
        self.assertEqual(payload["models_installed"], 1)
        self.assertEqual(payload["models_loaded"][0]["size_vram_bytes"], 8)

    def test_nvidia_parser_supports_multiple_rows_and_na(self):
        rows = parse_nvidia_smi_csv(
            "0, RTX 4070, 68, 73, 8450, 12288, 64, 151.2, GPU-a\n"
            "1, Tesla T4, N/A, 20, 100, 15360, N/A, N/A, GPU-b\n"
        )
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["provider"], "nvidia")
        self.assertIsNone(rows[1]["utilization_pct"])
        self.assertIsNone(rows[1]["power_draw_w"])

    def test_missing_nvidia_smi_degrades_cleanly(self):
        with mock.patch("inference_telemetry.shutil.which", return_value=None), mock.patch("inference_telemetry.Path.is_file", return_value=False):
            payload = NvidiaProvider(command=["missing-nvidia-smi"]).collect()
        self.assertFalse(payload["available"])
        self.assertEqual(payload["accelerators"], [])

    def test_linux_and_windows_cpu_sampling(self):
        with mock.patch("inference_telemetry._linux_cpu_totals", side_effect=[(100, 40), (200, 60)]):
            linux = CpuProvider(os_name="linux", sample_interval=0.01).collect()
        with mock.patch("inference_telemetry._windows_cpu_totals", side_effect=[(100, 20), (200, 40)]):
            windows = CpuProvider(os_name="windows", sample_interval=0.01).collect()
        self.assertEqual(linux["utilization_pct"], 80.0)
        self.assertEqual(windows["utilization_pct"], 80.0)

    def test_unavailable_cpu_is_safe(self):
        with mock.patch("inference_telemetry._linux_cpu_totals", return_value=None):
            payload = CpuProvider(os_name="linux").collect()
        self.assertFalse(payload["available"])

    def test_cpu_only_and_multi_gpu_snapshots_are_valid(self):
        base_ollama = StaticProvider(normalize_ollama_payloads({}, {"models": []}, {"models": []}))
        cpu = StaticProvider({"available": True, "provider": "mock", "utilization_pct": 12.5, "logical_cores": 8, "reason": ""})
        logs = mock.Mock()
        logs.status.return_value = {"available": False, "provider": "unavailable", "detail": "none"}
        no_gpu = StaticProvider({"available": False, "provider": "none", "reason": "not_found", "accelerators": []})
        cpu_snapshot = build_snapshot(node_id="cpu-node", ollama_provider=base_ollama, gpu_provider=no_gpu, cpu_provider=cpu, log_provider=logs)
        self.assertEqual(validate_snapshot(cpu_snapshot), (True, "ok"))
        two_gpu = StaticProvider({"available": True, "provider": "nvidia", "reason": "", "accelerators": parse_nvidia_smi_csv("0, A, 1, 2, 3, 4, 5, 6, a\n1, B, 1, 2, 3, 4, 5, 6, b")})
        gpu_snapshot = build_snapshot(node_id="gpu-node", ollama_provider=base_ollama, gpu_provider=two_gpu, cpu_provider=cpu, log_provider=logs)
        self.assertEqual(len(gpu_snapshot["compute"]["accelerators"]), 2)
        self.assertEqual(validate_snapshot(gpu_snapshot), (True, "ok"))

    def test_windows_and_linux_host_shape_is_os_neutral(self):
        provider = StaticProvider({"available": False, "provider": "none", "reason": "", "accelerators": []})
        cpu = StaticProvider({"available": False, "provider": "none", "utilization_pct": None})
        ollama = StaticProvider(normalize_ollama_payloads({}, {}, {}, reachable=False))
        logs = mock.Mock(); logs.status.return_value = {"available": False, "provider": "unavailable"}
        for os_name in ("Windows", "Linux"):
            with mock.patch("inference_telemetry.platform.system", return_value=os_name):
                snapshot = build_snapshot(node_id=os_name.lower(), ollama_provider=ollama, gpu_provider=provider, cpu_provider=cpu, log_provider=logs)
            self.assertEqual(snapshot["node"]["os"], os_name.lower())
            self.assertEqual(validate_snapshot(snapshot), (True, "ok"))

    def test_file_logs_are_bounded_filtered_and_redacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ollama.log"
            path.write_text("info ready\nerror token=super-secret-value failed\n", encoding="utf-8")
            logs = LogProvider(LogProviderConfig(mode="file", path=str(path)))
            rows = logs.recent(tail=20, level="error")
        self.assertEqual(len(rows), 1)
        self.assertIn("[REDACTED_TOKEN]", rows[0]["line"])


if __name__ == "__main__":
    unittest.main()
