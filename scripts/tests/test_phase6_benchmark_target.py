from __future__ import annotations

import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import phase6_benchmark_target as target
from scripts.run_phase6_runtime_eval import evaluate


def _ollama(*, reachable: bool = True, installed: list[str] | None = None) -> dict:
    return {
        "reachable": reachable,
        "version": "0.test",
        "models_installed": len(installed or []),
        "installed_models": [{"name": name} for name in (installed or [])],
        "models_loaded": [{"name": "unrelated", "size_vram_bytes": 99_999_999_999}],
    }


def _snapshot(vram_mib: int | None = 6144) -> dict:
    accelerators = [] if vram_mib is None else [
        {"provider": "nvidia", "name": "RTX test", "vram_total_mib": vram_mib}
    ]
    return {
        "node": {"id": "gpu-node", "hostname": "gpu-host", "os": "linux"},
        "compute": {"accelerators": accelerators},
    }


class Phase6BenchmarkTargetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.assignments = {
            "OLLAMA_MODEL_QUERY_PLANNER": "planner",
            "OLLAMA_MODEL_QUERY_WRITER": "writer",
        }

    def test_remote_endpoint_does_not_use_controller_hardware(self) -> None:
        with patch.object(target.OllamaProvider, "collect", return_value=_ollama(installed=["planner", "writer"])), patch.object(
            target, "_registered_snapshot", return_value=(None, "not_configured")
        ), patch.object(target, "expected_models", return_value=self.assignments), patch.object(
            target, "_local_hardware_snapshot", side_effect=AssertionError("remote must not probe controller GPU")
        ):
            report = target.inspect_inference_target("http://192.0.2.20:11434", target_requested=True)
        self.assertEqual(report["qualification"]["status"], target.REMOTE_TARGET_TELEMETRY_REQUIRED)
        self.assertEqual(report["hardware_telemetry_source"], "not_configured")

    def test_unavailable_explicit_remote_target_never_falls_back_to_localhost(self) -> None:
        with patch.object(target.OllamaProvider, "collect", return_value=_ollama(reachable=False)), patch.object(
            target, "_registered_snapshot", return_value=(None, "not_configured")
        ), patch.object(target, "expected_models", return_value=self.assignments):
            report = target.inspect_inference_target("http://192.0.2.21:11434", target_requested=True)
        self.assertEqual(report["ollama_endpoint"], "http://192.0.2.21:11434")
        self.assertEqual(report["qualification"]["status"], target.BENCHMARK_TARGET_UNAVAILABLE)

    def test_model_size_vram_is_not_physical_target_evidence(self) -> None:
        with patch.object(target.OllamaProvider, "collect", return_value=_ollama(installed=["planner", "writer"])), patch.object(
            target, "_registered_snapshot", return_value=(_snapshot(None), "registered_node_agent:gpu-node")
        ), patch.object(target, "expected_models", return_value=self.assignments):
            report = target.inspect_inference_target("http://192.0.2.22:11434", target_requested=True)
        self.assertEqual(report["qualification"]["status"], target.TARGET_NOT_REPRESENTATIVE)
        self.assertEqual(report["hardware"]["accelerators"], [])

    def test_missing_configured_models_blocks_qualified_hardware(self) -> None:
        with patch.object(target.OllamaProvider, "collect", return_value=_ollama(installed=["planner"])), patch.object(
            target, "_registered_snapshot", return_value=(_snapshot(), "registered_node_agent:gpu-node")
        ), patch.object(target, "expected_models", return_value=self.assignments):
            report = target.inspect_inference_target("http://192.0.2.23:11434", target_requested=True)
        self.assertEqual(report["model_availability"]["OLLAMA_MODEL_QUERY_WRITER"], "MISSING")
        self.assertEqual(report["qualification"]["status"], target.TARGET_MODELS_REQUIRED)

    def test_larger_gpu_is_not_a_six_gib_promotion_target(self) -> None:
        with patch.object(target.OllamaProvider, "collect", return_value=_ollama(installed=["planner", "writer"])), patch.object(
            target, "_registered_snapshot", return_value=(_snapshot(12288), "registered_node_agent:gpu-node")
        ), patch.object(target, "expected_models", return_value=self.assignments):
            report = target.inspect_inference_target("http://192.0.2.24:11434", target_requested=True)
        self.assertEqual(report["qualification"]["status"], target.TARGET_NOT_REPRESENTATIVE)

    def test_genuine_six_gib_registered_target_is_ready(self) -> None:
        with patch.object(target.OllamaProvider, "collect", return_value=_ollama(installed=["planner", "writer"])), patch.object(
            target, "_registered_snapshot", return_value=(_snapshot(6144), "registered_node_agent:gpu-node")
        ), patch.object(target, "expected_models", return_value=self.assignments):
            report = target.inspect_inference_target("http://192.0.2.25:11434", target_requested=True)
        self.assertEqual(report["qualification"]["status"], target.TARGET_HARDWARE_READY)
        self.assertEqual(report["hardware"]["accelerators"][0]["physical_vram_mib"], 6144)

    def test_offline_routing_artifact_declares_controller_and_no_target(self) -> None:
        report = evaluate(target_ollama_endpoint="", cases_path=Path("benchmarks/phase6_runtime_cases.json"))
        self.assertIn("controller", report)
        self.assertEqual(report["inference_target"]["qualification"]["status"], "OFFLINE_ROUTING_ONLY")
        self.assertFalse(report["protected_eval21_accessed"])


if __name__ == "__main__":
    unittest.main()
