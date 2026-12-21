"""Evidence and boundary tests for the UI-only inference hardware adapter."""
import copy
from datetime import datetime, timedelta, timezone
import json
import unittest

from scripts.inference_hardware_presentation import summarize_inference_hardware


def fixture(devices=None, **compute):
    return {"nodes": [{"node": {"id": "node-a", "display_name": "GPU endpoint", "provider_type": "ollama",
                                 "runner": "ollama", "base_url": "http://127.0.0.1:11434"},
                       "snapshot": {"timestamp": datetime.now(timezone.utc).isoformat(),
                                    "compute": {"cpu": {"available": True, "logical_cores": 16}, "accelerators": devices or [], **compute}},
                       "telemetry": {"reachable": True}}]}


def host(payload):
    return summarize_inference_hardware(payload)["hosts"][0]


class InferenceHardwarePresentationTests(unittest.TestCase):
    def test_vendor_and_device_type_remain_separate(self):
        for vendor, icon in [("nvidia", "gpu_nvidia"), ("amd", "gpu_amd"), ("intel", "gpu_intel")]:
            with self.subTest(vendor=vendor):
                result = host(fixture([{"provider": vendor, "device_type": "discrete_gpu", "name": "Device", "vram_total_mib": 8192}]))
                self.assertEqual(result["icon_key"], icon)
                self.assertEqual(result["devices"][0]["manufacturer"], vendor)
                self.assertEqual(result["devices"][0]["memory_type"], "dedicated")

    def test_vendor_is_not_guessed_from_device_name(self):
        result = host(fixture([{"name": "NVIDIA Custom AMD Intel GPU", "device_type": "gpu"}]))
        self.assertEqual(result["devices"][0]["manufacturer"], "unknown")
        self.assertEqual(result["icon_key"], "gpu")

    def test_integrated_gpu_uses_shared_memory_without_vram_claim(self):
        result = host(fixture([{"provider": "intel", "device_type": "integrated_gpu", "memory_type": "shared", "memory_total_mib": 4096}]))
        self.assertEqual(result["icon_key"], "integrated_gpu")
        self.assertEqual(result["devices"][0]["memory_type"], "shared")

    def test_apple_and_other_unified_memory(self):
        for vendor, icon in [("apple", "apple_silicon"), ("amd", "shared_memory"), ("nvidia", "shared_memory")]:
            with self.subTest(vendor=vendor):
                result = host(fixture([{"provider": vendor, "memory_type": "unified"}]))
                self.assertEqual(result["icon_key"], icon)
                self.assertEqual(result["devices"][0]["memory_type"], "unified")

    def test_explicit_device_type_is_not_overwritten_by_memory_type(self):
        result = host(fixture([{"provider": "amd", "device_type": "discrete_gpu", "memory_type": "shared"}]))
        self.assertEqual(result["devices"][0]["device_type"], "discrete_gpu")
        self.assertEqual(result["devices"][0]["memory_type"], "shared")
        self.assertEqual(result["icon_key"], "gpu_amd")

    def test_cpu_available_does_not_mean_cpu_only(self):
        result = host(fixture())
        self.assertEqual(result["icon_key"], "unknown")
        self.assertEqual(result["execution"]["mode"], "unknown")
        result = host(fixture(execution={"mode": "cpu_only", "source": "runtime"}))
        self.assertEqual(result["icon_key"], "cpu")

    def test_npu_presence_does_not_imply_runtime_support(self):
        result = host(fixture([{"provider": "intel", "device_type": "npu"}]))
        self.assertEqual(result["hardware_kind"], "unknown")
        self.assertFalse(result["devices"][0]["runtime_supported"])
        self.assertIn("NPU runtime support unconfirmed", [badge["label"] for badge in result["badges"]])
        result = host(fixture([{"provider": "intel", "device_type": "npu", "runtime_supported": True}]))
        self.assertEqual(result["icon_key"], "npu")

    def test_multiple_gpus_preserve_per_device_memory(self):
        result = host(fixture([{"provider": "nvidia", "vram_total_mib": 8192}, {"provider": "nvidia", "vram_total_mib": 24576}]))
        self.assertEqual(result["icon_key"], "multi_gpu")
        self.assertIn("2 GPUs", [badge["label"] for badge in result["badges"]])
        self.assertEqual(result["memory"]["aggregation"], "per_device_only")
        self.assertEqual([d["total_mib"] for d in result["memory"]["devices"]], [8192, 24576])
        self.assertNotIn("total_mib", result["memory"])

    def test_hybrid_requires_explicit_execution_evidence(self):
        devices = [{"provider": "nvidia"}]
        self.assertEqual(host(fixture(devices))["execution"]["mode"], "unknown")
        result = host(fixture(devices, execution={"mode": "hybrid_cpu_gpu", "source": "runtime"}))
        self.assertEqual(result["icon_key"], "hybrid")
        self.assertEqual(result["execution"]["mode"], "hybrid_cpu_gpu")
        self.assertEqual(host(fixture(devices, execution={"mode": "hybrid_cpu_gpu"}))["execution"]["mode"], "unknown")

    def test_manual_and_remote_are_explicit_separate_badges(self):
        payload = fixture([{"provider": "nvidia"}], source="manual")
        payload["nodes"][0]["node"]["base_url"] = "https://endpoint.example/v1"
        result = host(payload)
        self.assertEqual(result["source"], "manual")
        self.assertEqual(result["source_label"], "Manually specified")
        self.assertEqual(result["locality"], "network")
        self.assertEqual({b["kind"] for b in result["badges"]}, {"remote", "source"})

    def test_no_hardware_claim_when_endpoint_is_discovered_only(self):
        connection = {"id": "compatible", "provider_type": "openai_compatible", "runner": "vllm", "base_url": "http://server:8000/v1", "model_ids": ["same-model"]}
        result = summarize_inference_hardware({}, [connection])["hosts"][0]
        self.assertEqual(result["icon_key"], "unknown")
        self.assertEqual(result["source"], "unavailable")
        self.assertEqual(result["availability"], "unavailable")
        self.assertEqual(result["runner"], "vllm")

    def test_multiple_endpoints_never_pool_or_merge_hardware(self):
        payload = fixture([{"provider": "nvidia", "vram_total_mib": 8192}])
        second = copy.deepcopy(payload["nodes"][0]); second["node"]["id"] = "node-b"
        payload["nodes"].append(second)
        result = summarize_inference_hardware(payload)
        self.assertTrue(result["independent_endpoints"])
        self.assertEqual(result["endpoint_count"], 2)
        self.assertNotIn("total_memory", result)
        self.assertEqual([h["connection_id"] for h in result["hosts"]], ["node-a", "node-b"])

    def test_disabled_unobserved_connections_remain_visible(self):
        result = summarize_inference_hardware({}, [{"id": "disabled", "enabled": False}])
        self.assertEqual(result["endpoint_count"], 1)
        self.assertFalse(result["hosts"][0]["enabled"])
        self.assertEqual(result["hosts"][0]["availability"], "unavailable")

    def test_stale_or_unreachable_telemetry_not_marked_live(self):
        payload = fixture([{"provider": "nvidia"}]); row = payload["nodes"][0]
        row["snapshot"]["timestamp"] = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        self.assertEqual(host(payload)["availability"], "stale")
        row["snapshot"]["timestamp"] = datetime.now(timezone.utc).isoformat(); row["telemetry"]["reachable"] = False
        self.assertEqual(host(payload)["freshness"]["state"], "offline")

    def test_secrets_urls_and_logs_do_not_escape(self):
        payload = fixture(); row = payload["nodes"][0]
        row["node"].update(base_url="https://user:super-secret@server/v1?api_key=secret", api_key="secret", api_key_secret_ref="secret:key")
        row["snapshot"]["logs"] = {"raw": "private log"}; row["last_error"] = "secret error"
        public = json.dumps(summarize_inference_hardware(payload))
        for forbidden in ["super-secret", "api_key", "private log", "secret error", "https://"]:
            self.assertNotIn(forbidden, public)

    def test_input_is_not_mutated_and_cannot_supply_nonfinite_memory(self):
        payload = fixture([{"provider": "nvidia", "vram_total_mib": float("inf"), "vram_used_mib": -1}]); before = copy.deepcopy(payload)
        result = host(payload)
        self.assertEqual(payload, before)
        self.assertIsNone(result["devices"][0]["memory_total_mib"])
        self.assertIsNone(result["devices"][0]["memory_used_mib"])

    def test_malformed_and_large_payloads_are_bounded(self):
        for payload in [None, [], {"nodes": None}, {"nodes": [None, 3, {}]}]:
            self.assertEqual(summarize_inference_hardware(payload)["hosts"], [])
        self.assertEqual(summarize_inference_hardware({}, {"id": "malformed"})["hosts"], [])
        payload = fixture([{"provider": "nvidia"}] * 100)
        self.assertEqual(len(host(payload)["devices"]), 64)
        nodes = [{"id": str(index)} for index in range(300)]
        self.assertEqual(summarize_inference_hardware({}, nodes)["endpoint_count"], 128)


if __name__ == "__main__":
    unittest.main()
