from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from inference_nodes import InferenceNode, InferenceNodeManager, NodeRegistry, freshness_for, stable_legacy_node_id
from inference_tasks import InferenceTaskTracker


class FakeResponse:
    status_code = 200
    def __init__(self, payload): self.payload = payload
    def json(self): return self.payload


class FakeClient:
    responses = {}
    def __init__(self, *args, **kwargs): pass
    def __enter__(self): return self
    def __exit__(self, *args): return None
    def get(self, url, headers=None):
        value = self.responses[url]
        if isinstance(value, Exception): raise value
        return FakeResponse(value)


def snapshot(node_id):
    return {"schema_version": 1, "telemetry_version": "1", "node": {"id": node_id, "hostname": node_id, "os": "linux", "architecture": "amd64"}, "ollama": {"reachable": True, "models_loaded": []}, "compute": {"cpu": {"available": True, "utilization_pct": 10}, "accelerators": []}, "logs": {"available": True}, "timestamp": datetime.now(timezone.utc).isoformat()}


class InferenceNodeRegistryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); root = Path(self.tmp.name)
        self.registry = NodeRegistry(root / "nodes.json", root / "secrets.json")

    def tearDown(self): self.tmp.cleanup()

    def test_registry_round_trip_masks_secrets(self):
        node = InferenceNode("gpu-a", "GPU A", True, "http://a:11434", "https://a:11435", "secret:gpu-a", ("linux", "nvidia"))
        self.registry.save([node], {"gpu-a": "a-very-long-secret-token-value"})
        loaded = self.registry.get("gpu-a")
        self.assertEqual(loaded.display_name, "GPU A")
        self.assertEqual(self.registry.resolve_secret("secret:gpu-a"), "a-very-long-secret-token-value")
        self.assertNotIn("token", json.dumps(loaded.public_dict()))
        self.assertEqual((Path(self.tmp.name) / "secrets.json").stat().st_mode & 0o777, 0o600)

    def test_stable_legacy_id_ignores_display_name(self):
        self.assertEqual(stable_legacy_node_id("http://host:11434"), stable_legacy_node_id("http://host:11434/"))

    def test_multiple_nodes_one_offline_does_not_affect_other(self):
        nodes = [InferenceNode("a", "A", True, "http://a:11434", "http://a:11435"), InferenceNode("b", "B", True, "http://b:11434", "http://b:11435")]
        self.registry.save(nodes)
        FakeClient.responses = {"http://a:11435/v1/snapshot": snapshot("a"), "http://b:11435/v1/snapshot": RuntimeError("powered_off")}
        def ollama(url, timeout=0): return {"connected": url.startswith("http://a"), "version": "1", "models_installed": 1, "models_loaded": [], "detail": "ok"}
        with mock.patch("inference_nodes.httpx.Client", FakeClient), mock.patch("inference_nodes.probe_ollama_host", side_effect=ollama):
            manager = InferenceNodeManager(self.registry)
            a = manager.refresh_node("a"); b = manager.refresh_node("b")
        self.assertTrue(a["ollama"]["reachable"]); self.assertTrue(a["telemetry"]["reachable"])
        self.assertFalse(b["ollama"]["reachable"]); self.assertFalse(b["telemetry"]["reachable"])

    def test_ollama_without_telemetry_is_valid(self):
        self.registry.save([InferenceNode("cpu", "CPU", True, "http://cpu:11434")])
        with mock.patch("inference_nodes.probe_ollama_host", return_value={"connected": True, "models_loaded": [], "models_installed": 2, "detail": "ok"}):
            state = InferenceNodeManager(self.registry).refresh_node("cpu")
        self.assertTrue(state["ollama"]["reachable"])
        self.assertFalse(state["telemetry"]["configured"])

    def test_freshness_states(self):
        now = datetime.now(timezone.utc)
        self.assertEqual(freshness_for((now - timedelta(seconds=2)).isoformat(), now)["state"], "live")
        self.assertEqual(freshness_for((now - timedelta(seconds=10)).isoformat(), now)["state"], "delayed")
        self.assertEqual(freshness_for((now - timedelta(seconds=30)).isoformat(), now)["state"], "stale")
        self.assertEqual(freshness_for((now - timedelta(minutes=2)).isoformat(), now)["state"], "offline")

    def test_adaptive_polling_and_task_attribution(self):
        self.registry.save([InferenceNode("a", "A", True, "http://a")])
        manager = InferenceNodeManager(self.registry); state = manager._states["a"]
        idle = manager._interval(state); manager.set_active_node("a"); active = manager._interval(state)
        self.assertLess(active, idle)
        tracker = InferenceTaskTracker(); task = tracker.begin(role="evidence_reviewer", model="Foundation-Sec-8B", node_id="a")
        self.assertEqual(tracker.for_node("a")["active"][0]["model"], "Foundation-Sec-8B")
        tracker.finish(task, success=True); self.assertTrue(tracker.for_node("a")["recent"][0]["success"])


if __name__ == "__main__": unittest.main()
