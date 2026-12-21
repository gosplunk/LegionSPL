from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request

from inference_node_agent import AgentConfig, LogProviderConfig, create_server


class InferenceNodeAgentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.config = AgentConfig(
            node_id="test-node",
            display_name="Test Node",
            listen_host="127.0.0.1",
            listen_port=0,
            auth_token="this-is-a-long-enough-test-token",
            ollama_url="http://127.0.0.1:1",
            gpu_mode="auto",
            cpu_mode="auto",
            log_config=LogProviderConfig(mode="file", path="/definitely/missing"),
        )
        cls.server = create_server(cls.config)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.server.server_close(); cls.thread.join(timeout=2)

    def request(self, path, *, token=True, method="GET"):
        headers = {"Authorization": f"Bearer {self.config.auth_token}"} if token else {}
        return urllib.request.urlopen(urllib.request.Request(self.base + path, headers=headers, method=method), timeout=5)

    def test_missing_and_invalid_tokens_are_rejected(self):
        for headers in ({}, {"Authorization": "Bearer wrong"}):
            with self.assertRaises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(urllib.request.Request(self.base + "/v1/health", headers=headers), timeout=5)
            self.assertEqual(caught.exception.code, 401)

    def test_health_and_snapshot_contract(self):
        with self.request("/v1/health") as response:
            health = json.loads(response.read())
        with self.request("/v1/snapshot") as response:
            snapshot = json.loads(response.read())
        self.assertEqual(health["node_id"], "test-node")
        self.assertEqual(snapshot["schema_version"], 1)
        self.assertEqual(snapshot["node"]["id"], "test-node")

    def test_api_has_no_command_execution(self):
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self.request("/run-command", method="POST")
        self.assertEqual(caught.exception.code, 405)
        self.assertNotIn("exec", json.loads(caught.exception.read()).get("error", ""))

    def test_non_loopback_requires_strong_token(self):
        config = AgentConfig("n", "N", "0.0.0.0", 11435, "short", "http://127.0.0.1:11434", "auto", "auto", LogProviderConfig())
        with self.assertRaises(ValueError):
            config.validate()


if __name__ == "__main__":
    unittest.main()
