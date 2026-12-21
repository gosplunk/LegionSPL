"""Public-only tests for configured-model live benchmark plumbing."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from public_adversarial_live_runtime import (  # noqa: E402
    LIVE_INFRASTRUCTURE_UNAVAILABLE,
    canonical_model_tag,
    freeze_live_baseline,
    preflight_live_ollama,
    resolve_installed_model,
    resolve_live_endpoint,
)


class _Response:
    def __init__(self, status_code: int, payload: dict[str, object]) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self) -> dict[str, object]:
        return self._payload


class _Client:
    def __init__(self, *, responses: dict[str, _Response] | None = None, error: Exception | None = None, **_kwargs: object) -> None:
        self.responses = responses or {}
        self.error = error
        self.urls: list[str] = []

    def __enter__(self) -> "_Client":
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def get(self, url: str) -> _Response:
        self.urls.append(url)
        if self.error:
            raise self.error
        return self.responses[url.rsplit("/", 1)[-1]]

    def post(self, url: str, **_kwargs: object) -> _Response:
        self.urls.append(url)
        if self.error:
            raise self.error
        return self.responses[url.rsplit("/", 1)[-1]]


class PublicAdversarialLiveRuntimeTests(unittest.TestCase):
    def test_explicit_remote_endpoint_has_highest_precedence(self) -> None:
        with patch.dict(os.environ, {"OLLAMA_HOST": "http://127.0.0.1:11434"}):
            resolved = resolve_live_endpoint("http://192.0.2.40:11434/")
        self.assertEqual(resolved, {
            "endpoint": "http://192.0.2.40:11434",
            "source": "cli_target_ollama_endpoint",
        })

    def test_endpoint_rejects_credentials_and_non_http_schemes(self) -> None:
        for endpoint in ("file:///tmp/socket", "http://user:secret@example.test:11434"):
            with self.subTest(endpoint=endpoint), self.assertRaisesRegex(ValueError, "target_ollama_endpoint_invalid"):
                resolve_live_endpoint(endpoint)

    def test_canonical_tag_matching_is_exact_except_implicit_latest(self) -> None:
        installed = [{"name": "granite4", "digest": "abc", "size": 12}]
        self.assertEqual(canonical_model_tag("GRANITE4:latest"), "granite4")
        result = resolve_installed_model("granite4:latest", installed)
        self.assertEqual(result["availability"], "AVAILABLE_CANONICAL_EQUIVALENT")
        self.assertEqual(result["resolved_model"], "granite4")
        self.assertEqual(
            resolve_installed_model("granite4:8b", installed)["availability"],
            "MISSING",
        )

    def test_preflight_does_not_retry_localhost_after_explicit_remote_failure(self) -> None:
        client = _Client(error=TimeoutError("synthetic timeout"))
        roles = {
            "planner": {
                "configured_model": "planner:1",
                "runtime_resolved_model": "planner:1",
                "resolved_model": "",
                "availability": "NOT_EVALUATED",
            }
        }
        with patch("public_adversarial_live_runtime.httpx.Client", return_value=client):
            result = preflight_live_ollama(
                {"endpoint": "http://192.0.2.40:11434", "source": "cli_target_ollama_endpoint"},
                roles,
                ["planner"],
            )
        self.assertEqual(result["status"], LIVE_INFRASTRUCTURE_UNAVAILABLE)
        self.assertFalse(result["endpoint_reachable"])
        self.assertEqual(client.urls, ["http://192.0.2.40:11434/api/version"])
        self.assertNotIn("127.0.0.1", json.dumps(result))

    def test_valid_api_with_missing_required_model_is_not_accuracy_ready(self) -> None:
        client = _Client(responses={
            "version": _Response(200, {"version": "test"}),
            "tags": _Response(200, {"models": [{"name": "unused:latest", "digest": "d", "size": 1}]}),
            "chat": _Response(400, {"error": "model is required"}),
        })
        roles = {
            "planner": {"configured_model": "planner:1", "runtime_resolved_model": "planner:1", "resolved_model": "", "availability": "NOT_EVALUATED"},
            "unused": {"configured_model": "unused:latest", "runtime_resolved_model": "unused:latest", "resolved_model": "", "availability": "NOT_EVALUATED"},
        }
        with patch("public_adversarial_live_runtime.httpx.Client", return_value=client):
            result = preflight_live_ollama(
                {"endpoint": "http://models.example:11434", "source": "test"},
                roles,
                ["planner"],
            )
        self.assertTrue(result["endpoint_reachable"])
        self.assertTrue(result["version_api_valid"])
        self.assertTrue(result["model_list_api_valid"])
        self.assertTrue(result["chat_api_valid"])
        self.assertFalse(result["available"])
        self.assertEqual(result["missing_models"], ["planner:1"])
        self.assertFalse(roles["unused"]["required_for_live_slice"])

    def test_tcp_reachable_but_invalid_ollama_api_is_infrastructure_failure(self) -> None:
        client = _Client(responses={
            "version": _Response(404, {"error": "not ollama"}),
            "tags": _Response(200, {"unexpected": []}),
            "chat": _Response(404, {"error": "not ollama"}),
        })
        roles = {
            "planner": {
                "configured_model": "planner:1",
                "runtime_resolved_model": "planner:1",
                "resolved_model": "",
                "availability": "NOT_EVALUATED",
            }
        }
        with patch("public_adversarial_live_runtime.httpx.Client", return_value=client):
            result = preflight_live_ollama(
                {"endpoint": "http://models.example:11434", "source": "test"},
                roles,
                ["planner"],
            )
        self.assertTrue(result["endpoint_reachable"])
        self.assertFalse(result["available"])
        self.assertEqual(result["status"], LIVE_INFRASTRUCTURE_UNAVAILABLE)
        self.assertIn(result["reason"], {"model_list_schema_invalid", "ollama_api_surface_invalid"})

    def test_unused_missing_model_does_not_block_required_surface(self) -> None:
        client = _Client(responses={
            "version": _Response(200, {"version": "test"}),
            "tags": _Response(200, {"models": [{"name": "planner:1", "digest": "d", "size": 1}]}),
            "chat": _Response(400, {"error": "model is required"}),
        })
        roles = {
            "planner": {"configured_model": "planner:1", "runtime_resolved_model": "planner:1", "resolved_model": "", "availability": "NOT_EVALUATED"},
            "unused": {"configured_model": "unused:1", "runtime_resolved_model": "unused:1", "resolved_model": "", "availability": "NOT_EVALUATED"},
        }
        with patch("public_adversarial_live_runtime.httpx.Client", return_value=client):
            result = preflight_live_ollama(
                {"endpoint": "http://models.example:11434", "source": "test"},
                roles,
                ["planner"],
            )
        self.assertTrue(result["available"])
        self.assertEqual(roles["planner"]["availability"], "AVAILABLE_EXACT")
        self.assertEqual(roles["unused"]["availability"], "MISSING")

    def test_baseline_is_write_once_and_never_written_for_infrastructure_failure(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "baseline.json"
            unavailable = freeze_live_baseline(
                {"restoration_verdict": LIVE_INFRASTRUCTURE_UNAVAILABLE},
                target,
            )
            self.assertFalse(unavailable["written"])
            self.assertFalse(target.exists())
            report = {
                "restoration_verdict": "PASS_VALID_LIVE_BASELINE",
                "benchmark_view": "ADJUDICATED_PUBLIC_CHALLENGE_REVISION_3",
                "corpus_sha256": "c" * 64,
                "code_revision": "deadbeef",
                "adjudication": {"revision_chain": {"revision_3": {"artifact_sha256": "a" * 64}}},
                "live_configured_model_evidence": {
                    "endpoint": "http://models.example:11434",
                    "endpoint_source": "cli_target_ollama_endpoint",
                    "model_role_map": {},
                },
                "live_generation_settings": {"temperature": 0, "seed": 17},
                "live_case_population": {},
                "live_model_summary": {},
                "summary": {},
                "cases": [],
            }
            first = freeze_live_baseline(report, target)
            second = freeze_live_baseline(report, target)
            self.assertTrue(first["written"])
            self.assertFalse(second["written"])
            payload = target.read_text(encoding="utf-8")
            self.assertNotIn("secret", payload.casefold())
            self.assertIn("ADJUDICATED_PUBLIC_CHALLENGE_REVISION_3", payload)


if __name__ == "__main__":
    unittest.main()
