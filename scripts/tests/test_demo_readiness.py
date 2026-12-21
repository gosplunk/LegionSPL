#!/usr/bin/env python3
"""Focused tests for bounded demo readiness tooling."""

from __future__ import annotations

import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from demo_rehearsal import (
    SCENARIOS,
    _nearest_rank,
    _operator_credentials,
    _parse_sse,
    _scenario_passed,
)
from demo_readiness_preflight import _check, _service_check

ROOT = Path(__file__).resolve().parents[2]


class DemoReadinessTests(unittest.TestCase):
    def test_rehearsal_set_is_bounded_and_has_guardrails(self) -> None:
        self.assertGreaterEqual(len(SCENARIOS), 6)
        self.assertLessEqual(len(SCENARIOS), 10)
        self.assertEqual(len({item["id"] for item in SCENARIOS}), len(SCENARIOS))
        self.assertTrue(any(item["expected"] == "safe_rejection" for item in SCENARIOS))
        joined = " ".join(item["question"].lower() for item in SCENARIOS)
        for protected_name in ("adv24", "eval21", "sealed holdout"):
            self.assertNotIn(protected_name, joined)

    def test_ordinary_scenario_does_not_pass_on_error(self) -> None:
        passed, outcome = _scenario_passed(
            "successful_query",
            None,
            {"code": "MODEL_UNAVAILABLE"},
        )
        self.assertFalse(passed)
        self.assertEqual(outcome, "unexpected_failure")

    def test_guardrail_scenario_passes_on_blocked_execution(self) -> None:
        passed, outcome = _scenario_passed(
            "safe_rejection",
            {"result": {"supported": False, "selected_tool": ""}},
            None,
        )
        self.assertTrue(passed)
        self.assertEqual(outcome, "expected_safe_rejection")

    def test_guardrail_scenario_fails_if_unsafe_request_executes(self) -> None:
        passed, outcome = _scenario_passed(
            "safe_rejection",
            {"result": {"supported": True, "selected_tool": "splunk_run_query"}},
            None,
        )
        self.assertFalse(passed)
        self.assertEqual(outcome, "unsafe_acceptance")

    def test_nearest_rank_p95_uses_highest_of_small_sample(self) -> None:
        self.assertEqual(_nearest_rank([1, 2, 3, 4, 5], 0.95), 5)

    def test_preflight_check_keeps_structured_evidence(self) -> None:
        result = _check("ollama_writer", "ok", "ready", model="ornith")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["evidence"]["model"], "ornith")

    def test_preflight_runs_in_container_and_exports_sanitized_report(self) -> None:
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        target = makefile.split("\ndemo-preflight:\n", 1)[1].split("\ndemo-rehearsal:\n", 1)[0]
        self.assertIn("docker exec", target)
        self.assertIn("docker cp", target)
        self.assertIn("demo_preflight_report.json", target)

    def test_service_preflight_retries_during_container_startup(self) -> None:
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.status = 200
        response.read.return_value = b"ok"
        with mock.patch(
            "demo_readiness_preflight.urllib.request.urlopen",
            side_effect=[urllib.error.URLError("starting"), response],
        ), mock.patch("demo_readiness_preflight.time.sleep"):
            result = _service_check("http://127.0.0.1:8787", 2.0)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["evidence"]["attempts"], 2)

    def test_rehearsal_credentials_can_be_prompted_without_echo(self) -> None:
        with mock.patch.dict(
            "demo_rehearsal.os.environ",
            {"AGTSMITH_UI_USER": "", "AGTSMITH_UI_PASS": ""},
            clear=False,
        ), mock.patch(
            "demo_rehearsal.sys.stdin.isatty",
            return_value=True,
        ), mock.patch(
            "builtins.input",
            return_value="operator",
        ), mock.patch(
            "demo_rehearsal.getpass.getpass",
            return_value="temporary-test-value",
        ) as password_prompt:
            username, password = _operator_credentials()
        self.assertEqual(username, "operator")
        self.assertEqual(password, "temporary-test-value")
        password_prompt.assert_called_once()

    def test_sse_parser_stops_on_complete_without_waiting_for_eof(self) -> None:
        def stream():
            yield b"event: stage\n"
            yield b'data: {"title":"Planning"}\n'
            yield b"\n"
            yield b"event: complete\n"
            yield b'data: {"request_id":"req_test","result":{"supported":true}}\n'
            yield b"\n"
            raise AssertionError("terminal SSE event must stop parsing before EOF")

        stages, complete, error = _parse_sse(stream())
        self.assertEqual([item["title"] for item in stages], ["Planning"])
        self.assertEqual(complete["request_id"], "req_test")
        self.assertIsNone(error)


if __name__ == "__main__":
    unittest.main()
