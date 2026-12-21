#!/usr/bin/env python3
"""Regression tests for Splunk Web handoff URL resolution."""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

_LINKS_PARSE_ENV_FILE = None
_LINKS_WRITE_ENV_FILE = None
_LINKS_GET_SPLUNK_BASE_URL = None
_LINKS_GET_SPLUNK_MCP_URL = None


def _read_env(path: Path) -> tuple[list[str], dict[str, str]]:
    lines = Path(path).read_text().splitlines() if Path(path).exists() else []
    values = dict(line.split("=", 1) for line in lines if "=" in line and not line.startswith("#"))
    return lines, values


def _write_env(updates: dict[str, str], path: Path) -> None:
    _lines, values = _read_env(path)
    values.update(updates)
    Path(path).write_text("\n".join(f"{key}={value}" for key, value in values.items()) + "\n")


# Reuse the current complete, offline UI import boundary instead of obsolete
# partial orchestration stubs. No real Splunk/model implementation is imported.
from scripts.tests.test_web_ui_layout import wus

_LINKS_PARSE_ENV_FILE = _read_env
_LINKS_WRITE_ENV_FILE = _write_env
_LINKS_GET_SPLUNK_BASE_URL = lambda: "https://127.0.0.1:8089"
_LINKS_GET_SPLUNK_MCP_URL = lambda: ""


class SplunkLinkResolutionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._old_ui_env_path = wus.UI_ENV_PATH
        self._old_cache = dict(wus._SPLUNK_WEB_BASE_CACHE)
        self._old_parse_env_file = wus.parse_env_file
        self._old_write_env_file = wus.write_env_file
        self._old_get_splunk_base_url = wus.get_splunk_base_url
        self._old_get_splunk_mcp_url = wus.get_splunk_mcp_url
        wus.parse_env_file = _LINKS_PARSE_ENV_FILE
        wus.write_env_file = _LINKS_WRITE_ENV_FILE
        wus.get_splunk_base_url = _LINKS_GET_SPLUNK_BASE_URL
        wus.get_splunk_mcp_url = _LINKS_GET_SPLUNK_MCP_URL
        self._tmpdir = tempfile.TemporaryDirectory()
        wus.UI_ENV_PATH = Path(self._tmpdir.name) / "ui.env"
        wus._SPLUNK_WEB_BASE_CACHE.clear()

    def tearDown(self) -> None:
        wus.UI_ENV_PATH = self._old_ui_env_path
        wus.parse_env_file = self._old_parse_env_file
        wus.write_env_file = self._old_write_env_file
        wus.get_splunk_base_url = self._old_get_splunk_base_url
        wus.get_splunk_mcp_url = self._old_get_splunk_mcp_url
        wus._SPLUNK_WEB_BASE_CACHE.clear()
        wus._SPLUNK_WEB_BASE_CACHE.update(self._old_cache)
        self._tmpdir.cleanup()

    def test_explicit_splunk_web_url_is_used_without_probe(self) -> None:
        wus.write_env_file(
            {
                "SPLUNK_BASE_URL": "https://10.1.2.3:8089",
                "SPLUNK_WEB_URL": "https://splunk-web.example.local:9443",
            },
            wus.UI_ENV_PATH,
        )
        self.assertEqual(
            wus._splunk_search_url_base(),
            "https://splunk-web.example.local:9443/en-US/app/search/search",
        )

    def test_explicit_full_app_context_and_proxy_prefix_are_preserved(self) -> None:
        for configured, expected in [
            ("https://web.example:9443/en-GB/app/security_suite/search", "https://web.example:9443/en-GB/app/security_suite/search"),
            ("https://web.example/splunk", "https://web.example/splunk/en-US/app/search/search"),
        ]:
            with self.subTest(configured=configured):
                wus.write_env_file({"SPLUNK_WEB_URL": configured}, wus.UI_ENV_PATH)
                self.assertEqual(wus._splunk_search_url_base(), expected)

    def test_unsafe_explicit_browser_configuration_has_no_link(self) -> None:
        for configured in [
            "javascript:alert(1)", "https://name:secret@web.example:8000",
            "https://web.example:8000/?token=secret", "https://web.example:8000/#token",
            "https://web.example:8089", "https://web.example/services/mcp",
            "https://web.example/%73ervices/mcp", "https://[invalid", "https://web.example:bad",
            "https://web.example/with space", "https://web.example\\services/mcp",
        ]:
            with self.subTest(configured=configured):
                wus.write_env_file({"SPLUNK_WEB_URL": configured}, wus.UI_ENV_PATH)
                self.assertEqual(wus._splunk_search_url_base(), "")

    def test_auto_detect_prefers_https_then_http_on_same_host(self) -> None:
        wus.write_env_file(
            {
                "SPLUNK_BASE_URL": "https://splunk-web.example.local:8089",
            },
            wus.UI_ENV_PATH,
        )

        requested: list[str] = []
        orig_urlopen = wus.urllib.request.urlopen

        class _FakeResponse:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        def fake_urlopen(req, timeout=0, context=None):
            candidate = req.full_url.removesuffix("/en-US/account/login")
            requested.append(candidate)
            if candidate == "http://splunk-web.example.local:8000":
                return _FakeResponse()
            raise OSError("unreachable")

        try:
            wus.urllib.request.urlopen = fake_urlopen
            self.assertEqual(
                wus._splunk_search_url_base(),
                "http://splunk-web.example.local:8000/en-US/app/search/search",
            )
        finally:
            wus.urllib.request.urlopen = orig_urlopen
        self.assertEqual(
            requested[:2],
            [
                "https://splunk-web.example.local:8000",
                "http://splunk-web.example.local:8000",
            ],
        )

    def test_auto_detect_uses_mcp_host_when_base_missing(self) -> None:
        detected = wus._auto_detect_splunk_web_url(
            {
                "SPLUNK_MCP_URL": "https://splunk-mcp.example.local:8089/services/mcp",
            }
        )
        self.assertEqual(detected, "")
        orig_probe = wus._probe_splunk_web_candidate
        try:
            wus._probe_splunk_web_candidate = lambda candidate: candidate == "https://splunk-mcp.example.local:8000"
            detected = wus._auto_detect_splunk_web_url(
                {
                    "SPLUNK_MCP_URL": "https://splunk-mcp.example.local:8089/services/mcp",
                }
            )
        finally:
            wus._probe_splunk_web_candidate = orig_probe
        self.assertEqual(detected, "https://splunk-mcp.example.local:8000")


if __name__ == "__main__":
    unittest.main()
