#!/usr/bin/env python3
"""Tests for shared runtime model defaults."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from runtime_config import (
    DEFAULT_MODEL_ASSIGNMENTS,
    DEFAULT_MODEL_QUERY_PLANNER,
    DEFAULT_MODEL_QUERY_PLANNER_FALLBACK,
    DEFAULT_MODEL_QUERY_REPAIR,
    DEFAULT_MODEL_QUERY_WRITER,
    DEFAULT_MODEL_PEER_REVIEWER,
    DEFAULT_MODEL_PEER_REVIEWER_2,
    DEFAULT_MODEL_US_PEER,
    DEFAULT_RUNTIME_ROUTING_MODE,
    DEFAULT_SEMANTIC_DISPOSITION_MODE,
    MODEL_PROFILE_BALANCED,
    MODEL_PROFILE_CUSTOM,
    MODEL_PROFILE_ENV_KEY,
    MODEL_PROFILE_QUALITY,
    QUALITY_MODEL_QUERY_WRITER,
    LEGACY_V14_MODEL_QUERY_PLANNER,
    LEGACY_V14_MODEL_QUERY_WRITER,
    MODEL_ASSIGNMENT_KEYS,
    MODEL_PULL_EXTRA_KEYS,
    _get_config_value,
    apply_model_profile,
    apply_model_family_assignments,
    auto_assign_recommended_model_stack,
    detect_model_profile,
    expected_ollama_models,
    get_model_assignment,
    get_runtime_routing_mode,
    get_semantic_disposition_mode,
    get_env_profile_auto_refresh_enabled,
    get_env_profile_refresh_interval_minutes,
    get_soc_ui_session_remember_timeout_min,
    get_soc_ui_session_timeout_min,
    get_time_semantics_settings,
    is_local_ollama_host,
    model_assignment_readiness,
    model_stack_summary,
    resolve_effective_model_assignments,
    write_env_file,
)


class RuntimeConfigDefaultsTests(unittest.TestCase):
    def test_time_semantics_settings_are_validated_and_bounded(self) -> None:
        with mock.patch.dict(
            os.environ,
            {
                "AGTSMITH_TIMEZONE": "America/New_York",
                "AGTSMITH_WEEK_START": "monday",
                "AGTSMITH_DATE_ORDER": "DMY",
                "AGTSMITH_FISCAL_YEAR_START_MONTH": "4",
                "AGTSMITH_FISCAL_YEAR_LABEL": "end",
            },
            clear=False,
        ):
            settings = get_time_semantics_settings()
        self.assertEqual(settings["timezone"], "America/New_York")
        self.assertEqual(settings["week_start"], 1)
        self.assertEqual(settings["date_order"], "DMY")
        self.assertEqual(settings["fiscal_year_start_month"], 4)

    def test_invalid_time_semantics_settings_fail_validation(self) -> None:
        for name, value in (
            ("AGTSMITH_TIMEZONE", "Not/A_Real_Zone"),
            ("AGTSMITH_WEEK_START", "someday"),
            ("AGTSMITH_DATE_ORDER", "YMD"),
            ("AGTSMITH_FISCAL_YEAR_START_MONTH", "13"),
            ("AGTSMITH_FISCAL_YEAR_LABEL", "middle"),
        ):
            with self.subTest(name=name), mock.patch.dict(
                os.environ,
                {
                    "AGTSMITH_TIMEZONE": "UTC",
                    "AGTSMITH_WEEK_START": "sunday",
                    "AGTSMITH_DATE_ORDER": "MDY",
                    "AGTSMITH_FISCAL_YEAR_START_MONTH": "1",
                    "AGTSMITH_FISCAL_YEAR_LABEL": "end",
                    name: value,
                },
                clear=False,
            ):
                with self.assertRaises(ValueError):
                    get_time_semantics_settings()

    def test_write_env_file_is_atomic_and_owner_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ui_env = Path(tmp) / "ui.env"
            ui_env.write_text("EXISTING=value\n", encoding="utf-8")
            ui_env.chmod(0o644)
            write_env_file({"NEW_SETTING": "enabled"}, ui_env)
            self.assertEqual(ui_env.stat().st_mode & 0o777, 0o600)
            content = ui_env.read_text(encoding="utf-8")
            self.assertIn("EXISTING=value", content)
            self.assertIn("NEW_SETTING=enabled", content)

    def test_recommended_role_tags(self):
        expected = {
            "OLLAMA_MODEL_QUERY_PLANNER": "ministral-3:14b-instruct-2512-q4_K_M",
            "OLLAMA_MODEL_QUERY_PLANNER_FALLBACK": "TechyShishy/ministral-3:3b-reasoning-2512-q4_K_M",
            "OLLAMA_MODEL_QUERY_WRITER": "gemma4:31b-it-q4_K_M",
            "OLLAMA_MODEL_QUERY_REPAIR": "gemma4:31b-it-q4_K_M",
            "OLLAMA_MODEL_EVIDENCE_REVIEWER": "hf.co/fdtn-ai/Foundation-Sec-1.1-8B-Instruct-Q8_0-GGUF:latest",
            "OLLAMA_MODEL_ANALYST_REVIEWER": "TechyShishy/ministral-3:3b-reasoning-2512-q4_K_M",
            "OLLAMA_MODEL_SECURITY_REVIEWER": "hf.co/fdtn-ai/Foundation-Sec-1.1-8B-Instruct-Q8_0-GGUF:latest",
            "OLLAMA_MODEL_PEER_REVIEWER": "gpt-oss:20b",
            "OLLAMA_MODEL_PEER_REVIEWER_2": "gemma4:31b-it-q4_K_M",
            "OLLAMA_MODEL_AGENTIC_CONTINUATION_REVIEWER": "gemma4:31b-it-q4_K_M",
            "OLLAMA_MODEL_FINAL_SUMMARY": "hf.co/fdtn-ai/Foundation-Sec-1.1-8B-Instruct-Q8_0-GGUF:latest"
        }
        self.assertEqual(resolve_effective_model_assignments({}), expected)
        inventory = expected_ollama_models({})
        self.assertEqual(set(inventory), set(expected.values()))
        self.assertEqual(len(inventory), 5)
        self.assertEqual([m for m in inventory if m.startswith("gemma4:")], ["gemma4:31b-it-q4_K_M"])
        custom_peer = {"OLLAMA_MODEL_PEER_REVIEWER_2": "gemma4:31b"}
        self.assertIn("gemma4:31b", expected_ollama_models(custom_peer))
        assigned, _ = auto_assign_recommended_model_stack({}, list(set(expected.values())))
        self.assertEqual(assigned, expected)
        custom = {"OLLAMA_MODEL_QUERY_WRITER": "custom", "OLLAMA_MODEL_PEER_REVIEWER_2": "other"}
        assigned, _ = auto_assign_recommended_model_stack(custom, list(set(expected.values())))
        self.assertEqual(assigned["OLLAMA_MODEL_QUERY_REPAIR"], "custom")
        self.assertEqual(assigned["OLLAMA_MODEL_PEER_REVIEWER_2"], "other")

    def test_legacy_v14_constants_preserved(self) -> None:
        self.assertIn("Qwen3-30B-A3B", LEGACY_V14_MODEL_QUERY_PLANNER)
        self.assertEqual(LEGACY_V14_MODEL_QUERY_WRITER, "deepseek-coder-v2:lite")

    def test_expected_ollama_models_use_recommended_stack(self) -> None:
        models = expected_ollama_models()
        self.assertIn(DEFAULT_MODEL_QUERY_PLANNER, models)
        self.assertIn(DEFAULT_MODEL_QUERY_PLANNER_FALLBACK, models)
        self.assertIn(DEFAULT_MODEL_QUERY_WRITER, models)
        self.assertNotIn(LEGACY_V14_MODEL_QUERY_PLANNER, models)
        self.assertNotIn(LEGACY_V14_MODEL_QUERY_WRITER, models)

    def test_apply_model_family_assignments_mirrors_generation_and_peer(self) -> None:
        values = {
            "OLLAMA_MODEL_QUERY_PLANNER": "planner-model",
            "OLLAMA_MODEL_QUERY_WRITER": "granite4:3b",
            "OLLAMA_MODEL_PEER_REVIEWER": "gemma3:4b",
            "OLLAMA_MODEL_SECURITY_REVIEWER": "review-model",
        }
        expanded = apply_model_family_assignments(values)
        self.assertEqual(expanded["OLLAMA_MODEL_ANALYST_REVIEWER"], "planner-model")
        self.assertEqual(expanded["OLLAMA_MODEL_QUERY_REPAIR"], "granite4:3b")
        self.assertEqual(expanded["OLLAMA_MODEL_PEER_REVIEWER_2"], "gemma3:4b")
        self.assertEqual(expanded["OLLAMA_MODEL_EVIDENCE_REVIEWER"], "review-model")
        self.assertEqual(expanded["OLLAMA_MODEL_FINAL_SUMMARY"], "review-model")

    def test_recommended_stack_resolves_every_runtime_role(self) -> None:
        effective = resolve_effective_model_assignments(DEFAULT_MODEL_ASSIGNMENTS)
        self.assertFalse([key for key in MODEL_ASSIGNMENT_KEYS if not effective.get(key)])
        self.assertEqual(
            effective["OLLAMA_MODEL_ANALYST_REVIEWER"],
            effective["OLLAMA_MODEL_QUERY_PLANNER_FALLBACK"],
        )

    def test_clean_first_run_auto_assigns_installed_recommended_stack(self) -> None:
        installed = list(dict.fromkeys(DEFAULT_MODEL_ASSIGNMENTS.values()))
        assigned, applied = auto_assign_recommended_model_stack({}, installed)
        effective = resolve_effective_model_assignments(assigned)
        self.assertTrue(applied)
        self.assertFalse([key for key in (*MODEL_ASSIGNMENT_KEYS, *MODEL_PULL_EXTRA_KEYS) if not effective.get(key)])
        readiness = model_assignment_readiness(assigned, installed)
        self.assertEqual(readiness["ready_family_count"], 4)
        self.assertTrue(readiness["complete"])

    def test_missing_required_model_keeps_family_incomplete(self) -> None:
        installed = [
            model
            for model in dict.fromkeys(DEFAULT_MODEL_ASSIGNMENTS.values())
            if model != DEFAULT_MODEL_QUERY_PLANNER
        ]
        assigned, _applied = auto_assign_recommended_model_stack({}, installed)
        readiness = model_assignment_readiness(assigned, installed)
        planning = next(family for family in readiness["families"] if family["id"] == "planning")
        self.assertFalse(readiness["complete"])
        self.assertFalse(planning["ready"])
        self.assertIn(DEFAULT_MODEL_QUERY_PLANNER, readiness["missing_models"])

    def test_family_customization_inherits_and_stage_override_wins(self) -> None:
        inherited = resolve_effective_model_assignments(
            {"OLLAMA_MODEL_QUERY_PLANNER": "custom-planner"},
            include_defaults=False,
        )
        self.assertEqual(inherited["OLLAMA_MODEL_ANALYST_REVIEWER"], "custom-planner")
        overridden = resolve_effective_model_assignments(
            {
                "OLLAMA_MODEL_QUERY_PLANNER": "custom-planner",
                "OLLAMA_MODEL_ANALYST_REVIEWER": "specialized-reviewer",
            },
            include_defaults=False,
        )
        self.assertEqual(overridden["OLLAMA_MODEL_ANALYST_REVIEWER"], "specialized-reviewer")

    def test_legacy_partial_config_inherits_new_child_roles(self) -> None:
        legacy = {
            "OLLAMA_MODEL_QUERY_PLANNER": "legacy-planner",
            "OLLAMA_MODEL_QUERY_WRITER": "legacy-writer",
            "OLLAMA_MODEL_PEER_REVIEWER": "legacy-peer",
            "OLLAMA_MODEL_SECURITY_REVIEWER": "legacy-analysis",
        }
        effective = resolve_effective_model_assignments(legacy)
        self.assertEqual(effective["OLLAMA_MODEL_ANALYST_REVIEWER"], "legacy-planner")
        self.assertEqual(effective["OLLAMA_MODEL_QUERY_REPAIR"], "legacy-writer")
        self.assertEqual(effective["OLLAMA_MODEL_PEER_REVIEWER_2"], "legacy-peer")
        self.assertEqual(effective["OLLAMA_MODEL_FINAL_SUMMARY"], "legacy-analysis")

    def test_saved_partial_config_resolves_identically_after_reload(self) -> None:
        model_env = {key: "" for key in (*MODEL_ASSIGNMENT_KEYS, *MODEL_PULL_EXTRA_KEYS)}
        with tempfile.TemporaryDirectory() as tmp:
            ui_env = Path(tmp) / "ui.env"
            write_env_file({"OLLAMA_MODEL_QUERY_PLANNER": "saved-planner"}, ui_env)
            with mock.patch("runtime_config.UI_ENV_PATH", ui_env), mock.patch.dict(os.environ, model_env, clear=False):
                self.assertEqual(
                    get_model_assignment("OLLAMA_MODEL_ANALYST_REVIEWER"),
                    "saved-planner",
                )

    def test_model_stack_summary_counts_core_families(self) -> None:
        summary = model_stack_summary()
        self.assertGreaterEqual(int(summary["unique_tag_count"]), 3)
        self.assertEqual(int(summary["role_count"]), 11)
        self.assertIn(DEFAULT_MODEL_QUERY_PLANNER, summary["core_tags"])
        self.assertEqual(summary["profile"], MODEL_PROFILE_QUALITY)

    def test_quality_profile_uses_normal_writer_and_repair_roles(self) -> None:
        configured = apply_model_profile(
            MODEL_PROFILE_QUALITY,
            {"OLLAMA_MODEL_QUERY_PLANNER": "planner-model"},
        )
        self.assertEqual(configured["OLLAMA_MODEL_QUERY_WRITER"], QUALITY_MODEL_QUERY_WRITER)
        self.assertEqual(configured["OLLAMA_MODEL_QUERY_REPAIR"], QUALITY_MODEL_QUERY_WRITER)
        self.assertEqual(configured["OLLAMA_MODEL_QUERY_PLANNER"], "planner-model")
        self.assertEqual(detect_model_profile(configured), MODEL_PROFILE_QUALITY)

    def test_model_profile_detection_does_not_mislabel_custom_writer(self) -> None:
        configured = {
            "OLLAMA_MODEL_QUERY_WRITER": "custom-writer",
            "OLLAMA_MODEL_QUERY_REPAIR": "custom-repair",
        }
        self.assertEqual(detect_model_profile(configured), MODEL_PROFILE_CUSTOM)

    def test_unknown_model_profile_fails_closed(self) -> None:
        with self.assertRaisesRegex(ValueError, "unsupported_model_profile"):
            apply_model_profile("demo-magic")

    def test_runtime_quality_profile_drives_normal_writer_assignment(self) -> None:
        model_env = {key: "" for key in (*MODEL_ASSIGNMENT_KEYS, *MODEL_PULL_EXTRA_KEYS)}
        model_env[MODEL_PROFILE_ENV_KEY] = MODEL_PROFILE_QUALITY
        model_env["OLLAMA_MODEL_QUERY_WRITER"] = "stale-writer"
        model_env["OLLAMA_MODEL_QUERY_REPAIR"] = "stale-repair"
        with mock.patch.dict(os.environ, model_env, clear=False):
            self.assertEqual(
                get_model_assignment("OLLAMA_MODEL_QUERY_WRITER"),
                QUALITY_MODEL_QUERY_WRITER,
            )
            self.assertEqual(
                get_model_assignment("OLLAMA_MODEL_QUERY_REPAIR"),
                QUALITY_MODEL_QUERY_WRITER,
            )

    def test_runtime_profile_rejects_unknown_value(self) -> None:
        with mock.patch.dict(os.environ, {MODEL_PROFILE_ENV_KEY: "demo-magic"}, clear=False):
            with self.assertRaisesRegex(ValueError, "unsupported_model_profile"):
                get_model_assignment("OLLAMA_MODEL_QUERY_WRITER")

    def test_session_timeout_defaults(self) -> None:
        self.assertEqual(get_soc_ui_session_timeout_min(), "60")
        self.assertEqual(get_soc_ui_session_remember_timeout_min(), "480")

    def test_env_profile_auto_refresh_defaults_on_every_sixty_minutes(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False), mock.patch(
            "runtime_config.parse_env_file", return_value=([], {})
        ):
            os.environ.pop("ENV_PROFILE_AUTO_REFRESH_ENABLED", None)
            os.environ.pop("ENV_PROFILE_REFRESH_INTERVAL_MINUTES", None)
            self.assertTrue(get_env_profile_auto_refresh_enabled())
            self.assertEqual(get_env_profile_refresh_interval_minutes(), 60)

    def test_env_profile_auto_refresh_can_be_disabled(self) -> None:
        with mock.patch.dict(os.environ, {"ENV_PROFILE_AUTO_REFRESH_ENABLED": "0"}):
            self.assertFalse(get_env_profile_auto_refresh_enabled())

    def test_env_profile_refresh_interval_honors_configured_value(self) -> None:
        with mock.patch.dict(os.environ, {"ENV_PROFILE_REFRESH_INTERVAL_MINUTES": "240"}):
            self.assertEqual(get_env_profile_refresh_interval_minutes(), 240)

    def test_env_profile_refresh_interval_falls_back_on_garbage(self) -> None:
        with mock.patch.dict(os.environ, {"ENV_PROFILE_REFRESH_INTERVAL_MINUTES": "not-a-number"}):
            self.assertEqual(get_env_profile_refresh_interval_minutes(), 60)
        with mock.patch.dict(os.environ, {"ENV_PROFILE_REFRESH_INTERVAL_MINUTES": "-5"}):
            self.assertEqual(get_env_profile_refresh_interval_minutes(), 60)

    def test_phase6_runtime_routing_defaults_to_observe(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AGTSMITH_RUNTIME_ROUTING_MODE", None)
            with mock.patch("runtime_config.UI_ENV_PATH", Path("/definitely/missing/ui.env")):
                self.assertEqual(get_runtime_routing_mode(), DEFAULT_RUNTIME_ROUTING_MODE)

    def test_phase6_runtime_routing_accepts_supported_modes_and_rejects_garbage(self) -> None:
        with mock.patch("runtime_config.UI_ENV_PATH", Path("/definitely/missing/ui.env")):
            for value in ("observe", "prefer", "enforce"):
                with self.subTest(value=value), mock.patch.dict(
                    os.environ, {"AGTSMITH_RUNTIME_ROUTING_MODE": value}
                ):
                    self.assertEqual(get_runtime_routing_mode(), value)
            with mock.patch.dict(os.environ, {"AGTSMITH_RUNTIME_ROUTING_MODE": "unsafe"}):
                self.assertEqual(get_runtime_routing_mode(), DEFAULT_RUNTIME_ROUTING_MODE)

    def test_semantic_disposition_rollout_reads_persisted_runtime_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ui_env = Path(tmp) / "ui.env"
            ui_env.write_text(
                "AGTSMITH_SEMANTIC_DISPOSITION_MODE=enforce\n",
                encoding="utf-8",
            )
            with mock.patch("runtime_config.UI_ENV_PATH", ui_env):
                self.assertEqual(get_semantic_disposition_mode(), "enforce")
            ui_env.write_text(
                "AGTSMITH_SEMANTIC_DISPOSITION_MODE=invalid\n",
                encoding="utf-8",
            )
            with mock.patch("runtime_config.UI_ENV_PATH", ui_env):
                self.assertEqual(
                    get_semantic_disposition_mode(),
                    DEFAULT_SEMANTIC_DISPOSITION_MODE,
                )


class RuntimeConfigSecretPreferenceTests(unittest.TestCase):
    def test_prefers_ui_env_when_shell_truncated_mcp_token(self) -> None:
        full_token = "enc:part1=part2=part3=tail"
        truncated = "enc:part1"
        with tempfile.TemporaryDirectory() as tmp:
            ui_env = Path(tmp) / "ui.env"
            ui_env.write_text(f"SPLUNK_LAB_BEARER_TOKEN={full_token}\n", encoding="utf-8")
            with mock.patch("runtime_config.UI_ENV_PATH", ui_env):
                with mock.patch.dict(os.environ, {"SPLUNK_LAB_BEARER_TOKEN": truncated}, clear=False):
                    self.assertEqual(_get_config_value("SPLUNK_LAB_BEARER_TOKEN"), full_token)

    def test_ui_env_always_preferred_for_mcp_token(self) -> None:
        full_token = "enc:part1=part2=part3=tail"
        stale_shell_token = "enc:stale=part2=part3=tail"
        with tempfile.TemporaryDirectory() as tmp:
            ui_env = Path(tmp) / "ui.env"
            ui_env.write_text(f"SPLUNK_LAB_BEARER_TOKEN={full_token}\n", encoding="utf-8")
            with mock.patch("runtime_config.UI_ENV_PATH", ui_env):
                with mock.patch.dict(os.environ, {"SPLUNK_LAB_BEARER_TOKEN": stale_shell_token}, clear=False):
                    self.assertEqual(_get_config_value("SPLUNK_LAB_BEARER_TOKEN"), full_token)

    def test_is_local_ollama_host(self) -> None:
        self.assertTrue(is_local_ollama_host("http://127.0.0.1:11434"))
        self.assertTrue(is_local_ollama_host("http://localhost:11434"))
        self.assertTrue(is_local_ollama_host("http://host.docker.internal:11434"))
        self.assertFalse(is_local_ollama_host("http://192.168.1.50:11434"))


if __name__ == "__main__":
    unittest.main()
