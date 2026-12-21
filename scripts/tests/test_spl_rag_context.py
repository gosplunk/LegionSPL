#!/usr/bin/env python3
"""Tests for intent-scoped SPL RAG context."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from spl_rag_context import build_resolved_domain_hints, build_role_rag_context, build_spl_rag_context


class SplRagContextTests(unittest.TestCase):
    def test_max_chars_is_a_final_packet_limit(self) -> None:
        ctx = build_spl_rag_context(
            "Show failed logins by host in index=linux",
            intent="linux_auth_failures",
            max_chars=700,
        )
        self.assertLessEqual(len(ctx), 700)

    def test_native_writer_delivers_selected_approved_document_text(self) -> None:
        snippet = "[SPL_OFFLINE_DOCS]\nsource=approved-stats\ndc(field) counts distinct values."
        with mock.patch("spl_rag_context.offline_docs_index_available", return_value=True), mock.patch(
            "spl_rag_context.build_offline_docs_context", return_value=snippet
        ) as docs:
            ctx = build_role_rag_context("Count distinct host values", role="writer", max_chars=700)
        docs.assert_called_once()
        self.assertIn(snippet, ctx)
        self.assertLessEqual(len(ctx), 700)

    def test_repair_context_is_narrow_and_bounded(self) -> None:
        ctx = build_role_rag_context(
            "Repair malformed stats SPL for failed logins",
            intent="linux_auth_failures",
            role="repair",
            max_chars=320,
            failure_reason="SPL_PARSE_FAILED:unexpected quote",
        )
        self.assertLessEqual(len(ctx), 320)
        self.assertNotIn("[ENVIRONMENT_PROFILE]", ctx)
        self.assertIn("category=parser", ctx)

    def test_irrelevant_failure_does_not_receive_universal_antipattern_list(self) -> None:
        ctx = build_role_rag_context(
            "Count events",
            role="repair",
            failure_reason="transport unavailable",
            max_chars=320,
        )
        self.assertEqual(ctx, "")

    def test_build_resolved_domain_hints_empty_without_intent(self) -> None:
        self.assertEqual(build_resolved_domain_hints("failed logons", intent=""), "")

    def test_build_spl_rag_context_includes_resolved_domains_when_intent_set(self) -> None:
        profile = {
            "timestamp_utc": "2026-07-28T00:00:00+00:00",
            "indexes": [
                {"index": "linux", "sourcetypes": ["auth.log", "linux_secure"]},
            ],
            "sourcetype_to_indexes": {"auth.log": ["linux"], "linux_secure": ["linux"]},
            "sourcetype_field_inventory": {},
            "index_sourcetype_field_inventory": {
                "linux": {
                    "auth.log": {
                        "interesting_field_examples": [
                            {"field": "user", "sample_values": ["root"], "count": 1}
                        ]
                    }
                }
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            profile_path = Path(tmp) / "profile.json"
            profile_path.write_text(json.dumps(profile), encoding="utf-8")
            with mock.patch("spl_rag_context.SKILLPACK_PATH", Path(tmp) / "missing.json"):
                ctx = build_spl_rag_context(
                    "Show failed SSH login activity in the last 24 hours",
                    intent="linux_auth_failures",
                    max_chars=4000,
                    profile_path=profile_path,
                )
        self.assertIn("[RESOLVED_DOMAINS]", ctx)
        self.assertIn("index=linux", ctx)

    def test_planner_packet_derives_intent_for_scoped_domain_projection(self) -> None:
        profile = {
            "timestamp_utc": "2026-08-20T00:00:00+00:00",
            "indexes": [{"index": "linux", "sourcetypes": ["access_combined"]}],
            "sourcetype_to_indexes": {"access_combined": ["linux"]},
            "sourcetype_field_inventory": {},
            "index_sourcetype_field_inventory": {},
        }
        with tempfile.TemporaryDirectory() as tmp:
            profile_path = Path(tmp) / "profile.json"
            profile_path.write_text(json.dumps(profile), encoding="utf-8")
            ctx = build_role_rag_context(
                "How many POST requests are in my Apache logs?",
                role="planner",
                profile_path=profile_path,
                max_chars=1200,
            )
        self.assertIn("[RESOLVED_DOMAINS]", ctx)
        self.assertIn("index=linux", ctx)


if __name__ == "__main__":
    unittest.main()
