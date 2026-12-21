#!/usr/bin/env python3
"""Unit tests for field discovery helpers."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from spl_field_discovery import (  # noqa: E402
    _infer_roles_from_fields,
    _live_field_inventory,
    _requested_plan_roles,
    discover_fields_for_plan,
    enrich_field_bind_with_discovery,
    should_run_field_discovery,
)


class SplFieldDiscoveryTests(unittest.TestCase):
    def test_event_sample_does_not_limit_field_inventory_rows(self) -> None:
        rows = [{"field": f"field_{n}", "count": 25} for n in range(173)]
        with patch("minimal_question_to_answer.run_splunk_query_args", return_value={
            "structured": {"results": rows, "total_rows": 173, "truncated": False}
        }) as query:
            fields, error = _live_field_inventory("aws:cloudtrail", ["botsv3"])
        self.assertEqual(error, "")
        self.assertEqual(len(fields), 173)
        arguments = query.call_args.args[0]
        self.assertIn("| head 25 ", arguments["query"])
        self.assertEqual(arguments["row_limit"], 200)

    def test_partial_inventory_keeps_observed_fields_and_incomplete_provenance(self) -> None:
        rows = [{"field": f"field_{n}", "count": 25} for n in range(200)]
        with patch("minimal_question_to_answer.run_splunk_query_args", return_value={
            "structured": {"results": rows, "total_rows": 240, "truncated": True}
        }), patch("spl_field_discovery._sample_raw_snippet") as raw:
            discovery = discover_fields_for_plan(
                "Show events in index=lab sourcetype=custom in the last 24 hours", {},
                profile={"sourcetype_to_indexes": {"custom": ["lab"]}},
                bound={"sourcetype": "custom", "index_expr": "index=lab"},
            )
        self.assertEqual(discovery["source"], "live_mcp_partial")
        self.assertFalse(discovery["inventory_complete"])
        self.assertEqual(discovery["probe_error"], "field_inventory_truncated")
        self.assertEqual(len(discovery["discovered_fields"]), 200)
        raw.assert_not_called()
        bound = enrich_field_bind_with_discovery({}, discovery)
        self.assertEqual(len(bound["field_hints"]), 200)
        self.assertFalse(bound["field_discovery"]["inventory_complete"])
        self.assertEqual(bound["field_discovery"]["probe_error"], "field_inventory_truncated")

    def test_infer_roles_maps_cloudtrail_fields(self) -> None:
        fields = [
            {"field": "eventName", "count": 10},
            {"field": "sourceIPAddress", "count": 8},
            {"field": "userIdentity.arn", "count": 5},
        ]
        roles = _infer_roles_from_fields(fields, intent="aws_cloudtrail_activity")
        self.assertIn("eventName", roles.get("action", []))
        self.assertIn("sourceIPAddress", roles.get("src_ip", []))

    def test_plan_disambiguates_dest_from_host(self) -> None:
        fields = [{"field": "host"}, {"field": "dest"}]
        roles = _infer_roles_from_fields(
            fields,
            requested_roles={"host", "dest_ip"},
        )
        self.assertEqual(roles["host"], ["host"])
        self.assertEqual(roles["dest_ip"], ["dest"])

    def test_auth_without_destination_plan_keeps_dest_host_compatibility(self) -> None:
        roles = _infer_roles_from_fields(
            [{"field": "dest"}],
            intent="linux_auth_failures",
            requested_roles={"host"},
        )
        self.assertEqual(roles["host"], ["dest"])

    def test_requested_roles_ignore_output_aliases(self) -> None:
        roles = _requested_plan_roles(
            {
                "analytical_plan": {
                    "analysis": {
                        "dimensions": ["src_ip"],
                        "measures": [
                            {
                                "name": "dest_values",
                                "function": "values",
                                "field": "dest",
                            }
                        ],
                        "output_fields": ["src_ip", "dest_values"],
                    }
                }
            }
        )
        self.assertEqual(roles, {"src_ip", "dest_ip"})

    def test_question_disambiguates_destination_even_with_canonical_resolver(self) -> None:
        roles = _requested_plan_roles(
            {"analytical_plan": {"analysis": {}}},
            question="Collect host and dest values for each source.",
        )
        self.assertEqual(roles, {"host", "dest_ip"})

    def test_should_run_on_cold_profile(self) -> None:
        bound = {"sourcetype": "auth.log", "field_hints": [], "intent": "linux_auth_failures"}
        profile = {"sourcetype_field_inventory": {"auth.log": {"fields": []}}}
        run, reason = should_run_field_discovery(bound, profile=profile)
        self.assertTrue(run)
        self.assertIn("cold", reason)

    def test_should_skip_when_profile_has_hints(self) -> None:
        bound = {
            "sourcetype": "access_combined",
            "field_hints": ["clientip", "status", "uri_path", "useragent"],
            "intent": "apache_access_top_ips",
        }
        profile = {
            "sourcetype_field_inventory": {
                "access_combined": {
                    "fields": [
                        {"field": "clientip"},
                        {"field": "status"},
                        {"field": "uri_path"},
                        {"field": "useragent"},
                    ]
                }
            }
        }
        run, reason = should_run_field_discovery(bound, profile=profile)
        self.assertFalse(run)
        self.assertEqual(reason, "profile_sufficient")

    def test_enrich_merges_coalesce_hints(self) -> None:
        bound = {"field_hints": ["clientip"]}
        discovery = {
            "discovered_fields": ["clientip", "status"],
            "coalesce_hints": {"src_ip": "clientip"},
            "role_mappings": {"src_ip": ["clientip"]},
            "source": "live_mcp",
            "field_count": 2,
            "roles_satisfied_ratio": 1.0,
            "duration_ms": 100,
        }
        merged = enrich_field_bind_with_discovery(bound, discovery)
        self.assertIn("status", merged.get("field_hints", []))
        self.assertEqual(merged.get("coalesce_hints", {}).get("src_ip"), "clientip")

    def test_raw_probe_preserves_exact_bounded_regex_evidence(self) -> None:
        from spl_field_discovery import _sample_raw_snippet
        exact = "  start\tline\n" + "x" * 400 + " latency=42  "
        events = []
        with patch("minimal_question_to_answer.run_splunk_query_args", return_value={"structured": {"results": [{"_raw": exact}]}}) as runner:
            snippet = _sample_raw_snippet("index=web", "access_combined", raw_events=events)
        self.assertEqual(events, [exact])
        self.assertEqual(snippet, " ".join(exact.split())[:320])
        self.assertEqual(runner.call_count, 1)

    def test_raw_probe_discards_oversize_event_without_partial_evidence(self) -> None:
        from spl_field_discovery import _sample_raw_snippet
        events = []
        with patch("minimal_question_to_answer.run_splunk_query_args", return_value={"structured": {"results": [{"_raw": "x" * 2049}]}}):
            snippet = _sample_raw_snippet("index=web", "access_combined", raw_events=events)
        self.assertEqual(events, [])
        self.assertEqual(len(snippet), 320)

    def test_discovery_uses_question_window_for_inventory_and_raw_probe(self) -> None:
        profile = {
            "sourcetype_to_indexes": {"access_combined": ["web"]},
            "sourcetype_field_inventory": {
                "access_combined": {"fields": []},
            },
        }
        with (
            patch(
                "spl_field_discovery._live_field_inventory",
                return_value=([{"field": "clientip", "count": 2}], ""),
            ) as inventory,
            patch(
                "spl_field_discovery._sample_raw_snippet",
                return_value="clientip=192.0.2.1",
            ) as raw_sample,
        ):
            discovery = discover_fields_for_plan(
                "Show Apache access activity in the last 24 hours",
                {"intent": "apache_access_top_ips"},
                profile=profile,
                bound={
                    "intent": "apache_access_top_ips",
                    "sourcetype": "access_combined",
                    "index_expr": "index=web",
                },
                live_probe=True,
            )

        inventory.assert_called_once_with(
            "access_combined",
            ["web"],
            sample_size=25,
            max_row_limit=200,
            earliest_time="-24h",
            latest_time="now",
        )
        raw_sample.assert_called_once_with(
            'index="web"',
            "access_combined",
            earliest_time="-24h",
            latest_time="now",
            raw_events=[],
        )
        self.assertEqual(discovery["earliest_time"], "-24h")
        self.assertEqual(discovery["latest_time"], "now")


if __name__ == "__main__":
    unittest.main()
