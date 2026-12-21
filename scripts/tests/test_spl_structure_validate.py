#!/usr/bin/env python3
"""Unit tests for SPL structure validation."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from spl_structure_validate import validate_structure  # noqa: E402


class SplStructureValidateTests(unittest.TestCase):
    def test_rejects_platform_mix(self) -> None:
        profile = {
            "sourcetype_to_indexes": {
                "XmlWinEventLog:Security": ["wineventlog"],
                "auth.log": ["os"],
            }
        }
        query = 'search index=main sourcetype="XmlWinEventLog:Security" auth.log failed'
        ok, reason = validate_structure(query, intent="failed_logins", profile=profile)
        self.assertFalse(ok)
        self.assertEqual(reason, "platform_mix_windows_linux")

    def test_accepts_valid_linux_query(self) -> None:
        profile = {"sourcetype_to_indexes": {"linux_secure": ["os"]}}
        query = 'search index=os sourcetype="linux_secure" failed | stats count by host'
        ok, reason = validate_structure(query, intent="failed_logins", profile=profile)
        self.assertTrue(ok)
        self.assertEqual(reason, "structure_ok")

    def test_accepts_read_only_tstats_generating_query(self) -> None:
        query = "| tstats count where index=* NOT index=_* by index | sort - count"
        ok, reason = validate_structure(query, intent="top_indexes", profile={})
        self.assertTrue(ok)
        self.assertEqual(reason, "structure_ok")

    def test_http_delete_literal_is_not_a_destructive_command(self) -> None:
        query = 'search index=web method="DELETE" | stats count'
        ok, reason = validate_structure(query, intent="apache_access_top_ips")
        self.assertTrue(ok, reason)
        blocked, blocked_reason = validate_structure(
            "search index=web | delete",
            intent="custom_query",
        )
        self.assertFalse(blocked)
        self.assertEqual(blocked_reason, "blocked_command")

    def test_unverified_sourcetype_is_blocked_without_claiming_it_was_invented(self) -> None:
        profile = {"sourcetype_to_indexes": {"linux_secure": ["os"]}}
        query = 'search index=main sourcetype="totally_made_up" | stats count'
        ok, reason = validate_structure(query, profile=profile)
        self.assertFalse(ok)
        self.assertEqual(reason, "unverified_sourcetype:candidate:totally_made_up")

    def test_unverified_explicit_sourcetype_retains_original_request_provenance(self) -> None:
        profile = {"sourcetype_to_indexes": {"linux_secure": ["os"]}}
        query = 'search index=fixture sourcetype="Unseen:ExactCase" | stats count'
        ok, reason = validate_structure(
            query, profile=profile,
            question='Count events in index=fixture sourcetype="Unseen:ExactCase".',
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "unverified_sourcetype:explicit_request:Unseen:ExactCase")
        # A model replacement with different spelling is not the user literal.
        changed_ok, changed_reason = validate_structure(
            query.replace('Unseen:ExactCase', 'unseen:exactcase'), profile=profile,
            question='Count events in index=fixture sourcetype="Unseen:ExactCase".',
        )
        self.assertFalse(changed_ok)
        self.assertEqual(changed_reason, "unverified_sourcetype:candidate:unseen:exactcase")

    def test_accepts_sourcetype_at_parenthesized_clause_boundary(self) -> None:
        profile = {
            "sourcetype_to_indexes": {
                "auth.log": ["linux"],
                "auth-too_small": ["linux"],
                "syslog": ["linux"],
            }
        }
        query = (
            "search index=linux "
            "(sourcetype=auth.log OR sourcetype=auth-too_small OR sourcetype=syslog) "
            '"Failed password" | stats count by host'
        )
        ok, reason = validate_structure(query, intent="linux_auth_failures", profile=profile)
        self.assertTrue(ok)
        self.assertEqual(reason, "structure_ok")

    def test_cross_platform_mix_allowed(self) -> None:
        query = 'search index=linux sourcetype="auth.log" failed | append [search index=windows sourcetype="XmlWinEventLog" EventCode=4625] | stats count'
        ok, reason = validate_structure(
            query,
            intent="failed_login_activity",
            question="Show failed login evidence on windows and linux today.",
        )
        self.assertTrue(ok, reason)


if __name__ == "__main__":
    unittest.main()
