#!/usr/bin/env python3
"""Tests for strict MCP deterministic routing."""

from __future__ import annotations

import unittest

import mcp_deterministic_routing as mdr


class McpDeterministicRoutingTests(unittest.TestCase):
    def test_index_access_question_is_eligible(self) -> None:
        payload = mdr.classify_mcp_deterministic_eligibility("What indexes do I have access to?")
        self.assertTrue(payload["eligible"])
        self.assertEqual(payload["selected_tool"], "splunk_get_indexes")
        self.assertEqual(payload["category"], "index_inventory")

    def test_top_events_question_is_not_eligible(self) -> None:
        payload = mdr.classify_mcp_deterministic_eligibility("Which indexes had the most events in 24h?")
        self.assertFalse(payload["eligible"])
        self.assertIn("disqualified:most events", payload["reason"])

    def test_failed_login_is_not_eligible(self) -> None:
        payload = mdr.classify_mcp_deterministic_eligibility("Show failed login activity in the last 24 hours")
        self.assertFalse(payload["eligible"])

    def test_splunk_version_is_eligible(self) -> None:
        payload = mdr.classify_mcp_deterministic_eligibility("What is the Splunk version?")
        self.assertTrue(payload["eligible"])
        self.assertEqual(payload["selected_tool"], "splunk_get_info")

    def test_list_hosts_is_eligible(self) -> None:
        payload = mdr.classify_mcp_deterministic_eligibility("List hosts in my environment")
        self.assertTrue(payload["eligible"])
        self.assertEqual(payload["selected_tool"], "splunk_get_metadata")

    def test_auto_route_from_assisted(self) -> None:
        pipeline, meta = mdr.resolve_mcp_chat_pipeline("Show indexes available", "assisted")
        self.assertEqual(pipeline, "deterministic")
        self.assertTrue(meta["auto_routed"])

    def test_manual_assisted_not_downgraded(self) -> None:
        pipeline, meta = mdr.resolve_mcp_chat_pipeline("Show failed login activity", "assisted")
        self.assertEqual(pipeline, "assisted")
        self.assertFalse(meta["auto_routed"])

    def test_indexes_with_recent_data_is_not_eligible(self) -> None:
        payload = mdr.classify_mcp_deterministic_eligibility(
            "What indexes had data in the last 15 minutes?"
        )
        self.assertFalse(payload["eligible"])
        self.assertIn("disqualified:", payload["reason"])

    def test_indexes_with_data_volume_requires_llm(self) -> None:
        pipeline, meta = mdr.resolve_mcp_chat_pipeline(
            "What indexes had data in the last 15 minutes?",
            "assisted",
        )
        self.assertEqual(pipeline, "assisted")
        self.assertFalse(meta["auto_routed"])


class ConfiguredIndexCatalogTests(unittest.TestCase):
    def test_configured_names_have_inventory_authority(self):
        for question in ("Which indexes are configured?", "Show the configured indexes in this instance.",
                         "How many indexes are configured in my Splunk environment?"):
            with self.subTest(question=question):
                pipeline, meta = mdr.resolve_mcp_chat_pipeline(question, "assisted")
                self.assertEqual(pipeline, "deterministic")
                self.assertEqual(meta["eligibility"]["selected_tool"], "splunk_get_indexes")

    def test_configured_catalog_cannot_answer_event_activity(self):
        for question in ("Which configured indexes have data in the last hour?",
                         "Which indexes are configured and which Windows event IDs occur most often?",
                         "Which indexes were configured last week?"):
            self.assertFalse(mdr.classify_mcp_deterministic_eligibility(question)["eligible"])

    def test_peer_rows_collapse_only_when_each_supplies_an_index_name(self):
        rows = [{"title":"access","splunk_server":"peer-b"},{"title":"audit","splunk_server":"peer-a"},
                {"title":"access","splunk_server":"peer-a"}]
        self.assertEqual(mdr.index_catalog_names(rows), [{"title":"access"},{"title":"audit"}])
        self.assertIsNone(mdr.index_catalog_names([*rows, {"splunk_server":"peer-c"}]))
        self.assertEqual(mdr.index_catalog_names([]), [])


if __name__ == "__main__":
    raise SystemExit(unittest.main())


def test_index_selects_input_not_ranked_entity():
    from langgraph_minimal_flow import determine_splunk_tool
    from mcp_pipeline_router import resolve_pipeline_route
    questions = [
        "Search the windows index and XmlWinEventLog sourcetype using the fixed time window "
        "earliest=1796063370 latest=1796066970. Extract xml_event_id from _raw using rex with this exact "
        "pattern: <EventID(?:[[:space:]]+[^>]*)?>(?<xml_event_id>[0-9]+)</EventID>. Exclude events where "
        "the extraction found no ID. Return the five most frequent IDs with columns xml_event_id and events. "
        "Sort by event count descending, then by event ID ascending to break ties.",
        "Show available indexes and extract unit_code from each event. Group by unit_code.",
        "Search the greenhouse index and return the most frequent readings.",
        "Show available indexes earliest=1796063370 latest=1796066970.",
    ]
    for question in questions:
        assert determine_splunk_tool(question, 'top_indexes')[0] == 'splunk_run_query', question
        assert resolve_pipeline_route(question, 'assisted', use_edge_llm=False)[0] == 'assisted'
