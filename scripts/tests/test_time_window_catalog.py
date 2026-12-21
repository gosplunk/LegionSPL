#!/usr/bin/env python3
"""Contract tests for the authoritative named time-window catalog."""

from __future__ import annotations

import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from spl_query_schema import ALLOWED_TIME_VALUES
from time_window_catalog import (
    TIME_GRAMMAR_DEFINITIONS,
    TIME_WINDOW_CATALOG_VERSION,
    TIME_WINDOW_DEFINITIONS,
    match_named_time_window,
    supported_time_catalog_text,
)


class TimeWindowCatalogTests(unittest.TestCase):
    def test_enterprise_catalog_is_versioned_and_documents_grammar_families(self) -> None:
        self.assertEqual(TIME_WINDOW_CATALOG_VERSION, "2.0")
        families = {item.key for item in TIME_GRAMMAR_DEFINITIONS}
        self.assertEqual(
            families,
            {
                "rolling_duration",
                "completed_unit_bucket",
                "named_month",
                "absolute_date",
                "datetime",
                "fiscal",
            },
        )
        for definition in TIME_GRAMMAR_DEFINITIONS:
            with self.subTest(key=definition.key):
                self.assertTrue(definition.examples)
                self.assertTrue(definition.boundary_semantics)

    def test_keys_and_aliases_are_unique(self) -> None:
        keys = [item.key for item in TIME_WINDOW_DEFINITIONS]
        aliases = [alias for item in TIME_WINDOW_DEFINITIONS for alias in item.aliases]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual(len(aliases), len(set(aliases)))

    def test_every_catalog_alias_resolves_to_its_declared_window(self) -> None:
        for definition in TIME_WINDOW_DEFINITIONS:
            for alias in definition.aliases:
                with self.subTest(key=definition.key, alias=alias):
                    window, reason, keys = match_named_time_window(
                        f"count events {alias}"
                    )
                    self.assertEqual(reason, "")
                    self.assertEqual(
                        window,
                        (definition.earliest, definition.latest),
                    )
                    self.assertIn(definition.key, keys)

    def test_every_catalog_boundary_is_allowed_by_the_plan_schema(self) -> None:
        for definition in TIME_WINDOW_DEFINITIONS:
            with self.subTest(key=definition.key):
                self.assertRegex(definition.earliest, ALLOWED_TIME_VALUES)
                self.assertRegex(definition.latest, ALLOWED_TIME_VALUES)

    def test_conflicting_named_periods_fail_closed(self) -> None:
        window, reason, keys = match_named_time_window(
            "compare today with the previous month"
        )
        self.assertIsNone(window)
        self.assertEqual(reason, "conflicting_time_expressions")
        self.assertEqual(set(keys), {"today", "previous_month"})

    def test_verbose_catalog_includes_meaning_and_boundaries(self) -> None:
        rendered = supported_time_catalog_text()
        for definition in TIME_WINDOW_DEFINITIONS:
            with self.subTest(key=definition.key):
                self.assertIn(definition.key, rendered)
                self.assertIn(definition.definition, rendered)
                self.assertIn(f"earliest_time={definition.earliest}", rendered)
                self.assertIn(f"latest_time={definition.latest}", rendered)


if __name__ == "__main__":
    unittest.main()
