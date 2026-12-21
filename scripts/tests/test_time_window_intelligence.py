#!/usr/bin/env python3
"""Unit tests for natural-language and Splunk-style time window parsing."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
import unittest
from unittest.mock import patch
from zoneinfo import ZoneInfo

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from question_intelligence import (
    TimeSemanticsProfile,
    apply_question_time_window,
    describe_supported_time_windows,
    infer_time_window,
    infer_time_window_details,
    question_has_explicit_relative_window,
    question_requests_all_time,
    spl_time_values_equivalent,
)
from minimal_question_to_answer import normalize_splunk_execution_time_args


class TimeWindowIntelligenceTests(unittest.TestCase):
    def _assert_window(self, question: str, earliest: str, latest: str = "now") -> None:
        got_e, got_l = infer_time_window(question)
        self.assertEqual(got_e, earliest, msg=f"earliest mismatch for: {question!r}")
        self.assertEqual(got_l, latest, msg=f"latest mismatch for: {question!r}")

    def test_verbose_catalog_documents_boundary_semantics(self) -> None:
        catalog = describe_supported_time_windows(verbose=True)
        for expected in (
            "current_week",
            "previous_week",
            "month to date",
            "Rolling durations accept",
            "RFC3339 offsets",
            "Every interval is half-open",
        ):
            self.assertIn(expected, catalog)

    def test_civil_clock_ranges_share_one_anchored_utc_window(self) -> None:
        anchor = datetime(2026, 12, 7, 17, 30, tzinfo=timezone.utc)
        east = TimeSemanticsProfile(timezone_name="America/New_York")
        west = TimeSemanticsProfile(timezone_name="America/Los_Angeles")
        for question, profile, day in (
            ("What was our average Enphase voltage on Dec 2 from noon to 1 pm Eastern?", west, 2),
            ("dec 02 from noon till 1pm", east, 2),
            ("Dec 2 between 12 and 1 pm Eastern", west, 2),
            ("yesterday from noon to 1", east, 6),
        ):
            with self.subTest(question=question):
                result = infer_time_window_details(question, profile=profile, now=anchor)
                self.assertTrue(result.supported, result.explanation)
                self.assertEqual(result.timezone_name, "America/New_York")
                self.assertEqual(result.earliest, f"2026-12-{day:02}T17:00:00Z")
                self.assertEqual(result.latest, f"2026-12-{day:02}T18:00:00Z")
                self.assertIn("12:00 EST", result.explanation)

    def test_retrospective_year_and_dst_calendar_bounds(self) -> None:
        anchor = datetime(2027, 1, 1, 18, tzinfo=timezone.utc)
        profile = TimeSemanticsProfile(timezone_name="America/New_York")
        for question, start, end in (
            ("on Dec 2", "2026-12-02T05:00:00Z", "2026-12-03T05:00:00Z"),
            ("on Mar 8", "2026-03-08T05:00:00Z", "2026-03-09T04:00:00Z"),
            ("on Nov 1", "2026-11-01T04:00:00Z", "2026-11-02T05:00:00Z"),
            ("on Jul 2 from noon to 1 Eastern", "2026-07-02T16:00:00Z", "2026-07-02T17:00:00Z"),
            ("in the last hour", "-1h", "now"),
        ):
            with self.subTest(question=question):
                result = infer_time_window_details(question, profile=profile, now=anchor)
                self.assertTrue(result.supported, result.explanation)
                self.assertEqual((result.earliest, result.latest), (start, end))

    def test_conflicting_and_ambiguous_civil_times_have_no_dispatch_bounds(self) -> None:
        profile = TimeSemanticsProfile(timezone_name="America/New_York")
        anchor = datetime(2026, 12, 7, 17, tzinfo=timezone.utc)
        for question, reason in (
            ("on Dec 2 from 8 to 9", "clock_period_ambiguous"),
            ("on Nov 1 from 1:30 am to 3 am", "local_datetime_ambiguous"),
            ("on Mar 8 from 2:30 am to 4 am", "local_datetime_nonexistent"),
            ("on Dec 2 from noon to 1 pm and yesterday", "conflicting_time_expressions"),
        ):
            with self.subTest(question=question):
                result = infer_time_window_details(question, profile=profile, now=anchor)
                self.assertEqual((result.reason, result.earliest, result.latest), (reason, "", ""))

    def test_relative_counts(self) -> None:
        cases = (
            ("failed logons in the last 7 days", "-7d"),
            ("activity within the last 15 minutes", "-15m"),
            ("alerts over the last 2 hours", "-2h"),
            ("events during the last 3 weeks", "-3w"),
            ("Which indexes have data in the last week?", "-1w"),
            ("signins for the past hour", "-1h"),
            ("audit logs in the last minute", "-1m"),
        )
        for question, earliest in cases:
            with self.subTest(question=question):
                self._assert_window(question, earliest)

    def test_expanded_named_and_relative_catalog(self) -> None:
        cases = (
            ("last month activity", "-1mon", "now"),
            ("year to date alerts", "@y", "now"),
            ("signins for the last 6 months", "-6mon", "now"),
            ("traffic 45 days ago", "-45d@d", "-44d@d"),
            ("since 30 days ago", "-30d", "now"),
            ("from 2 hours ago", "-2h", "now"),
            ("which indexes have data in the month?", "-1mon", "now"),
            ("events in the current hour", "@h", "now"),
            ("events month to date", "@mon", "now"),
            ("events qtd", "@q", "now"),
            ("events this year", "@y", "now"),
            ("events during the previous week", "-7d@w0", "@w0"),
            ("events in the last calendar month", "-1mon@mon", "@mon"),
            ("events in the prior quarter", "-1q@q", "@q"),
            ("events during the previous year", "-1y@y", "@y"),
            ("events the day before yesterday", "-2d@d", "-1d@d"),
            ("events since yesterday", "-1d@d", "now"),
            ("events before today", "0", "@d"),
        )
        for question, earliest, latest in cases:
            with self.subTest(question=question):
                inferred = infer_time_window_details(question)
                self.assertTrue(inferred.explicit)
                self.assertTrue(inferred.supported)
                self.assertEqual((inferred.earliest, inferred.latest), (earliest, latest))

    def test_colloquial_near_time_does_not_confuse_ordinary_prose(self) -> None:
        about_errors = infer_time_window_details(
            "Is splunkd complaining about errors today?"
        )
        self.assertTrue(about_errors.supported)
        self.assertEqual((about_errors.earliest, about_errors.latest), ("@d", "now"))

        right_now = infer_time_window_details(
            "Who is getting denied by the firewall right now?"
        )
        self.assertTrue(right_now.supported)
        self.assertEqual((right_now.earliest, right_now.latest), ("-15m", "now"))
        self.assertEqual(right_now.semantic_kind, "rolling")
        self.assertEqual(right_now.original_phrase, "right now")

    def test_calendar_relative_v1_preserves_native_splunk_boundaries(self) -> None:
        cases = (
            ("failed logons today", "@d", "now"),
            ("today's 404 responses", "@d", "now"),
            ("activity yesterday", "-1d@d", "@d"),
            ("yesterday's failed logins", "-1d@d", "@d"),
            ("Did I have any failed logins this week?", "@w0", "now"),
            ("authentication failures during the current week", "@w0", "now"),
        )
        for question, earliest, latest in cases:
            with self.subTest(question=question):
                inferred = infer_time_window_details(question)
                self.assertTrue(inferred.explicit)
                self.assertTrue(inferred.supported)
                self.assertEqual((inferred.earliest, inferred.latest), (earliest, latest))

    def test_calendar_relative_values_in_literal_context_are_not_time_intent(self) -> None:
        for question in (
            'field="today"',
            "status=yesterday",
            "filename today",
            "keyword yesterday",
            "identifier_contains_yesterday",
            'window="this week"',
            "field current week",
        ):
            with self.subTest(question=question):
                inferred = infer_time_window_details(question)
                self.assertFalse(inferred.explicit)
                self.assertTrue(inferred.supported)

    def test_calendar_relative_conflicts_and_extensions_fail_closed(self) -> None:
        cases = (
            "events tomorrow",
            "events today at 3 PM",
            "events yesterday morning",
            "events today UTC",
            "events today America/New_York",
            "events today in the last 24 hours",
            "events yesterday on 2026-08-27",
            "events today between 2026-08-27T10:00:00Z and 2026-08-27T11:00:00Z",
            "events today and yesterday",
            "events this week and today",
            "events today vs yesterday",
        )
        for question in cases:
            with self.subTest(question=question):
                inferred = infer_time_window_details(question)
                self.assertTrue(inferred.explicit)
                self.assertFalse(inferred.supported)

    def test_calendar_relative_semantics_are_not_fixed_24_hour_durations(self) -> None:
        self.assertFalse(spl_time_values_equivalent("@d", "-24h"))
        self.assertFalse(spl_time_values_equivalent("-1d@d", "-24h"))
        self.assertFalse(spl_time_values_equivalent("-1d@d", "-1d"))
        self.assertFalse(spl_time_values_equivalent("@w0", "-7d"))

        zone = ZoneInfo("America/New_York")
        spring_start = datetime(2026, 3, 8, tzinfo=zone)
        spring_end = datetime(2026, 3, 9, tzinfo=zone)
        fall_start = datetime(2026, 11, 1, tzinfo=zone)
        fall_end = datetime(2026, 11, 2, tzinfo=zone)
        self.assertEqual(
            int((spring_end.timestamp() - spring_start.timestamp()) / 3600),
            23,
        )
        self.assertEqual(
            int((fall_end.timestamp() - fall_start.timestamp()) / 3600),
            25,
        )

    def test_date_only_absolute_anchors_remain_supported(self) -> None:
        self._assert_window("events since 2024-06-01", "2024-06-01")
        self._assert_window("alerts since 6/1/2024", "2024-06-01")

    def test_iso_single_day_is_an_inclusive_exclusive_boundary(self) -> None:
        cases = (
            ("events on 2026-08-27", "2026-08-27", "2026-08-28"),
            ("events on 2025-12-31", "2025-12-31", "2026-01-01"),
            ("events on 2024-02-29", "2024-02-29", "2024-03-01"),
        )
        for question, earliest, latest in cases:
            with self.subTest(question=question):
                self._assert_window(question, earliest, latest)

    def test_utc_datetime_ranges_preserve_exact_instants(self) -> None:
        cases = (
            (
                "events between 2026-08-27T10:00:00Z and 2026-08-27T14:00:00Z",
                "2026-08-27T10:00:00Z",
                "2026-08-27T14:00:00Z",
            ),
            (
                "events from 2026-08-27T23:30:00Z to 2026-08-28T00:15:00Z",
                "2026-08-27T23:30:00Z",
                "2026-08-28T00:15:00Z",
            ),
            (
                "events between 2025-12-31T23:59:59Z and 2026-01-01T00:00:01Z",
                "2025-12-31T23:59:59Z",
                "2026-01-01T00:00:01Z",
            ),
            (
                "events between 2024-02-29T10:00:00Z and 2024-02-29T11:00:00Z",
                "2024-02-29T10:00:00Z",
                "2024-02-29T11:00:00Z",
            ),
        )
        for question, earliest, latest in cases:
            with self.subTest(question=question):
                self._assert_window(question, earliest, latest)

    def test_one_sided_utc_datetime_boundaries_preserve_exact_instants(self) -> None:
        cases = (
            (
                "events since 2026-08-27T10:00:00Z",
                "2026-08-27T10:00:00Z",
                "now",
            ),
            (
                "events before 2026-08-27T14:00:00Z",
                "0",
                "2026-08-27T14:00:00Z",
            ),
            (
                "events until 2024-02-29T16:30:00Z",
                "0",
                "2024-02-29T16:30:00Z",
            ),
            (
                "events since 2025-12-31T23:59:59Z",
                "2025-12-31T23:59:59Z",
                "now",
            ),
        )
        for question, earliest, latest in cases:
            with self.subTest(question=question):
                self._assert_window(question, earliest, latest)

    def test_iso_date_shape_without_time_grammar_is_not_time_intent(self) -> None:
        for question in (
            "version=2026-08-27",
            "build=2026-08-27",
            "id=2026-08-27",
            "filename=2026-08-27",
            "event_id=2026-08-27T10:00:00Z",
        ):
            with self.subTest(question=question):
                inferred = infer_time_window_details(question)
                self.assertFalse(inferred.explicit)
                self.assertTrue(inferred.supported)

    def test_single_day_conflicts_and_non_v1_forms_fail_closed(self) -> None:
        cases = (
            "events on 2026-02-30",
            "events on 2026-13-01",
            "events on 2026-04-31",
            "events on 2026-08-27 in the last 24 hours",
            "events on 2026-08-27 between 2026-08-01 and 2026-08-10",
            "events on 2026-08-27 and on 2026-08-28",
            "events on 2026-08-27 at 3 PM",
            "events on 2026-08-27 UTC",
            "events on or around 2026-08-27",
            "events 2026-08-27 compared with 2026-08-26",
            "events last Monday",
            "events next Friday",
            "events on 27/08/2026",
        )
        for question in cases:
            with self.subTest(question=question):
                inferred = infer_time_window_details(question)
                self.assertTrue(inferred.explicit)
                self.assertFalse(inferred.supported)

    def test_utc_datetime_invalid_forms_and_conflicts_fail_closed(self) -> None:
        cases = (
            "events between 2026-02-30T10:00:00Z and 2026-08-27T14:00:00Z",
            "events between 2026-08-27T25:00:00Z and 2026-08-27T14:00:00Z",
            "events between 2026-08-27T10:61:00Z and 2026-08-27T14:00:00Z",
            "events between 2026-08-27T10:00:61Z and 2026-08-27T14:00:00Z",
            "events between 2026-08-27T14:00:00Z and 2026-08-27T10:00:00Z",
            "events between 2026-08-27T10:00:00Z and 2026-08-27T10:00:00Z",
            "events between 2026-08-27T10:00:00 EST and 2026-08-27T14:00:00 EST",
            "events after 2026-08-27T10:00:00Z",
            "events since 2026-02-30T10:00:00Z",
            "events since 2026-08-27T10:00:00Z and before 2026-08-27T14:00:00Z",
            "events between 10 AM and 2 PM",
            "events between 2026-08-27T10:00:00Z and 2026-08-27T14:00:00Z in the last 4 hours",
            "events on 2026-08-27 between 2026-08-27T10:00:00Z and 2026-08-27T14:00:00Z",
        )
        for question in cases:
            with self.subTest(question=question):
                inferred = infer_time_window_details(question)
                self.assertTrue(inferred.explicit)
                self.assertFalse(inferred.supported)

    def test_enterprise_time_v2_public_matrix(self) -> None:
        matrix_path = Path(__file__).resolve().parents[2] / "benchmarks" / "time_window_v2_oracles.json"
        matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
        default_profile = matrix["default_profile"]
        fixed_now = datetime.fromisoformat(
            matrix["default_now"].replace("Z", "+00:00")
        )
        weekdays = {
            "sunday": 0,
            "monday": 1,
            "tuesday": 2,
            "wednesday": 3,
            "thursday": 4,
            "friday": 5,
            "saturday": 6,
        }
        for case in matrix["cases"]:
            with self.subTest(case=case["id"]):
                raw_profile = {**default_profile, **case.get("profile", {})}
                raw_week = str(raw_profile["week_start"]).casefold()
                profile = TimeSemanticsProfile(
                    timezone_name=str(raw_profile["timezone"]),
                    week_start=weekdays.get(raw_week, int(raw_week) if raw_week.isdigit() else 0),
                    date_order=str(raw_profile["date_order"]),
                    fiscal_year_start_month=int(raw_profile["fiscal_year_start_month"]),
                    fiscal_year_label=str(raw_profile["fiscal_year_label"]),
                )
                inferred = infer_time_window_details(
                    case["question"],
                    profile=profile,
                    now=fixed_now,
                )
                repeated = infer_time_window_details(
                    case["question"],
                    profile=profile,
                    now=fixed_now,
                )
                self.assertEqual(inferred.to_dict(), repeated.to_dict())
                self.assertEqual(inferred.supported, case["supported"])
                self.assertEqual(inferred.explicit, case["explicit"])
                for key in ("earliest", "latest", "reason"):
                    if key in case:
                        self.assertEqual(getattr(inferred, key), case[key])
                if inferred.explicit:
                    self.assertTrue(
                        inferred.supported or inferred.reason,
                        "explicit time must resolve or fail with a stable reason",
                    )

    def test_named_month_offset_and_profile_examples_are_exact(self) -> None:
        fixed_now = datetime(2026, 9, 8, 17, tzinfo=timezone.utc)
        monday = TimeSemanticsProfile(
            timezone_name="UTC",
            week_start=1,
        )
        cases = (
            ("last three days", "-3d", "now"),
            ("two weeks ago", "-2w@w1", "-1w@w1"),
            ("February of last year", "2025-02-01", "2025-03-01"),
            ("last February", "2025-02-01", "2025-03-01"),
            ("In Februrary of last year", "2025-02-01", "2025-03-01"),
            ("events on August 27, 2026", "2026-08-27", "2026-08-28"),
            (
                "events from 2026-08-27T10:00:00-04:00 to 2026-08-27T14:00:00-04:00",
                "2026-08-27T14:00:00Z",
                "2026-08-27T18:00:00Z",
            ),
        )
        for question, earliest, latest in cases:
            with self.subTest(question=question):
                inferred = infer_time_window_details(
                    question,
                    profile=monday,
                    now=fixed_now,
                )
                self.assertTrue(inferred.supported, inferred.reason)
                self.assertEqual((inferred.earliest, inferred.latest), (earliest, latest))

    def test_dst_local_wall_time_fails_closed_when_not_unique(self) -> None:
        profile = TimeSemanticsProfile(timezone_name="America/New_York")
        for question, expected_reason in (
            (
                "events from 2025-11-02T01:30:00 to 2025-11-02T02:30:00",
                "local_datetime_ambiguous",
            ),
            (
                "events from 2026-03-08T02:30:00 to 2026-03-08T03:30:00",
                "local_datetime_nonexistent",
            ),
        ):
            with self.subTest(question=question):
                inferred = infer_time_window_details(question, profile=profile)
                self.assertFalse(inferred.supported)
                self.assertEqual(inferred.reason, expected_reason)

    def test_date_only_bounds_are_normalized_for_splunk_execution(self) -> None:
        original = {
            "query": "search index=main | stats count",
            "earliest_time": "2025-02-01",
            "latest_time": "2025-03-01",
            "row_limit": 10,
        }
        with patch(
            "minimal_question_to_answer.load_time_semantics_profile",
            return_value=TimeSemanticsProfile(
                timezone_name="America/New_York"
            ),
        ):
            normalized = normalize_splunk_execution_time_args(original)
        self.assertEqual(original["earliest_time"], "2025-02-01")
        self.assertEqual(
            normalized["earliest_time"],
            "2025-02-01T05:00:00Z",
        )
        self.assertEqual(
            normalized["latest_time"],
            "2025-03-01T05:00:00Z",
        )

    def test_splunk_date_literals_remain_supported(self) -> None:
        self._assert_window(
            "search index=windows earliest=2026-08-01 latest=2026-08-03",
            "2026-08-01",
            "2026-08-03",
        )

    def test_future_absolute_windows_fail_closed(self) -> None:
        fixed_now = datetime(2026, 9, 8, 17, tzinfo=timezone.utc)
        for question in (
            "events on 2030-01-01",
            "events from 2030-01-01 to 2030-01-02",
            "events from 2030-01-01T00:00:00Z to 2030-01-02T00:00:00Z",
        ):
            with self.subTest(question=question):
                inferred = infer_time_window_details(question, now=fixed_now)
                self.assertFalse(inferred.supported)
                self.assertEqual(
                    inferred.reason,
                    "future_time_window_unsupported",
                )

    def test_all_time_phrases(self) -> None:
        cases = (
            "were there any failed logons at any point ever in windows?",
            "show all history of admin logons",
            "any failed logons ever recorded on windows",
            "search full retention for 4625 events",
        )
        for question in cases:
            with self.subTest(question=question):
                self.assertTrue(question_requests_all_time(question))
                self._assert_window(question, "0")

    def test_explicit_window_beats_all_time_heuristic(self) -> None:
        question = "were there any failed logons ever in windows in the last 24 hours?"
        self.assertFalse(question_requests_all_time(question))
        self.assertTrue(question_has_explicit_relative_window(question))
        self._assert_window(question, "-24h")

    def test_apply_question_time_window_overrides_planner_default(self) -> None:
        tool_args = {"earliest_time": "-24h", "latest_time": "now"}
        apply_question_time_window("failed logons in the last 7 days", tool_args)
        self.assertEqual(tool_args["earliest_time"], "-7d")

    def test_default_when_unspecified(self) -> None:
        self._assert_window("show me windows process activity", "-7d")

    def test_explicit_last_24_hours_does_not_use_default(self) -> None:
        self._assert_window("show me windows process activity in the last 24 hours", "-24h")

    def test_explicit_last_7_days_matches_default_but_remains_explicit(self) -> None:
        question = "show me windows process activity in the last 7 days"
        self.assertTrue(question_has_explicit_relative_window(question))
        self._assert_window(question, "-7d")

    def test_apply_replaces_planner_fallback_for_unbounded_question(self) -> None:
        tool_args = {"earliest_time": "-24h", "latest_time": "now"}
        apply_question_time_window("show me windows process activity", tool_args)
        self.assertEqual(tool_args, {"earliest_time": "-7d", "latest_time": "now"})

    def test_rolling_relative_time_equivalence(self) -> None:
        for left, right in (
            ("-1d", "-24h"),
            ("now-1d", "-24h"),
            ("-2d", "-48h"),
            ("-1w", "-168h"),
        ):
            with self.subTest(left=left, right=right):
                self.assertTrue(spl_time_values_equivalent(left, right))

    def test_snapped_and_rolling_windows_are_not_equivalent(self) -> None:
        self.assertFalse(spl_time_values_equivalent("-1d@d", "-24h"))
        self.assertFalse(spl_time_values_equivalent("@d", "-24h"))


if __name__ == "__main__":
    unittest.main()


def test_two_civil_windows_share_day_zone_and_keep_analyst_order():
    from analyst_requirements import build_analyst_requirement_contract, AnalystRequirementContract
    question = "Compare sensor readings on Jul 15, 2026 from 2 to 3 pm versus 9 to 10 am Pacific."
    inferred = infer_time_window_details(question, now=datetime(2026, 12, 8, tzinfo=timezone.utc))
    expected = [
        {"earliest": "2026-07-15T21:00:00Z", "latest": "2026-07-15T22:00:00Z"},
        {"earliest": "2026-07-15T16:00:00Z", "latest": "2026-07-15T17:00:00Z"},
    ]
    assert inferred.to_dict()["windows"] == expected
    assert (inferred.earliest, inferred.latest) == (expected[1]["earliest"], expected[0]["latest"])
    data = build_analyst_requirement_contract(question).to_dict()
    assert AnalystRequirementContract.from_dict(data).to_dict()["time"]["windows"] == expected
    assert not infer_time_window_details(question + " for the last two hours").supported
    assert not infer_time_window_details(question.rstrip(".") + " versus 4 to 5").supported


def test_civil_comparison_clarifies_only_missing_day_or_timezone():
    from question_intelligence import clarify_civil_window
    question = "Compare the readings from 8 to 9 am versus 4 to 5 pm Eastern."
    bad_zone = question.replace("from", "on Dec 2 from").replace("Eastern", "XYZ")
    now = datetime(2026, 12, 8, tzinfo=timezone.utc)
    for original, reply in ((question, "Dec 2"), (bad_zone, "America/New_York")):
        before = infer_time_window_details(original, now=now)
        assert not before.supported and not before.windows
        text, resolved = clarify_civil_window(original, reply, now=now, timezone_name="UTC")
        assert "December 2, 2026" in text and "versus 4 to 5 pm" in text
        assert resolved.windows == (("2026-12-02T13:00:00Z", "2026-12-02T14:00:00Z"),
                                    ("2026-12-02T21:00:00Z", "2026-12-02T22:00:00Z"))


def test_zone_on_first_window_is_preserved_and_conflicts_require_confirmation():
    from question_intelligence import clarify_civil_window
    now = datetime(2026, 12, 8, tzinfo=timezone.utc)
    question = "Compare on Dec 2 from 10 to 11 am Central versus 1 to 2 pm"
    inferred = infer_time_window_details(question, now=now)
    assert inferred.timezone_name == "America/Chicago"
    assert inferred.windows[1] == ("2026-12-02T19:00:00Z", "2026-12-02T20:00:00Z")
    conflict = question + " Pacific"
    assert infer_time_window_details(conflict, now=now).reason == "conflicting_timezones"
    text, resolved = clarify_civil_window(conflict, "Eastern", now=now, timezone_name="UTC")
    assert "central" not in text.lower() and "pacific" not in text.lower()
    assert resolved.windows[1] == ("2026-12-02T18:00:00Z", "2026-12-02T19:00:00Z")
    assert not infer_time_window_details(question + " or from 3 to 4", now=now).supported


def test_separated_calendar_comparison_uses_checkpoint_day_in_analyst_timezone():
    from types import SimpleNamespace
    from unittest.mock import patch
    from question_intelligence import freeze_civil_date

    question = ("Yesterday, how did the average voltage from my Enphase channel readings change between "
                "10–11 am and noon–1 pm Eastern? Give me both averages and the difference in volts.")
    for utc_day, hour, local_yesterday in ((8, 15, 7), (9, 15, 8), (9, 3, 7)):
        anchor = datetime(2026, 12, utc_day, hour, tzinfo=timezone.utc)
        with patch("investigation_checkpoint.current_run", return_value=SimpleNamespace(execution_anchor=anchor.timestamp())):
            scope = infer_time_window_details(question)
        day = f"2026-12-{local_yesterday:02d}"
        assert scope.windows == ((day + "T15:00:00Z", day + "T16:00:00Z"),
                                 (day + "T17:00:00Z", day + "T18:00:00Z"))
        assert scope.timezone_name == "America/New_York"
        assert [question[a:b] for a, b in scope.source_spans] == ["Yesterday", "between 10–11 am and noon–1 pm Eastern"]
        anchored = freeze_civil_date(question, scope.earliest, scope.timezone_name)
        later = datetime(2027, 1, 1, tzinfo=timezone.utc)
        assert infer_time_window_details(anchored, now=later).windows == scope.windows


def test_detached_named_day_dash_variants_and_conflicts():
    question = "On July 5, compare average compressor pressure between 8-9 am and 3—4 pm Pacific."
    now = datetime(2026, 12, 8, tzinfo=timezone.utc)
    assert infer_time_window_details(question, now=now).windows == (
        ("2026-07-05T15:00:00Z", "2026-07-05T16:00:00Z"),
        ("2026-07-05T22:00:00Z", "2026-07-05T23:00:00Z"))
    for invalid in (question + " On July 7.", question + " Within the last 3 days.",
                    question.rstrip(".") + " and 5–6",
                    question.replace("3—4 pm", "8:30—9:30 am"), question.replace("Pacific", "XYZ")):
        scope = infer_time_window_details(invalid, now=now)
        assert not scope.supported and not scope.windows and not scope.earliest
