#!/usr/bin/env python3
"""Authoritative named time-window definitions for analyst questions.

The catalog intentionally stores Splunk-native boundaries instead of resolving
wall-clock timestamps in the web process. Relative boundaries are therefore
evaluated at search execution time in the authenticated Splunk user's timezone.

Terminology:
- ``current_to_date``: start of the current calendar unit through now.
- ``completed_calendar``: one complete prior calendar unit.
- Rolling durations such as "last 7 days" are parsed separately because they
  are durations anchored to now, not calendar periods.
"""

from __future__ import annotations

from dataclasses import dataclass
import re

TIME_WINDOW_CATALOG_VERSION = "2.0"


@dataclass(frozen=True)
class TimeWindowDefinition:
    """One named window and its unambiguous natural-language aliases."""

    key: str
    aliases: tuple[str, ...]
    earliest: str
    latest: str
    boundary_kind: str
    definition: str
    examples: tuple[str, ...] = ()
    interval_semantics: str = "[earliest, latest)"
    reason_code: str = "TIME_WINDOW_RESOLVED"


@dataclass(frozen=True)
class TimeGrammarDefinition:
    """Versioned grammar family documented independently of parser code."""

    key: str
    semantic_kind: str
    examples: tuple[str, ...]
    boundary_semantics: str
    unsupported_reason: str = ""


TIME_GRAMMAR_DEFINITIONS: tuple[TimeGrammarDefinition, ...] = (
    TimeGrammarDefinition(
        "rolling_duration",
        "rolling",
        ("last three days", "past 24 hours", "recent six months"),
        "A positive duration ending at execution time: [-N units, now).",
    ),
    TimeGrammarDefinition(
        "completed_unit_bucket",
        "completed_unit_bucket",
        ("two weeks ago", "3 months ago"),
        "One completed unit-sized bucket at offset N using configured calendar boundaries.",
    ),
    TimeGrammarDefinition(
        "named_month",
        "named_month",
        ("February 2025", "February of last year", "last February"),
        "The complete named calendar month with concrete ISO date boundaries.",
    ),
    TimeGrammarDefinition(
        "absolute_date",
        "absolute_date",
        ("on 2025-02-14", "from 2025-02-01 through 2025-02-28"),
        "Date-only ranges are half-open; explicitly inclusive end words advance one day.",
    ),
    TimeGrammarDefinition(
        "datetime",
        "datetime",
        (
            "from 2025-02-01T10:00:00Z to 2025-02-01T12:00:00Z",
            "from 2025-02-01T10:00:00-05:00 to 2025-02-01T12:00:00-05:00",
        ),
        "RFC3339 instants normalize to UTC; local wall times require an unambiguous IANA zone.",
    ),
    TimeGrammarDefinition(
        "fiscal",
        "fiscal",
        ("FY2026", "fiscal Q2 FY2026", "fiscal year to date"),
        "Configured fiscal start month and label policy determine concrete boundaries.",
        "FISCAL_CALENDAR_CONFIGURATION_REQUIRED",
    ),
)


TIME_WINDOW_DEFINITIONS: tuple[TimeWindowDefinition, ...] = (
    TimeWindowDefinition(
        "right_now",
        ("right now", "at the moment"),
        "-15m",
        "now",
        "rolling",
        "A bounded near-real-time lookback covering the most recent 15 minutes.",
        examples=("what is being blocked right now",),
    ),
    TimeWindowDefinition(
        "current_hour",
        ("this hour", "current hour", "hour to date", "htd"),
        "@h",
        "now",
        "current_to_date",
        "From the start of the current hour through search execution time.",
    ),
    TimeWindowDefinition(
        "today",
        (
            "so far today",
            "today so far",
            "day to date",
            "this day",
            "current day",
            "today",
            "dtd",
        ),
        "@d",
        "now",
        "current_to_date",
        "From local midnight today through search execution time.",
    ),
    TimeWindowDefinition(
        "yesterday",
        ("yesterday", "last calendar day"),
        "-1d@d",
        "@d",
        "completed_calendar",
        "The complete local calendar day immediately before today.",
    ),
    TimeWindowDefinition(
        "day_before_yesterday",
        ("day before yesterday",),
        "-2d@d",
        "-1d@d",
        "completed_calendar",
        "The complete local calendar day two days before today.",
    ),
    TimeWindowDefinition(
        "current_week",
        (
            "so far this week",
            "this week so far",
            "week to date",
            "current week",
            "this week",
            "wtd",
        ),
        "@w0",
        "now",
        "current_to_date",
        "From Sunday 00:00 in the Splunk user's timezone through now.",
    ),
    TimeWindowDefinition(
        "current_month",
        (
            "so far this month",
            "this month so far",
            "month to date",
            "current month",
            "this month",
            "mtd",
        ),
        "@mon",
        "now",
        "current_to_date",
        "From the first day of the current month through now.",
    ),
    TimeWindowDefinition(
        "current_quarter",
        (
            "so far this quarter",
            "this quarter so far",
            "quarter to date",
            "current quarter",
            "this quarter",
            "qtd",
        ),
        "@q",
        "now",
        "current_to_date",
        "From the first day of the current calendar quarter through now.",
    ),
    TimeWindowDefinition(
        "current_year",
        (
            "so far this year",
            "this year so far",
            "year to date",
            "current year",
            "this year",
            "ytd",
        ),
        "@y",
        "now",
        "current_to_date",
        "From January 1 of the current year through now.",
    ),
    TimeWindowDefinition(
        "previous_hour",
        ("last calendar hour", "previous hour", "prior hour"),
        "-1h@h",
        "@h",
        "completed_calendar",
        "The complete clock hour immediately before the current hour.",
    ),
    TimeWindowDefinition(
        "previous_day",
        ("previous day", "prior day"),
        "-1d@d",
        "@d",
        "completed_calendar",
        "The complete local calendar day immediately before today.",
    ),
    TimeWindowDefinition(
        "previous_week",
        (
            "last calendar week",
            "previous calendar week",
            "prior calendar week",
            "previous week",
            "prior week",
        ),
        "-7d@w0",
        "@w0",
        "completed_calendar",
        "The previous complete Sunday-through-Saturday calendar week.",
    ),
    TimeWindowDefinition(
        "previous_month",
        (
            "last calendar month",
            "previous calendar month",
            "prior calendar month",
            "previous month",
            "prior month",
        ),
        "-1mon@mon",
        "@mon",
        "completed_calendar",
        "The previous complete calendar month.",
    ),
    TimeWindowDefinition(
        "previous_quarter",
        (
            "last calendar quarter",
            "previous calendar quarter",
            "prior calendar quarter",
            "previous quarter",
            "prior quarter",
        ),
        "-1q@q",
        "@q",
        "completed_calendar",
        "The previous complete calendar quarter.",
    ),
    TimeWindowDefinition(
        "previous_year",
        (
            "last calendar year",
            "previous calendar year",
            "prior calendar year",
            "previous year",
            "prior year",
        ),
        "-1y@y",
        "@y",
        "completed_calendar",
        "The previous complete January-through-December calendar year.",
    ),
)


def _alias_matches(text: str, alias: str) -> tuple[re.Match[str], ...]:
    return tuple(
        re.finditer(
            rf"(?<![A-Za-z0-9_]){re.escape(alias)}(?:['’]s)?(?![A-Za-z0-9_])",
            text,
        )
    )


def match_named_time_window(
    text: str,
) -> tuple[tuple[str, str] | None, str, tuple[str, ...]]:
    """Resolve named aliases or return a stable conflict reason."""

    raw_matches: list[tuple[TimeWindowDefinition, int, int]] = []
    for item in TIME_WINDOW_DEFINITIONS:
        for alias in item.aliases:
            raw_matches.extend(
                (item, match.start(), match.end())
                for match in _alias_matches(text, alias)
            )
    if not raw_matches:
        return None, "", ()
    # A longer definition owns nested aliases: "day before yesterday" must not
    # also become an independent "yesterday" requirement.
    maximal_matches = [
        candidate
        for candidate in raw_matches
        if not any(
            other[1] <= candidate[1]
            and other[2] >= candidate[2]
            and (other[2] - other[1]) > (candidate[2] - candidate[1])
            for other in raw_matches
        )
    ]
    matches = tuple(dict.fromkeys(item for item, _, _ in maximal_matches))
    windows = {(item.earliest, item.latest) for item in matches}
    if len(windows) != 1:
        return None, "conflicting_time_expressions", tuple(item.key for item in matches)
    selected = matches[0]
    return (selected.earliest, selected.latest), "", tuple(item.key for item in matches)


def supported_time_catalog_text() -> str:
    """Return a verbose, stable planner-facing description of named windows."""

    named = " ".join(
        f"{item.key} [{', '.join(item.aliases)}] => "
        f"earliest_time={item.earliest}, latest_time={item.latest}; "
        f"{item.definition} Interval {item.interval_semantics}."
        for item in TIME_WINDOW_DEFINITIONS
    )
    grammars = " ".join(
        f"{item.key} ({item.semantic_kind}) examples [{', '.join(item.examples)}]: "
        f"{item.boundary_semantics}"
        for item in TIME_GRAMMAR_DEFINITIONS
    )
    return (
        f"Enterprise time catalog v{TIME_WINDOW_CATALOG_VERSION}. "
        f"{named} {grammars}"
    )
