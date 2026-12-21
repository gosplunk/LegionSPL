"""Request-owned outer time periods, independent of source and inner time roles."""
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from question_intelligence import TimeSemanticsProfile, infer_time_window_details

EAST = TimeSemanticsProfile(timezone_name="America/New_York")
ANCHOR = "2026-12-08T15:30:00Z"
OBJECTIVE = "show average compressor pressure"


@pytest.mark.parametrize("clause,anchor,start,end", [
    ("Today", ANCHOR, "2026-12-08T05:00:00Z", ANCHOR),
    ("Yesterday", ANCHOR, "2026-12-07T05:00:00Z", "2026-12-08T05:00:00Z"),
    ("the previous calendar day", ANCHOR, "2026-12-07T05:00:00Z", "2026-12-08T05:00:00Z"),
    ("this week so far", ANCHOR, "2026-12-06T05:00:00Z", ANCHOR),
    ("since 9 this morning", ANCHOR, "2026-12-08T14:00:00Z", ANCHOR),
    ("since 9 this morning", "2026-12-08T16:00:00Z", "2026-12-08T14:00:00Z", "2026-12-08T16:00:00Z"),
    ("in the past ninety minutes", ANCHOR, "2026-12-08T14:00:00Z", ANCHOR),
    ("over the past half hour", ANCHOR, "2026-12-08T15:00:00Z", ANCHOR),
    ("in the last half an hour", ANCHOR, "2026-12-08T15:00:00Z", ANCHOR),
    ("during the preceding half-hour", ANCHOR, "2026-12-08T15:00:00Z", ANCHOR),
    ("in the past half a minute", ANCHOR, "2026-12-08T15:29:30Z", ANCHOR),
    ("over the last half a day", ANCHOR, "2026-12-08T03:30:00Z", ANCHOR),
    ("within the past half week", ANCHOR, "2026-12-05T03:30:00Z", ANCHOR),
    ("in the past 90 minutes", "2026-12-08T16:00:00Z", "2026-12-08T14:30:00Z", "2026-12-08T16:00:00Z"),
    ("in the last 24 hours", ANCHOR, "2026-12-07T15:30:00Z", ANCHOR),
    ("last night from 11 pm to 1 am", ANCHOR, "2026-12-08T04:00:00Z", "2026-12-08T06:00:00Z"),
    ("on Nov 30 from 23:00 to 01:00", ANCHOR, "2026-12-01T04:00:00Z", "2026-12-01T06:00:00Z"),
    ("on Dec 31, 2025 from 23:00 to 01:00", ANCHOR, "2026-01-01T04:00:00Z", "2026-01-01T06:00:00Z"),
    ("last night from 23:00 to 03:30", "2026-03-08T15:00:00Z", "2026-03-08T04:00:00Z", "2026-03-08T07:30:00Z"),
    ("last night from 23:00 to 03:30", "2026-11-01T15:00:00Z", "2026-11-01T03:00:00Z", "2026-11-01T08:30:00Z"),
])
@pytest.mark.parametrize("format", ["{clause}, " + OBJECTIVE, OBJECTIVE + " {clause}"])
def test_bound_request_period_and_owned_clause(clause, anchor, start, end, format):
    question = format.format(clause=clause)
    stamp = datetime.fromisoformat(anchor).timestamp()
    with patch("investigation_checkpoint.current_run", return_value=SimpleNamespace(execution_anchor=stamp)):
        window = infer_time_window_details(question, profile=EAST)
    assert window.supported, window.reason
    actual = (window.earliest, window.latest)
    if window.semantic_kind == "rolling":
        from investigation_checkpoint import pin_time_arguments
        dispatched = pin_time_arguments(dict(zip(("earliest_time", "latest_time"), actual)),
                                        execution_anchor=int(stamp), execution_time={})
        actual = tuple(datetime.fromtimestamp(int(dispatched[k]), timezone.utc).isoformat().replace("+00:00", "Z")
                       for k in ("earliest_time", "latest_time"))
    assert actual == (start, end)
    from question_intelligence import remove_outer_time_phrases
    assert remove_outer_time_phrases(question, window).strip(" ,") == OBJECTIVE


@pytest.mark.parametrize("clause,anchor,reason", [
    ("last night", ANCHOR, "local_clock_incomplete"),
    ("since 11 this morning", ANCHOR, "future_time_window_unsupported"),
    ("last night from 11 pm to 2:30 am", "2026-03-08T15:00:00Z", "local_datetime_nonexistent"),
    ("last night from 11 pm to 1:30 am", "2026-11-01T15:00:00Z", "local_datetime_ambiguous"),
])
def test_uncertain_wall_time_never_dispatches(clause, anchor, reason):
    decision = infer_time_window_details(OBJECTIVE + " " + clause, profile=EAST, now=datetime.fromisoformat(anchor))
    assert (decision.supported, decision.earliest, decision.latest, decision.reason) == (False, "", "", reason)


def test_fractional_scope_masks_only_the_search_period():
    from question_intelligence import remove_outer_time_phrases
    question = 'Show events containing "past half hour" in the last half an hour.'
    window = infer_time_window_details(question, profile=EAST)
    assert (window.supported, window.earliest, window.latest) == (True, "-30m", "now")
    assert remove_outer_time_phrases(question, window).rstrip(" .") == 'Show events containing "past half hour"'
    for period in ("past half a second", "past half a month"):
        window = infer_time_window_details("Show events in the " + period, profile=EAST)
        assert window.explicit and not window.supported and not window.earliest and not window.latest


def test_elapsed_clock_window_and_future_comparison_use_different_authority():
    now = datetime.fromisoformat(ANCHOR)
    elapsed = infer_time_window_details("today from 9 am to noon", profile=EAST, now=now)
    assert elapsed.earliest == "2026-12-08T14:00:00Z" and elapsed.latest == ANCHOR
    assert "through_request_time" in elapsed.normalizations
    for phrase in ("today from noon to 2 pm", "today from 9 to 10 am versus noon to 1 pm"):
        refused = infer_time_window_details(phrase, profile=EAST, now=now)
        assert not refused.supported and not refused.windows and not refused.earliest and not refused.latest


@pytest.mark.parametrize("question,reply,anchor,expected", [
    ("Average Pump pressure last night?", "11 pm to 1 am", ANCHOR,
     ("2026-12-08T04:00:00Z", "2026-12-08T06:00:00Z")),
    ("Average Pump pressure last night from 11 pm to 1:30 am?", "second", "2026-11-01T15:00:00Z",
     ("2026-11-01T03:00:00Z", "2026-11-01T06:30:00Z")),
])
def test_overnight_clarification_preserves_original_clock(question, reply, anchor, expected):
    from clarification_composer import clarification_spec, resume_clarification
    original = infer_time_window_details(question, profile=EAST, now=datetime.fromisoformat(anchor))
    result = {"question": question, "execution_status": "not_executed", "time_interpretation": original.to_dict(),
              "semantic_clarification": {"required": True, "prompt": original.explanation},
              "graph_checkpoint": {"request_anchor_epoch": datetime.fromisoformat(anchor).timestamp()}}
    answer = resume_clarification(clarification_spec(result), question, reply)
    assert answer["request_time_bounds"] == dict(zip(("earliest_time", "latest_time"), expected))
    assert "Pump pressure" in answer["effective_question"]
    replay = infer_time_window_details(answer["effective_question"], profile=EAST, now=datetime.fromisoformat("2027-01-05T15:00:00Z"))
    assert (replay.earliest, replay.latest) == expected


@pytest.mark.parametrize("supplied,accepted", [
    ({"earliest_time":"-90m", "latest_time":"now"}, True),
    ({"earliest_time":"2026-12-08T14:00:00Z", "latest_time":"now"}, True),
    ({"earliest_time":"-60m", "latest_time":"now"}, False),
    ({"earliest_time":"2026-12-08T14:00:00Z", "latest_time":"2026-12-08T15:29:59Z"}, False),
])
def test_rolling_endpoints_reconcile_only_at_request_instant(supplied, accepted):
    from request_time_contract import request_time_bounds
    anchor = datetime.fromisoformat(ANCHOR).timestamp()
    with patch("investigation_checkpoint.current_run", return_value=SimpleNamespace(execution_anchor=anchor)), request_time_bounds(supplied):
        window = infer_time_window_details("show readings in the past 90 minutes", profile=EAST)
    assert window.supported == accepted
    if accepted:
        assert "structured_api_bounds_equivalent" in window.normalizations
        assert (window.earliest, window.latest) == ("-90m", "now")
    else:
        assert (window.reason, window.earliest, window.latest) == ("conflicting_textual_api_time_bounds", "", "")
