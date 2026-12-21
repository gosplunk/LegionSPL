"""An outer period can move without changing the aggregation or ranked population."""
from datetime import datetime
from types import SimpleNamespace

import pytest

from analyst_requirements import build_analyst_requirement_contract
from event_frequency import requirement as frequency_requirement
from scalar_average_request import average_requirement


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    monkeypatch.setenv("AGTSMITH_TIMEZONE", "America/New_York")
    anchor = datetime.fromisoformat("2026-12-08T10:30:00-05:00").timestamp()
    monkeypatch.setattr("investigation_checkpoint.current_run", lambda: SimpleNamespace(execution_anchor=anchor))


@pytest.mark.parametrize("period", ["in the past 90 minutes", "since 9 this morning", "yesterday"])
@pytest.mark.parametrize("order", ["{period}, {question}", "{period} {question}", "{question} {period}"])
def test_outer_period_keeps_hour_and_contributing_count(period, order):
    prompt = order.format(period=period, question="what was our average Enphase voltage each hour")
    contract = build_analyst_requirement_contract(prompt + "? Use individual channel readings.")
    req = average_requirement(contract)
    assert (req.get("temporal"), req.get("population"), req.get("measure")) == ("hourly", "individual channel", "voltage")
    assert contract.time.time_bin == "1h" and contract.required_outputs == ("bucket", "average", "readings")
    assert contract.time.semantic_kind != "default"


@pytest.mark.parametrize("period", ["since 9 this morning", "in the past 90 minutes", "during the previous calendar day"])
@pytest.mark.parametrize("order", ["{period}, {question}", "{period} {question}", "{question} {period}"])
def test_outer_period_keeps_frequency_dimension_and_rank(period, order):
    prompt = order.format(period=period, question="which three Windows event IDs occurred most often")
    contract = build_analyst_requirement_contract(prompt + "?")
    from windows_event_request import requirement
    req = requirement(contract)
    assert (req.get("limit"), contract.dimensions, req.get("direction")) == (3, ("provider", "event_id"), "desc")
    assert contract.time.semantic_kind != "default"


@pytest.mark.parametrize("question", [
    "Show the hourly average Enphase voltage over the last 24 hours. Use individual channel readings.",
    "Over the last 24 hours what was our average Enphase voltage in one-hour buckets? Use individual channel readings.",
    "What was the mean voltage each hour from our Enphase meters over the past 24 hours? Use individual channel readings.",
])
def test_bin_does_not_supply_search_bounds(question):
    c = build_analyst_requirement_contract(question)
    assert average_requirement(c).get("temporal") == "hourly"
    assert c.time.time_bin == "1h" and c.time.semantic_kind != "default"


@pytest.mark.parametrize("question", [
    "On December 2 compare our average Enphase voltage between 10–11 am and noon–1 pm Eastern",
    "Compare our average Enphase voltage between 10–11 am and noon–1 pm Eastern on December 2",
    "Compare our average Enphase voltage on December 2 between 10–11 am and noon–1 pm Eastern",
])
def test_two_windows_keep_each_endpoint_and_same_population(question):
    c = build_analyst_requirement_contract(question + ". Use individual channel readings.")
    req = average_requirement(c)
    assert req.get("temporal") == "comparison" and req["population"] == "individual channel"
    assert req["windows"] == [
        {"earliest": "2026-12-02T15:00:00Z", "latest": "2026-12-02T16:00:00Z"},
        {"earliest": "2026-12-02T17:00:00Z", "latest": "2026-12-02T18:00:00Z"},
    ]
