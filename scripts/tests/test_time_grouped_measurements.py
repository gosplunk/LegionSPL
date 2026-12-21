"""Time grouping constrains the same source-verified operands as a scalar mean."""
import pytest

from analyst_requirements import build_analyst_requirement_contract
from model_first_semantics import Unproved, validate
from scalar_average_request import average_requirement, average_shape


def test_hourly_request_binds_count_to_mean_operand_and_only_groups_by_time():
    question = ("What was our mean turbine pressure per hour on June 2, 2026 from 9 am to noon Eastern?"
                " Use individual nozzle readings and include the count of contributing readings.")
    contract = build_analyst_requirement_contract(question)
    request = average_requirement(contract)
    assert request == average_shape(question)
    assert request["measure"] == "pressure"
    assert request["population"] == "individual nozzle"
    assert request["temporal"] == "hourly"
    assert contract.dimensions == ("bucket",)
    assert [(m.function, m.field) for m in contract.measures] == [("avg", "pressure"), ("count", "pressure")]
    assert not average_shape(question + " Exclude zero pressure.")
    assert not average_shape(question + " Also group by nozzle.")


BASE = 'search index=shop sourcetype=gauge kind="nozzle" | eval reading=tonumber(mvindex(pressure,0))'
STATS = 'stats avg(reading) AS average count(reading) AS readings BY bucket'
TIME = 'eval bucket=case(_time>=100 AND _time<170,100,_time>=210 AND _time<370,210)'
HOURLY = 'bin span=1h _time AS bucket'
SPEC = {"operation": "average", "sources": [{"index":"shop","sourcetype":"gauge","field":"pressure",
        "cardinality":2, "missing":3,"class_field":"kind","classes":["meter","nozzle"]}],
        "columns":["bucket","average","readings"],"selected":["nozzle"]}


@pytest.mark.parametrize(("grouping", "temporal"), [(TIME, "comparison"), (HOURLY, "hourly")])
def test_native_writer_groups_selected_original_readings(grouping, temporal):
    spec = {**SPEC, "temporal":temporal, "windows":[["100","170"],["210","370"]], "hour_offset_seconds":0}
    query = f"{BASE} | {grouping} | {STATS}"
    validate(query, spec)
    for wrong in (query.replace("avg(reading)", "avg(pressure)"), query.replace("count(reading)", "count"), query.replace("count(reading)", "count(pressure)"),
                  query.replace('kind="nozzle"', ""), query.replace("BY bucket", "BY bucket kind"),
                  query.replace(grouping, "eval bucket=1"), query.replace(grouping, "eval _time=reading | " + grouping),
                  query + " | head 1"):
        with pytest.raises(Unproved):
            validate(wrong, spec)


@pytest.mark.parametrize("grouping", [TIME.replace("<170", "<=170"), TIME.replace("170", "210"),
    TIME.replace("370,210)", "370,210, true(),100)"), TIME.replace("370,210)", "370,100)"),
    TIME.replace(">=210", ">210"), HOURLY])
def test_comparison_excludes_gap_and_never_relabels_a_boundary(grouping):
    spec = {**SPEC, "temporal":"comparison", "windows":[["100","170"],["210","370"]]}
    with pytest.raises(Unproved):
        validate(f"{BASE} | {grouping} | {STATS}", spec)


def test_empty_source_rechecks_all_events_within_authorized_windows():
    spec = {"operation":"average", "temporal":"comparison", "verified_empty":True,
            "windows":[["100","170"],["210","370"]], "columns":["bucket","readings"],
            "sources":[{"index":"shop", "sourcetype":"gauge"}]}
    query = "search index=shop sourcetype=gauge | " + TIME + " | stats count AS readings BY bucket"
    validate(query, spec)
    for wrong in (query.replace("count AS", "count(pressure) AS"), query.replace("BY bucket", "BY BUCKET"),
                  query.replace("_time", "_TIME"), query.replace("sourcetype=gauge", "sourcetype=gauge pressure=*")):
        with pytest.raises(Unproved):
            validate(wrong, spec)



def test_count_tracks_contributors_even_if_initial_census_saw_no_missing_values():
    spec = {**SPEC, "temporal":"hourly", "sources":[{**SPEC["sources"][0], "missing":0}]}
    with pytest.raises(Unproved, match="contributed"):
        validate(f"{BASE} | {HOURLY} | {STATS.replace('count(reading)', 'count')}", spec)


def test_repair_feedback_for_quiet_window_needs_no_measure_field():
    from model_first_writer import repair_payload
    spec = {"operation":"average", "temporal":"hourly", "verified_empty":True,
            "sources":[{"index":"shop","sourcetype":"gauge"}], "columns":["bucket","readings"]}
    wrong = "search index=shop sourcetype=gauge | stats count AS readings"
    packet = repair_payload({"grounded_operation":spec}, wrong, "Missing hourly bucket.")
    assert packet["validation_error"] == "Missing hourly bucket."
    assert packet["failed_candidate"] == wrong



@pytest.mark.parametrize("question", [
    "Compare our mean turbine pressure on June 2, 2026 from 8 to 11 am versus 1 to 4 pm Eastern. Show me the average for each hour.",
    "Compare our mean turbine pressure on June 2, 2026 from 8 to 9 am versus 1 to 2 pm Eastern. Show the change in percent.",
])
def test_series_adapter_does_not_replace_additional_outputs_with_window_means(question):
    from question_intelligence import infer_time_window_details
    assert len(infer_time_window_details(question).windows) == 2
    assert not average_shape(question)



@pytest.mark.parametrize("unit", ["kilopascals", "kPa", "mW", "MW"])
def test_output_unit_survives_intake_for_native_verification(unit):
    q = ("Compare our mean turbine pressure on June 2, 2026 from 8 to 9 am versus 1 to 2 pm Eastern. "
         f"Show the change in {unit}.")
    assert average_requirement(build_analyst_requirement_contract(q))["output_unit"] == unit


def test_compound_reading_class_uses_longest_operator_source_name(monkeypatch):
    monkeypatch.setattr("domain_investigation.load_domain_settings", lambda: [
        {"enabled": True, "index":"plant", "sourcetype":"telemetry", "source_aliases":["north plant","north"]}])
    q = ("Compare the average pressure from my north plant nozzle readings on June 2, 2026 from 8 to 9 am "
         "versus 1 to 2 pm Eastern. Give me both means and the difference in kilopascals.")
    request = average_requirement(build_analyst_requirement_contract(q))
    assert request == average_shape(q)
    assert (request["source"], request["measure"], request["population"]) == ("north plant", "pressure", "nozzle")
    assert request["output_unit"] == "kilopascals"
    assert not average_shape(q + " Exclude zero pressure.")


@pytest.mark.parametrize(("asked_on","question","source","measure","population","unit","windows"), [
    ("2026-12-08T18:00:00+00:00",
     "Yesterday, how did the average voltage from my Enphase channel readings change between "
     "10–11 am and noon–1 pm Eastern? Give me both averages and the difference in volts.",
     "enphase", "voltage", "channel", "volts",
     [("2026-12-07T15:00:00Z","2026-12-07T16:00:00Z"),("2026-12-07T17:00:00Z","2026-12-07T18:00:00Z")]),
    ("2026-07-10T16:00:00+00:00",
     "Yesterday, compare the mean pressure from our north plant nozzle readings between "
     "7–8 am and 3–4 pm Eastern. Include both means and the signed change in kilopascals.",
     "north plant", "pressure", "nozzle", "kilopascals",
     [("2026-07-09T11:00:00Z","2026-07-09T12:00:00Z"),("2026-07-09T19:00:00Z","2026-07-09T20:00:00Z")]),
])
def test_compound_temporal_request_survives_plan_round_trip(
        monkeypatch, asked_on, question, source, measure, population, unit, windows):
    from datetime import datetime
    from types import SimpleNamespace

    anchor = datetime.fromisoformat(asked_on).timestamp()
    monkeypatch.setattr("investigation_checkpoint.current_run", lambda: SimpleNamespace(execution_anchor=anchor))
    monkeypatch.setattr("domain_investigation.load_domain_settings", lambda: [
        {"enabled":True, "index":"enphase", "sourcetype":"observations"},
        {"enabled":True, "index":"plant", "sourcetype":"equipment", "source_aliases":["north plant"]}])
    contract = build_analyst_requirement_contract(question)
    request = average_requirement(contract)
    assert request == average_shape(question)
    assert (request["source"], request["measure"], request["population"], request["output_unit"]) == (
        source, measure, population, unit)
    assert request["windows"] == [{"earliest":a, "latest":b} for a, b in windows]
    assert contract.required_outputs == ("bucket", "average", "readings", "change")
