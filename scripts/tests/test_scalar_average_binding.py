from copy import deepcopy
import hashlib
import json
import sqlite3
from types import SimpleNamespace

import pytest

from analyst_requirements import build_analyst_requirement_contract
import scalar_average_binding as avg


@pytest.fixture
def observation(monkeypatch):
    monkeypatch.setattr("domain_investigation.load_domain_settings", lambda: [])
    # Fixed anchor for relative-time reconstruction without a live checkpoint.
    monkeypatch.setattr("investigation_checkpoint.pin_rolling_time", lambda args: {
        "earliest_time": "1000","latest_time": "4600"})

    monkeypatch.setattr("domain_catalog_context.load_domain_settings", lambda: [])
    from scripts.investigation_context import SOURCE_ENVIRONMENT
    current = SOURCE_ENVIRONMENT.set(None)
    ledger = []
    monkeypatch.setattr("scripts.mcp_dispatch_ledger.dispatch_snapshot", lambda: {"calls": ledger})
    def run(*, source="Enphase meters", index="enphase", st="enphase:envoy:meter", metric="voltage",
            fields=("voltage","activePower"), counts=(12,11,0,11), competing=False, truncated=False,
            malformed_lists=False, remaining=4, nominate=None, comparison=None, duplicate=0, low=None, high=None, inspected=12, extra_sources=(), question=None, class_counts=None, parent=None, expected_bounds=("1000", "4600")):
        q=question or f"In the last hour, what was the average {metric} reported by my {source}?"
        contract=build_analyst_requirement_contract(q).to_dict()
        receipt={"status":"observed","truncated":truncated,"identity":"request-tenant",
                 "interface":"search_visible_tstats_metadata","authorization_refreshed":True,
                 "response_sha256":"inventory-receipt"}
        sources=[st] + ([st+":backup"] if competing else [])
        profile={"inventory_receipt":receipt,"indexes":[{"index":index,"sourcetypes":sources}, *extra_sources]}
        SOURCE_ENVIRONMENT.set(profile)
        state={"question":q,"analyst_requirement_contract":contract,"source_environment":profile,
               "source_inventory_receipt":receipt,
               "query_budget_output":{"limit":5,"remaining":remaining,"used":5-remaining,"events":[]}}
        if parent:
            state["clarification_context"]={"scalar_population":parent}
        if nominate:
            state["planner_output"]={"domain_field_grounding":{"status":"model_proposed",
                "model":"local-fixture","authority":"advisory","choices":[{
                "status":"proposed","role":metric,"index":index,"sourcetype":st,"field":nominate,"rival":""}]}}
        queries=[]
        def native(args, intent, max_attempts, timeout_seconds):
            queries.append(args)
            assert (args["earliest_time"], args["latest_time"]) == expected_bounds and max_attempts == 1
            assert f'index="{index}" sourcetype="{st}"' in args["query"]
            if intent=="scalar_average_field_inventory":
                row={"names":list(fields),"n":str(len(fields)+malformed_lists),"inspected":str(inspected)}
            else:
                row=dict(zip(("n","present","multi","numeric"),(str(v) for v in counts)))
                n, present, multi, numeric = counts
                row.update(duplicates=duplicate,
                           min_cardinality=low if low is not None else (2 if multi and multi == present else 1),
                           max_cardinality=high if high is not None else (2 if multi else 1))
                if class_counts:
                    row.update(class_counts)
                if comparison:
                    row.update(comparison)
            ledger.append({"operation_id":str(len(queries)),"tool":"splunk_run_query","purpose":intent,
                           "query_sha256": hashlib.sha256(args["query"].encode()).hexdigest(),
                           "earliest_time":args["earliest_time"],"latest_time":args["latest_time"],
                           "status":"completed","response_received":True,"response_row_sha256":avg.digest(row)})
            return {"structured":{"results":[row],"truncated":False,"total_rows":1}}
        proof,budget=avg.verify_plan(state,native)
        state["field_strategy_output"]={"scalar_average":proof}
        return state,budget,queries
    yield run
    SOURCE_ENVIRONMENT.reset(current)


@pytest.mark.parametrize(("question", "day", "utc_windows", "source", "metric", "record", "unit"), [
    ("Yesterday, how did the average voltage from my Enphase channel readings change between "
     "10–11 am and noon–1 pm Eastern? Give me both averages and the difference in volts.",
     8, ((7, 15, 16), (7, 17, 18)), "enphase", "voltage", "channel", "volts"),
    ("Yesterday, how did the average voltage from my Enphase channel readings change between "
     "10–11 am and noon–1 pm Eastern? Give me both averages and the difference in volts.",
     9, ((8, 15, 16), (8, 17, 18)), "enphase", "voltage", "channel", "volts"),
    ("Yesterday, compare the mean pressure from our turbine nozzle readings between "
     "7–8 am and 2–3 pm Pacific. Include both means and the signed change in kilopascals.",
     8, ((7, 15, 16), (7, 22, 23)), "turbine", "pressure", "nozzle", "kilopascals"),
])
def test_requested_windows_reach_grounded_writer(observation, monkeypatch, question, day, utc_windows,
                                                  source, metric, record, unit):
    from datetime import datetime, timezone
    from model_first_writer import operation

    clock = datetime(2026, 12, day, 15, tzinfo=timezone.utc)
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return clock.astimezone(tz)

    monkeypatch.setattr("question_intelligence.datetime", Clock)
    monkeypatch.setattr("investigation_checkpoint.pin_rolling_time", lambda args: args)
    notes = {metric: {"description": f"Measurement in {unit}."}}
    settings = [{"enabled": True, "index": source, "sourcetype": "sensor", "field_notes": notes, "context": [], "outcomes": []}]
    monkeypatch.setattr("domain_investigation.load_domain_settings", lambda: settings)
    monkeypatch.setattr("domain_catalog_context.load_domain_settings", lambda: settings)
    windows = [[str(int(datetime(2026, 12, d, h, tzinfo=timezone.utc).timestamp())) for h in (start, end)]
               for d, start, end in utc_windows]
    bounds = (windows[0][0], windows[-1][1])
    classes = {"classified": "11", "class_count": "2", "class_names": [record + "_reading", "total_reading"]}
    state, _, _ = observation(question=question, index=source, st="sensor", metric=metric,
                              fields=(metric, "event_type"), class_counts=classes, expected_bounds=bounds)
    contract, strategy = state["analyst_requirement_contract"], state["field_strategy_output"]
    proof = strategy["scalar_average"]
    assert proof["status"] == "verified", proof
    spec = operation(contract, strategy, question=question, profile=state["source_environment"])
    assert spec["windows"] == windows and (spec["earliest_time"], spec["latest_time"]) == bounds
    assert spec["sources"][0]["field"] == metric and spec["selected"] == [record + "_reading"]
    assert spec["columns"] == ["bucket", "average", "readings"]
    assert proof["display_unit"] == unit

    notes[metric]["description"] = "Measurement without a verified unit."
    assert not avg._validated(contract, proof)


@pytest.mark.parametrize("source,index,st,metric", [
    ("Enphase meters","enphase","enphase:envoy:meter","voltage"),
    ("warehouse chillers","warehouse","vendor:chiller","pressure")])
def test_typed_request_native_evidence_proves_single_field_and_final_gate(observation,source,index,st,metric):
    state,budget,queries=observation(source=source,index=index,st=st,metric=metric,fields=(metric,"signalStrength"))
    proof=state["field_strategy_output"]["scalar_average"]
    assert proof["status"]=="verified",proof
    assert proof["counts"]=={"events":12,"present":11,"numeric":11,"missing":1,"malformed":0,"multivalue":0,
                             "conflicting_multivalue":0,"duplicate_events":0,"min_cardinality":1,"max_cardinality":1}
    assert len(queries)==2 and budget["remaining"]==2
    plan,_=avg.materialize_plan(state)
    args=plan["tool_args"]
    assert "avg(eval(if(" in args["query"] and metric in args["query"]
    assert "| where counted_numeric>0 AND counted_present=counted_numeric" in args["query"]
    assert avg.authorization(state["analyst_requirement_contract"],args,state["field_strategy_output"])["passed"]
    for key,new in (("query",args["query"].replace(st,st+"2")),("earliest_time","999"),("row_limit",50)):
        assert not avg.authorization(state["analyst_requirement_contract"],{**args,key:new},state["field_strategy_output"])["passed"]
    assert avg.public_receipt(state)["answer_query_sha256"] == hashlib.sha256(args["query"].encode()).hexdigest()
    assert "witness" not in avg.public_receipt(state)


@pytest.mark.parametrize("settings,calls", [
    ({"fields":("voltage","lineVoltage","lowVoltage")},1),({"fields":("Voltage","voltage")},1),
    ({"fields":("amp","power")},1),({"fields":("lineVoltage","rmsVoltage")},1),
    ({"fields":("lineVoltage",)},1),({"competing":True},0),({"truncated":True},0),
    ({"st":"enphase:meter:archived"},0),({"malformed_lists":True},1),({"remaining":2},0),
    ({"counts":(12,11,1,10)},2),({"counts":(12,11,0,10)},2),({"counts":(0,0,0,0)},2),
    ({"counts":(12,0,0,0)},2),({"counts":(12,18,0,18)},2)])
def test_ambiguous_or_unverified_mean_never_produces_answer_plan(observation,settings,calls):
    state,_,queries=observation(**settings)
    assert len(queries)==calls
    assert avg.materialize_plan(state)[0]=={}
    assert state["field_strategy_output"]["scalar_average"]["status"]=="blocked"


def test_operator_alias_requires_exact_source_and_revalidation(observation,monkeypatch):
    settings=[{"enabled":True,"index":"enphase","sourcetype":"enphase:envoy:meter","context":[],
               "field_notes":{"vAnalog":{"aliases":["voltage"]}}}]
    monkeypatch.setattr("domain_investigation.load_domain_settings",lambda:settings)
    state,budget,calls=observation(fields=("vAnalog","meterCurrent"))
    assert len(calls)==2 and 'in(field,"lg_avg_marker","vAnalog")' in calls[0]["query"] and budget["remaining"]==2
    assert avg.materialize_plan(state)[0]
    assert avg.public_receipt(state)["binding_basis"]=="operator_source_alias"
    settings[0]["context"]=[{"field":"kind","value":"ac"}]
    assert not avg.materialize_plan(state)[0]


def test_tampered_proof_or_rolling_bounds_do_not_authorize(observation):
    state,_,_=observation()
    proof=state["field_strategy_output"]["scalar_average"]
    for key,value in [("field","activePower"),("earliest","1050"),("dataset",{"index":"other","sourcetype":"other"}),
                      ("counts",{"numeric":1}),("request",{"alias":"different"})]:
        forged=deepcopy(proof)
        forged[key]=value
        forged["projection_sha256"]=avg.digest({k:v for k,v in forged.items() if k!="projection_sha256"})
        assert not avg._validated(state["analyst_requirement_contract"],forged)


def test_self_hashed_evidence_without_native_context_cannot_authorize(observation,monkeypatch):
    state,_,_=observation()
    plan,_=avg.materialize_plan(state)
    assert plan
    monkeypatch.setattr("scripts.mcp_dispatch_ledger.dispatch_snapshot",lambda:{})
    assert not avg.authorization(state["analyst_requirement_contract"],plan["tool_args"],state["field_strategy_output"])["passed"]


def test_numerically_coincident_planner_field_keeps_the_source_measure(observation):
    state,_,queries=observation(fields=("voltage","linePower"),nominate="linePower",
                                comparison={"field_agrees":11,"field_comparable":11})
    proof=avg.public_receipt(state)
    assert proof["field"]=="voltage" and proof["planner_comparison"]["disposition"]=="equal_values_only"
    assert "linePower" in queries[-1]["query"]
    args=avg.materialize_plan(state)[0]["tool_args"]
    assert "linePower" not in args["query"]


def test_matching_source_qualified_planner_field_is_attributed(observation):
    state,_,_=observation(nominate="voltage")
    proof=avg.public_receipt(state)
    assert proof["planner_comparison"]["disposition"]=="selected_field_matches_reference"
    assert proof["planner_comparison"]["field"]=={"field":"voltage","agreed":11,"comparable":11}


def test_uniform_identical_finite_copies_are_counted_once_per_event(observation):
    state, _, _ = observation(counts=(3836,3836,3836,3836), duplicate=3836, low=2, high=2,
                              nominate="voltage")
    receipt = avg.public_receipt(state)
    assert receipt["aggregation_semantics"] == "one_reading_per_event_collapsed_equal_copies"
    assert receipt["counts"]["duplicate_events"] == 3836
    assert receipt["counts"]["conflicting_multivalue"] == 0
    args = avg.materialize_plan(state)[0]["tool_args"]
    assert "mvcount(mvdedup('voltage'))=1" in args["query"] and "tonumber(mvindex('voltage',0))" in args["query"]
    assert "min_cardinality=max_cardinality AND min_cardinality=2" in args["query"]
    assert "counted_present=counted_numeric" in args["query"]


@pytest.mark.parametrize("settings", [
    {"counts":(12,11,11,10),"duplicate":10,"low":2,"high":2},
    {"counts":(12,11,11,11),"duplicate":11,"low":2,"high":3},
    {"counts":(12,11,7,11),"duplicate":7,"low":1,"high":2},
    {"counts":(12,11,11,9),"duplicate":11,"low":2,"high":2},
    {"counts":(20_001,0,0,0)}, {"inspected":20_001}])
def test_multivalue_disagreement_inconsistent_or_overflow_is_blocked(observation,settings):
    state, _, _ = observation(**settings)
    assert avg.public_receipt(state)["status"] == "blocked"
    assert avg.materialize_plan(state)[0] == {}


def test_durable_response_replay_or_tamper(observation, tmp_path, monkeypatch):
    from investigation_checkpoint import _digest
    state, _, _ = observation()
    proof = state["field_strategy_output"]["scalar_average"]
    calls = __import__("scripts.mcp_dispatch_ledger", fromlist=["dispatch_snapshot"]).dispatch_snapshot()["calls"]
    db = tmp_path / "request.sqlite3"
    with sqlite3.connect(db) as con:
        con.execute("CREATE TABLE legion_operations(id TEXT PRIMARY KEY, kind TEXT, status TEXT, result_json TEXT)")
        for step, call in zip(proof["witness"], calls):
            identity = {"tool":"splunk_run_query", "arguments":step["args"], "purpose":step["purpose"]}
            key = _digest(["mcp", identity])
            response = {"results":[step["row"]], "truncated":False, "total_rows":1}
            record = {"value":[None,response], "receipts":[call]}
            con.execute("INSERT INTO legion_operations VALUES(?, 'mcp','completed',?)",(key,json.dumps(record)))
    monkeypatch.setattr("investigation_checkpoint.current_run", lambda: SimpleNamespace(path=db))
    monkeypatch.setattr("scripts.mcp_dispatch_ledger.dispatch_snapshot", lambda: {})
    args = avg.materialize_plan(state)[0]["tool_args"]
    assert avg.authorization(state["analyst_requirement_contract"],args,state["field_strategy_output"])["passed"]
    # Keep the database row, purpose and response receipt; mutate only the durable evidence.
    record["value"][1]["results"] = [{"numeric":999}]
    with sqlite3.connect(db) as con:
        con.execute("UPDATE legion_operations SET result_json=? WHERE id=?", (json.dumps(record),key))
    assert not avg.authorization(state["analyst_requirement_contract"],args,state["field_strategy_output"])["passed"]


def test_operator_approved_whole_source_alias_requires_unique_current_membership(observation, monkeypatch):
    approved = {"index":"private_feed", "sourcetype":"vendor:internal", "enabled":True,
                "context":[], "outcomes":[], "source_aliases":["Main building chillers"], "field_notes":{}}
    settings = [approved]
    monkeypatch.setattr("domain_catalog_context.load_domain_settings", lambda: settings)
    state,_,_ = observation(index="private_feed", st="vendor:internal", source="main building chillers", metric="pressure",
                            fields=("pressure","temp"))
    plan = avg.materialize_plan(state)[0]
    assert plan and avg.authorization(state["analyst_requirement_contract"],plan["tool_args"],state["field_strategy_output"])["passed"]
    approved["source_aliases"] = ["main building"]
    assert not avg.materialize_plan(state)[0]
    approved["source_aliases"] = ["Main building chillers"]
    approved["outcomes"] = ["partial"]
    assert not avg.materialize_plan(state)[0]
    approved["outcomes"] = []
    state["source_environment"]["indexes"].append({"index":"main_building","sourcetypes":["hvac:chiller"]})
    assert not avg.materialize_plan(state)[0]


def test_a_field_alias_filtered_by_an_outcome_does_not_authorize(observation, monkeypatch):
    monkeypatch.setattr("domain_investigation.load_domain_settings",lambda:[{
        "index":"enphase","sourcetype":"enphase:envoy:meter","enabled":True,"context":[],
        "outcomes":["some events"],"field_notes":{"vAnalog":{"aliases":["voltage"]}}}])
    state,_,_ = observation(fields=("vAnalog","power"))
    assert not avg.materialize_plan(state)[0]


@pytest.mark.parametrize("settings,message", [
    ({"counts":(12,0,0,0)},"no populated readings"),
    ({"counts":(12,8,0,5)},"malformed or nonfinite"),
    ({"counts":(10,10,10,7),"duplicate":7, "low":2,"high":2},"each report have equal weight"),
    ({"counts":(10,10,10,10),"duplicate":10, "low":2,"high":3},"every individual reading")])
def test_mean_disposition_addresses_the_observed_problem(observation,settings,message):
    state,_,_=observation(**settings)
    assert message in avg.public_receipt(state)["reason"]


def test_only_unresolved_measure_invites_a_glossary_edit(observation):
    unresolved, _, _ = observation(fields=("amp", "power"))
    assert avg.public_receipt(unresolved)["recovery"] == "review_field_definition"
    for args in ({"competing":True}, {"counts":(12, 11, 0, 9)}, {}):
        state, _, _ = observation(**args)
        assert "recovery" not in avg.public_receipt(state)

@pytest.mark.parametrize(("qualifier","selected","compare"), [
    ("", ["channel_reading","kiln.report"], False), (' for "kiln.report" readings', ["kiln.report"], False),
    (' for all readings', ["channel_reading","kiln.report"], False),
    (' comparing "kiln.report" and "channel_reading" readings', ["kiln.report","channel_reading"], True),
])
def test_record_class_choices_and_answer_are_reverified(observation, qualifier, selected, compare):
    question = f"What was our average Ceramics density in the last hour{qualifier}?"
    state, _, _ = observation(question=question, index="ceramics", st="vendor:kiln", metric="density",
                              fields=("density","event_type"),
                              class_counts={"classified":"11", "class_count":"2",
                                            "class_names":["kiln.report","channel_reading"]})
    proof = avg.public_receipt(state)
    assert proof["population"] == {"field":"event_type","choices":["channel_reading","kiln.report"],
                                   "selected":selected, "comparison":compare}
    plan, _ = avg.materialize_plan(state)
    args = plan["tool_args"]
    assert "mvcount(mvdedup('event_type'))=1" in args["query"]
    assert ("BY lg_avg_class" in args["query"]) is compare
    assert args["row_limit"] == (2 if compare else 1)
    assert "readings" in args["query"]
    assert avg.authorization(state["analyst_requirement_contract"], args, state["field_strategy_output"])["passed"]


@pytest.mark.parametrize("fields, observation_row", [
    (("density","RecordType","record_kind"), {}),
    (("density","RecordType"), {"class_names":["kiln","probe"], "class_count":2, "classified":9}),
    (("density","Status"), {}),
])
def test_unsupported_record_selection_stops_before_answer(observation,fields,observation_row):
    s,_,_=observation(question="What was our average ceramics density for kiln readings?",
                      index="ceramics",st="vendor:kiln",fields=fields,class_counts=observation_row)
    assert not avg.materialize_plan(s)[0]


def test_previous_record_type_field_must_still_match(observation):
    parent={"source":"ceramics","measure":"density","dataset":{"index":"ceramics","sourcetype":"vendor:kiln"},
            "field":"density","dimension":"OldReadingType","selected":["probe"],"comparison":False}
    s,_,_=observation(question='What was the average density from ceramics for "probe" readings?',
                      index="ceramics",st="vendor:kiln",fields=("density","ReadingType"),parent=parent,
                      class_counts={"classified":"11", "class_count":"2", "class_names":["kiln","probe"]})
    assert "previous reading type" in avg.public_receipt(s)["reason"]
    assert not avg.materialize_plan(s)[0]

@pytest.mark.parametrize("q", [
    "What was our average Enphase voltage in the last hour?",
    "What voltage did our Enphase meters report on average in the last hour?",
    "What was the average voltage from Enphase over the last hour?",
    "What was the average voltage reported by my Enphase meters?",
])
def test_unqualified_single_source_mean_includes_all_verified_classes(observation,q):
    state,_,_=observation(question=q,fields=("voltage","EventType"),
                          class_counts={"classified":11,"class_count":2,"class_names":["meter_reading","channel_reading"]})
    proof=avg.public_receipt(state)
    assert proof["population"]["selected"] == ["channel_reading","meter_reading"]
    assert avg.materialize_plan(state)[0]

@pytest.mark.parametrize(("name","success"), [("channels", True), ("boats", False)])
def test_requested_included_class_needs_native_evidence(observation,name,success):
    q=f"What was our average Enphase voltage in the last hour across all readings, including {name}?"
    state,_,_=observation(question=q, fields=("voltage","EventType"),
                          class_counts={"classified":11,"class_count":2,"class_names":["meter_reading","channel_reading"]})
    proof=avg.public_receipt(state)
    assert proof["request"]["population"] == "all:"+name
    assert bool(avg.materialize_plan(state)[0]) is success
    if success:
        assert proof["population"]["selected"] == ["channel_reading","meter_reading"]


@pytest.fixture
def mapped_wide_measure(monkeypatch, observation):
    settings=[{"enabled":True,"index":"enphase","sourcetype":"enphase:envoy:meter",
               "field_notes":{"voltage":{"aliases":["service potential"]}}}]
    monkeypatch.setattr("domain_investigation.load_domain_settings",lambda:settings)
    def run(**overrides):
        params=dict(inspected=20001, fields=("voltage","event_type"),
                    counts=(92156,92156,92156,92156),duplicate=92156,
                    class_counts=dict(classified=92156,class_count=2,class_names=["meter_reading","channel_reading"]))
        return observation(**{**params,**overrides})
    return run


def test_wide_mapped_census_offers_classes_and_rechecks_full_answer(mapped_wide_measure):
    state,_,queries=mapped_wide_measure()
    proof=avg.public_receipt(state)
    assert proof["population"]["selected"] == ["channel_reading","meter_reading"]
    assert proof["counts"]["events"]==92156 and proof["counts"]["min_cardinality"]==2
    assert proof["population"]["choices"]==["channel_reading","meter_reading"]
    assert "head 20001" in queries[0]["query"] and "head" not in queries[1]["query"]

    q='In the last hour, what was the average voltage reported by my Enphase meters for "meter_reading" readings?'
    state,_,_=mapped_wide_measure(question=q)
    plan,reason=avg.materialize_plan(state)
    assert not reason
    spl=plan["tool_args"]["query"]
    assert "head" not in spl and "counted_events<=" not in spl and "lg_avg_total<=" not in spl
    assert 'in(lg_avg_class,"meter_reading")' in spl and "counted_present=counted_numeric" in spl
    assert 'min_cardinality=2' in spl
    bad=deepcopy(plan["tool_args"])
    bad["query"]+=" | head 20"
    assert not avg.authorization(state["analyst_requirement_contract"],bad,state["field_strategy_output"])["passed"]


@pytest.mark.parametrize("changes",[
    {"fields":("voltage","event_type","reading_type")},
    {"fields":("voltage",)},
    {"counts":(92156,92156,92156,92155),"duplicate":92156},
    {"class_counts":dict(classified=92155,class_count=2,class_names=["channel_reading","meter_reading"])},
    {"counts":(20000,20000,20000,20000),"duplicate":20000},
])
def test_wide_mapping_cannot_authorize_ambiguous_or_incomplete_census(mapped_wide_measure,changes):
    state,_,_=mapped_wide_measure(**changes)
    assert not avg.materialize_plan(state)[0] and not avg.public_receipt(state).get("recovery")


def test_wide_census_requires_mapped_field_and_bounded_day(mapped_wide_measure):
    row={"names":["voltage","event_type"],"n":2,"inspected":20001}
    with pytest.raises(avg.Unbound,match="allowance"):
        avg._inventory_binding(row,{"index":"opaque","sourcetype":"unconfirmed"},
                               {"measure":"voltage"},("1000","4600"))
    with pytest.raises(avg.Unbound,match="allowance"):
        avg._inventory_binding(row,{"index":"enphase","sourcetype":"enphase:envoy:meter"},
                               {"measure":"voltage"},("1000","87401"))
