"""Ordinary source language and explicit native/LLM attribution stay distinguishable."""
from copy import deepcopy

import pytest

from analyst_requirements import build_analyst_requirement_contract
from scalar_average_request import average_requirement, average_shape


@pytest.mark.parametrize(("q", "source", "measure"), [
    ("In the last hour, what was the average voltage reported by my Enphase meters?", "enphase meters", "voltage"),
    ("On average, what pressure did our warehouse chillers record?", "warehouse chillers", "pressure"),
    ("For our warehouse chillers, what was the mean discharge pressure in the last hour?", "warehouse chillers", "discharge pressure"),
    ("What voltage did our Enphase meters report on average during the past hour?", "enphase meters", "voltage"),
    ("Canary", None, None),
])
def test_ingest_owns_the_entire_source_and_quantity(q, source, measure):
    c = build_analyst_requirement_contract(q)
    req = average_requirement(c)
    if not source:
        assert not req
        return
    assert req == {"source": source, "measure": measure, "alias": "average"}
    assert c.dimensions == ()
    assert c.measures[0].function == "avg" and c.measures[0].field == measure.replace(" ", "_")


@pytest.mark.parametrize("question", [
    "What is the average voltage by host in the last hour?",
    "Show average temperature from our gauges per location.",
    "What was the average pressure from our gauges excluding the basement?",
    "What was the average pressure from our gauges and boilers?",
    "What was the average pressure from our gauges after midnight?",
    "What pressure did our gauges report on average when idle?",
    "What is the average pressure from our gauges where the temperature was above 50?",
    "What was the daily average pressure from our gauges?",
    "What are the top three gauges by pressure?",
    "On average, what pressure 230 did our gauges report?",
])
def test_scalar_route_does_not_consume_grouped_filtered_or_comparative_questions(question):
    assert not average_shape(question)
    assert not average_requirement(build_analyst_requirement_contract(question))


def test_genuine_grouping_is_preserved():
    c = build_analyst_requirement_contract("Show average pressure by host in the last hour.")
    assert c.dimensions == ("host",)
    assert (c.measures[0].field, c.measures[0].function) == ("pressure", "avg")


def test_scalar_normal_planner_uses_scoped_local_fields_and_preserves_actual_model_attribution(monkeypatch):
    import domain_catalog_context
    import langgraph_multi_model_soc as graph

    q = "What pressure did our warehouse chillers record on average?"
    state = graph.ingest_question({"question": q})
    inv = {"inventory_receipt":{"status":"observed", "authorization_refreshed":True,
        "truncated":False, "identity":"fixture", "response_sha256":"abc", "interface":"search_visible_tstats_metadata"},
        "indexes":[{"index":"warehouse","sourcetypes":["acme:chiller"]},
                   {"index":"other","sourcetypes":["brief"]}]}
    state.update(question=q, source_environment=inv)
    dispatched = []
    def lookup(question, inventory, *, allowed_pairs, limit, retrieval_query):
        assert question == q and inventory is inv and allowed_pairs == {("warehouse","acme:chiller")}
        assert retrieval_query == "pressure"
        return {"status":"available", "revision":"v1", "candidates":[{"index":"warehouse",
            "sourcetype":"acme:chiller", "field":"Pressure","provenance":"observed_schema"}]}
    def model(**kwargs):
        p = kwargs["user_payload"]
        assert p["requested_scalar_average"]["measure"] == "pressure"
        assert p["domain_fields"]["f1"]["field"] == "Pressure" and kwargs["strict_response"]
        assert "requested_event_frequency" not in p
        dispatched.append(1)
        return {"source_decisions":{"source_1":{"status":"proposed","ref":"f1","rival":"",
                                            "reason":"Matches the requested quantity."}}}
    monkeypatch.setattr(domain_catalog_context,"planner_field_candidates",lookup)
    monkeypatch.setattr(graph,"RAG_ENABLED",True)
    monkeypatch.setattr(graph,"_planner_role_candidates",lambda:[("fixture","planner")])
    monkeypatch.setattr(graph,"_call_ollama_json",model)
    result = graph.planner_node(state)
    planner = result["planner_output"]
    assert len(dispatched)==1
    assert planner["source"]=="request_average_plan" and planner["intent"]=="scalar_average"
    assert planner["domain_field_grounding"]["model"]=="fixture"
    assert planner["domain_field_grounding"]["choices"][0]["field"]=="Pressure"
    assert "selected_tool" not in result["raw_planner_proposal"]


def test_projection_requires_complete_answer_and_tolerates_incomplete_saved_receipt():
    from public_result_projection import _average_projection

    source = {"scalar_average":{"status":"verified","field":"temp","dataset":{"index":"north","sourcetype":"sensor"},
        "request":{"measure":"temperature"},"earliest":"100","latest":"200","answer_query_sha256":"matching","witness":"untrusted-internal-value"}}
    view = {"summary":"Existing answer","execution_status":"complete","execution_reproduction":{"status":"available","query_sha256":"matching"},
            "results_complete":True,"executed_query_args":{"earliest_time":"100","latest_time":"200"},
            "rows_returned":1, "spl_results_preview":[{"average":"-0.125"}]}
    final = deepcopy(view)
    _average_projection(source,final)
    assert "-0.125" in final["summary"] and "north / sensor" in final["summary"] and "witness" not in final["scalar_average"]
    witnessed = deepcopy(source)
    witnessed["scalar_average"]["aggregation_semantics"] = "one_reading_per_event"
    witnessed_view = deepcopy(view)
    _average_projection(witnessed, witnessed_view)
    assert "Each populated event in this source contributed one reading, including reported zeros." in witnessed_view["summary"]
    for missing in ("request","dataset","earliest","answer_query_sha256"):
        candidate = deepcopy(source)
        del candidate["scalar_average"][missing]
        final = deepcopy(view)
        _average_projection(candidate,final)
        assert final["summary"] == "Existing answer"
    unmatched = deepcopy(view)
    unmatched["execution_reproduction"] = {}
    _average_projection(source, unmatched)
    assert unmatched["summary"] == "Existing answer"

    for no_mean in ([], [{"average":None}], [{"average":"NaN"}], [{"other":"0"}]):
        final = {**deepcopy(view), "requested_answer_complete":True, "spl_results_preview":no_mean}
        _average_projection(source,final)
        assert final["execution_status"] == "complete" and final["requested_answer_complete"] is False
        assert final["executed_scope_answer_complete"] is False and "no verified numeric average" in final["summary"]
    final = {**deepcopy(view), "requested_answer_complete":True, "spl_results_preview":[{"average":"0"}]}
    _average_projection(source,final)
    assert final["requested_answer_complete"] and "was 0" in final["summary"]

@pytest.mark.parametrize("q", [
    "What was our average Enphase voltage using just the whole-meter readings, including channels?",
    "What was our average Enphase voltage excluding the zero readings?",
    "What was the average pressure from gauges when the readings were low?",
])
def test_population_qualifier_never_drops_extra_constraints(q):
    assert not average_shape(q)


def test_partial_family_rows_require_the_matching_native_receipt():
    from public_result_projection import _average_projection

    members = [{"index":"alpha","sourcetype":s} for s in ("s01", "s02")]
    scalar = {"status":"verified", "request":{"source":"lake gauges","measure":"height","population":"all"},
              "earliest":"100", "latest":"200","answer_query_sha256":"matching",
              "family":{"unit":"cm","members":members, "verified":[{**members[0], "field":"n"}],
                        "gaps":[{**members[1],"reason":"No unit witness."}]},
              "population":{"choices":["daily","hourly"],"selected":["daily","hourly"]}}
    view = {"execution_status":"complete", "transport_results_complete":True, "results_complete":False,
            "execution_reproduction":{"status":"available","query_sha256":"matching"},
            "executed_query_args":{"earliest_time":"100","latest_time":"200"},
            "spl_results_preview":[{"average":"23","readings":"2"}]}
    ok = deepcopy(view)
    _average_projection({"scalar_average":scalar},ok)
    assert "23 cm across 2 readings" in ok["summary"] and "alpha/s02" in ok["summary"]
    assert not ok["requested_answer_complete"] and ok["outcome"]["code"] == "incomplete"
    view["execution_reproduction"]["query_sha256"] = "unrelated"
    _average_projection({"scalar_average":scalar},view)
    assert not view.get("summary")


def test_dated_average_keeps_the_producer_metric_and_window_through_intake(monkeypatch):
    from types import SimpleNamespace
    from datetime import datetime, timezone
    from event_frequency import bounds
    from question_intelligence import infer_time_window_details
    from scalar_average_request import average_shape

    anchor = datetime(2026, 12, 7, 18, tzinfo=timezone.utc).timestamp()
    monkeypatch.setattr("investigation_checkpoint.current_run", lambda: SimpleNamespace(execution_anchor=anchor))
    question = "What was our average Enphase voltage on Dec 2 from noon to 1 pm Eastern?"
    contract = build_analyst_requirement_contract(question)
    assert average_requirement(contract) == average_shape(question) == {
        "source": "enphase", "measure": "voltage", "alias": "average", "population": "unspecified"}
    assert bounds(contract.to_dict()["time"]) == ("1796230800", "1796234400")
    assert infer_time_window_details(question).timezone_name == "America/New_York"
    assert not average_shape(question[:-1] + " excluding zero readings?")
