"""Raw XML ranked counts retain the original record source and a bounded writer role."""
from copy import deepcopy
import json
import re

import pytest

import event_frequency as frequency
import raw_event_xml as xml
from analyst_requirements import build_analyst_requirement_contract, authoritative_requirement_preflight
from frequency_source_binding import validate_frequency_binding


BLIND = ("Some Windows events have the event ID in the raw XML. Can you read it from there "
         "and tell me which five showed up most often in the last hour?")


@pytest.mark.parametrize(("question", "limit"), [
    (BLIND, 5),
    ("Which three Windows event IDs appeared most often in the original XML in the last hour?", 3),
    ("Read the ID from each Windows event’s raw XML and show the top four IDs by count in the last hour.", 4),
])
def test_blind_raw_language_becomes_an_immutable_operation(question, limit):
    contract = build_analyst_requirement_contract(question)
    assert not authoritative_requirement_preflight(contract)
    assert frequency.requirement(contract) == dict(population=xml.POPULATION, dimension="event_id",
                                                  limit=limit, direction="desc", count_alias="events")


@pytest.mark.parametrize("restriction", [" on host srv-a", " in the Security channel", " for event ID 42",
                                        " excluding DNS", " from provider X", " without the raw XML"])
def test_source_restrictions_are_never_lost(restriction):
    contract = build_analyst_requirement_contract(BLIND.rstrip("?") + restriction + "?")
    assert not frequency.requirement(contract)
    assert authoritative_requirement_preflight(contract)


def test_xml_producer_scope_does_not_match_a_quoted_nested_event():
    namespace = 'http://schemas.microsoft.com/win/2004/08/events/event'
    doc = f"""<?xml version="1.0"?>\n<Event role="audit" xmlns = '{namespace}'><System>"""
    assert re.search(xml.ROOT, doc)
    assert not re.search(xml.ROOT, "<Wrapper>" + doc)
    assert not re.search(xml.ROOT, '<Event xmlns="urn:example">')
    prefixed = f"<e:Event xmlns:e='{namespace}'>"
    assert not re.search(xml.ROOT, prefixed) and re.search(xml.WINDOWS_DOCUMENT, prefixed)


@pytest.mark.parametrize("proposal", [
    "spath input=Message path=Event.System.EventID output=key",
    "spath input=_raw path=Event.EventData.EventID output=key",
    "spath input=_raw path=Event.System.EventID output=key | head 1",
    "spath input=_raw input=shadow path=Event.System.EventID output=key",
    "spath output=index path=Event.System.EventID",
    "spath output=_raw path=Event.System.EventID",
    "eval key=EventCode",
])
def test_unusable_or_unsafe_writer_output_falls_back(proposal):
    receipt = xml.propose(BLIND, "test-model", lambda **kwargs: {"command": proposal})
    assert receipt["status"] == "fallback" and receipt["source"] == "controller"
    assert proposal not in str(receipt)
    assert xml.DEFAULT_COMMAND in xml.answer_prefix("search example", receipt)
    with pytest.raises(ValueError):
        xml.answer_prefix("search example", {"status": "accepted", "command": proposal})


def test_quoted_identifiers_and_path_are_retained_literally():
    command = 'spath input="_raw" output="chosen_id" path="Event.System.EventID"'
    assert xml.extraction(command) == (command, "chosen_id")


def test_writer_role_authors_actual_extraction_but_never_the_verification_or_ranking(monkeypatch):
    import langgraph_multi_model_soc as flow
    from analyst_execution_gate import validate_source_bound_plan
    from semantic_candidate_select import new_query_budget
    question = BLIND.replace("in the last hour", "between earliest=1000 and latest=2000")
    state = flow.ingest_question({"question": question})
    state.update(question=question, raw_planner_proposal={"selected_tool":"splunk_get_metadata"},
                 source_inventory_receipt={"status":"observed", "truncated":False,
                                           "interface":"search_visible_tstats_metadata"},
                 source_environment={"indexes":[{"index":"alpha", "sourcetypes":["first"]},
                                                {"index":"bravo", "sourcetypes":["second"]}]},
                 query_budget_output=new_query_budget())
    def run(args, **kwargs):
        q = args["query"]
        assert "spath input=_raw path=Event.System.EventID" in q and "EventCode" not in q
        assert "lg_classic" not in q
        rows = [dict(index=i, sourcetype=st, lg_format="xml", lg_bound=9, lg_events=9)
                for i, st in (("alpha","first"), ("bravo","second"))]
        return {"structured":{"results":[{"lg_cards":[json.dumps(r) for r in rows], "lg_total":2}],
                              "truncated":False}}
    calls = []
    command = "spath output=read_id path=Event.System.EventID input=_raw"
    def writer(**kwargs):
        calls.append(kwargs)
        return {"command":command}
    monkeypatch.setattr(flow,"run_splunk_query_args",run)
    monkeypatch.setattr(flow,"call_ollama_json",writer)
    for node in (flow.field_bind_node,flow.field_discovery_node,flow.field_strategy_node,flow.writer_node):
        state.update(node(state))
    assert len(calls)==1 and calls[0]["call_role"]=="writer"
    assert xml.PATH not in str(calls[0]["user_payload"])
    assert calls[0]["generation_options"]["num_predict"] <= 256
    assert state["writer_inference_dispatched"] and validate_source_bound_plan(state)["validation_ok"]
    request = frequency.requirement(state["analyst_requirement_contract"])
    proof = state["field_strategy_output"]["event_frequency"]
    assert {s["dataset"]["index"] for s in proof["verified_sources"]} == {"alpha", "bravo"}
    assert {s["origin"] for s in proof["verified_sources"]} == {"raw_xml"}
    assert frequency.public_receipt(state)["raw_xml_extractor"]["command"] == command
    q=state["final_plan"]["tool_args"]["query"]
    assert command in q and "EventCode" not in q and "read_id" in q
    assert '| sort 0 -events +event_id | head 5' in q and q.count("stats count AS events BY event_id")==1
    assert not validate_frequency_binding(proof, {**request,"population":"windows_event_log"}, "1000","2000")
    changed=deepcopy(state)
    changed["final_plan"]["tool_args"]["query"]=q.replace(command,"eval read_id=EventCode")
    assert not validate_source_bound_plan(changed)["validation_ok"]
