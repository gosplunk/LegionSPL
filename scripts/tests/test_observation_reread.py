"""Exercise recovery at the normal source verifier boundary with controlled local/model responses."""
from types import SimpleNamespace
import json

from jsonschema import ValidationError
import pytest

import observation_planning as planner
from ollama_client import OllamaResponseError

A="Which kiln processed the greatest variety of coatings?"
B="List the coatings and count its pieces."
Q=A+" "+B
WINDOW=["1796176800","1796180400"]
DATA={"index":"opaque17","sourcetype":"line8"}
FIRST=[{"kind":"values","quote":B},{"kind":"count","quote":B},{"kind":"count","quote":B}]
STATE={"question":Q,"field_bind_output":{"dataset":DATA},"analyst_requirement_contract":{
       "time":{"earliest":WINDOW[0],"latest":WINDOW[1]}},"observation_objective":{
       "model":"local","bounds":WINDOW,"proposal":{"deliverables":FIRST}}}
SETTING={**DATA,"enabled":True,"field_notes":{"k17":{"description":"Kiln identity."},"c27":{"description":"Coating."}}}
OBS={"k17":"east","c27":"clear"}
SAMPLE={**DATA,**OBS,"_raw":json.dumps(OBS)}
PLAN={"status":"ready","profile":"p1","group_by":["k17"],"order":[{"field":"different","direction":"desc"}],"limit":1,
      "filters":[],"unresolved":[],"population_phrase":"","calculations":{},"aggregates":{
      "dc":[{"field":"c27","alias":"different"}],"values":[{"field":"c27","alias":"coatings"}],
      "count":[{"field":"","alias":"pieces"}]}}

def run(monkeypatch, first, *, state=STATE, reread_extra=None, second=PLAN, census_ok=True, sample=SAMPLE,
        reread_incomplete=False):
    events=[]
    packets=[]
    def provider(**req):
        p=req["user_payload"]
        packets.append(p)
        if "answer_forms" in p:
            events.append("display")
            return {key: "s2" if key == "member_names" else "absent" for key in p["answer_forms"]}
        if "statements" in p:
            events.append("reread")
            assert req["call_role"]=="planner" and req["model"]=="local"
            slots=dict.fromkeys(req["response_schema"]["properties"]["requested"]["properties"],"absent")
            slots.update(distinct_members_count="s1", total_observations="s2")
            slots.update(reread_extra or {})
            if reread_incomplete:slots.pop("other")
            return {"producer":"","requested":slots}
        name="second_bind" if "first_bind" in events else "first_bind"
        events.append(name)
        reply=first if name=="first_bind" else second
        if isinstance(reply,BaseException):raise reply
        return reply
    def native(args,*,intent,max_attempts):
        events.append(intent)
        assert [args["earliest_time"],args["latest_time"]]==WINDOW
        census={k:"3" for k in ("before_extract","scanned","native_population","physical_population")}
        census.update({k:"0" for k in ("invalid_roles","disagreements","copies_k17","copies_c27")})
        if not census_ok:census["disagreements"]="1"
        rows=[census] if intent.endswith("census") else [sample] if sample else []
        return {"structured":{"results":rows,"truncated":False,"total_rows":len(rows)}}
    monkeypatch.setattr(planner,"current_run",lambda:SimpleNamespace(operation=lambda kind,key,build: build()))
    (receipt,_)=planner.verify(state,native,provider,[("local","planner")],[SETTING])
    return receipt,events,packets


@pytest.mark.parametrize("failure", [
    OllamaResponseError("ollama_output_budget_exhausted"),OllamaResponseError("json_object_not_found"),
    ValidationError("required structured property absent"),
    {**PLAN,"aggregates":{"count":PLAN["aggregates"]["count"]},"order":[],"limit":0}])
def test_reread_once_reuses_pinned_scope_and_adds_every_distinct_obligation(monkeypatch,failure):
    result,calls,packets=run(monkeypatch,failure)
    assert calls==["observation_schema_sample","first_bind","reread","second_bind","display","observation_binding_census"]
    assert result["status"]=="verified",result.get("reason")
    assert packets[0]["requested_outputs"]==FIRST
    assert packets[1]["statements"]=={"s1":A,"s2":B}
    assert packets[2]["source_evidence"]==packets[0]["source_evidence"]
    assert packets[2]["record_populations"]==packets[0]["record_populations"]
    assert packets[2]["requested_outputs"]==[{"kind":"count","quote":B},{"kind":"dc","quote":A},{"kind":"values","quote":B}]
    receipt=result["evidence"]["requirement_reread"]
    assert receipt["reason"] and receipt["bounds"]==WINDOW and receipt["role"]=="planner"
    assert receipt["proposal"]["requested"]["distinct_members_count"]=="s1"
    assert len(result["evidence"]["interpretations"])==2


def test_reread_preserves_unknowns_and_per_statement_occurrences(monkeypatch):
    original=[*FIRST,{"kind":"count","quote":A},{"kind":"individual_event_records","quote":B}]
    state={**STATE,"observation_objective":{**STATE["observation_objective"],"proposal":{"deliverables":original}}}
    result,calls,packets=run(monkeypatch,OllamaResponseError("json_object_not_found"),state=state,reread_extra={"other":"s1"})
    assert result["status"]=="insufficient" and calls.count("first_bind")==calls.count("second_bind")==1
    requirements=packets[-1]["requested_outputs"]
    assert {"kind":"other","quote":A} in requirements and {"kind":"individual_event_records","quote":B} in requirements
    assert [x["quote"] for x in requirements if x["kind"]=="count"]==[B,A]
    assert "observation_binding_census" not in calls
    result,calls,_=run(monkeypatch,OllamaResponseError("json_object_not_found"),reread_incomplete=True)
    assert result["status"]=="insufficient" and "second_bind" not in calls


def test_direct_success_clarification_failed_evidence_and_provider_unavailability_are_terminal(monkeypatch):
    plan={**PLAN,"status":"clarify","clarification":"Which coating maturity should I use?",
          "choices":["Wet","Cured"]}
    for first,kwargs,status in [(PLAN,{},"verified"),(plan,{},"clarify"),(PLAN,{"census_ok":False},"insufficient"),
            (PLAN,{"sample":None},"insufficient"),(OllamaResponseError("unavailable"),{},"insufficient"),
            ({**PLAN,"status":"insufficient","blocking_reason":"business_choice","unresolved":["coating maturity"]},{},"insufficient")]:
        result,calls,_=run(monkeypatch,first,**kwargs)
        assert result["status"]==status and "reread" not in calls and calls.count("first_bind")<=1



def test_ready_with_an_invalid_binding_preserves_every_prior_issue(monkeypatch):
    issue="A single name was assigned to two calculations."
    question="Did the analyst intend to combine their operands?"
    wrong={**PLAN,"unresolved":[issue],"clarification":question,"aggregates":{
            **PLAN["aggregates"],"count":[{"field":"","alias":"different"}]}}
    result,calls,packets=run(monkeypatch,wrong)
    assert result["status"]=="verified" and calls.count("reread")==1
    assert packets[-2]["validation_feedback"]["open_issues"]==[issue]
    assert packets[-2]["validation_feedback"]["previous_question"]==question
    # With consistent bindings an unresolved choice stands on its own.
    result,calls,_=run(monkeypatch,{**PLAN,"unresolved":["Choose the operator's coating family."]})
    assert result["status"]=="insufficient" and "reread" not in calls
