"""The family binder must prove the member values and preserve the entire population."""
import hashlib

import pytest

from analyst_requirements import build_analyst_requirement_contract
import scalar_average_binding as avg
from scalar_average_request import confirmed_average_rows
from scripts.investigation_context import SOURCE_ENVIRONMENT


@pytest.fixture
def family(monkeypatch):
    keys = ["q884", "q2ca"]
    settings = [{"index":"r5", "sourcetype":st, "enabled":True, "context":[], "outcomes":{},
                 "source_aliases":["Capillary racks"], "field_notes":{"qv":{"aliases":["conductivity"]}}} for st in keys]
    monkeypatch.setattr("domain_investigation.load_domain_settings", lambda:settings)
    monkeypatch.setattr("domain_catalog_context.load_domain_settings", lambda:settings)
    monkeypatch.setattr("investigation_checkpoint.pin_rolling_time", lambda _:{"earliest_time":"1000","latest_time":"4600"})
    ledger = []
    monkeypatch.setattr("scripts.mcp_dispatch_ledger.dispatch_snapshot",lambda:{"calls":ledger})
    receipt = {"status":"observed","truncated":False,"identity":"operator-4","interface":"search_visible_tstats_metadata",
               "authorization_refreshed":True,"response_sha256":"fresh-inventory"}
    profile = {"inventory_receipt":receipt, "indexes":[{"index":"r5","sourcetypes":[*keys,"distractor"]}]}
    token = SOURCE_ENVIRONMENT.set(profile)

    def invoke(selection="", parent=None, failed="", units=None):
        text = "What was the average conductivity reported by our capillary racks in the last day" + selection + "?"
        state = {"source_environment":profile, "question":text,"analyst_requirement_contract":build_analyst_requirement_contract(text).to_dict(),
                 "query_budget_output":{"limit":5,"remaining":4,"used":1,"events":[]}}
        if parent:
            state["clarification_context"] = {"scalar_population":parent}
        def run(args,intent,**kw):
            if intent.endswith("field_inventory"):
                row = {"inspected":6,"names":["qv","unit","record_type"],"n":3}
            else:
                key = next(k for k in keys if f'sourcetype="{k}"' in args["query"])
                n = 5 if key==keys[0] else 1
                row = {"n":n,"present":n,"numeric":n,"multi":0,"duplicates":0,"min_cardinality":1,"max_cardinality":1,
                       "grounded":n if key!=failed else 0,"unit_count":1,"units":(units or {}).get(key,"mho"),
                       "classified":n,"class_count":min(n,2), "class_names":["surface","core"][:n]}
            ledger.append({"operation_id":str(len(ledger)+1), "tool":"splunk_run_query","purpose":intent,
                           "query_sha256":hashlib.sha256(args["query"].encode()).hexdigest(),
                           "earliest_time":"1000","latest_time":"4600","response_received":True,"status":"completed",
                           "response_row_sha256":avg.digest(row)})
            return {"structured":{"total_rows":1,"truncated":False,"results":[row]}}
        proof,budget = avg.verify_plan(state,run)
        state["field_strategy_output"]={"scalar_average":proof}
        return state, proof, budget
    yield invoke,settings,ledger
    SOURCE_ENVIRONMENT.reset(token)


def test_member_set_and_observation_weight_survive_server_owned_reply(family):
    invoke,settings,_ = family
    _,pending,_ = invoke()
    assert pending["recovery"]=="choose_population"
    assert {v["sourcetype"] for v in pending["family"]["members"]}=={"q2ca","q884"}
    assert pending["population"]["choices"]==["core","surface"]
    prior = {"source":"capillary racks","measure":"conductivity","family_binding_sha256":pending["family"]["binding_sha256"],
             "selected":["surface"],"comparison":False}
    state,proof,budget=invoke(' for "surface" readings',prior)
    plan=avg.materialize_plan(state)[0]
    assert plan and avg.authorization(state["analyst_requirement_contract"],plan["tool_args"],state["field_strategy_output"])["passed"]
    query=plan["tool_args"]["query"]
    assert "total/readings" in query and "sum(eval(tonumber(" in query and "count AS readings" in query
    assert 'sourcetype="q2ca"' in query and 'sourcetype="q884"' in query and 'distractor' not in query
    assert budget["remaining"]==1 and proof["family"]["unit"]=="mho"
    assert confirmed_average_rows([{"average":"10","readings":"3"}],proof)
    exposed = avg.public_receipt(state)
    assert exposed["family"]==proof["family"] and "witness" not in exposed
    settings.pop()
    assert not avg.materialize_plan(state)[0]
    assert invoke(' for "surface" readings',prior)[1]["status"]=="blocked"


def test_one_unverified_member_remains_a_gap_in_partial_answer(family):
    invoke,_,_ = family
    state,p,_=invoke(" for all readings", failed="q2ca")
    assert p["status"]=="verified" and len(p["family"]["members"])==2
    assert p["family"]["gaps"][0]["sourcetype"]=="q2ca"
    assert p["family"]["verified"][0]["sourcetype"]=="q884"
    plan=avg.materialize_plan(state)[0]
    assert 'sourcetype="q2ca"' not in plan["tool_args"]["query"]


def test_unit_conflict_and_tampered_native_census_cannot_execute(family):
    invoke,_,ledger = family
    blocked,_,_=invoke(" for all readings", units={"q884":"unrelated"})
    assert not avg.materialize_plan(blocked)[0]
    state,p,_=invoke(" for all readings")
    assert avg.materialize_plan(state)[0]
    # An intact graph hash alone cannot certify a different native response.
    ledger[-1]["response_row_sha256"] = "wrong"
    assert not avg.materialize_plan(state)[0]


def test_undisclosed_family_membership_does_not_collapse_to_complete_singleton(family):
    invoke,settings,_=family
    # The operator configured another member outside the currently authorized
    # inventory. Its identity and count must never be disclosed to the analyst.
    settings[1]["source_aliases"] = ["Other device"]
    settings.append({**settings[0], "sourcetype":"private-operation"})
    state,p,_=invoke(" for all readings")
    assert p["status"]=="verified" and p["family"]["membership_incomplete"]
    assert len(p["family"]["members"])==1 and "private-operation" not in str(avg.public_receipt(state))
    assert avg.materialize_plan(state)[0]
