from copy import deepcopy
import hashlib

import pytest

import scalar_average_binding as avg
from analyst_requirements import build_analyst_requirement_contract
from domain_catalog_probe import inspect_current_source_fields
from scalar_family_discovery import _scope


@pytest.fixture
def mapped(monkeypatch):
    import domain_investigation

    pair = {"index":"opaque", "sourcetype":"entry7"}
    settings = [{**pair,"enabled":True,"source_aliases":["Ardent spindle"],"field_notes":{}}]
    monkeypatch.setattr(domain_investigation,"load_domain_settings",lambda:settings)
    monkeypatch.setattr("domain_catalog_context.load_domain_settings",lambda:settings)
    monkeypatch.setattr("investigation_checkpoint.pin_rolling_time",lambda a:{**a,
                        "earliest_time":"1796217675","latest_time":"1796221275"})
    question = "In the last hour, what was the average drift reported by our Ardent spindle?"
    contract = build_analyst_requirement_contract(question).to_dict()
    rec = dict(status="observed",identity="requester",authorization_refreshed=True,truncated=False,
               interface="search_visible_tstats_metadata",response_sha256="inv")
    env = {"indexes":[{"index":"opaque","sourcetypes":["unrelated"]}],"inventory_receipt":rec}
    state = {"source_environment":env,"question":question,"analyst_requirement_contract":contract,
             "query_budget_output":{"used":1,"remaining":4,"limit":5,"events":[]}}
    calls = []
    ledger = []
    monkeypatch.setattr("scripts.mcp_dispatch_ledger.dispatch_snapshot",lambda:{"calls":ledger})
    def run(visible="opaque/entry7", activity=0, *, attested=True):
        def native(args, intent, **kwargs):
            calls.append((args,intent))
            row = {"visible_pairs":visible} if intent == "mapped_source_visibility" else {"present":activity}
            if attested:
                ledger.append(dict(operation_id=str(len(calls)),purpose=intent,
                    query_sha256=hashlib.sha256(args["query"].encode()).hexdigest(),
                    response_row_sha256=avg.digest(row),tool="splunk_run_query",status="completed",
                    response_received=True,earliest_time=args["earliest_time"],latest_time=args["latest_time"]))
            return {"structured":{"results":[row],"total_rows":1,"truncated":False}}
        proof,budget=avg.verify_plan(state,native)
        state["field_strategy_output"]={"scalar_average":proof}
        return proof,budget
    return state,pair,run,calls,ledger


def test_visible_quiet_source_requires_two_distinct_receipts(mapped):
    state,pair,run,calls,ledger=mapped
    proof,budget=run()
    assert proof["status"]=="verified_empty",proof
    assert proof["mapped_sources"]==[pair] and proof["counts"]=={"events":0,"readings":0}
    assert budget["remaining"]==2
    assert calls[0][0]["earliest_time"]=="1795616475"
    assert calls[1][0]["earliest_time"]=="1796217675"
    assert calls[0][0]["latest_time"]==calls[1][0]["latest_time"]=="1796221275"
    plan,reason=avg.materialize_plan(state)
    assert not reason and plan["tool_args"]["query"].endswith("stats count AS readings")
    assert plan["tool_args"]["earliest_time"]=="1796217675"
    assert "unrelated" not in str(calls)
    ledger.pop(0)
    assert not avg.materialize_plan(state)[0]


@pytest.mark.parametrize("visible,activity,attested,attempts", [
    ([],0,True,1), ("opaque/unrelated",0,True,1), ("opaque/entry7",1,True,2),
    ("opaque/entry7",0,False,1)])
def test_unauthorized_unknown_or_newly_active_source_cannot_authorize_zero(mapped,visible,activity,attested,attempts):
    state,pair,run,calls,ledger=mapped
    proof,budget=run(visible,activity,attested=attested)
    assert proof["status"]=="blocked" and not avg.materialize_plan(state)[0]
    assert len(calls)==attempts and "mapped_sources" not in proof
    assert "ardent spindle" in proof["reason"].lower() and "entry7" not in proof["reason"]


def test_missing_mapped_source_reserves_probes_for_its_own_members(mapped):
    state,pair,run,calls,ledger=mapped
    for before_planner in (False, True):
        s=deepcopy(state)
        if before_planner:
            s.update(analyst_requirement_contract={}, interpretation_pending=True,
                     clarification_context={"model_first_spl":True})
        assert inspect_current_source_fields(s,s["source_environment"],s["query_budget_output"],
                   runner=lambda *a,**k:pytest.fail("unrelated source probe")) == state["query_budget_output"]
    request={"source":"ardent spindle","measure":"drift"}
    assert _scope(state,request) is None and _scope(state,None) is None


def test_active_unrelated_pair_sharing_the_analyst_label_is_excluded(mapped):
    state,pair,run,calls,ledger=mapped
    state["source_environment"]["indexes"] = [{"index":"ardent","sourcetypes":["ardent:spindle"]}]
    proof,_=run()
    assert proof["status"]=="verified_empty"
    assert proof["mapped_sources"]==[pair]
    assert all("ardent:spindle" not in args["query"] for args,_ in calls)


def test_acl_or_mapping_change_invalidates_saved_empty_proof(mapped,monkeypatch):
    state,pair,run,calls,ledger=mapped
    proof,_=run()
    assert avg.materialize_plan(state)[0]
    monkeypatch.setattr("domain_investigation.load_domain_settings",lambda:[])
    assert not avg.materialize_plan(state)[0]
