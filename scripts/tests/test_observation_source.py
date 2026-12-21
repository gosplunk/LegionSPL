from copy import deepcopy
import pytest
from observation_source import sampled_source, constrain_profiles

A = ("p91","v7")
B = ("d33","k31")
MARKER="station_kind"
LABEL="Ceramic wheel"
TIME=("1700000000","1700003600")


def state():
    def card(pair,label):
        return {"index":pair[0],"sourcetype":pair[1],"complete":True,"rows":3,
                "fields":{MARKER:[label],"v":["1","2"]},"field_count":2,"uniform":{MARKER:label}}
    return {"question":"Which measurement varied most on the Ceramic wheel in the last hour?",
            "analyst_requirement_contract":{"time":dict(zip(("earliest","latest"),TIME))},
            "model_first_intent":{"proposal":{"producer":LABEL}},
            "source_environment":{"inventory_receipt":{"status":"observed","interface":"search_visible_tstats_metadata",
                 "authorization_refreshed":True,"identity":"team/viewer","response_sha256":"i","truncated":False},
             "interpretation_sample_receipt":{"status":"observed","identity":"team/viewer","inventory_sha256":"i",
                 "query_sha256":"r","earliest":TIME[0],"latest":TIME[1],"offered":2,"eligible":2,
                 "samples":[card(A,LABEL),card(B,"Conveying belt")]}}}


def test_source_uses_full_current_native_sample_and_pins_marker():
    result=sampled_source(state(),{A,B})
    assert result["dataset"]=={"index":A[0],"sourcetype":A[1]}
    marker=result["source_marker"]
    assert marker["field"]==MARKER and marker["value"]==LABEL and marker["examined"]==2
    raw='{"station_kind":"Ceramic wheel","amplitude":3}'
    profile={"source":result["dataset"],"format":"json_object","fields":{"amplitude":{"meaning":"Gauge value"}},
             "filters":[]}
    rows=[{**result["dataset"],MARKER:LABEL,"_raw":raw}]
    pinned=constrain_profiles([profile],marker,rows)
    assert pinned[0]["filters"]==[{"field":MARKER,"value":LABEL}] and not profile["filters"]
    assert pinned[0]["fields"][MARKER]["reference"]=={"kind":"json","key":MARKER}
    assert not constrain_profiles([profile],marker,[{**rows[0],MARKER:"Different"}])


@pytest.mark.parametrize("change",["identity","hour","capped","omitted","incomplete","alternative","mixed","phrase","nomarker"])
def test_sample_shortlists_stale_ambiguous_and_unconfirmed_values_cannot_bind(change):
    s=state()
    rec=s["source_environment"]["interpretation_sample_receipt"]
    if change=="identity": rec["identity"]="other"
    if change=="hour": rec["earliest"]=str(int(TIME[0])-3600)
    if change=="capped": rec["eligible"]=100
    if change=="omitted": rec["samples"].pop()
    if change=="incomplete": rec["samples"][1]["complete"]=False
    if change=="alternative": rec["samples"][1]["uniform"][MARKER]=LABEL;rec["samples"][1]["fields"][MARKER]=[LABEL]
    if change=="mixed": rec["samples"][1]["uniform"].pop(MARKER)
    if change=="phrase": s["question"]="Which source reported the most values?"
    if change=="nomarker": s["model_first_intent"]["proposal"].pop("producer")
    result=sampled_source(s,{A,B})
    assert result["dataset"] is None and result["reason"]


def test_clean_source_can_prove_count_of_original_records_without_assigning_unknown_roles():
    from observation_source import certified_record_count
    res=sampled_source(state(),{A,B})
    marker=res["source_marker"]
    row={**res["dataset"],"station_kind":LABEL,"_raw":'{"station_kind":"Ceramic wheel","x84":42}',"x84":"42"}
    profile,=constrain_profiles([],marker,[row],unmapped_source=res["dataset"])
    assert profile["source_records_only"] and "x84" not in profile["fields"]
    assert not constrain_profiles([],marker,[{**row,"index":"wrong"}],unmapped_source=res["dataset"])
    spec={"group_by":[],"order":[],"filters":profile["filters"],"aggregates":[{"function":"count","field":"","alias":"events"}],"calculations":[]}
    contract={"measures":[{"function":"count","field":"","required":True}]}
    assert certified_record_count(spec,contract)
    assert not certified_record_count({**spec,"aggregates":[{"function":"avg","field":"x84"}]},contract)
    assert not certified_record_count(spec,{})
    from observation_evidence import census_query
    q=census_query(res["dataset"],profile,[MARKER],profile["filters"])
    assert 'json_extract_exact(_raw,"station_kind")' in q and "legion_obs_native!=legion_obs_physical" in q


def test_normal_graph_binding_uses_marker_and_defers_incomplete_sample():
    from observation_planning import source_binding
    s=state()
    s["source_environment"]["indexes"]=[{"index":i,"sourcetypes":[st]} for i,st in (A,B)]
    assert source_binding(s,[])["source_marker"]["value"]==LABEL
    s["source_environment"]["interpretation_sample_receipt"]["offered"]=1
    resolution=source_binding(s,[])
    assert not resolution["dataset"] and resolution["source_evidence"]["eligible_sources"]==2


def test_shared_business_name_remains_multi_source_despite_incidental_physical_words():
    from observation_planning import source_binding
    question="For our kiln samplers, show the highest average dwell by furnace."
    pairs=[("b17","q5"),("opaque_furnace","r9")]
    s=state()
    s["question"]=question
    env=s["source_environment"]
    env["indexes"]=[{"index":i,"sourcetypes":[st]} for i,st in pairs]
    settings=[{"index":i,"sourcetype":st,"enabled":True,"source_aliases":["kiln samplers"]} for i,st in pairs]
    ambiguous=source_binding(s,settings)
    assert not ambiguous["dataset"]
    evidence=ambiguous["source_evidence"]
    assert evidence["matched_source_count"]==2 and len(evidence["matched_sources"])==2
    s["analyst_requirement_contract"]["dataset_locks"]={"indexes":["b17"]}
    assert source_binding(s,settings)["dataset"]=={"index":"b17","sourcetype":"q5"}
    s["analyst_requirement_contract"].pop("dataset_locks")
    settings[0]["source_aliases"].append("north kiln samplers")
    s["question"]=question.replace("our kiln samplers","our north kiln samplers")
    assert source_binding(s,settings)["dataset"]=={"index":"b17","sourcetype":"q5"}
    s["question"]=question.replace("our kiln samplers","our north kiln samplers and the other kiln samplers")
    assert source_binding(s,settings)["dataset"] is None
    for n in range(12):
        env["indexes"].append({"index":"extra"+str(n),"sourcetypes":["remote"]})
        settings.append({"index":"extra"+str(n),"sourcetype":"remote","enabled":True,"source_aliases":["kiln samplers"]})
    s["question"]=question
    evidence=source_binding(s,settings)["source_evidence"]
    assert evidence["matched_source_count"]==14 and len(evidence["matched_sources"])==8
