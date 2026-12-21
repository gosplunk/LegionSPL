import json
import pytest

from observation_evidence import profiles, census_query, census_verdict, SCAN_LIMIT
from native_event_discovery import XML_NAMESPACE

SITE = {"index":"k71", "sourcetype":"data:421f"}
DATA = {"Image":"child.exe", "CommandLine":"child.exe /q", "User":"Alice", "ParentImage":"parent.exe",
        "ProcessId":"502", "ParentProcessId":"501"}
CHANNEL = "Microsoft-Windows-Sysmon/Operational"


def xml_record():
    fields = ''.join(f'<Data Name="{k}">{v}</Data>' for k,v in DATA.items())
    return {**SITE, **DATA, "Computer":"PC1", "Channel":CHANNEL, "EventCode":"1", "_raw":
            f'<Event xmlns="{XML_NAMESPACE}"><System><Provider Name="Microsoft-Windows-Sysmon"/>'
            f'<EventID>1</EventID><Channel>{CHANNEL}</Channel><Computer>PC1</Computer></System>'
            f'<EventData>{fields}</EventData></Event>'}


def structured(**updates):
    row = dict(before_extract="128", scanned="128", native_population="19", physical_population="19",
               disagreements="0", invalid_roles="0", **{})
    row.update(updates)
    return {"results":[row], "total_rows":1, "truncated":False}


def test_record_roles_come_from_format_and_census_references_different_raw_keys():
    offered = profiles(SITE, [xml_record()], {})
    assert len(offered) == 1
    prof = offered[0]
    assert "launched" in prof["fields"]["ParentImage"]["meaning"] and "child" in prof["fields"]["Image"]["meaning"]
    q = census_query(SITE,prof,["ParentImage","Image"],prof["filters"])
    assert "@Name='ParentImage'" in q and "@Name='Image'" in q
    assert 'head 10001' in q and 'legion_obs_native!=legion_obs_physical' in q
    assert census_verdict(structured())[0]


def test_misleading_source_name_wrong_provider_and_reversed_aliases_supply_no_role_proof():
    row = xml_record()
    assert not profiles({**SITE,"index":"elsewhere"},[row],{})
    assert not profiles(SITE,[{**row,"_raw":row["_raw"].replace("Microsoft-Windows-Sysmon", "Other")}],{})
    swapped = {**row,"Image":row["ParentImage"],"ParentImage":row["Image"]}
    profile = profiles(SITE,[swapped],{})[0]
    assert "Image" not in profile["fields"] and "ParentImage" not in profile["fields"]
    with pytest.raises(ValueError):
        census_query(SITE,profile,["ParentImage"],profile["filters"])


def test_context_and_window_independent_mismatches_block_a_result():
    for extras in [dict(native_population="0",physical_population="0"), dict(invalid_roles="1"),
                   dict(disagreements="2"),dict(physical_population="18"),
                   dict(before_extract="129"),dict(scanned=str(SCAN_LIMIT+1),before_extract=str(SCAN_LIMIT+1))]:
        assert not census_verdict(structured(**extras))[0]
    assert not census_verdict({**structured(),"truncated":True})[0]


def test_operator_defined_json_uses_exact_native_field_and_an_enabled_source_mapping():
    record={"up7":"from", "down9":"to","category":"tray","other":"from","num":42}
    row={**SITE, **record, "_raw":json.dumps(record)}
    setting={**SITE,"enabled":True,"capability":"application",
             "context":[{"field":"category","value":"tray"}], "field_notes":{
             "up7":{"description":"Origin station.","aliases":["departing station"]},
             "down9":{"description":"Arrival station."}, "other":{"aliases":["departing station"]},
             "num":{"description":"Measured number of pellets."}}}
    options=profiles(SITE,[row],setting)
    assert len(options)==1
    profile=options[0]
    assert set(profile["fields"])=={"up7","down9","category","num"}
    assert "role_name" not in profile["fields"]["up7"]  # its description still distinguishes it
    q=census_query(SITE,profile,["up7","down9"],profile["filters"])
    assert 'json_extract_exact(_raw,"up7")' in q and 'json_extract_exact(_raw,"down9")' in q
    assert not profiles(SITE,[row],{**setting,"enabled":False})
    assert not profiles(SITE,[row],{**setting,"index":"other"})
    for bad in [[],[{"field":"category","value":"*"}],profile["filters"]+[{"field":"category","value":"ignored"}]]:
        with pytest.raises(ValueError):
            census_query(SITE,profile,["up7"],bad)
    with pytest.raises(ValueError):
        census_query({**SITE,"index":"other"},profile,["up7"],profile["filters"])
    assert not profiles(SITE,[row],{})


def test_identical_duplicate_values_require_observation_cardinality_proof():
    row = {**SITE, "amplitude":["17","17"], "_raw":'{"amplitude":"17"}'}
    setting = {**SITE, "enabled": True, "field_notes":{"amplitude":{"description":"Measured amplitude."}}}
    assert profiles(SITE,[row],setting)
    assert not profiles(SITE,[{**row,"amplitude":["17","18"]}],setting)
    assert not census_verdict(structured(invalid_roles="3"))[0]


def test_an_observed_but_unselected_business_class_cannot_be_used_silently():
    from observation_evidence import confirmed_class
    copies=[]
    for kind in ("meter_reading","channel_reading"):
        record={"event_type":kind,"v31":4}
        copies.append({**SITE,**record,"_raw":json.dumps(record)})
    setting={**SITE,"enabled":True,"field_notes":{"v31":{"description":"Reported voltage."}}}
    options=profiles(SITE,copies,setting)
    assert {p["class_axis"]["value"] for p in options}=={"meter_reading","channel_reading"}
    whole=next(p for p in options if p["class_axis"]["value"]=="meter_reading")
    assert {"field":"event_type","value":"meter_reading"} in whole["filters"]
    assert confirmed_class(whole,"whole meter","Please use the whole meter")
    assert not confirmed_class(whole,"whole meter","I asked about voltage")
    assert not confirmed_class(whole,"channel readings","Use channel readings")


def test_numeric_looking_equality_must_use_same_records_as_literal_equality():
    q = census_query(SITE,profiles(SITE,[xml_record()],{})[0],["ProcessId"],
                     profiles(SITE,[xml_record()],{})[0]["filters"],numeric_fields=["ProcessId"],
                     equality_checks=[("ProcessId","01")])
    assert """if(mvindex('ProcessId',0)="01",1,0)=if(tonumber(mvindex('ProcessId',0))=tonumber("01"),1,0)""" in q
    with pytest.raises(ValueError):
        census_query(SITE,profiles(SITE,[xml_record()],{})[0],["ProcessId"],[],
                     equality_checks=[("garbage","1")])


def test_native_numeric_equality_does_not_absorb_an_identifier_or_quoted_condition():
    from observation_evidence import numeric_comparison_fields
    dataset = {"index": "raw_7", "sourcetype": "device_a"}
    raw = {"x31": 0.0, "badge": "01"}
    card = {"enabled":True, **dataset, "field_notes":{"x31":{"description":"Output in grams."},
                                                     "badge":{"description":"Printed station identifier."}}}
    profile = profiles(dataset,[{**dataset,**raw,"_raw":json.dumps(raw)}],card)[0]
    def spec(name, value):
        return {"group_by":[],"filters":[],"aggregates":[{"function":"count_if","field":name,"value":value}]}
    assert numeric_comparison_fields(profile,spec("x31","0"),"How many readings were zero?") == ["x31"]
    assert not numeric_comparison_fields(profile,spec("x31","0"),'Match the exact value "0".')
    assert not numeric_comparison_fields(profile,spec("badge","1"),"How many badges had value one?")
    grouped = {**spec("x31","0"), "group_by":["x31"]}
    assert not numeric_comparison_fields(profile,grouped,"Compare each label as printed.")
    query = census_query(dataset,profile,["x31"],[],numeric_fields=["x31"],
                         equality_checks=[("x31","0")],numeric_comparisons=["x31"])
    assert 'typeof(legion_obs_ref0)="Number"' in query and ' AS number_x31' in query
    with pytest.raises(ValueError):
        census_query(dataset,profile,["badge"],[],numeric_fields=["badge"],
                     equality_checks=[("badge","1")],numeric_comparisons=["badge"])
