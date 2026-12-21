import json
import sqlite3
from types import SimpleNamespace

import pytest

from model_first_semantics import Unproved
from windows_event_binding import (
    KIND, UNKNOWN, _key, _rows, _spec, _summarize, compile_query, operation, validate,
)

WINDOW = ("1700000000", "1700003600")
PAIR = {"index": "r4", "sourcetype": "flex"}
INVENTORY = {"status": "observed", "interface": "search_visible_tstats_metadata"}
REQUEST = {"scope": "both", "kind": "rank", "limit": 3, "direction": "desc"}
ROWS = [
    {**PAIR, "format": "xml", "family": "standard", "seen": 6, "selected": 6,
     "missing_provider": 1, "missing_id": 0, "channels": ["Security"], "providers": ["Acme"]},
    {**PAIR, "format": "xml", "family": "sysmon", "seen": 5, "selected": 5,
     "missing_provider": 0, "missing_id": 0, "channels": ["Microsoft-Windows-Sysmon/Operational"],
     "providers": ["Microsoft-Windows-Sysmon"]},
]


def census(request=REQUEST, rows=ROWS):
    return _summarize(rows, [], request, WINDOW, INVENTORY, [PAIR])


def test_provider_census_retains_scope_specific_coverage():
    combined = census()
    assert combined["available_families"] == ["standard", "sysmon"]
    assert combined["family_counts"] == {"standard": 6, "sysmon": 5}
    assert combined["missing_provider_count"] == 1 and not combined["complete_within_observed_scope"]
    assert combined["channels"]["standard"] == ["Security"] and combined["providers"]["standard"] == ["Acme"]
    sysmon = census({**REQUEST, "scope": "sysmon"})
    assert sysmon["complete_within_observed_scope"] and sysmon["missing_provider_count"] == 0
    unresolved = {**ROWS[0], "format": "unresolved", "family": "unclassified"}
    assert not census(REQUEST, [*ROWS, unresolved])["complete_within_observed_scope"]


def test_zero_is_distinct_from_unavailable_source_or_changed_scope_reply():
    request = {"kind":"id_count","scope":"sysmon","event_id":10}
    zero = census(request,[{**ROWS[1],"selected":0,"providers":[],"channels":[]}])
    assert zero["complete_within_observed_scope"] and not zero["available_families"]
    validate(compile_query(_spec(request,zero)),_spec(request,zero))
    with pytest.raises(Unproved):
        _spec(request,census(request,[]))
    reply = {**REQUEST,"scope_reply":True}
    with pytest.raises(Unproved,match="changed"):
        _spec(reply,census(reply,ROWS[:1]))


def test_final_search_retains_native_provider_and_numeric_id_before_global_limit():
    request = {**REQUEST,"scope":"standard","filters":{"host":"node-23"}}
    spec = _spec(request,census(request))
    query = compile_query(spec)
    validate(query,spec)
    assert UNKNOWN in query and 'lower(host)="node-23"' in query
    for original, changed in [
        ("BY provider event_id", "BY event_id"), ("count AS events", "count(lg_provider) AS events"),
        ('lg_family="standard"', 'lg_family="sysmon"'), ('lower(host)="node-23"','true()'),
        ('lg_provider,"'+UNKNOWN+'"', 'Provider_Name,"'+UNKNOWN+'"'),
        ("Event.System.Provider{@Name}", "Event.EventData.Provider"), ("head 3","head 2"),
        ("sort 0 -events", "sort 1 -events"), ('index="r4"','index="other"'),
        (" | stats count", " | dedup event_id | stats count"),
    ]:
        assert original in query
        with pytest.raises(Unproved):
            validate(query.replace(original,changed),spec)


def test_only_the_durable_proof_owns_source_scope_and_roles(tmp_path, monkeypatch):
    import investigation_checkpoint
    from investigation_checkpoint import _digest
    proof = census()
    contract = {"population_authority":{"question_sha256":"objective"},"required_literals":[
        {"kind":"windows_event_request","value":json.dumps(REQUEST)}],
        "time":{"supported":True, "earliest":WINDOW[0], "latest":WINDOW[1]}}
    dbfile = tmp_path / "journal.db"
    with sqlite3.connect(dbfile) as db:
        db.execute("create table legion_operations (id text, kind text, status text, result_json text)")
        db.execute("insert into legion_operations values (?,?,?,?)",
                   (_digest([KIND,_key(contract,REQUEST,WINDOW)]),KIND,"completed",json.dumps(proof)))
    monkeypatch.setattr(investigation_checkpoint,"current_run",lambda:SimpleNamespace(path=dbfile))
    assert operation(contract,proof)["sources"] == [PAIR]
    for forged in ({**proof,"sources":[{**PAIR,"index":"opportunistic"}]}, {**proof,"missing_provider_count":0},
                   {**proof,"latest":str(int(WINDOW[1])+1)}):
        with pytest.raises(Unproved):
            operation(contract,forged)
    for altered in ({**contract,"required_literals":[{"kind":"windows_event_request","value":json.dumps({**REQUEST,"scope":"sysmon"})}]},
                    {**contract,"population_authority":{"question_sha256":"another"}},
                    {**contract,"time":{**contract["time"],"latest":str(int(WINDOW[1])+1)}}):
        with pytest.raises(Unproved):
            operation(altered,proof)


def test_incomplete_and_error_replies_do_not_authorize_provider_membership():
    good = {"structured":{"total_rows":1,"truncated":False,"results":[{"cards":[json.dumps(ROWS[0])],"total":1}]}}
    assert _rows(good,[PAIR]) == ROWS[:1]
    for bad in ({**good,"error":"backend error"},{"structured":{**good["structured"],"truncated":True}},
                {"structured":{**good["structured"],"results":[{"cards":[],"total":2}]}}):
        with pytest.raises(Unproved):
            _rows(bad,[PAIR])


def test_all_sysmon_and_one_named_channel_is_a_row_union():
    request = {**REQUEST, "include_with_sysmon":{"channel":"Security"}}
    spec = _spec(request,census(request))
    query = compile_query(spec)
    validate(query,spec)
    assert '(lg_family="sysmon" OR lower(lg_channel)="security")' in query
    for wider in ['lg_family="sysmon" OR lg_family="standard"', 'true()']:
        with pytest.raises(Unproved):
            validate(query.replace('lg_family="sysmon" OR lower(lg_channel)="security"', wider),spec)
    missing = {**REQUEST,"include_with_sysmon":{"channel":"System"}}
    assert "No matching records verified for the requested channel System." in census(missing)["limitations"]


def test_unrelated_proof_and_missing_assisted_writer_cannot_authorize_windows_contract():
    from analyst_execution_gate import require_analyst_query_authorized
    from analyst_requirements import build_analyst_requirement_contract
    from intent_scope import evaluate_candidate_intent
    from windows_event_request import requirement
    q = "Count the Windows events in the last hour."
    context = {"model_first_spl":True}
    contract = build_analyst_requirement_contract(q,clarification_context=context)
    assert requirement(contract)
    args = {"query":'search index=r4 sourcetype=flex | stats count AS events',
            "earliest_time":"1700000000","latest_time":"1700003600","row_limit":10}
    report = evaluate_candidate_intent(contract,args,field_strategy={"model_first_writer":{},"index_activity":{}})
    assert not report["passed"] and report["failures"][0].startswith("WINDOWS_PROVIDER_EVIDENCE_REQUIRED")
    with pytest.raises(PermissionError,match="windows_writer_receipt_missing"):
        require_analyst_query_authorized(q,args,requirement_contract=contract,clarification_context=context)


def test_winlog_json_evidence_is_record_local_and_composes_with_xml():
    json_row = {**ROWS[1], "format": "winlog"}
    proof = census(REQUEST, [ROWS[0], json_row])
    assert proof["formats"] == ["winlog", "xml"] and proof["family_counts"] == {"standard": 6, "sysmon": 5}
    spec = _spec(REQUEST,proof)
    query = compile_query(spec)
    validate(query,spec)
    extraction = 'lg_w_provider=json_extract(_raw,"winlog.provider_name")'
    assert extraction in query and 'Event.System.Provider{@Name}' in query
    for origin in ('lg_w_provider=Provider_Name', 'lg_w_provider=json_extract(_raw,"provider")',
                   'lg_w_provider=coalesce(json_extract(_raw,"winlog.provider_name"),"Sysmon")'):
        with pytest.raises(Unproved):
            validate(query.replace(extraction,origin),spec)
    assert "winlog" not in compile_query(_spec(REQUEST,census())).lower()


def test_current_scope_notes_are_not_missing_source_evidence():
    from source_inventory import WINDOW_SCOPE_NOTES

    inv = {**INVENTORY, "window": dict(zip(("earliest", "latest"), WINDOW)),
           "authorization_refreshed": True, "truncated": False, "limitations": list(WINDOW_SCOPE_NOTES)}
    rows = [ROWS[1]]
    exact = _summarize(rows, [], REQUEST, WINDOW, inv, [PAIR])
    assert exact["complete_within_observed_scope"] and exact["available_families"] == ["sysmon"]
    cut = _summarize(rows, [], REQUEST, WINDOW, {**inv, "truncated": True}, [PAIR])
    assert not cut["complete_within_observed_scope"]


def test_symbolic_pipeline_replays_only_this_native_scope_and_model_aggregation():
    from model_first_writer import _adjudicate, _materialize_proposal
    req = {**REQUEST, "scope": "standard", "filters": {"host": "box"}}
    spec = _spec(req, census(req))
    query = "verified_input_pipeline | stats count AS events BY provider event_id | sort 0 -events +provider +event_id | head 3"
    transport = {"earliest_time": spec["earliest_time"], "latest_time": spec["latest_time"], "row_limit": 3}
    proposal = {"selected_tool": "splunk_run_query", "tool_args": {"query": query}}
    parse = lambda spl: {"passed": True}
    actual, _ = _adjudicate(proposal, spec, transport, "Rank the three Windows event IDs on host box", parse)
    assert _materialize_proposal(query, spec) == (actual["query"], ["compiled_windows_input_pipeline"])
    assert 'lower(host)="box"' in actual["query"] and 'lg_family="standard"' in actual["query"]
    assert actual["query"].endswith(query.split(" | ", 1)[1])
    for bad in (query.replace("BY provider event_id", "BY event_id"),
                query.replace("verified_input_pipeline", "someone_elses_pipeline"),
                query.replace("| stats", "| head 2 | stats")):
        with pytest.raises(Unproved):
            _adjudicate({"selected_tool":"splunk_run_query","tool_args":{"query":bad}}, spec, transport, "Rank Windows events", parse)


def test_aggregation_authorship_requires_original_model_response_and_current_native_scope(tmp_path, monkeypatch):
    import investigation_checkpoint
    from model_first_writer import _authored, _materialize_proposal

    req = {**REQUEST, "scope": "sysmon"}
    spec = _spec(req, census(req))
    draft = "verified_input_pipeline | stats count AS events BY provider event_id | sort 0 -events +provider +event_id | head 3"
    query, changes = _materialize_proposal(draft, spec)
    path = tmp_path / "journal.sqlite3"
    attempt = {"role": "repair", "model": "assigned-repair", "query": draft, "controller_changes": changes}
    record = {"attempts": [attempt], "model": attempt["model"]}
    with sqlite3.connect(path) as db:
        db.execute("create table legion_operations (kind text, status text, result_json text)")
        response = {"receipts": [{"success": True, "role": "repair", "model": attempt["model"]}],
                    "value": {"selected_tool": "splunk_run_query", "tool_args": {"query": draft}}}
        db.execute("insert into legion_operations values ('model','completed',?)", (json.dumps(response),))
    monkeypatch.setattr(investigation_checkpoint, "current_run", lambda: SimpleNamespace(path=path))
    assert _authored(record, {"query": query}, spec)
    assert not _authored({**record, "attempts": [{**attempt, "controller_changes": []}]}, {"query": query}, spec)
    other = {**REQUEST, "scope": "standard"}
    assert not _authored(record, {"query": query}, _spec(other, census(other)))
