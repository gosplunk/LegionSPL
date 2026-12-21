"""Search dates and event-to-event intervals retain separate authority."""
from datetime import datetime, timezone

import pytest

from analyst_requirements import build_analyst_requirement_contract, parse_analyst_requirement_contract
from authentication_sequence import compile_query, requested_sequence, search_bounds, _matches_requested_source
from langgraph_multi_model_soc import guardrail_check, ingest_question
from question_intelligence import infer_time_window_details, load_time_semantics_profile
from public_result_projection import _sequence_projection

SSH = ("Yesterday, did any failed SSH login on a Linux host have a successful login for the same user "
       "on the same host within the next 10 minutes? If so, show me one example with both timestamps.")
NOW = datetime(2026, 12, 8, 16, tzinfo=timezone.utc)


@pytest.mark.parametrize("when,start,end", [
    (NOW, "2026-12-07T05:00:00Z", "2026-12-08T05:00:00Z"),
    (datetime(2026, 12, 9, 16, tzinfo=timezone.utc), "2026-12-08T05:00:00Z", "2026-12-09T05:00:00Z"),
    (datetime(2026, 3, 9, 16, tzinfo=timezone.utc), "2026-03-08T05:00:00Z", "2026-03-09T04:00:00Z"),
])
def test_relation_does_not_change_calendar_day(when, start, end):
    w = infer_time_window_details(SSH, now=when, profile=load_time_semantics_profile({"AGTSMITH_TIMEZONE":"America/New_York"}))
    assert w.supported and (w.earliest,w.latest) == (start,end)
    assert w.original_phrase == "yesterday" and "event_relative_interval" in w.normalizations


def test_failure_window_and_success_context_round_trip():
    c = build_analyst_requirement_contract(SSH)
    assert parse_analyst_requirement_contract(c.to_dict()) == c
    req = dict(c.authentication_sequence)
    assert req == {"minimum_failures":1,"lookback_seconds":600,"anchor_event":"failure","protocol":"linux_ssh","example_limit":1}
    assert search_bounds(req, ("1000","2000")) == ("1000","2600")
    assert search_bounds({"lookback_seconds":600}, ("1000","2000")) == ("400","2000")
    probe = {"dataset":{"index":"tenant","sourcetype":"audit"},"account_field":"acct","destination_field":"host",
             "outcome_field":"res","failure_value":"failed","success_value":"success","context_predicates":[]}
    query = compile_query(req, [probe], ("1000","2000"))
    assert '_seq_outcome="success" OR (_time>=1000 AND _time<2000)' in query
    assert '<success_epoch AND' in query and '>=success_epoch-600' in query
    assert 'BY index sourcetype _seq_realm _seq_account _seq_destination' in query
    assert 'sort 1 +incomplete' in query and 'failure_epoch success_epoch' in query
    assert not _matches_requested_source(req,probe)


@pytest.mark.parametrize("q", [
    "Find activity in the next 10 minutes",
    SSH.replace("within the next 10 minutes", "within the next 10 minutes from now"),
    SSH + " Search events in the next 30 minutes.",
    "Yesterday, find crashes followed by restarts and show events within the next 10 minutes.",
])
def test_actual_future_requests_keep_empty_dispatch_bounds(q):
    result = infer_time_window_details(q, now=NOW)
    assert not result.supported and not result.earliest and not result.latest
    assert "safe boundaries" not in result.explanation


def test_unknown_relation_and_leftover_scope_never_become_flat_searches():
    for q in [SSH.replace("same host","different host"),
              SSH.replace("a Linux host","a Linux host except server1"),
              "Yesterday, find a deployment followed by a restart within the next 3 minutes."]:
        assert not requested_sequence(q)
        state=ingest_question({"question":q})
        time = state["analyst_requirement_contract"]["time"]
        assert time["supported"]
        decision=guardrail_check(state)
        assert not decision["supported"]
        assert "matching fields" in decision["semantic_clarification"]["prompt"]


def test_paraphrase_accepts_a_different_max_gap_and_excludes_other_protocols():
    q = SSH.replace("did any","find a").replace("have a successful","followed by a successful").replace("next 10 minutes","next 20 seconds")
    assert requested_sequence(q)["lookback_seconds"]==20
    assert not requested_sequence(q.replace("SSH ",""))


def test_report_a_verified_example_or_an_explicit_gap():
    req=requested_sequence(SSH)
    receipt={"request":req,"window":["1000","2000"]}
    def summary(rows):
        result={"authentication_sequence":receipt}
        view={"rows_returned":len(rows),"spl_results_preview":rows,
              "executed_query_args":{"earliest_time":"1000","latest_time":"2600"},
              "execution_reproduction":{"query_sha256":"abc"},
              "actual_mcp_dispatches":{"calls":[{"tool":"splunk_run_query","earliest_time":"1000","latest_time":"2600",
                "query_sha256":"abc","response_received":True,"status":"completed","graph_node":"run_tool"}]}}
        _sequence_projection(result,view)
        return view["summary"]
    row={"account":"alice","destination_host":"host-a","failure_epoch":"1999","success_epoch":"2599"}
    assert "alice on host-a" in summary([row]) and summary([row]).count(" UTC")==2
    assert "did not establish" in summary([dict(row,success_epoch="2600")])
    assert "no qualifying" in summary([]) and "partial" in summary([{"verification_gap":"missing identity"}])


@pytest.mark.parametrize("q", [SSH, SSH.replace("Yesterday, did", "Today did")])
def test_final_execution_gate_binds_linux_ssh_source_and_followup_interval(monkeypatch, q):
    import json
    from copy import deepcopy
    from authentication_sequence import exact_bounds_from_state, materialize_plan, validate_plan
    from domain_investigation import _bind
    from source_selection import digest

    from types import SimpleNamespace
    monkeypatch.setattr("investigation_checkpoint.current_run",
                        lambda: SimpleNamespace(execution_anchor=int(NOW.timestamp())))
    state = ingest_question({"question": q})
    assert guardrail_check(state)["supported"]
    contract = state["analyst_requirement_contract"]
    start, end = exact_bounds_from_state(contract)
    context_start, context_end = search_bounds(contract["authentication_sequence"], (start,end))
    setting = {"index":"tenant","sourcetype":"audit","enabled":True,"capability":"authentication",
               "bindings":{"account":"acct","destination":"host","outcome":"res"},
               "outcomes":{"failure":"failed","success":"success"},
               "context":[{"field":"type","value":"USER_AUTH"},{"field":"exe","value":"/usr/sbin/sshd"},
                          {"field":"terminal","value":"ssh"}]}
    witness = {"raw":'type=USER_AUTH msg=audit(100:100) op=PAM:authentication acct="operator" exe="/usr/sbin/sshd" terminal=ssh res=failed',
               "host":"machine","destination":"machine","account":"operator","outcome":"failed"}
    rows = {"index":"tenant","sourcetype":"audit","records":2,"bound_count":2,"failure_count":1,
            "success_count":1,"witness":json.dumps(witness)}
    proof = {"answer_earliest":start,"earliest":context_start,"latest":context_end,
             "settings":[digest(setting)],"rows":[digest(rows)],"query_sha256":"fixture","operation_id":"fixture"}
    source = _bind(setting, rows, start, context_end, proof, context_start)
    assert _matches_requested_source(contract["authentication_sequence"],source)
    state["field_strategy_output"]={"authentication_sequence":{"verified_sources":[source],"unverified_sources":[]}}
    monkeypatch.setattr("environment_profile.load_dataset_provenance_registry",lambda: {"status":"unavailable"})
    state["final_plan"],_ = materialize_plan(state)
    assert validate_plan(state)["validation_ok"], validate_plan(state)
    for field, value in (("earliest_time",str(int(start)-600)),("latest_time",str(int(context_end)+1)),
                         ("query",state["final_plan"]["tool_args"]["query"].replace(">=success_epoch-600",">=success_epoch-601"))):
        altered=deepcopy(state)
        altered["final_plan"]["tool_args"][field]=value
        assert not validate_plan(altered)["validation_ok"]


@pytest.mark.parametrize("prefix", ["Today ", "Today, ", "Yesterday ", "December 8, 2026, "])
def test_calendar_clause_is_independent_of_punctuation(prefix):
    assert requested_sequence(SSH.replace("Yesterday, ", prefix)) == requested_sequence(SSH)


def test_calendar_clause_can_follow_the_event_pair():
    question = SSH.removeprefix("Yesterday, ").replace("minutes?", "minutes today?")
    assert requested_sequence(question) == requested_sequence(SSH)
    assert infer_time_window_details(question, now=NOW).latest == "2026-12-08T16:00:00Z"


@pytest.mark.parametrize("prefix", ["Today on host OTHER ", "Today or yesterday ", "Today except root "])
def test_extra_clock_or_native_filter_cannot_be_dropped(prefix):
    assert not requested_sequence(SSH.replace("Yesterday, ", prefix))


@pytest.mark.parametrize("instant,start", [
    (NOW, "2026-12-08T05:00:00Z"),
    (datetime(2026, 3, 8, 16, tzinfo=timezone.utc), "2026-03-08T05:00:00Z"),
    (datetime(2026, 11, 1, 16, tzinfo=timezone.utc), "2026-11-01T04:00:00Z"),
    (datetime(2026, 12, 9, 2, tzinfo=timezone.utc), "2026-12-08T05:00:00Z"),
])
def test_open_local_day_uses_request_instant(instant, start):
    q = SSH.replace("Yesterday, did", "Today Eastern did")
    w = infer_time_window_details(q, now=instant)
    assert w.supported and w.timezone_name == "America/New_York"
    assert (w.earliest, w.latest) == (start, instant.isoformat().replace("+00:00", "Z"))
    assert "through_request_time" in w.normalizations


def test_just_after_midnight_can_observe_previous_day_pairs(monkeypatch):
    from types import SimpleNamespace
    from authentication_sequence import exact_bounds_from_state
    monkeypatch.setenv("AGTSMITH_TIMEZONE", "UTC")
    anchor = int(datetime(2026, 12, 8, 0, 3, tzinfo=timezone.utc).timestamp())
    monkeypatch.setattr("investigation_checkpoint.current_run", lambda: SimpleNamespace(execution_anchor=anchor))
    state = ingest_question({"question": SSH})
    contract = state["analyst_requirement_contract"]
    assert guardrail_check(state)["supported"]
    start, end = exact_bounds_from_state(contract)
    assert int(end) == anchor - 180
    assert search_bounds(contract["authentication_sequence"], (start, end)) == (start, str(anchor))


def test_unobserved_part_of_followup_disclosed_only_for_empty_open_results():
    req = {**requested_sequence(SSH), "observation_cutoff": 2000}
    args = {"earliest_time": "1000", "latest_time": "2000"}
    view = {"rows_returned": 0, "spl_results_preview": [], "executed_query_args": args,
            "execution_reproduction": {"query_sha256": "x"},
            "actual_mcp_dispatches": {"calls": [{**args, "tool": "splunk_run_query", "query_sha256": "x",
                "status": "completed", "response_received": True, "graph_node": "run_tool"}]}}
    _sequence_projection({"authentication_sequence": {"request": req}}, view)
    assert "by the request time" in view["summary"] and "may still" in view["summary"]
