"""Clock, event-order and identity oracles for the native SSH sequence adapter."""
from datetime import datetime
from types import SimpleNamespace

import pytest

from analyst_requirements import build_analyst_requirement_contract
from authentication_sequence import exact_bounds, search_bounds

NOW = datetime.fromisoformat("2026-12-08T10:30:00-05:00")
MIDNIGHT = int(datetime.fromisoformat("2026-12-07T00:00:00-05:00").timestamp())
CONTROL = ("Today did any failed SSH login on a Linux host have a successful login for the same user "
           "on the same host within the next 10 minutes? If so, show me one example with both timestamps.")
IDENTITY = "for the same account on the same destination host"
FAILURE = "a failed SSH sign-in"
SUCCESS = "a successful SSH sign-in"


@pytest.mark.parametrize(("text","role","gap","start","end","cutoff"), [
    (CONTROL, "failure", 600, MIDNIGHT+86400, int(NOW.timestamp()), int(NOW.timestamp())),
    (f"Yesterday, find {FAILURE} followed by {SUCCESS} {IDENTITY} within seven minutes.",
     "failure", 420, MIDNIGHT, MIDNIGHT+86400, None),
    (f"Find {SUCCESS} preceded by {FAILURE} yesterday {IDENTITY} within seven minutes.",
     "failure", 420, MIDNIGHT, MIDNIGHT+86400, None),
    (f"Find {SUCCESS} yesterday preceded by {FAILURE} {IDENTITY} within seven minutes.",
     "success", 420, MIDNIGHT, MIDNIGHT+86400, None),
    (f"Find {FAILURE} followed by {SUCCESS} yesterday {IDENTITY} within seven minutes.",
     "success", 420, MIDNIGHT, MIDNIGHT+86400, None),
    (CONTROL.replace("Today", "Since 9 this morning,"), "failure", 600,
     int(NOW.timestamp())-5400, int(NOW.timestamp()), int(NOW.timestamp())),
    (CONTROL.replace("Today", "In the past 90 minutes,"), "failure", 600,
     int(NOW.timestamp())-5400, int(NOW.timestamp()), int(NOW.timestamp())),
])
def test_event_time_roles(monkeypatch, text, role, gap, start, end, cutoff):
    monkeypatch.setenv("AGTSMITH_TIMEZONE", "America/New_York")
    monkeypatch.setattr("investigation_checkpoint.current_run", lambda: SimpleNamespace(execution_anchor=NOW.timestamp()))
    contract = build_analyst_requirement_contract(text)
    seq = dict(contract.authentication_sequence)
    assert seq.get("anchor_event") == role
    assert seq["lookback_seconds"] == gap
    assert seq["protocol"] in ("ssh","linux_ssh")
    assert seq.get("observation_cutoff") == cutoff
    assert tuple(map(int,exact_bounds(contract))) == (start,end)
    assert tuple(map(int,search_bounds(seq,exact_bounds(contract)))) == (
        start-gap if role=="success" else start, end if role=="success" else cutoff or end+gap)


@pytest.mark.parametrize("mutate", [
    lambda q: q.replace("same account", "different account"),
    lambda q: q.replace("same destination host", "any destination host"),
    lambda q: q.replace("within seven minutes", "within seven minutes from now"),
    lambda q: q + " Exclude service accounts.",
    lambda q: q.replace("preceded by", "followed by"),
])
def test_no_sequence_dispatch_for_changed_or_unresolved_relationship(mutate):
    text = f"Find {SUCCESS} yesterday preceded by {FAILURE} {IDENTITY} within seven minutes."
    assert not build_analyst_requirement_contract(mutate(text)).authentication_sequence


@pytest.mark.parametrize("text", [
    "Show me one example with both timestamps: yesterday, did a successful SSH sign-in for the same account "
    "and destination host follow a failed sign-in within seven minutes?",
    "Yesterday, for the same user on the same host, was any successful SSH login preceded by "
    "a failed login within the preceding seven minutes? Give one match with both times.",
])
def test_independent_key_clause_and_event_operands(monkeypatch, text):
    monkeypatch.setenv("AGTSMITH_TIMEZONE", "America/New_York")
    monkeypatch.setattr("investigation_checkpoint.current_run", lambda: SimpleNamespace(execution_anchor=NOW.timestamp()))
    request = dict(build_analyst_requirement_contract(text).authentication_sequence)
    assert request == {"anchor_event":"success", "minimum_failures":1,"lookback_seconds":420,
                       "protocol":"ssh","example_limit":1}



def test_shared_day_and_clock_with_relation_gap(monkeypatch):
    monkeypatch.setenv("AGTSMITH_TIMEZONE", "America/New_York")
    monkeypatch.setattr("investigation_checkpoint.current_run", lambda: SimpleNamespace(execution_anchor=NOW.timestamp()))
    q = ("Yesterday find a failed SSH login followed by a successful login for the same user on the same host "
         "within ten minutes from 09:00 to 10:00 Eastern.")
    contract = build_analyst_requirement_contract(q)
    assert dict(contract.authentication_sequence)["anchor_event"] == "failure"
    assert tuple(map(int,exact_bounds(contract))) == (MIDNIGHT+9*3600,MIDNIGHT+10*3600)



def test_wrong_day_pair_cannot_render_a_verified_yes():
    from public_result_projection import _sequence_projection

    request = {"anchor_event":"success", "lookback_seconds":600, "example_limit":1}
    receipt = {"request":request, "window":["1000","2000"]}
    args = {"earliest_time":"400", "latest_time":"2000"}
    row = {"account":"member", "destination_host":"server", "failure_epoch":"800", "success_epoch":"999"}
    view = {"rows_returned":1, "spl_results_preview":[row], "executed_query_args":args,
            "execution_reproduction":{"query_sha256":"abc"}, "actual_mcp_dispatches":{"calls":[{
                **args, "tool":"splunk_run_query", "query_sha256":"abc", "status":"completed",
                "response_received":True, "graph_node":"run_tool"}]}}
    _sequence_projection({"authentication_sequence":receipt}, view)
    assert view["requested_answer_complete"] is False
    assert view["outcome"]["code"] == "incomplete"
    assert not view["summary"].startswith("Yes.")


def test_materially_different_identity_role_asks_for_the_matching_key(monkeypatch):
    from langgraph_multi_model_soc import guardrail_check, ingest_question
    monkeypatch.setenv("AGTSMITH_TIMEZONE", "America/New_York")
    monkeypatch.setattr("investigation_checkpoint.current_run", lambda: SimpleNamespace(execution_anchor=NOW.timestamp()))
    state = ingest_question({"question":CONTROL.replace("on the same host","on a different host")})
    decision = guardrail_check(state)
    assert not decision["supported"]
    assert "both the account and the destination host" in decision["semantic_clarification"]["prompt"]
