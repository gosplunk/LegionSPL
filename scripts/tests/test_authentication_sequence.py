import json
from copy import deepcopy

import pytest

from analyst_requirements import build_analyst_requirement_contract
from authentication_sequence import compile_query, requested_sequence, materialize_plan, validate_plan
from domain_investigation import _bind
from langgraph_multi_model_soc import ingest_question, guardrail_check
from source_selection import digest

WINDOW = "Between 2026-07-03T15:45:00Z and 2026-07-03T16:02:00Z, "
PRIMARY = WINDOW + (
    "which accounts had at least three failed sign-ins in the ten minutes preceding a successful sign-in on the same destination host? "
    "Show the accounts and hosts, the supporting events, and any gaps in coverage."
)
PARAPHRASE = WINDOW.replace("Between", "From").replace(" and ", " to ") + (
    "find successful logins preceded within ten minutes by three or more failed logins for the same account on the same destination host. "
    "List the accounts and destination hosts, show the events behind each match, and identify coverage gaps."
)


@pytest.mark.parametrize(
    "question,n,seconds",
    [
        (PRIMARY, 3, 600),
        (PARAPHRASE, 3, 600),
        (
            WINDOW
            + "on one destination host for the same user, locate a success after at least four failed logins within 15 minutes.",
            4,
            900,
        ),
        (
            WINDOW
            + "list successful sign-ins preceded within 30 seconds by two or more failures for the same user on one destination host.",
            2,
            30,
        ),
    ],
)
def test_preceding_events_preserves_the_ordered_relation(question, n, seconds):
    request = {"minimum_failures": n, "lookback_seconds": seconds}
    assert requested_sequence(question) == request
    state = ingest_question({"question": question})
    assert state["analyst_requirement_contract"]["authentication_sequence"] == request
    assert guardrail_check(state)["supported"]


@pytest.mark.parametrize(
    "question",
    [
        PRIMARY.replace("same destination host", "same source host"),
        PRIMARY.replace("the same destination host", "the same destination host except svc_backup"),
        PRIMARY.replace("preceding", "following"),
        PRIMARY.replace("at least", "at most"),
        PRIMARY.replace("which accounts", "from index=bogus, which accounts"),
    ],
)
def test_extra_or_contrary_native_scope_does_not_gain_sequence_authority(question):
    assert not requested_sequence(question)


def test_partial_request_blocks_before_planning():
    state = ingest_question(
        {"question": PRIMARY.replace("same destination host", "same destination host except svc_backup")}
    )
    assert not guardrail_check(state)["supported"]


def state_with_observed_mapping(monkeypatch):
    state = ingest_question({"question": PRIMARY})
    from authentication_sequence import exact_bounds_from_state

    e, l = exact_bounds_from_state(state["analyst_requirement_contract"])
    setting = {
        "index": "tenant_test",
        "sourcetype": "appliance_auth",
        "enabled": True,
        "capability": "authentication",
        "bindings": {"account": "principal", "destination": "node", "outcome": "verdict"},
        "outcomes": {"failure": "denied", "success": "granted"},
        "context": [{"field": "operation", "value": "login"}],
    }
    sample = {
        "raw": "ordinary control event",
        "account": "subject",
        "destination": "vault",
        "outcome": "denied",
    }
    evidence = {
        "index": "tenant_test",
        "sourcetype": "appliance_auth",
        "records": 5,
        "bound_count": 5,
        "failure_count": 4,
        "success_count": 1,
        "witness": json.dumps(sample),
    }
    context_start = str(int(e) - 600)
    receipt = {
        "answer_earliest": e,
        "earliest": context_start,
        "latest": l,
        "settings": [digest(setting)],
        "rows": [digest(evidence)],
        "query_sha256": "checked",
        "operation_id": "probe-id",
    }
    source = _bind(setting, evidence, e, l, receipt, context_start)
    state["field_strategy_output"] = {
        "authentication_sequence": {"verified_sources": [source], "unverified_sources": []}
    }
    # Local fixture has separately verified an unregistered native dataset.
    monkeypatch.setattr(
        "environment_profile.load_dataset_provenance_registry", lambda: {"status": "unavailable"}
    )
    return state


def test_compiled_plan_requires_exact_membership_and_receipts(monkeypatch):
    state = state_with_observed_mapping(monkeypatch)
    state["final_plan"], _ = materialize_plan(state)
    intended = state["final_plan"]["tool_args"]
    assert validate_plan(state)["validation_ok"]
    from authentication_sequence import exact_bounds_from_state

    first, end = exact_bounds_from_state(state["analyst_requirement_contract"])
    assert intended["earliest_time"] == str(int(first) - 600)
    assert f"success_epoch>={first} AND success_epoch<{end}" in intended["query"]
    for a, b in [
        (">=success_epoch-600", ">=success_epoch-650"),
        ("failure_count>=3", "failure_count>=2"),
        ("<success_epoch", "<=success_epoch"),
        ('sourcetype="appliance_auth"', 'sourcetype="other"'),
        ("'node'", "'remote_client'"),
        ("_seq_account _seq_destination", "_seq_account"),
    ]:
        assert a in intended["query"]
        altered = deepcopy(state)
        altered["final_plan"]["tool_args"]["query"] = intended["query"].replace(a, b)
        assert not validate_plan(altered)["validation_ok"]
    altered = deepcopy(state)
    altered["final_plan"]["tool_args"]["earliest_time"] = "0"
    assert not validate_plan(altered)["validation_ok"]
    altered = deepcopy(state)
    altered["field_strategy_output"]["authentication_sequence"]["verified_sources"][0][
        "destination_field"
    ] = "client_ip"
    assert not validate_plan(altered)["validation_ok"]
