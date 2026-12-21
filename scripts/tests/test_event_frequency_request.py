"""Analyst-owned group/count/rank contracts for event frequencies."""

import pytest

from analyst_requirements import build_analyst_requirement_contract
from result_collection_budget import build_result_collection_budget

ORIGINAL = (
    "What were the five most common Windows event IDs in the last hour, and how many times did each occur?"
)


@pytest.mark.parametrize(
    "question,dimension,limit",
    [
        (ORIGINAL, "event_id", 5),
        (
            "What were the three most common Windows event log channels in the last hour, and how many events were in each?",
            "channel",
            3,
        ),
        (
            "Rank Windows event IDs by how often they occurred in the last hour. Return the first five with their counts.",
            "event_id",
            5,
        ),
        (
            "Over the last hour, rank Windows event IDs by frequency and return the first five with their counts.",
            "event_id",
            5,
        ),
        ("Which three Windows event IDs occurred most often in the last hour?", "event_id", 3),
        (
            "Over the past hour, which Windows event channels appeared most frequently? Show the top 4 and their counts.",
            "channel",
            4,
        ),
        (
            "Rank the top five Windows event providers by number of occurrences during the last hour.",
            "provider",
            5,
        ),
    ],
)
def test_group_and_measure_own_the_rank_and_row_budget(question, dimension, limit):
    contract = build_analyst_requirement_contract(question).to_dict()
    literal = "windows_event_request" if dimension == "event_id" else "event_frequency_population"
    groups = ["provider", "event_id"] if dimension == "event_id" else [dimension]
    assert literal in {v["kind"] for v in contract["required_literals"]}
    assert contract["dimensions"] == groups
    assert contract["ranking"] == {"direction": "desc", "limit": limit}
    assert [(v["function"], v["name"]) for v in contract["measures"]] == [("count", "events")]
    assert contract["required_outputs"] == [*groups, "events"]
    assert build_result_collection_budget(contract)["row_limit"] == limit


GUIDED_VARIANT = (
    "Search events matching index=windows sourcetype=XmlWinEventLog using the fixed time window "
    "earliest=1796063370 latest=1796066970. Extract xml_event_id from _raw using rex with this exact pattern: "
    "<EventID(?:[[:space:]]+[^>]*)?>(?<xml_event_id>[0-9]+)</EventID>. Exclude events with no extracted ID. "
    "Return the five most frequent IDs with columns xml_event_id and events. Sort by count descending, then by event ID ascending."
)


def test_extracted_key_and_plain_count_refer_to_the_named_outputs():
    c = build_analyst_requirement_contract(GUIDED_VARIANT).to_dict()
    assert any(
        p["field"] == "xml_event_id" and p["value"] == "*" for p in c["population_authority"]["predicates"]
    )
    assert ("required_primary_sort", "events:desc") in [
        (r["kind"], r["value"]) for r in c["required_literals"]
    ]
    assert ("required_tie_sort", "xml_event_id:asc") in [
        (r["kind"], r["value"]) for r in c["required_literals"]
    ]


@pytest.mark.parametrize(
    "term", ["Windows System log", "Windows Security channel", "Windows failed sign-in"]
)
def test_native_channel_scope_and_unresolved_qualifiers(term):
    from analyst_requirements import authoritative_requirement_preflight

    contract = build_analyst_requirement_contract(ORIGINAL.replace("Windows", term))
    from windows_event_request import requirement
    if term == "Windows failed sign-in":
        assert authoritative_requirement_preflight(contract)
    else:
        assert not authoritative_requirement_preflight(contract)
        assert requirement(contract)["channel"] in {"system", "security"}


def test_catalog_does_not_request_native_frequencies():
    from event_frequency import frequency_shape

    assert not frequency_shape("List available indexes and sourcetypes.")


def test_metadata_proposal_needs_a_new_evidence_scoped_search(monkeypatch):
    """A discovery model proposal cannot itself dispatch the final answer."""
    import json
    from copy import deepcopy
    import langgraph_multi_model_soc as flow
    from analyst_execution_gate import validate_source_bound_plan
    from semantic_candidate_select import new_query_budget

    question = ORIGINAL.replace("event IDs", "event log channels").replace("in the last hour", "between earliest=1000 and latest=2000")
    state = flow.ingest_question({"question": question})
    raw = {
        "selected_tool": "splunk_get_metadata",
        "intent": "discover_field",
        "tool_args": {"metadata_type": "fields"},
    }
    state.update(
        question=question,
        raw_planner_proposal=deepcopy(raw),
        planner_output=deepcopy(raw),
        source_inventory_receipt={
            "status": "observed",
            "interface": "search_visible_tstats_metadata",
            "truncated": False,
            "response_sha256": "inventory",
        },
        source_environment={"indexes": [{"index": "unfamiliar", "sourcetypes": ["observed_native"]}]},
        query_budget_output=new_query_budget(),
    )
    row = {
        "index": "unfamiliar",
        "sourcetype": "observed_native",
        "lg_format": "xml",
        "lg_events": "12",
        "lg_bound": "12",
        "lg_alias_0": "0",
        "lg_alias_1": "12",
    }
    probes = []

    def run(args, **kwargs):
        probes.append((kwargs["intent"], args))
        return {
            "structured": {
                "results": [{"lg_total": "1", "lg_cards": json.dumps(row)}],
                "truncated": False,
                "total_rows": 1,
            }
        }

    monkeypatch.setattr(flow, "run_splunk_query_args", run)
    for node in (
        flow.field_bind_node,
        flow.field_discovery_node,
        flow.field_strategy_node,
        flow.writer_node,
    ):
        state.update(node(state))
    assert len(probes) == 1 and probes[0][0] == "frequency_field_census"
    assert state["raw_planner_proposal"] == raw
    assert state["planner_output"]["event_tool_recovery"]["original_tool"] == "splunk_get_metadata"
    assert state["final_plan"]["selected_tool"] == "splunk_run_query"
    assert state["writer_inference_dispatched"] is False
    assert validate_source_bound_plan(state)["validation_ok"]
    changed = deepcopy(state)
    changed["final_plan"]["selected_tool"] = "splunk_get_metadata"
    assert not validate_source_bound_plan(changed)["validation_ok"]
    changed = deepcopy(state)
    changed["final_plan"]["tool_args"]["row_limit"] = 1
    assert not validate_source_bound_plan(changed)["validation_ok"]
    query = state["final_plan"]["tool_args"]["query"]
    for old, new in [
        ("BY channel", "BY ProcessID"),
        ("head 5", "head 15"),
        ("-events", "+events"),
        ("unfamiliar", "unapproved"),
    ]:
        assert old in query
        changed = deepcopy(state)
        changed["final_plan"]["tool_args"]["query"] = query.replace(old, new)
        assert not validate_source_bound_plan(changed)["validation_ok"]
    changed = deepcopy(state)
    changed["field_strategy_output"]["event_frequency"]["verified_sources"][0]["field"] = "ProcessID"
    assert not validate_source_bound_plan(changed)["validation_ok"]


def test_missing_extraction_and_count_alias_do_not_authorize_other_filters_or_sort_keys():
    from intent_scope import evaluate_candidate_intent

    contract = build_analyst_requirement_contract(GUIDED_VARIANT)
    pattern = contract.derivations[0].pattern
    query = (
        f'search index=windows sourcetype=XmlWinEventLog | rex "{pattern}" | where isnotnull(xml_event_id) '
        "| stats count as events by xml_event_id | sort 0 -events xml_event_id | head 5 | rename events as events"
    )
    args = {"query": query, "earliest_time": "1796063370", "latest_time": "1796066970", "row_limit": 5}
    assert evaluate_candidate_intent(contract, args)["passed"]
    for query2 in [
        query.replace("isnotnull(xml_event_id)", "isnotnull(host)"),
        query.replace("-events", "-count"),
        query.replace("index=windows", "index=*"),
    ]:
        assert not evaluate_candidate_intent(contract, {**args, "query": query2})["passed"]


def test_unrelated_number_is_not_a_rank_or_permission_to_remove_a_filter():
    from event_frequency import frequency_shape

    assert not frequency_shape("Show the most common Windows event IDs for ID 15 during the last hour.")
    assert not frequency_shape(ORIGINAL.replace("in the last hour", "for ID five in the last hour"))[
        "consumed"
    ]
