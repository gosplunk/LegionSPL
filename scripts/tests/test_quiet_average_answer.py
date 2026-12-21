import hashlib

import pytest

from public_result_projection import _average_projection
from scalar_average_request import confirmed_average_rows


QUERY = 'search index=meters sourcetype=renamed | stats count AS readings'
HASH = hashlib.sha256(QUERY.encode()).hexdigest()
SOURCE = {"index": "meters", "sourcetype": "renamed"}
BOUNDS = {"earliest_time": "1796217675", "latest_time": "1796221275"}


def empty_receipt():
    return {"status": "verified_empty", "source_basis": "configured_mapping",
            "request": {"source": "west meters", "measure": "voltage", "population": "unspecified"},
            "mapped_sources": [SOURCE], "counts": {"events": 0, "readings": 0},
            "receipts": [{"operation_id": "scope", "purpose": "mapped_source_visibility"},
                         {"operation_id": "window", "purpose": "mapped_source_window_activity"}],
            "earliest": BOUNDS["earliest_time"], "latest": BOUNDS["latest_time"], "answer_query_sha256": HASH}


def completed_result():
    return {"summary": "Previous", "requested_answer_complete": True, "executed_scope_answer_complete": True,
            "execution_status": "complete", "results_complete": True,
            "execution_reproduction": {"status": "available", "query_sha256": HASH},
            "executed_query_args": {"query": QUERY, **BOUNDS}, "rows_returned": 1,
            "spl_results_preview": [{"readings": "0"}]}


def test_matched_empty_window_keeps_undefined_mean_out_of_the_visible_value():
    proof = empty_receipt()
    view = completed_result()
    assert confirmed_average_rows(view["spl_results_preview"], proof)
    _average_projection({"scalar_average": proof}, view)
    assert "0 readings" in view["summary"] and "no average is available" in view["summary"].lower()
    assert "west meters" in view["summary"] and all(value in view["summary"] for value in BOUNDS.values())
    assert view["requested_answer_complete"] and view["scalar_average"]["mapped_sources"] == [SOURCE]
    assert view["spl_results_preview"] == [{"readings": "0"}]


@pytest.mark.parametrize("rows", [[], [{}], [{"readings": None}], [{"readings": False}],
                                  [{"readings": 1}], [{"readings": 0, "average": 0}],
                                  [{"readings": "0"}, {"readings": "0"}]])
def test_missing_ambiguous_or_changed_result_cannot_establish_zero(rows):
    proof = empty_receipt()
    assert not confirmed_average_rows(rows, proof)
    view = {**completed_result(), "spl_results_preview": rows}
    _average_projection({"scalar_average": proof}, view)
    assert view["requested_answer_complete"] is False and "0 readings" not in view["summary"]


@pytest.mark.parametrize("mutation", ["window", "receipt_hash", "census", "sources", "witness"])
def test_quiet_summary_requires_both_matching_requests(mutation):
    proof, view = empty_receipt(), completed_result()
    if mutation == "window":
        view["executed_query_args"]["earliest_time"] = "1796217600"
    if mutation == "receipt_hash":
        view["execution_reproduction"]["query_sha256"] = "other"
    if mutation == "census":
        proof["counts"]["events"] = 1
    if mutation == "sources":
        proof["mapped_sources"] = []
    if mutation == "witness":
        proof["receipts"].pop()
    _average_projection({"scalar_average": proof}, view)
    assert view["requested_answer_complete"] is False
    assert "0 readings" not in view["summary"]


def test_access_uncertainty_keeps_analysts_window_and_source():
    view = {"execution_status": "not_executed", "summary": "Previous"}
    proof = {"status": "blocked", "source_basis": "configured_mapping",
             "request": {"source": "west meters", "measure": "voltage"},
             "reason": "Current access to west meters could not be verified.",
             "earliest": BOUNDS["earliest_time"], "latest": BOUNDS["latest_time"]}
    _average_projection({"scalar_average": proof}, view)
    assert proof["reason"] in view["summary"]
    assert all(t in view["summary"] for t in BOUNDS.values()) and "0 readings" not in view["summary"]


def test_populated_zero_average_keeps_its_distinct_numeric_mean():
    proof = {"status": "verified", "request": {"source": "west meters"}}
    assert confirmed_average_rows([{"average": "0"}], proof)
    assert not confirmed_average_rows([{"readings": "0"}], proof)


def test_writer_emits_controller_count_for_empty_population_in_assisted_mode(monkeypatch):
    import langgraph_multi_model_soc as graph
    import model_first_writer
    import scalar_average_binding

    def no_writer(*args, **kwargs):
        pytest.fail("verified empty population cannot produce a field census for the SPL writer")

    candidate = {"selected_tool": "splunk_run_query", "intent": "scalar_average",
                 "source": "verified_scalar_average_compiler", "tool_args": {"query": QUERY, **BOUNDS}}
    monkeypatch.setattr(model_first_writer, "generate", no_writer)
    monkeypatch.setattr(scalar_average_binding, "materialize_plan", lambda state: (candidate, ""))
    state = {"question": "What was our average meter voltage in the last hour?",
             "clarification_context": {"model_first_spl": True},
             "field_strategy_output": {"scalar_average": empty_receipt()}}
    result = graph.writer_node(state)
    assert result["final_plan"] == candidate and result["validation_ok"]
    assert result["writer_inference_dispatched"] is False


@pytest.mark.parametrize("purpose,complete", [("candidate_answer_search", True),
                                               ("discovery_mapped_source_count", False)])
def test_public_chat_requires_the_answer_dispatch_even_if_the_probe_ran_identical_spl(purpose, complete):
    from public_result_projection import project_public_result

    result = {"question": "What was the average voltage from our west meters in the last hour?",
              "supported": True, "execution_status": "complete", "results_complete": True,
              "requested_answer_complete": True, "executed_scope_answer_complete": True,
              "selected_tool": "splunk_run_query", "scalar_average": empty_receipt(),
              "query_args": {"query": QUERY, **BOUNDS}, "rows_returned": 1, "total_rows": 1,
              "spl_results_preview": [{"readings": "0"}],
              "actual_mcp_dispatches": {"calls": [{"tool": "splunk_run_query", "query_sha256": HASH,
                  "purpose": purpose, "graph_node": "run_tool", "status": "completed",
                  "response_received": True, **BOUNDS}]}}
    view = project_public_result(result)
    assert view["requested_answer_complete"] is complete
    assert ("0 readings" in view["summary"]) is complete
    assert (view["execution_reproduction"]["status"] == "available") is complete


def test_mcp_answer_displays_executed_instants_in_the_interpreted_zone():
    from web_ui_server import _show_mcp_execution_window

    args = {"earliest_time": "1796230800", "latest_time": "1796234400"}
    result = {"query_args": args, "executed_query_args": args,
              "time_interpretation": {"timezone": "America/New_York"},
              "summary": "Voltage from `1796230800` to `1796234400`."}
    _show_mcp_execution_window(result)
    assert result["summary"] == ("Voltage from Dec 02, 2026 12:00:00 EST to 13:00:00 EST "
                                 "(America/New_York, end exclusive).")
