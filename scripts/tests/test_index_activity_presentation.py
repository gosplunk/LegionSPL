"""Index activity evidence at the analyst-facing search response boundary."""
from hashlib import sha256

import pytest

from scripts.tests.test_web_ui_pivots import wus


QUESTION = "Which indexes have data in the last hour?"
BOUNDS = {"earliest_time": "1700000000", "latest_time": "1700003600"}


def package(raw):
    return wus._build_mcp_chat_response(QUESTION, {"result": raw}, lightweight=True)


@pytest.mark.parametrize(("phase", "summary"), [
    ("semantic_validation", "could not validate the proposed search"),
    ("model_response", "could not generate a usable search"),
])
def test_failed_writer_preserves_diagnostics_without_publishing_discovery(phase, summary):
    reason = "Selection proof failed: unconsumed_selection"
    stale_discovery_rows = [{"index": "sampled", "count": 16}]
    raw = {
        "question": QUESTION, "request_id": "req_fixture", "intent": "index_activity",
        "execution_status": "not_executed", "failed_stage": "validate_final_plan",
        "rows_returned": 1, "spl_results_preview": stale_discovery_rows,
        "evidence": {"top_entities": stale_discovery_rows},
        "model_first_writer": {"status": "blocked", "reason": reason, "attempts": [{
            "role": "writer", "failure_phase": phase, "reason_code": "unconsumed_selection"}]},
        "actual_mcp_dispatches": {"calls": [
            {"purpose": purpose, "status": "completed", "response_received": True}
            for purpose in ("source_inventory", "interpretation_field_samples")]},
    }
    reply = package(raw)
    view = reply["result"]
    assert summary in reply["summary"] and "answer search did not run" in reply["summary"]
    assert reason not in reply["summary"]
    assert view["request_id"] == "req_fixture"
    assert view["answer_search_failure"] == {
        "stage": "validate_final_plan", "reason": reason, "failure_phase": phase,
        "reason_code": "unconsumed_selection", "discovery_searches": 2,
        "answer_searches": 0, "dispatch_log_truncated": False,
    }
    assert reply["result_rows"] == reply["sample_rows"] == []
    assert view["rows_returned"] is None and view["total_rows"] is None
    assert not view.get("executed_query_args") and not reply["outcome"]["success"]


def test_unavailable_source_inventory_is_not_a_writer_failure_or_an_empty_answer():
    reply = package({
        "question": QUESTION, "intent": "index_activity", "execution_status": "not_executed",
        "failed_stage": "source_inventory", "validation_reason": "inventory_policy_denied",
        "index_activity": {"source_status": "unavailable"},
        "actual_mcp_dispatches": {"calls": []},
    })
    assert "could not verify all permitted sources" in reply["summary"]
    assert "answer search did not run" in reply["summary"]
    assert not reply["outcome"]["success"]
    assert reply["result"]["answer_search_failure"]["stage"] == "source_inventory"


@pytest.mark.parametrize(("eligible", "limit", "ranking", "counts", "native", "completed", "phrase"), [
    (0, 3, None, [], {}, True, "No authorized indexes had matching events"),
    (3, 3, 3, [], {"answer_partial": True}, False, "full ranking is unknown"),
    (5, 3, 3, [8, 5, 2], {}, True, "3 of up to 3 indexes ranked by event count"),
    (5, 3, None, [8, 5, 2], {"answer_truncated": False}, False, "limit was 3 rows"),
    (5, 2, 3, [8, 5], {}, False, "full ranking is unknown"),
    (3, 3, None, [8, 5, 2], {}, True, "3 authorized indexes had matching events"),
    (3, 3, None, [8], {"answer_partial": True}, False, "full set of active indexes is unknown"),
    (3, 3, None, [], {"source_truncated": True}, False, "could not verify all permitted sources"),
])
def test_coverage_uses_answer_and_source_receipts(eligible, limit, ranking, counts, native, completed, phrase):
    query = 'search index="fixture" | stats count by index'
    if ranking:
        query += f" | sort 0 -count +index | head {ranking}"
    digest = sha256(query.encode()).hexdigest()
    rows = [{"index": f"index-{i}", "count": count} for i, count in enumerate(counts)]
    raw = {
        "question": QUESTION, "intent": "index_activity", "selected_tool": "splunk_run_query",
        "supported": True, "execution_status": "complete", "results_complete": True,
        "requested_answer_complete": True, "rows_returned": len(rows), "total_rows": len(rows),
        "result_collection_budget": {"row_limit": limit, "ranking_limit": ranking},
        "query_args": {"query": query, **BOUNDS}, "index_activity": native,
        "spl_results_preview": rows, "result_columns": ["index", "count"],
        "model_first_writer": {"status": "accepted", "final_query_sha256": digest,
                               "authorized_index_count": eligible},
        "actual_mcp_dispatches": {"calls": [{"tool": "splunk_run_query", "purpose": "index_activity",
            "graph_node": "run_tool", "query_sha256": digest, "status": "completed",
            "response_received": True, **BOUNDS}]},
    }
    reply = package(raw)
    assert reply["outcome"]["success"] is completed
    assert reply["result"]["requested_answer_complete"] is completed
    assert phrase in reply["summary"]
    assert reply["result_rows"] == rows
    assert ("No authorized indexes" in reply["summary"]) == (not counts and completed)
