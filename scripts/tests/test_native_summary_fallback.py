"""Native narrative failure must preserve the attempt and actual result facts."""
import hashlib
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import langgraph_multi_model_soc as mm


def state(rows):
    return {
        "question": "Count events by host in index=foo",
        "supported": True, "validation_ok": True,
        "final_plan": {"selected_tool": "splunk_run_query", "tool_args": {
            "query": "search index=foo | stats count by host",
            "earliest_time": "1", "latest_time": "2", "row_limit": 100}},
        "splunk_data": {"structured": {"results": rows, "total_rows": len(rows)}},
    }


def summarize(candidate, rows):
    with patch.object(mm, "_summarize_with_timeout", return_value=candidate), patch.object(
        mm, "_topology_settings", return_value={"final_summary": True}
    ), patch.object(mm, "_review_profile_for_state", return_value="operational"):
        return mm.summarize_node(state(rows))["output"]


def test_rejected_narrative_retains_candidate_and_renders_values():
    candidate = "The query returned two hosts with their respective event counts. This prose lacks the required bullet structure."
    out = summarize(candidate, [{"host": "alpha", "count": "17"}, {"host": "beta", "count": "8"}])
    assert out["summary_fallback_used"] is True
    assert out["summary_quality_reason"] == "summary_too_few_bullets"
    assert out["summary_attempt"]["text"] == candidate
    assert out["summary_attempt"]["accepted"] is False
    assert "host=alpha, count=17" in out["summary"]
    assert "host=beta, count=8" in out["summary"]
    assert "strongest" not in out["summary"]


def test_bounded_candidate_storage_keeps_full_identity():
    candidate = "x" * 6500
    out = summarize(candidate, [{"host": "alpha", "count": "17"}])
    record = out["summary_attempt"]
    assert len(record["text"]) == 6000
    assert record["character_count"] == 6500
    assert record["storage_truncated"] is True
    assert record["sha256"] == hashlib.sha256(candidate.encode()).hexdigest()
    assert out["summary_quality_reason"] == "summary_too_long"


def test_accepted_narrative_is_preserved_and_marked_accepted():
    candidate = "- The query counted events by host in the requested window.\n- Host alpha returned 17 events.\n- No additional hosts or causes are inferred from this result."
    out = summarize(candidate, [{"host": "alpha", "count": "17"}])
    assert out["summary"] == candidate
    assert out["summary_attempt"]["accepted"] is True
    assert out["summary_fallback_used"] is False


def test_empty_results_do_not_become_proof_of_no_events():
    out = summarize("Short invalid summary", [])
    assert "zero event count has not been established" in out["summary"]
    assert "No events were present" not in out["summary"]


def test_native_factual_fallback_never_invents_optional_parser_success():
    parser = {"status": "SPL_PARSE_UNAVAILABLE", "passed": False,
              "available": False, "reason_code": "SPL_PARSE_AUTH_REJECTED"}
    current = state([{"host": "alpha", "count": "17"}])
    current["semantic_candidate_output"] = {"selected_candidate": {"parser_validation": parser}}
    with patch.object(mm, "_summarize_with_timeout", return_value="Short invalid summary"), patch.object(
        mm, "_topology_settings", return_value={"final_summary": True}
    ), patch.object(mm, "_review_profile_for_state", return_value="operational"):
        out = mm.summarize_node(current)["output"]
    assert out["summary_fallback_used"] is True
    assert out["semantic_candidates"]["selected_candidate"]["parser_validation"] == parser
    assert "host=alpha" in out["summary"] and "count=17" in out["summary"]
    assert "Required analyst semantics and result schema/invariants passed" in out["summary"]
    assert "parser checks" not in out["summary"]
