"""Opt in with LEGION_REHEARSAL_CHAT_URL pointing to the isolated chat origin.

Use the same read-only Splunk MCP configuration as the server. Pytest's
temporary directory retains the complete streamed response for each request.
"""
import hashlib
import json
import os

import httpx
import pytest

from analyst_requirements import build_analyst_requirement_contract, evaluate_candidate_requirements
from intent_scope import evaluate_intent_scope
from minimal_question_to_answer import run_splunk_query_args
from test_extraction_ranking_contract import ASSIGNMENTS, FIXED, NATIVE_ARGS, NATURAL, PATTERN

ORIGIN = os.environ.get("LEGION_REHEARSAL_CHAT_URL", "")
pytestmark = pytest.mark.skipif(not ORIGIN, reason="requires a configured rehearsal chat server")
EXPECTED = [("5379", "377"), ("4624", "37"), ("4672", "37"), ("10016", "13"), ("4799", "8")]


@pytest.fixture(scope="module")
def native_rows():
    reply = run_splunk_query_args(NATIVE_ARGS, intent="native_extraction_control", max_attempts=1)
    rows = reply["structured"]["results"]
    assert [(str(row["xml_event_id"]), str(row["events"])) for row in rows] == EXPECTED
    return rows


@pytest.mark.parametrize("scope", [NATURAL, ASSIGNMENTS], ids=["5086fb96", "b09b4f92"])
def test_assisted_xml_ranking_matches_native(scope, native_rows, tmp_path):
    question = FIXED.format(scope=scope)
    body = {"message": question, "mode": "live", "pipeline": "assisted"}
    with httpx.stream("POST", ORIGIN.rstrip("/") + "/api/mcp/chat/stream", json=body, timeout=600) as stream:
        stream.raise_for_status()
        for line in stream.iter_lines():
            if line.startswith("data:"):
                reply = json.loads(line[5:])
                if reply.get("type") in {"complete", "error"}:
                    break
        else:
            pytest.fail("Chat stream ended without a terminal response")

    artifact = tmp_path / (reply["request_id"] + ".json")
    artifact.write_text(json.dumps(reply, indent=2))
    assert reply["type"] == "complete", artifact
    assert reply["pipeline"]["effective_pipeline"] == "assisted"
    result = reply["result"]
    assert any(call["role"] == "writer" and call["dispatched"] and call["success"]
               and call["model"] == "legionspl-ct24-01:ct24-job07-extract"
               for call in result["actual_model_calls"]), artifact
    assert reply["spl_writer_model"] == "legionspl-ct24-01:ct24-job07-extract"
    assert reply["outcome"]["success"] and reply["results_complete"], reply["summary"]
    assert result["execution_reproduction"]["status"] == "available"
    executed = result["executed_query_args"]
    assert (executed["earliest_time"], executed["latest_time"]) == ("1796063370", "1796066970")
    assert PATTERN in executed["query"]
    contract = build_analyst_requirement_contract(question)
    for check in [evaluate_candidate_requirements, evaluate_intent_scope]:
        report = check(contract, executed)
        assert report["passed"], report
    digest = hashlib.sha256(executed["query"].encode()).hexdigest()
    assert any(call["query_sha256"] == digest and call["status"] == "completed"
               and call["earliest_time"] == executed["earliest_time"]
               and call["latest_time"] == executed["latest_time"]
               for call in result["actual_mcp_dispatches"]["calls"])
    assert reply["result_rows"] == native_rows
    assert reply["sample_rows"] == native_rows
    assert list(reply["result_rows"][0]) == ["xml_event_id", "events"]
