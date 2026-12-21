"""Producer/consumer controls for a successful MCP envelope carrying Splunk400."""
from unittest import mock
import pytest
import minimal_question_to_answer as minimal
from spl_candidate_validation import result_evidence_completeness


def backend_result(status=400):
    return {"content": [{"type": "text", "text": f"Tool executed successfully (status_code={status})."}],
            "structuredContent": {"status_code": status, "content": "Error parsing Splunk query: unsupported function"}}


@pytest.mark.parametrize("status", [400, "400", 401, 500])
def test_backend_error_is_terminal_and_not_empty_results(status):
    result = backend_result(status)
    with mock.patch.object(minimal, "_mcp_headers", return_value={}), mock.patch.object(
        minimal, "mcp_call", side_effect=[(200, {"result": {}}), (200, {"result": result})]
    ) as call:
        with pytest.raises(minimal.MCPToolExecutionError) as raised:
            minimal.run_splunk_query_args({"query": "search index=test | stats count"}, max_attempts=3)
        assert call.call_count == 2  # initialize and one tools/call only
        assert raised.value.status_code == int(status)
        assert raised.value.terminal_metadata["attempts"] == 1
        assert raised.value.terminal_metadata["execution_may_have_started"]
        assert raised.value.terminal_metadata["error_detail"].startswith("Error parsing")
        assert "unsupported function" not in str(raised.value)
    # Malformed adapters may also include empty rows; explicit failure still wins.
    data = {"raw_result": result, "structured": {"status_code": status, "results": [], "total_rows": 0}}
    assert result_evidence_completeness(data) == "error"


def test_successful_empty_result_and_event_status_fields_remain_valid():
    assert result_evidence_completeness({"structured": {"status_code": 200, "results": [], "total_rows": 0}}) == "complete"
    assert result_evidence_completeness({"structured": {"results": [{"status_code": 500, "error": "an event's error field"}], "total_rows": 1}}) == "complete"


def test_backend_error_detail_storage_is_bounded():
    with mock.patch.object(minimal, "_mcp_headers", return_value={}), mock.patch.object(
        minimal, "mcp_call", side_effect=[(200, {"result": {}}), (200, {"result": {"structuredContent": {"status_code": 400, "content": "diagnostic message " * 1000}}})]
    ):
        with pytest.raises(minimal.MCPToolExecutionError) as raised:
            minimal.run_splunk_query_args({"query": "search index=test"})
    assert len(raised.value.terminal_metadata["error_detail"]) == 4096


def test_backend_error_metadata_redacts_authentication_material():
    error = minimal.MCPToolExecutionError(tool_name="splunk_run_query", attempts=1,
        failure={"status_code": 401, "error_detail": "Authorization: Bearer synthetic-private-token-for-test-123456789"})
    assert "synthetic-private-token" not in error.terminal_metadata["error_detail"]
    assert "REDACTED" in error.terminal_metadata["error_detail"]


@pytest.mark.parametrize('level', ['ERROR', 'FATAL'])
def test_explicit_backend_message_overrides_a_successful_scalar_row(level):
    result = {'structuredContent': {'results': [{'events': 0}], 'total_rows': 1,
        'truncated': False, 'messages': [{'type': level, 'text': 'Synthetic search failure'}]}}
    with mock.patch.object(minimal, '_mcp_headers', return_value={}), mock.patch.object(
        minimal, 'mcp_call', side_effect=[(200, {'result': {}}), (200, {'result': result})]
    ) as call:
        with pytest.raises(minimal.MCPToolExecutionError) as raised:
            minimal.run_splunk_query_args({'query':'search index=test | stats count as events'}, max_attempts=3)
        assert call.call_count == 2
        assert raised.value.terminal_metadata['reason'] == 'backend_message_error'
        assert raised.value.terminal_metadata['execution_may_have_started'] is True
        assert raised.value.terminal_metadata['attempts'] == 1
    assert result_evidence_completeness({'structured': result['structuredContent']}) == 'error'


@pytest.mark.parametrize('level', ['INFO', 'WARN', 'DEBUG'])
def test_message_text_and_event_fields_never_become_backend_control(level):
    row = {'events': 0, 'messages': [{'type':'ERROR', 'text':'ordinary event data'}],
           '_raw':'ERROR FATAL isError=true'}
    data = {'structured': {'results':[row], 'total_rows':1, 'truncated':False,
            'messages':[{'type':level, 'text':'A log may contain ERROR or FATAL words'}]}}
    assert result_evidence_completeness(data) == 'complete'
