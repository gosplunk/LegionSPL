"""Actual transport receipts, separate from planned/reserved query budgets."""
import hashlib
import json
from unittest.mock import patch

import httpx
import pytest
import minimal_question_to_answer as minimal
import langgraph_multi_model_soc as graph
from scripts.mcp_dispatch_ledger import tracked_mcp_dispatches, begin_dispatch, finish_dispatch

ARGS = {'query': 'index=example | stats count', 'earliest_time': '0', 'latest_time': '123', 'row_limit': 1}
OK = (200, {'result': {'structuredContent': {'results': [{'count': '1'}]}}})


def test_transport_counts_only_dispatch_and_records_terminal_without_secrets():
    with tracked_mcp_dispatches() as ledger, patch.object(minimal, '_mcp_headers', return_value={'Authorization': 'secret'}), patch.object(
        minimal, 'mcp_call', side_effect=[(200, {}), OK]
    ) as call:
        minimal.run_splunk_query_args(ARGS, intent='numeric_order_verification')
    assert call.call_count == 2
    assert ledger['total_dispatched'] == ledger['retained'] == 1
    row = ledger['calls'][0]
    assert row['status'] == 'completed' and row['response_received'] is True
    assert row['purpose'] == 'numeric_order_verification'
    assert row['query_sha256'] == hashlib.sha256(ARGS['query'].encode()).hexdigest()
    assert row['row_limit'] == 1 and row['duration_ms'] >= 0
    assert 'secret' not in json.dumps(ledger) and ARGS['query'] not in json.dumps(ledger)


def test_failed_initialize_never_counts_as_search_dispatch():
    with tracked_mcp_dispatches() as ledger, patch.object(minimal, '_mcp_headers', return_value={}), patch.object(minimal, 'mcp_call', return_value=(401, {})), patch.object(minimal.time, 'sleep'):
        with pytest.raises(RuntimeError):
            minimal._run_mcp_tool('splunk_run_query', ARGS, max_attempts=2)
    assert ledger['total_dispatched'] == 0


@pytest.mark.parametrize('reply,status,response_received', [
    (httpx.ReadTimeout('secret response'), 'outcome_unknown', False),
    ((200, {'result': {'isError': True}}), 'backend_error', True),
    ((503, {}), 'error', True),
])
def test_failure_is_one_dispatch_never_a_retry(reply, status, response_received):
    with tracked_mcp_dispatches() as ledger, patch.object(minimal, '_mcp_headers', return_value={}), patch.object(minimal, 'mcp_call', side_effect=[(200, {}), reply]) as call:
        with pytest.raises(Exception):
            minimal._run_mcp_tool('splunk_run_query', ARGS)
    assert call.call_count == 2 and ledger['total_dispatched'] == 1
    assert ledger['calls'][0]['status'] == status
    assert ledger['calls'][0]['response_received'] is response_received
    assert 'secret' not in json.dumps(ledger)


def test_bounded_storage_keeps_exact_total_and_nested_requests_are_isolated():
    with tracked_mcp_dispatches(limit=1) as outer:
        finish_dispatch(begin_dispatch('splunk_run_query', ARGS), 'completed')
        with tracked_mcp_dispatches() as inner:
            finish_dispatch(begin_dispatch('splunk_get_info', {}), 'completed')
        finish_dispatch(begin_dispatch('splunk_run_query', ARGS), 'completed')
    assert outer['total_dispatched'] == 2 and outer['retained'] == 1 and outer['dropped'] == 1
    assert inner['total_dispatched'] == 1
    assert begin_dispatch('splunk_get_info', {}) is None


def test_real_graph_dispatch_node_is_preserved_in_public_receipt():
    from langgraph.graph import StateGraph, START, END
    from playbook_observation import call_observed_node
    from scripts.public_result_projection import project_public_result

    def execute(state):
        finish_dispatch(begin_dispatch('splunk_run_query', ARGS, 'candidate_answer_search'), 'completed')
        return state
    builder = StateGraph(dict)
    builder.add_node('semantic_candidate_select', lambda state: call_observed_node('semantic_candidate_select', execute, state))
    builder.add_edge(START, 'semantic_candidate_select')
    builder.add_edge('semantic_candidate_select', END)
    with tracked_mcp_dispatches() as ledger:
        builder.compile().invoke({'question': 'count'})
        finish_dispatch(begin_dispatch('splunk_get_info', {}), 'completed')
    public = project_public_result({'actual_mcp_dispatches': ledger})
    assert public['actual_mcp_dispatches']['calls'][0]['graph_node'] == 'semantic_candidate_select'
    assert 'graph_node' not in public['actual_mcp_dispatches']['calls'][1]


@pytest.mark.parametrize('fail', [False, True])
def test_real_graph_boundary_preserves_ledger_on_success_and_exception(tmp_path, fail):
    def invoke(*args, **kwargs):
        finish_dispatch(begin_dispatch('splunk_run_query', ARGS), 'completed')
        if fail:
            raise RuntimeError('test graph failure')
        return {'output': {'summary': 'one row'}}
    with patch.object(graph, 'build_graph', return_value=object()), patch.object(graph, '_invoke_multi_model_graph', side_effect=invoke):
        if fail:
            with pytest.raises(RuntimeError) as caught:
                graph.run_multi_model_soc('q', write_artifact=True, artifact_dir=str(tmp_path))
            ledger = caught.value.actual_mcp_dispatches
        else:
            ledger = graph.run_multi_model_soc('q', write_artifact=True, artifact_dir=str(tmp_path))['result']['actual_mcp_dispatches']
    assert ledger['total_dispatched'] == 1
    saved = json.loads(next(tmp_path.glob('*.json')).read_text())
    assert saved['result']['actual_mcp_dispatches'] == ledger


def test_cancellation_after_response_retains_completed_transport_evidence():
    import threading
    from scripts.investigation_context import CANCEL, InvestigationCancelled
    event = threading.Event()
    def response(*args):
        if args[2]['method'] == 'initialize':
            return 200, {}
        event.set()
        return OK
    token = CANCEL.set(event)
    try:
        with tracked_mcp_dispatches() as ledger, patch.object(minimal, '_mcp_headers', return_value={}), patch.object(minimal, 'mcp_call', side_effect=response):
            with pytest.raises(InvestigationCancelled):
                minimal._run_mcp_tool('splunk_run_query', ARGS)
    finally:
        CANCEL.reset(token)
    assert ledger['total_dispatched'] == 1
    assert ledger['calls'][0]['status'] == 'cancelled'
    assert ledger['calls'][0]['response_received'] is True


def test_backend_failure_detail_survives_producer_receipt_redacted_and_bounded():
    detail = 'Error in stats command: alias mismatch; token=private-value password=private-password password="quoted-private-password" ' + "x " * 3000
    reply = (200, {"result": {"structuredContent": {"status_code": 400, "error": detail}}})
    with tracked_mcp_dispatches() as ledger, patch.object(minimal, "_mcp_headers", return_value={}), patch.object(
        minimal, "mcp_call", side_effect=[(200, {}), reply]
    ):
        with pytest.raises(minimal.MCPToolExecutionError) as raised:
            minimal._run_mcp_tool("splunk_run_query", ARGS)
    failure = ledger["calls"][0]["backend_failure"]
    assert failure["status_code"] == 400
    assert failure["reason"] == "backend_http_error"
    assert "alias mismatch" in failure["error_detail"]
    assert "private-value" not in failure["error_detail"]
    assert "private-password" not in failure["error_detail"]
    assert "quoted-private-password" not in failure["error_detail"]
    assert len(failure["error_detail"]) <= 4096
    assert failure == raised.value.terminal_metadata
    assert "alias mismatch" not in str(raised.value)


def test_public_consumer_retains_machine_failure_but_not_private_detail():
    from scripts.public_result_projection import project_public_result
    raw = {"actual_mcp_dispatches": {"total_dispatched": 1, "calls": [{
        "status": "backend_error", "error_type": "MCPToolExecutionError",
        "backend_failure": {"status_code": 400, "reason": "backend_http_error",
                            "error_detail": "private backend parsing diagnostic",
                            "tool_name": "splunk_run_query", "attempts": 1}}]}}
    public = project_public_result(raw)
    call = public["actual_mcp_dispatches"]["calls"][0]
    assert call["error_type"] == "MCPToolExecutionError"
    assert call["backend_failure"]["status_code"] == 400
    assert "error_detail" not in call["backend_failure"]
    assert "private backend" not in json.dumps(public)
    assert raw["actual_mcp_dispatches"]["calls"][0]["backend_failure"]["error_detail"]


def test_candidate_probe_consumer_retains_backend_diagnostic():
    from scripts.semantic_candidate_select import _probe_candidate
    # Use the actual selector probe API; failure metadata is independent of SPL.
    failure = minimal.MCPToolExecutionError(tool_name="splunk_run_query", attempts=1,
        failure={"status_code": 400, "reason": "backend_http_error", "error_detail": "invalid aggregate"})
    def runner(*args, **kwargs):
        raise failure
    candidate = {"tool_args": ARGS, "semantic_coverage": {"passed": True}}
    evidence = _probe_candidate(candidate, probe_runner=runner, timeout_seconds=1.0)
    assert evidence["status"] == "probe_error"
    assert evidence["backend_failure"]["error_detail"] == "invalid aggregate"


def test_transport_operation_and_saved_ledger_share_one_graph_attempt():
    from playbook_observation import call_observed_node, observe_progress, public_receipt

    events = []
    def callback(*args):
        events.append(public_receipt(args[-1]))
    callback.playbook_observer = True

    @observe_progress
    def run(progress_cb=None):
        def execute(state):
            finish_dispatch(begin_dispatch('splunk_run_query', ARGS), 'outcome_unknown')
            return state
        return call_observed_node('run_tool', execute, {})

    with tracked_mcp_dispatches() as ledger:
        run(progress_cb=callback)
    operations = [e for e in events if e['kind'] == 'operation']
    assert [e['phase'] for e in operations] == ['enter', 'unknown']
    assert {e['attempt_id'] for e in events} == {operations[0]['attempt_id']}
    assert {e['operation_id'] for e in operations} == {ledger['calls'][0]['operation_id']}
    assert all(e['operation'] == 'splunk' for e in operations)
