"""HTTP producer checkpoints with real SQLite persistence, no live service calls.

The graph boundary is a counted transport stub in this suite: these tests prove
submission/replay isolation, not semantic correctness or live search success.
"""
from copy import deepcopy
import socket
import pytest
import case_store
from scripts.tests.test_web_ui_pivots import wus


@pytest.fixture(autouse=True)
def isolated_store(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_GRAPH_CHECKPOINT_ROOT', str(tmp_path / 'graphs'))
    monkeypatch.setenv('AGTSMITH_CASE_STORE_BACKEND', 'sqlite')
    monkeypatch.setattr(case_store, 'SQLITE_CASE_DB_PATH', tmp_path / 'cases.sqlite')
    monkeypatch.setattr(case_store, 'CASE_ROOT', tmp_path)
    monkeypatch.setattr(case_store, 'case_store_backend', lambda: 'sqlite')
    monkeypatch.setattr(socket.socket, 'connect', lambda *a, **k: pytest.fail('Live transport forbidden'))


def parsed(submission='fixture-request-123456', **updates):
    return {'client_submission_id': submission, 'question': 'Show application errors in the last hour.',
        'effective_question': 'Show application errors in the last hour.', 'mode': 'live',
        'pipeline': 'multi_model', 'request_id': 'req_fixture', 'case_id': '',
        'parent_node_id': '', 'request_time_bounds': {}, **updates}


def response():
    return {'request_id': 'req_fixture', 'result': {'request_id': 'req_fixture',
        'execution_status': 'complete', 'actual_mcp_dispatches': {'total_dispatched': 1},
        'case_context': {'case_id': 'case_fixture', 'node_id': 'node_fixture'}}}


def test_successful_retry_replays_without_graph_or_search(monkeypatch):
    calls = []
    def run(*a, **kw):
        calls.append(a); return response()
    monkeypatch.setattr(wus, '_execute_ask_request_once', run)
    user = {'username': 'fixture_analyst'}
    first = wus._execute_ask_request(parsed(), user)
    replay = wus._execute_ask_request(parsed(request_id='req_retry'), user)
    assert len(calls) == 1
    assert replay['result'] == first['result']
    assert replay['request_replay'] == {'original_request_id': 'req_fixture',
        'current_request_id': 'req_retry', 'search_redispatched': False}
    assert 'claim_token' not in str(replay)


def test_changed_question_same_identifier_conflicts_without_dispatch(monkeypatch):
    calls = []
    monkeypatch.setattr(wus, '_execute_ask_request_once', lambda *a, **k: calls.append(a) or response())
    user = {'username': 'fixture_analyst'}
    wus._execute_ask_request(parsed(), user)
    with pytest.raises(wus.InvestigationCheckpointError) as error:
        wus._execute_ask_request(parsed(question='Different request'), user)
    assert error.value.payload['code'] == 'REQUEST_CHECKPOINT_CONFLICT'
    assert len(calls) == 1


def test_failure_after_possible_execution_is_not_retried(monkeypatch):
    calls = []
    def run(*a, **k):
        calls.append(a); raise TimeoutError('fixture generation failed after search')
    monkeypatch.setattr(wus, '_execute_ask_request_once', run)
    user = {'username': 'fixture_analyst'}
    with pytest.raises(TimeoutError):
        wus._execute_ask_request(parsed(), user)
    with pytest.raises(wus.InvestigationCheckpointError) as error:
        wus._execute_ask_request(parsed(), user)
    assert error.value.payload['code'] == 'TIMEOUT'
    assert error.value.payload['request_replay']['search_redispatched'] is False
    assert len(calls) == 1


def test_running_submission_and_other_user_are_separate(monkeypatch):
    request = parsed()
    semantic_keys = ('question', 'effective_question', 'mode', 'pipeline', 'session_id',
        'case_id', 'parent_node_id', 'clarification_context', 'request_time_bounds',
        'result_row_limit', 'force_saved_query_id', 'pivot_context', 'pivot_candidate')
    case_store.claim_investigation_request(username='first', client_submission_id=request['client_submission_id'],
        payload={key: request.get(key) for key in semantic_keys}, request_id='req_fixture')
    calls = []
    monkeypatch.setattr(wus, '_execute_ask_request_once', lambda *a, **k: calls.append(a) or response())
    with pytest.raises(wus.InvestigationCheckpointError) as error:
        wus._execute_ask_request(request, {'username': 'first'})
    assert error.value.payload['code'] == 'REQUEST_CHECKPOINT_RUNNING'
    wus._execute_ask_request(request, {'username': 'second'})
    assert len(calls) == 1


def test_new_question_null_case_is_independent_of_prior_pending_case(monkeypatch):
    monkeypatch.setattr(wus, '_mcp_chat_mode_payload', lambda mode: {'demo_effective': False})
    request, error = wus._parse_ask_request_data({'question': 'Show application errors in the last hour.',
        'case_id': None, 'node_id': None, 'parent_node_id': None, 'clarification_reply': None,
        'session_id': '', 'client_submission_id': 'fixture-new-question-123'})
    assert error is None and request['case_id'] == '' and request['parent_node_id'] == ''
    assert not request['clarification_context']


def test_selected_pivot_uses_server_graph_question_not_client_spl(monkeypatch):
    import investigation_pivots
    parent = {'case_id': 'case1', 'current_node_id': 'node1'}
    resolved = {'question': 'Inspect observed host in the last hour.',
        'request_time_bounds': {'earliest_time': '-1h', 'latest_time': 'now'},
        'parent_investigation': {'version': '2.0'},
        'pivot': {'signature': 'server', 'proposed_time': {'earliest_time': '-1h', 'latest_time': 'now'}},
        'scope_change': {'broadens': False}}
    monkeypatch.setattr(wus, '_authoritative_structured_pivot', lambda *a: (parent, {'signature': 'server'}))
    monkeypatch.setattr(wus, 'load_case_node', lambda *a: {'question': 'original'})
    monkeypatch.setattr(investigation_pivots, 'resolve_investigation_pivot', lambda *a: deepcopy(resolved))
    calls = []
    def graph(question, **kwargs):
        calls.append((question, kwargs)); return {'result': {'question': question}}
    monkeypatch.setattr(wus, 'run_multi_model_soc', graph)
    monkeypatch.setattr(wus, 'run_splunk_query_args', lambda *a, **k: pytest.fail('Direct pivot dispatch forbidden'))
    result = wus._run_structured_pivot_investigation(question='client text', pivot_context=parent,
        pivot_candidate={'query_args': {'query': 'arbitrary client SPL'}}, session_id='same', write_artifact=False)
    assert calls[0][0] == resolved['question']
    assert calls[0][1]['request_time_bounds'] == resolved['request_time_bounds']
    assert calls[0][1]['parent_investigation'] == resolved['parent_investigation']
    assert result['result']['pivot_source']['parent_node_id'] == 'node1'


def test_completed_clarification_retry_replays_before_parent_consumed_check(monkeypatch):
    user = {'username': 'fixture_analyst'}
    raw = {'question': 'Original', 'clarification_response': 'Scope answer',
        'case_id': 'case1', 'parent_node_id': 'node1', 'clarification_request_id': 'req_parent',
        'client_submission_id': 'fixture-clarification-123'}
    claim = case_store.claim_investigation_request(username=user['username'],
        client_submission_id=raw['client_submission_id'], payload=raw, request_id='req_fixture')
    case_store.finish_investigation_request(username=user['username'],
        client_submission_id=raw['client_submission_id'], claim_token=claim['claim_token'], response=response())
    monkeypatch.setattr(wus, 'load_case_node', lambda *a: pytest.fail('Consumed parent must not prevent exact response replay'))
    monkeypatch.setattr(wus, '_execute_ask_request_once', lambda *a, **k: pytest.fail('No graph redispatch'))
    request, error = wus._parse_ask_request_data(raw, user=user)
    assert error is None
    replay = wus._execute_ask_request(request, user)
    assert replay['result']['case_context']['node_id'] == 'node_fixture'
    changed, error = wus._parse_ask_request_data({**raw, 'clarification_response': 'Different scope'}, user=user)
    assert changed == {} and 'different content' in error


def test_explicit_historical_window_is_not_silently_expanded(monkeypatch):
    monkeypatch.setattr(wus, '_mcp_chat_mode_payload', lambda mode: {'demo_effective': mode == 'demo', 'available': True})
    request, error = wus._parse_ask_request_data({'question': 'Examine process records', 'mode': 'demo',
        'earliest_time': '1534755878', 'latest_time': '1534778280'})
    assert error is None
    assert 'all time' not in request['effective_question'].lower()
    assert 'BOTSv3' in request['effective_question']
    assert request['request_time_bounds'] == {'earliest_time': '1534755878', 'latest_time': '1534778280'}
    assert 'all time' not in wus._demo_mode_question('Show records from botsv3 in the last hour').lower()


def test_historical_mode_description_preserves_requested_window(monkeypatch):
    monkeypatch.setattr(wus, '_botsv3_index_available', lambda: True)
    mode = wus._mcp_chat_mode_payload('demo')
    assert mode['demo_effective'] is True
    assert 'Requested time bounds are preserved' in mode['detail']
    assert 'only when no bounds are specified' in mode['detail']
