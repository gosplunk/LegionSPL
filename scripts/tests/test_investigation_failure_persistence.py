"""Actual durable failure producer/history, SQLite only and no live transport."""
from copy import deepcopy
import json
import socket
import pytest
import case_store
from scripts.tests.test_web_ui_pivots import wus
from scripts.langgraph_case_state import snapshot_graph_case_state


@pytest.fixture(autouse=True)
def isolated_store(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_GRAPH_CHECKPOINT_ROOT', str(tmp_path / 'graphs'))
    monkeypatch.setattr(case_store, 'SQLITE_CASE_DB_PATH', tmp_path / 'cases.sqlite')
    monkeypatch.setattr(case_store, 'CASE_ROOT', tmp_path)
    monkeypatch.setattr(case_store, 'case_store_backend', lambda: 'sqlite')
    monkeypatch.setattr(wus, 'persist_case_result', case_store.persist_case_result)
    monkeypatch.setattr(wus, 'load_case_node', case_store.load_case_node)
    monkeypatch.setattr(wus, 'snapshot_graph_case_state', snapshot_graph_case_state)
    monkeypatch.setattr(socket.socket, 'connect', lambda *a, **k: pytest.fail('No live calls'))


def request(**updates):
    return {'question': 'Show process records in the last hour.',
        'effective_question': 'Show process records in the last hour.', 'request_id': 'req_failure',
        'client_submission_id': 'fixture-failed-step-123', 'session_id': 'fixture-session',
        'mode_payload': {'effective_mode': 'live'}, 'request_time_bounds': {},
        'case_id': '', 'parent_node_id': '', **updates}


def failure(dispatches=1):
    exc = TimeoutError('Authorization: Bearer PRIVATE_FIXTURE_CREDENTIAL; raw model text')
    exc.investigation_id = 'fixture-investigation'
    exc.failed_stage = 'writer'
    exc.last_state = {'stage_logs': [{'stage': 'planner', 'duration_ms': 9}],
        'raw_writer_output': 'PRIVATE_FIXTURE_CREDENTIAL'}
    exc.actual_model_calls = [{'id': 'fixture-call', 'role': 'writer', 'model': 'fixture-model',
        'success': False, 'raw_response': 'PRIVATE_FIXTURE_CREDENTIAL',
        'metrics': {'endpoint': 'http://user:PRIVATE_FIXTURE_CREDENTIAL@localhost:11434/api/chat?token=PRIVATE_FIXTURE_CREDENTIAL'}}]
    exc.actual_mcp_dispatches = {'total_dispatched': dispatches, 'retained': dispatches, 'dropped': 0,
        'calls': [{'sequence': n+1, 'tool': 'splunk_run_query', 'purpose': 'field_discovery_raw_sample',
            'status': 'completed', 'response_received': True} for n in range(dispatches)]}
    exc.search_dispatch_budget = {'limit': 5, 'used': dispatches, 'remaining': 5-dispatches,
                                  'private': 'PRIVATE_FIXTURE_CREDENTIAL'}
    exc.execution_journal = {'version': '1.0', 'events': [
        {'id': 'fixture:1', 'kind': 'node', 'node': 'planner', 'phase': 'complete', 'confirmed': True}]}
    return exc


def dispatch_failure(monkeypatch, req, exc):
    calls = []
    def run(*a, **k):
        calls.append(True)
        raise exc
    monkeypatch.setattr(wus, '_execute_ask_request_once', run)
    with pytest.raises(type(exc)) as raised:
        wus._execute_ask_request(req, {'username': 'fixture-analyst', 'role': 'analyst'})
    assert raised.value is exc
    assert len(calls) == 1
    return wus._public_error_payload(exc, request_id=req['request_id'])


def test_writer_failure_is_saved_with_unknown_final_execution_and_replays_without_dispatch(monkeypatch):
    req = request(); exc = failure()
    error = dispatch_failure(monkeypatch, req, exc)
    saved = error['result']; context = saved['case_context']
    assert saved['outcome']['code'] == 'failed'
    assert saved['execution_status'] == 'unknown'  # completed discovery != final search
    assert saved['request_lifecycle_status'] == 'error'
    assert saved['failed_stage'] == 'writer'
    assert saved['completed_stages'] == [{'stage': 'planner', 'duration_ms': 9}]
    assert saved['actual_mcp_dispatches']['total_dispatched'] == 1
    assert saved['search_dispatch_budget'] == {'limit': 5, 'used': 1, 'remaining': 4}
    assert saved['actual_model_calls'][0]['success'] is False
    assert 'PRIVATE_FIXTURE_CREDENTIAL' not in json.dumps(saved)
    assert 'raw_writer_output' not in json.dumps(saved)
    assert 'rows_returned' not in saved
    persisted = case_store.load_case_node(context['case_id'], context['node_id'])
    assert persisted['request_id'] == req['request_id']
    timeline = case_store.build_case_timeline(context['case_id'])
    assert len(timeline) == 1 and timeline[0]['status'] == 'failed'
    assert timeline[0]['execution_status'] == 'unknown'
    assert timeline[0]['row_count'] is None
    checkpoint = case_store.read_investigation_request_checkpoint(username='fixture-analyst', client_submission_id=req['client_submission_id'])
    assert checkpoint['status'] == 'failed'
    assert checkpoint['case_id'] == context['case_id'] and checkpoint['node_id'] == context['node_id']
    monkeypatch.setattr(wus, '_execute_ask_request_once', lambda *a, **k: pytest.fail('No duplicate dispatch'))
    with pytest.raises(wus.InvestigationCheckpointError) as replay:
        wus._execute_ask_request({**req, 'request_id': 'req_retry'}, {'username': 'fixture-analyst'})
    assert replay.value.payload['result']['case_context'] == context
    assert replay.value.payload['request_replay']['search_redispatched'] is False
    assert len(case_store.build_case_timeline(context['case_id'])) == 1


def test_complete_zero_dispatch_receipt_proves_not_executed_but_missing_receipt_does_not(monkeypatch):
    for number, exc in enumerate([failure(0), TimeoutError('fixture unknown transport')]):
        error = dispatch_failure(monkeypatch, request(client_submission_id='fixture-zero-dispatch-'+str(number)), exc)
        assert error['result']['execution_status'] == ('not_executed' if number == 0 else 'unknown')
        assert error['result']['outcome']['code'] == 'failed'


def test_linked_failure_preserves_actual_parent_and_does_not_copy_parent_result(monkeypatch):
    body = {'question': 'Parent evidence', 'root_question': 'Original root', 'supported': True,
        'execution_status': 'complete', 'rows_returned': 1, 'summary': 'Actual parent record',
        'query_args': {'query': 'search index=fixture', 'earliest_time': '-24h', 'latest_time': 'now'}}
    parent = case_store.persist_case_result(session_id='fixture-session', question='Parent evidence',
        result_body=body, graph_case_state={}, case_id=None, parent_node_id=None, node_type='investigation')
    before = deepcopy(case_store.load_case_node(parent['case_id'], parent['node_id']))
    req = request(case_id=parent['case_id'], parent_node_id=parent['node_id'])
    error = dispatch_failure(monkeypatch, req, failure())
    saved = error['result']; context = saved['case_context']
    assert context['case_id'] == parent['case_id'] and context['parent_node_id'] == parent['node_id']
    assert saved['root_question'] == 'Original root'
    assert saved['active_question'] == req['question']
    assert not saved.get('query_args') and not saved.get('sample_rows')
    assert case_store.load_case_node(parent['case_id'], parent['node_id']) == before
    assert [row['status'] for row in case_store.build_case_timeline(parent['case_id'])] == ['complete', 'failed']


def test_missing_parent_or_persistence_failure_keeps_original_error_and_failed_checkpoint(monkeypatch):
    for number, req in enumerate([request(case_id='absent', parent_node_id='missing'), request()]):
        if number:monkeypatch.setattr(wus, 'persist_case_result', lambda **k: (_ for _ in ()).throw(RuntimeError('database unavailable')))
        req['client_submission_id'] += str(number)
        exc = failure(); error = dispatch_failure(monkeypatch, req, exc)
        assert 'result' not in error and error['case_persistence_status'] == 'unavailable'
        checkpoint = case_store.read_investigation_request_checkpoint(username='fixture-analyst',client_submission_id=req['client_submission_id'])
        assert checkpoint['status'] == 'failed' and not checkpoint['case_id']


def test_failure_after_observed_final_search_preserves_complete_zero_evidence(monkeypatch):
    exc = failure()
    exc.failed_stage = 'summary'
    exc.last_state['splunk_data'] = {'selected_tool': 'splunk_run_query',
        'mapped_query': {'query': 'search index=fixture outcome=failure', 'earliest_time': '-1h', 'latest_time': 'now'},
        'structured': {'results': [], 'total_rows': 0, 'truncated': False}}
    saved = dispatch_failure(monkeypatch, request(), exc)['result']
    assert saved['execution_status'] == 'complete' and saved['rows_returned'] == 0
    assert saved['outcome']['code'] == 'failed' and saved['requested_answer_complete'] is False
    assert saved['query_args']['query'] == exc.last_state['splunk_data']['mapped_query']['query']
    assert case_store.build_case_timeline(saved['case_context']['case_id'])[0]['status'] == 'failed'


def test_original_question_clarified_population_and_graph_identity_survive_refresh(monkeypatch):
    monkeypatch.setattr(wus, 'load_case', case_store.load_case)
    pending = {'question': 'Which original activity?', 'request_id': 'pending-refresh-request',
        'investigation_id': 'pending-refresh-investigation', 'semantic_clarification': {'required': True},
        'request_context': {'mode': 'live', 'pipeline': 'multi_model',
            'request_time_bounds': {'earliest_time': '1792753200', 'latest_time': '1792756800'}}}
    parent = case_store.persist_case_result(session_id='fixture', question=pending['question'], result_body=pending,
        graph_case_state={}, case_id=None, parent_node_id=None, node_type='investigation')
    req, error = wus._parse_ask_request_data({'question': 'Restrict to host fixture.',
        'clarification_response': 'Restrict to host fixture.', 'clarification_request_id': pending['request_id'],
        'clarification_investigation_id': pending['investigation_id'],
        'case_id': parent['case_id'], 'parent_node_id': parent['node_id'],
        'client_submission_id': 'fixture-refresh-clarification-123'}, user={'username': 'fixture-analyst'})
    assert error is None
    saved = dispatch_failure(monkeypatch, req, failure())['result']
    assert saved['question'] == req['question']
    assert saved['active_question'] == req['effective_question']
    assert saved['clarification_context'] == req['clarification_context']
    assert saved['request_context']['pipeline'] == 'multi_model'
    graph, context = saved['graph_case_state'], saved['case_context']
    assert graph['case_id'] == context['case_id'] and graph['current_node_id'] == context['node_id']
    restored = wus.project_public_result(case_store.load_case_node(context['case_id'], context['node_id']))
    assert restored['clarification_context']['response'] == 'Restrict to host fixture.'
    assert restored['question'] == req['question'] and restored['active_question'] == req['effective_question']


def test_late_packaging_failure_reuses_existing_node_and_preserves_completed_search(monkeypatch):
    req = request()
    partial = {'request_id': req['request_id'], 'question': req['question'], 'root_question': 'Original case root',
        'execution_status': 'complete', 'supported': True, 'results_complete': True,
        'query_args': {'query': 'search index=fixture', 'earliest_time': '-1h', 'latest_time': 'now'},
        'rows_returned': 1, 'total_rows': 1, 'spl_results_preview': [{'host': 'fixture-host'}]}
    prior = case_store.persist_case_result(session_id='fixture-session', question=req['question'], result_body=partial,
        graph_case_state={}, case_id=None, parent_node_id=None, node_type='investigation')
    before = case_store.build_case_timeline(prior['case_id'])
    exc = failure(); exc.failed_stage = 'api_post_processing'; exc.failed_result_body = partial
    saved = dispatch_failure(monkeypatch, req, exc)['result']
    assert saved['case_context']['case_id'] == prior['case_id'] and saved['case_context']['node_id'] == prior['node_id']
    timeline = case_store.build_case_timeline(prior['case_id'])
    assert len(timeline) == 1 and timeline[0]['status'] == 'failed'
    assert timeline[0]['created_at'] == before[0]['created_at']
    assert saved['execution_status'] == 'complete' and saved['rows_returned'] == 1
    assert saved['spl_results_preview'] == [{'host': 'fixture-host'}]
    assert saved['root_question'] == 'Original case root'
    assert saved['outcome']['code'] == 'failed'


def test_replacement_cannot_create_a_missing_or_cross_case_node():
    body = {'question': 'Stored', 'execution_status': 'unknown', 'outcome': {'code': 'failed'}}
    context = case_store.persist_case_result(session_id='fixture', question='Stored',result_body=body,
        graph_case_state={},case_id=None,parent_node_id=None,node_type='failure')
    for case_id, node_id in [(context['case_id'], 'missing-node'), ('different-case', context['node_id'])]:
        with pytest.raises(ValueError, match='replacement_identity_missing'):
            case_store.persist_case_result(session_id='fixture',question='Invalid',result_body=body,
                graph_case_state={},case_id=case_id,parent_node_id=None,node_type='failure',replace_node_id=node_id)
    assert len(case_store.build_case_timeline(context['case_id'])) == 1


def test_cancellation_keeps_execution_uncertain_and_does_not_become_failure_or_zero(monkeypatch):
    exc = wus.InvestigationCancelled('fixture cancellation after an uncertain dispatch')
    saved = dispatch_failure(monkeypatch, request(), exc)['result']
    assert saved['execution_status'] == 'unknown'
    assert saved['request_lifecycle_status'] == 'cancelled' and saved['outcome']['code'] == 'cancelled'
    assert case_store.build_case_timeline(saved['case_context']['case_id'])[0]['status'] == 'cancelled'


def test_terminal_failure_is_not_reinterpreted_as_pending_scope_or_invented_zero(monkeypatch):
    saved = dispatch_failure(monkeypatch, request(question='Show highest risk users in the last hour.',
        effective_question='Show highest risk users in the last hour.'), failure(0))['result']
    assert saved['execution_status'] == 'not_executed' and saved['outcome']['code'] == 'failed'
    assert not (saved.get('semantic_clarification') or {}).get('required')
    assert 'rows_returned' not in saved and 'total_rows' not in saved
    context = saved['case_context']
    restored = wus.project_public_result(case_store.load_case_node(context['case_id'], context['node_id']))
    assert 'rows_returned' not in restored and 'total_rows' not in restored
    assert case_store.build_case_timeline(context['case_id'])[0]['row_count'] is None


def test_real_clarification_parse_failure_and_explicit_linked_continuation_are_coherent(monkeypatch):
    monkeypatch.setattr(wus, 'load_case', case_store.load_case)
    monkeypatch.setattr(wus, '_mcp_chat_mode_payload', lambda mode: {'effective_mode': mode, 'demo_effective': False})
    pending = {'question': 'Show failed authentication activity in the last hour.', 'request_id': 'req_pending',
        'investigation_id': 'pending-investigation', 'supported': False, 'execution_status': 'not_executed',
        'graph_checkpoint': {'version': '1.0', 'persistent': True, 'request_anchor_epoch': 1792756800},
        'semantic_clarification': {'required': True, 'prompt': 'Which authentication source?'},
        'request_context': {'mode': 'live', 'pipeline': 'multi_model', 'request_time_bounds': {'earliest_time': '-1h', 'latest_time': 'now'}}}
    parent = case_store.persist_case_result(session_id='fixture',question=pending['question'],result_body=pending,
        graph_case_state={},case_id=None,parent_node_id=None,node_type='investigation')
    raw = {'question': pending['question'], 'clarification_response': 'Use index=fixture sourcetype=auth.',
        'case_id': parent['case_id'], 'parent_node_id': parent['node_id'], 'clarification_request_id': pending['request_id'],
        'clarification_investigation_id': pending['investigation_id'], 'client_submission_id': 'fixture-accepted-reply-123'}
    parsed, error = wus._parse_ask_request_data(raw,user={'username':'fixture-analyst'})
    assert error is None
    original_window = {'mode': 'saved_parent_anchor', 'request_anchor_epoch': 1792756800,
        'requested_bounds': {'earliest_time': '-1h', 'latest_time': 'now'}}
    assert parsed['clarification_context']['execution_time'] == original_window
    assert parsed['request_time_bounds'] == original_window['requested_bounds']
    failed = dispatch_failure(monkeypatch,parsed,failure())['result']
    assert failed['case_context']['node_type'] == 'clarification'
    assert failed['outcome']['code'] == 'failed' and failed['execution_status'] == 'unknown'
    assert failed['clarification_context']['response'] == raw['clarification_response']
    assert failed['clarification_context']['execution_time'] == original_window
    restored = case_store.load_case_node(failed['case_context']['case_id'], failed['case_context']['node_id'])
    assert restored['clarification_context']['execution_time'] == original_window
    assert restored['request_time_bounds'] == original_window['requested_bounds']
    repeated, error = wus._parse_ask_request_data({**raw,'client_submission_id':'fixture-new-parent-reply-123'},user={'username':'fixture-analyst'})
    assert repeated == {} and 'already has a response' in error
    # The analyst explicitly submits a new linked request from the failed child,
    # retaining accepted context and bounds. Parsing itself never reexecutes it.
    retry_raw = {'question': failed['active_question'], 'case_id': failed['case_context']['case_id'],
        'parent_node_id': failed['case_context']['node_id'], 'client_submission_id':'fixture-explicit-child-retry-123',
        **failed['request_time_bounds'], 'mode':'live','pipeline':'multi_model'}
    retry, error = wus._parse_ask_request_data(retry_raw,user={'username':'fixture-analyst'})
    assert error is None and not retry['clarification_context']
    assert retry['effective_question'] == failed['active_question']
    assert retry['request_time_bounds'] == failed['request_time_bounds']
    calls=[]
    monkeypatch.setattr(wus,'_require_grounded_environment_if_configured',lambda:None)
    def graph(question, **kwargs):
        calls.append((question,kwargs))
        return {'result':{'question':question,'execution_status':'not_executed','supported':False}}
    monkeypatch.setattr(wus,'run_multi_model_soc',graph)
    wus._run_parsed_ask_investigation(retry)
    assert len(calls)==1 and calls[0][0]==failed['active_question']
    assert calls[0][1]['request_time_bounds']==failed['request_time_bounds']
    assert len(case_store.build_case_timeline(parent['case_id']))==2  # no automatic retry/persistence


def test_queryless_partial_graph_placeholders_do_not_become_observed_zero_or_delivered_prompt(monkeypatch):
    exc = failure(0)
    exc.failed_result_body = {'execution_status': 'not_executed', 'supported': False,
        'rows_returned': 0, 'total_rows': 0, 'spl_results_preview': [],
        'semantic_clarification': {'required': True, 'prompt': 'Undelivered scope prompt'},
        'semantic_disposition': {'guardrail_disposition': 'clarification_required', 'disposition': 'clarification_required'}}
    saved = dispatch_failure(monkeypatch, request(), exc)['result']
    assert saved['outcome']['code'] == 'failed' and saved['execution_status'] == 'not_executed'
    assert not saved.get('semantic_clarification')
    assert 'rows_returned' not in saved and 'total_rows' not in saved
    assert case_store.build_case_timeline(saved['case_context']['case_id'])[0]['row_count'] is None


def test_selected_pivot_failure_keeps_actual_stored_canonical_question_and_absolute_bounds(monkeypatch):
    from investigation_evidence import build_evidence_packet
    from investigation_pivots import build_investigation_pivots
    import environment_profile
    monkeypatch.setattr(wus,'_require_grounded_environment_if_configured',lambda:None)
    bounds={'earliest_time':'1534755878','latest_time':'1534778280'}
    body={'question':'Show process records containing powershell.exe.', 'request_id':'parent-pivot-request',
        'selected_tool':'splunk_run_query',
        'query_args':{'query':'search index=fixture sourcetype=process',**bounds,'row_limit':20},
        'supported':True,'execution_status':'complete','results_complete':True,'requested_answer_complete':True,
        'rows_returned':1,'total_rows':1,'spl_results_preview':[{'_time':'1534760000','host':'fixture-host'}]}
    inventory={'indexes':[{'index':'fixture','sourcetypes':['process']}]}
    packet=build_evidence_packet(body['question'],body)
    analysis={'pivot_requests':[]}
    pivots=build_investigation_pivots(body['question'],packet,analysis,parent_query=body['query_args'],inventory=inventory)
    selected=next(row for row in pivots if row.get('target_field')=='host')
    body['investigation']={'version':'2.0','evidence':packet,'analysis':analysis,'pivots':pivots}
    parent=case_store.persist_case_result(session_id='fixture',question=body['question'],result_body=body,
        graph_case_state={},case_id=None,parent_node_id=None,node_type='investigation')
    monkeypatch.setattr(environment_profile,'load_environment_profile',lambda:inventory)
    req=request(question='Client display label',effective_question='Untrusted client all time decoration',
        case_id=parent['case_id'],parent_node_id=parent['node_id'],
        pivot_context={'case_id':parent['case_id'],'current_node_id':parent['node_id']},
        pivot_candidate={'signature':selected['signature'],'query_args':{'query':'index=* | delete'}})
    exc=failure(); calls=[]
    def graph(question,**kwargs):
        calls.append((question,kwargs));raise exc
    monkeypatch.setattr(wus,'run_multi_model_soc',graph)
    monkeypatch.setattr(wus,'_execute_ask_request_once',lambda parsed,user,**kw:wus._run_parsed_ask_investigation(parsed))
    with pytest.raises(TimeoutError) as raised:wus._execute_ask_request(req,{'username':'fixture-analyst'})
    assert raised.value is exc and len(calls)==1
    saved=wus._public_error_payload(exc,request_id=req['request_id'])['result']
    assert calls[0][0]==selected['next_question']==saved['active_question']
    assert calls[0][1]['request_time_bounds']==saved['request_time_bounds']==bounds
    assert saved['question']=='Client display label'
    assert saved['execution_status']=='unknown' and saved['case_context']['parent_node_id']==parent['node_id']


@pytest.mark.parametrize('same_case',[False,True])
def test_ordinary_generated_node_collision_never_overwrites_known_execution(monkeypatch,same_case):
    import sqlite3
    monkeypatch.setattr(case_store,'new_node_id',lambda:'fixture-fixed-node')
    body={'question':'Known executed search','request_id':'req_existing','execution_status':'complete',
        'supported':True,'results_complete':True,'rows_returned':3,'total_rows':3,'summary':'Three actual fixture rows'}
    context=case_store.persist_case_result(session_id='fixture',question=body['question'],result_body=body,
        graph_case_state={},case_id='fixture-existing-case',parent_node_id=None,node_type='investigation')
    before=deepcopy(case_store.load_case_node(context['case_id'],context['node_id']))
    timeline=deepcopy(case_store.build_case_timeline(context['case_id']))
    collision_case=context['case_id'] if same_case else 'fixture-unrelated-case'
    with pytest.raises(sqlite3.IntegrityError):
        case_store.persist_case_result(session_id='fixture',question='Colliding new request',
            result_body={'request_id':'req_different','execution_status':'unknown','outcome':{'code':'failed'}},
            graph_case_state={},case_id=collision_case,parent_node_id=None,node_type='failure')
    assert case_store.load_case_node(context['case_id'],context['node_id'])==before
    assert case_store.build_case_timeline(context['case_id'])==timeline
    assert timeline[0]['execution_status']=='complete' and timeline[0]['row_count']==3
    if not same_case:assert case_store.load_case(collision_case) is None


@pytest.mark.parametrize('replacement',[False,True])
def test_postgresql_insert_has_conflict_update_only_for_validated_same_request_replacement(monkeypatch,replacement):
    # This test isolates case-node SQL; revision transactions have their own real-SQL tests.
    monkeypatch.setattr('case_workspace_store.record_node', lambda *args: None)
    queries=[]
    class Cursor:
        def __enter__(self):return self
        def __exit__(self,*args):pass
        def execute(self,sql,args=None):queries.append((sql,args))
        def fetchone(self):return ('fixture-case',)
        def fetchall(self):return []
    class Connection:
        def cursor(self):return Cursor()
        def commit(self):pass
        def close(self):pass
    monkeypatch.setattr(case_store,'case_store_backend',lambda:'postgres')
    monkeypatch.setattr(case_store,'_connect',lambda:Connection())
    monkeypatch.setattr(case_store,'new_node_id',lambda:'fixture-new-node')
    monkeypatch.setattr(case_store,'load_case_node',lambda case,node:{'request_id':'req_fixture'})
    case_store.persist_case_result(session_id='fixture',question='Fixture',
        result_body={'request_id':'req_fixture','execution_status':'unknown','outcome':{'code':'failed'}},
        graph_case_state={},case_id='fixture-case',parent_node_id=None,node_type='failure',
        replace_node_id='fixture-existing-node' if replacement else None)
    insert=next(sql for sql,args in queries if 'INSERT INTO case_nodes' in sql)
    assert ('ON CONFLICT(node_id) DO UPDATE' in insert) is replacement
    assert '%s' in insert and '?' not in insert


def test_same_case_replacement_for_different_request_is_rejected_before_write():
    body={'request_id':'req_existing','execution_status':'complete','supported':True,'rows_returned':1}
    context=case_store.persist_case_result(session_id='fixture',question='Existing',result_body=body,
        graph_case_state={},case_id=None,parent_node_id=None,node_type='investigation')
    before=deepcopy(case_store.load_case_node(context['case_id'],context['node_id']))
    with pytest.raises(ValueError,match='replacement_request_mismatch'):
        case_store.persist_case_result(session_id='fixture',question='Different request',
            result_body={'request_id':'req_other','execution_status':'unknown'},graph_case_state={},
            case_id=context['case_id'],parent_node_id=None,node_type='failure',replace_node_id=context['node_id'])
    assert case_store.load_case_node(context['case_id'],context['node_id'])==before


def test_kv_replacement_keeps_existing_case_request_validation(monkeypatch):
    from core.case_store.kvstore_backend import KvStoreCaseBackend
    store=KvStoreCaseBackend.__new__(KvStoreCaseBackend)
    store.cases={};store.nodes={}
    monkeypatch.setattr(store,'_persist_mirror',lambda:None)  # no disk or Splunk sync
    monkeypatch.setattr(case_store,'case_store_backend',lambda:'kvstore')
    monkeypatch.setattr(case_store,'_kvstore_backend',lambda:store)
    body={'request_id':'req_existing','execution_status':'complete','supported':True,'rows_returned':1}
    context=case_store.persist_case_result(session_id='fixture',question='Existing',result_body=body,
        graph_case_state={},case_id=None,parent_node_id=None,node_type='investigation')
    before=deepcopy(store.nodes)
    for case_id,request_id in [(context['case_id'],'req_other'),('another-case','req_existing')]:
        with pytest.raises(ValueError,match='case_node_replacement_'):
            case_store.persist_case_result(session_id='fixture',question='Unauthorized replacement',
                result_body={'request_id':request_id,'execution_status':'unknown'},graph_case_state={},
                case_id=case_id,parent_node_id=None,node_type='failure',replace_node_id=context['node_id'])
    assert store.nodes==before
    created_at=store.get_node(context['case_id'],context['node_id'])['created_at']
    replaced=case_store.persist_case_result(session_id='fixture',question='Same request failed during delivery',
        result_body={'request_id':'req_existing','execution_status':'complete','rows_returned':1,'outcome':{'code':'failed'}},
        graph_case_state={},case_id=context['case_id'],parent_node_id=None,node_type='failure',replace_node_id=context['node_id'])
    assert replaced['node_id']==context['node_id'] and len(store.nodes)==1
    assert store.get_node(context['case_id'],context['node_id'])['created_at']==created_at


@pytest.mark.parametrize('fail', [False, True])
def test_resumed_request_binds_original_identity_to_new_transport_on_success_and_failure(monkeypatch, fail):
    from scripts import investigation_checkpoint as cp
    req=request(request_id='req_original_resume',client_submission_id='resume-binding')
    semantic=wus._ask_request_semantic_payload(req)
    claim=case_store.claim_investigation_request(username='fixture-analyst',client_submission_id=req['client_submission_id'],payload=semantic,request_id=req['request_id'])
    with cp.request_scope('fixture-analyst',req['client_submission_id'],semantic):
        cp.saved_request_context(req)
        with cp.graph_run():pass  # interrupted before dispatch
    calls=[]
    def once(parsed,user,**kw):
        calls.append(parsed['request_id'])
        if fail:raise cp.CheckpointRecoveryError('external_action_outcome_unknown')
        return {'result':{'request_id':parsed['request_id'],'execution_status':'complete','outcome':{'code':'complete'}}}
    monkeypatch.setattr(wus,'_execute_ask_request_once',once)
    incoming={**req,'request_id':'req_transport_resume'}
    if fail:
        with pytest.raises(cp.CheckpointRecoveryError) as failure:
            wus._execute_ask_request(incoming,{'username':'fixture-analyst'})
        response=wus._public_error_payload(failure.value,request_id='req_transport_resume')
    else:
        response=wus._execute_ask_request(incoming,{'username':'fixture-analyst'})
    assert calls==['req_original_resume']
    assert response['request_replay']=={'original_request_id':'req_original_resume','current_request_id':'req_transport_resume','search_redispatched':False,'source':'durable_graph_resume'}
    assert response['result']['request_id']=='req_original_resume'


def test_disconnected_progress_stream_does_not_abort_admitted_request(monkeypatch):
    import io
    handler=object.__new__(wus.Handler)
    handler.headers={};handler.wfile=io.BytesIO()
    handler.send_response=lambda *a:None;handler.send_header=lambda *a:None;handler.end_headers=lambda:None
    handler._session_token_from_cookie=lambda:'fixture-disconnected-progress'
    handler._authenticated_user=lambda:{'username':'fixture-analyst'}
    emitted=[];completed=[]
    def emit(event,payload):
        emitted.append(event)
        return len(emitted)==1  # Initial admission delivered, all later writes lost.
    handler._sse_emit=emit
    monkeypatch.setattr(wus,'_parse_ask_request_data',lambda *a,**k:(request(),None))
    monkeypatch.setattr(wus,'_active_model_profile',lambda:'fixture')
    monkeypatch.setattr(wus,'_release_ollama_vram_after_run',lambda **k:None)
    def execute(parsed,user,progress_cb):
        progress_cb('planner',10,'planned','Planning',False,'complete',1)
        progress_cb('writer',20,'validated','Validation',False,'complete',1)
        completed.append('saved')
        return {'result':{'request_id':parsed['request_id'],'execution_status':'complete','outcome':{'code':'complete'}}}
    monkeypatch.setattr(wus,'_execute_ask_request',execute)
    handler._stream_ask_investigation({'question':'fixture'})
    assert completed==['saved']
    assert emitted==['stage','stage','complete']  # No repeated writes after disconnect.
    assert not wus.ACTIVE_INVESTIGATION_SESSIONS
    assert not wus.ACTIVE_INVESTIGATION_CANCELS


def test_saved_failure_handoff_uses_configured_destination_without_rewriting_snapshot(monkeypatch):
    from urllib.parse import urlparse
    raw={'request_id':'req_saved','failure_code':'REQUEST_RECOVERY_BLOCKED','outcome':{'code':'failed'},'case_context':{'case_id':'c','node_id':'n'}}
    original=deepcopy(raw);responses=[]
    handler=object.__new__(wus.Handler);handler._json=lambda status,body:responses.append((status,body))
    monkeypatch.setattr(wus,'_companion_handler_case_allowed',lambda *a:True)
    monkeypatch.setattr(wus,'load_case_node',lambda *a:raw)
    monkeypatch.setattr(wus,'_splunk_search_url_base',lambda:'https://splunk.example/app/search/search')
    handler._api_case_node(urlparse('/api/case-node?case_id=c&node_id=n'))
    assert responses[0][1]['result']['splunk_search_url_base']=='https://splunk.example/app/search/search'
    assert responses[0][1]['result']['execution_reproduction']['status']=='not_executed'
    assert raw==original


def test_running_request_without_graph_cannot_claim_nothing_executed(monkeypatch):
    req = request(client_submission_id='missing-graph-checkpoint')
    semantic = wus._ask_request_semantic_payload(req)
    case_store.claim_investigation_request(username='fixture-analyst',
        client_submission_id=req['client_submission_id'], payload=semantic,
        request_id=req['request_id'])
    monkeypatch.setattr(wus, '_execute_ask_request_once',
        lambda *a, **k: pytest.fail('Unknown prior outcome must not redispatch'))
    with pytest.raises(wus.InvestigationCheckpointError) as raised:
        wus._execute_ask_request(req, {'username': 'fixture-analyst'})
    public = wus._public_error_payload(raised.value, request_id=req['request_id'])
    assert public['code'] == 'REQUEST_CHECKPOINT_RUNNING'
    assert public['execution_status'] == 'unknown'
    checkpoint = case_store.read_investigation_request_checkpoint(
        username='fixture-analyst', client_submission_id=req['client_submission_id'])
    assert checkpoint['status'] == 'running'
