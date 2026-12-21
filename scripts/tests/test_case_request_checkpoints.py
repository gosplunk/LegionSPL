"""Durable admission/replay; interrupted or terminal work is never reclaimed."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
from pathlib import Path
from unittest.mock import patch

import pytest

import case_store as store

PAYLOAD={'question':'Show failed authentication activity in the last hour','mode':'live',
         'pipeline':'multi_model','request_time_bounds':{'earliest_time':'-1h','latest_time':'now'}}


class PgCursor:
    """DB-API dialect fixture; no PostgreSQL service is contacted."""
    def __init__(self,conn):self.cursor=conn.cursor()
    def __enter__(self):return self
    def __exit__(self,*_args):self.cursor.close()
    def execute(self,sql,args=()):return self.cursor.execute(sql.replace('%s','?').replace(' FOR UPDATE',''),args)
    def fetchone(self):return self.cursor.fetchone()
    def fetchall(self):return self.cursor.fetchall()
    @property
    def rowcount(self):return self.cursor.rowcount


class PgConnection:
    def __init__(self,conn):self.conn=conn
    def cursor(self):return PgCursor(self.conn)
    def commit(self):self.conn.commit()
    def rollback(self):self.conn.rollback()
    def close(self):self.conn.close()


@pytest.fixture(params=['sqlite','postgres'])
def backend(tmp_path,monkeypatch,request):
    monkeypatch.setattr(store,'CASE_ROOT',tmp_path)
    monkeypatch.setattr(store,'SQLITE_CASE_DB_PATH',tmp_path/'cases.sqlite3')
    monkeypatch.setattr(store,'case_store_backend',lambda:request.param)
    if request.param=='postgres':
        def connect():
            conn=PgConnection(store._sqlite_connect())
            store._ensure_postgres_schema(conn)
            return conn
        monkeypatch.setattr(store,'_postgres_connect',connect)
    return request.param


def claim(user='alice',submission='submission-1',payload=None):
    return store.claim_investigation_request(username=user,client_submission_id=submission,
        payload=deepcopy(PAYLOAD if payload is None else payload),request_id='request-original')


def finish(token,*,response=None,**kwargs):
    return store.finish_investigation_request(username='alice',client_submission_id='submission-1',
        claim_token=token,response={'result':{'execution_status':'complete','rows_returned':0}} if response is None else response,**kwargs)


def test_claim_run_complete_replay_is_durable_and_does_not_expose_owner(backend):
    fresh=claim();assert fresh['status']=='new' and fresh['dispatch_allowed']
    token=fresh['claim_token']
    pending=claim();assert pending['status']=='running' and not pending['dispatch_allowed']
    assert 'claim_token' not in pending
    body={'request_id':'request-original','result':{'execution_status':'complete','rows_returned':0}}
    terminal=finish(token,response=body,case_id='case-1',node_id='node-1')
    assert terminal['status']=='completed' and terminal['response']==body
    assert terminal['case_id']=='case-1' and terminal['node_id']=='node-1'
    repeated=claim()
    assert repeated['status']=='completed' and repeated['response']==body
    assert not repeated['dispatch_allowed'] and 'claim_token' not in repeated and 'owner_token' not in repeated
    read=store.read_investigation_request_checkpoint(username='alice',client_submission_id='submission-1')
    assert read==repeated
    assert read['payload_sha256']==store.investigation_request_digest(PAYLOAD)
    assert 'question' not in read and 'owner_token' not in read and 'claim_token' not in read
    repeated['response']['result']['rows_returned']=999
    assert claim()['response']==body # Each replay is decoded independently.


def test_digest_uses_canonical_semantic_json_without_type_coercion():
    assert store.investigation_request_digest({'b':[1,2],'a':'x'})==store.investigation_request_digest({'a':'x','b':(1,2)})
    assert store.investigation_request_digest({'a':True})!=store.investigation_request_digest({'a':1})
    assert store.investigation_request_digest({'a':None})!=store.investigation_request_digest({})
    for invalid in [{'x':float('nan')},{1:'not a JSON object key'},{'x':object()}]:
        with pytest.raises(ValueError):store.investigation_request_digest(invalid)


def test_same_submission_with_changed_scope_or_question_is_conflict_not_replay(backend):
    claim()
    changed=deepcopy(PAYLOAD);changed['request_time_bounds']['earliest_time']='-24h'
    conflict=claim(payload=changed)
    assert conflict['status']=='conflict' and not conflict['dispatch_allowed']
    assert 'response' not in conflict and 'claim_token' not in conflict
    assert claim()['status']=='running'


def test_authenticated_principals_do_not_share_submission_state(backend):
    a=claim();b=claim(user='bob')
    assert a['status']==b['status']=='new' and a['claim_token']!=b['claim_token']
    assert store.read_investigation_request_checkpoint(username='charlie',client_submission_id='submission-1')['status']=='missing'
    wrong=store.finish_investigation_request(username='bob',client_submission_id='submission-1',
        claim_token=a['claim_token'],response={'private':'alice'})
    assert wrong['status']=='conflict' and 'response' not in wrong
    assert claim(user='bob')['status']=='running'


def test_only_one_concurrent_claim_can_dispatch(backend):
    with ThreadPoolExecutor(max_workers=12) as workers:
        results=list(workers.map(lambda _:claim(),range(24)))
    assert sum(r['status']=='new' for r in results)==1
    assert sum(r['dispatch_allowed'] for r in results)==1
    assert all(r['status'] in {'new','running'} for r in results),results


def test_failed_request_is_terminal_even_when_execution_was_uncertain(backend):
    fresh=claim()
    terminal=store.finish_investigation_request(username='alice',client_submission_id='submission-1',
        claim_token=fresh['claim_token'],status='failed',error_code='worker_interrupted')
    assert terminal['status']=='failed' and terminal['http_status']==500
    assert terminal['error_code']=='worker_interrupted' and not terminal['dispatch_allowed']
    assert claim()['status']=='failed' and not claim()['dispatch_allowed']
    # A stale success callback cannot replace the persisted terminal failure.
    assert finish(fresh['claim_token'])['status']=='failed'


def test_completed_response_cannot_be_replaced_by_late_failure(backend):
    fresh=claim();finish(fresh['claim_token'],response={'answer':'original'})
    later=store.finish_investigation_request(username='alice',client_submission_id='submission-1',
        claim_token=fresh['claim_token'],status='failed',error_code='delivery_disconnected')
    assert later['status']=='completed' and later['response']=={'answer':'original'}
    assert claim()['response']=={'answer':'original'}


def test_running_request_has_no_expiry_takeover_or_automatic_redispatch(backend):
    with patch('case_store.time.time',return_value=10):claim()
    with patch('case_store.time.time',return_value=10**10):result=claim()
    assert result['status']=='running' and not result['dispatch_allowed']
    assert result['created_at']==10


@pytest.mark.parametrize('submission',[None,''])
def test_missing_id_preserves_legacy_path_without_storage_or_backend_access(submission):
    with patch('case_store._connect',side_effect=AssertionError('legacy must not access storage')), \
         patch('case_store.case_store_backend',side_effect=AssertionError('legacy must not inspect backend')):
        assert store.claim_investigation_request(username='',client_submission_id=submission,payload={})=={'status':'legacy','dispatch_allowed':True}
        assert store.read_investigation_request_checkpoint(username='',client_submission_id=submission)['status']=='legacy'


@pytest.mark.parametrize('submission',[False,0,{},'id with spaces','x'*129])
def test_malformed_real_id_is_not_silently_treated_as_legacy(submission):
    with pytest.raises(ValueError):store.claim_investigation_request(username='alice',client_submission_id=submission,payload={})


def test_kv_mirror_has_no_atomic_claim_and_never_silently_falls_back():
    with patch('case_store.case_store_backend',return_value='kvstore'), \
         patch('case_store._connect',side_effect=AssertionError('no SQLite fallback')):
        result=claim()
        assert result['status']=='unavailable' and not result['dispatch_allowed']
        assert result['reason']=='request_checkpoint_backend_not_atomic'


def test_store_failure_cannot_enable_dispatch_or_expose_connection_secrets():
    with patch('case_store.case_store_backend',return_value='postgres'), \
         patch('case_store._connect',side_effect=RuntimeError('password=PRIVATE')):
        result=claim()
    assert result['status']=='unavailable' and not result['dispatch_allowed']
    assert 'PRIVATE' not in json.dumps(result)


def test_terminal_replay_does_not_create_or_delete_existing_case_nodes(backend):
    # Use the real case SQL persistence on both DB-API fixtures.
    existing=store.persist_case_result(session_id='session',question='existing',
        result_body={'supported':True,'summary':'existing','rows_returned':1},graph_case_state={},
        case_id=None,parent_node_id=None,node_type='investigation')
    checkpoint=claim()
    child=store.persist_case_result(session_id='session',question=PAYLOAD['question'],
        result_body={'supported':True,'execution_status':'complete','results_complete':True,
                     'requested_answer_complete':True,'summary':'scoped zero','rows_returned':0},
        graph_case_state={},case_id=existing['case_id'],parent_node_id=existing['node_id'],node_type='investigation')
    finish(checkpoint['claim_token'],response={'case_context':child},case_id=child['case_id'],node_id=child['node_id'])
    before=store.load_case(child['case_id'])
    assert claim()['status']=='completed'
    after=store.load_case(child['case_id'])
    assert after==before
    assert len(store.build_case_timeline(existing['case_id']))==2


@pytest.mark.parametrize('result,expected',[
    ({'supported':False,'execution_status':'not_executed','semantic_clarification':{'required':True}},'clarification'),
    ({'supported':False,'execution_status':'not_executed','semantic_disposition':{'guardrail_disposition':'safety_block'}},'blocked'),
    ({'supported':True,'execution_status':'error'},'failed'),
    ({'supported':True,'execution_status':'incomplete'},'incomplete'),
    ({'supported':True,'execution_status':'complete','requested_answer_complete':False},'incomplete'),
    ({'supported':True,'execution_status':'complete','results_complete':True,'requested_answer_complete':True},'complete'),
    ({'supported':True,'execution_status':'not_executed'},'not_executed'),
    ({'supported':True,'execution_status':'cancelled'},'cancelled'),
])
def test_saved_case_and_timeline_status_distinguishes_actual_outcome(backend,result,expected):
    saved=store.persist_case_result(session_id='session',question='fixture',result_body=result,
        graph_case_state={},case_id=None,parent_node_id=None,node_type='investigation')
    assert store.load_case(saved['case_id'])['status']==expected
    timeline=store.build_case_timeline(saved['case_id'])
    assert timeline[0]['status']==expected and timeline[0]['execution_status']==result['execution_status']


def test_unknown_checkpoint_schema_cannot_authorize_an_implicit_retry(backend):
    claim()
    conn=store._sqlite_connect()
    conn.execute("UPDATE investigation_request_checkpoints SET schema_version='future'")
    conn.commit();conn.close()
    result=claim()
    assert result['status']=='unavailable' and not result['dispatch_allowed']
    assert result['reason']=='request_checkpoint_version_unsupported'


def test_corrupted_completed_response_is_terminal_not_new_work(backend):
    fresh=claim();finish(fresh['claim_token'])
    conn=store._sqlite_connect()
    conn.execute("UPDATE investigation_request_checkpoints SET response_json='{bad'")
    conn.commit();conn.close()
    result=claim()
    assert result['status']=='failed' and result['error_code']=='request_checkpoint_response_invalid'
    assert not result['dispatch_allowed'] and 'response' not in result


def test_additive_schema_keeps_preexisting_legacy_case(tmp_path,monkeypatch):
    import sqlite3
    path=tmp_path/'old.sqlite3'
    conn=sqlite3.connect(path)
    conn.execute('CREATE TABLE cases (case_id TEXT PRIMARY KEY,session_id TEXT,root_question TEXT,status TEXT,created_at INTEGER,updated_at INTEGER)')
    conn.execute('INSERT INTO cases VALUES (?,?,?,?,?,?)',('legacy','session','preserve me','complete',1,2))
    conn.commit();conn.close()
    monkeypatch.setattr(store,'CASE_ROOT',tmp_path)
    monkeypatch.setattr(store,'SQLITE_CASE_DB_PATH',path)
    monkeypatch.setattr(store,'case_store_backend',lambda:'sqlite')
    assert claim()['status']=='new'
    saved=store.load_case('legacy')
    assert saved['root_question']=='preserve me' and saved['status']=='complete' and saved['timeline']==[]
