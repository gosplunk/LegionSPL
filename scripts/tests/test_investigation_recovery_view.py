"""Durable recovery views and safe no-dispatch recovery (offline fixtures)."""
import hashlib
import sqlite3
import pytest
from langgraph.graph import StateGraph, START, END
from scripts import investigation_checkpoint as cp
from scripts import investigation_recovery as recovery

@pytest.fixture(autouse=True)
def private_root(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_GRAPH_CHECKPOINT_ROOT', str(tmp_path/'graphs'))
    monkeypatch.setattr(cp, '_compatibility_digest', lambda: 'old-policy')


def test_changed_runtime_before_any_external_intent_revalidates_without_erasing_checkpoint(monkeypatch):
    with cp.request_scope('alice', 'bound-empty', {'question':'q'}) as scope:
        cp.saved_request_context({'question':'q','request_id':'req_fixture'})
        with cp.graph_run() as run:
            builder=StateGraph(dict);builder.add_node('old_policy', lambda s:{'old_authority':True})
            builder.add_edge(START,'old_policy');builder.add_edge('old_policy',END)
            builder.compile(checkpointer=run.saver).invoke({'question':'q'},run.config,durability='sync')
            old_thread=run.config['configurable']['thread_id'];old_id=run.investigation_id
            old_count=run.conn.execute('SELECT count(*) FROM checkpoints').fetchone()[0]
        monkeypatch.setattr(cp,'_compatibility_digest',lambda:'new-policy')
        assert cp.recovery_available()
        with cp.graph_run() as run:
            assert run.investigation_id == old_id
            assert run.config['configurable']['thread_id'] != old_thread
            assert run.saver.get_tuple(run.config) is None  # Old authorization never reused.
            assert run.conn.execute('SELECT count(*) FROM checkpoints').fetchone()[0] == old_count
            assert run.conn.execute('SELECT reason FROM legion_recovery').fetchone()[0]=='runtime_changed_before_dispatch'


def test_runtime_guard_restores_completed_receipts_even_before_graph_context_enters(monkeypatch):
    with cp.request_scope('alice','completed-receipts',{'question':'q'}) as scope:
        cp.saved_request_context({'request_id':'req_receipts','question':'q'})
        with cp.graph_run() as run:
            run.operation('model',{'model':'saved-role'},lambda:{'value':{},'receipts':[{'role':'planner','model':'recorded-model','success':True}]})
            run.operation('mcp',{'query':'fixture'},lambda:{'value':[], 'receipts':[{'tool':'splunk_run_query','response_received':True,'status':'complete'}]})
        monkeypatch.setattr(cp,'_compatibility_digest',lambda:'new-policy')
        with pytest.raises(cp.CheckpointRecoveryError,match='runtime_changed') as failure:
            with cp.graph_run():pytest.fail('must not resume completed work under different policy')
        assert failure.value.failed_stage=='request_recovery'
        assert failure.value.actual_model_calls[0]['model']=='recorded-model'
        assert failure.value.actual_mcp_dispatches['total_dispatched']==1
        # No LangGraph state is required for ledger attribution.
        assert failure.value.recovery_snapshot['state']=={}


def test_read_view_requires_binding_and_does_not_modify_durable_file():
    with cp.request_scope('alice','read-only',{'question':'q'}) as scope:
        cp.saved_request_context({'request_id':'req_bound','question':'q'})
        with cp.graph_run():pass
        before=hashlib.sha256(scope['path'].read_bytes()).hexdigest()
        assert recovery.snapshot(scope['path'],request_id='req_other') is None
        assert recovery.snapshot(scope['path'],payload_sha256='other') is None
        saved=recovery.snapshot(scope['path'],request_id='req_bound')
        assert saved is not None
        assert hashlib.sha256(scope['path'].read_bytes()).hexdigest()==before
        result=recovery.result_view({'outcome':{'code':'failed'},'failure_code':'REQUEST_RECOVERY_BLOCKED'},saved)
        assert result['execution_status']=='not_executed'
        assert result['actual_model_call_count']==0
        assert result['request_recovery']['no_dispatch_proven']
        assert 'No search evidence was collected' in result['failure_message']
        assert 'rows_returned' not in result


def test_unknown_dispatch_never_becomes_zero_or_claims_evidence():
    saved={'parsed':{},'state':{},'investigation_id':'fixture','created_at':1,'execution_time':{},'checkpoint_id':None,
        'operations':[{'kind':'mcp','status':'started','started_at':1,'result':{}}]}
    view=recovery.result_view({'outcome':{'code':'failed'},'execution_status':'unknown'},saved)
    assert view['execution_status']=='unknown' and view['outcome']['code']=='failed'
    assert 'rows_returned' not in view and not view['request_recovery']['evidence_available']
    assert view['request_recovery']['unresolved_operations']==[{'kind':'mcp','started_at':1}]
    assert not view['request_recovery']['no_dispatch_proven']


def test_expired_undispatched_request_gets_recorded_unused_wall_time_without_moving_search_anchor():
    import time
    with cp.request_scope('alice','expired-no-dispatch',{'question':'q'}):
        cp.saved_request_context({'request_id':'req_expired','question':'q'})
        with cp.graph_run() as run:
            anchor=run.execution_anchor
            run.conn.execute('UPDATE legion_run SET created_at=?',(time.time()-3600,));run.conn.commit()
        with cp.graph_run() as run:
            assert run.execution_anchor==anchor
            assert run.conn.execute('SELECT reason FROM legion_recovery').fetchone()[0]=='deadline_expired_before_dispatch'
            assert run.operation('model',{'fixture':True},lambda:{'value':'first-dispatch'})=={'value':'first-dispatch'}
