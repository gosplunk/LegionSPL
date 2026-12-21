"""Independent process-death checks for the real durable LangGraph boundary.

Transport writes a private dispatch receipt; it never contacts services. These
tests establish storage/recovery behavior, not investigation semantic approval.
"""
import os
from pathlib import Path
import subprocess
import sys
import sqlite3
from typing import TypedDict

import pytest
from langgraph.graph import StateGraph, START, END

from scripts import investigation_checkpoint as cp


class RecoveryState(TypedDict, total=False):
    question: str
    rows: dict


def recovery_graph(saver, invoke):
    def search(state):
        _, rows = cp.durable_tool_call('splunk_run_query', {'query': 'search index=qa | head 1'}, 'qa', invoke)
        return {'rows': rows}
    graph = StateGraph(RecoveryState)
    graph.add_node('intake', lambda state: {'question': state['question']})
    graph.add_node('search', search)
    graph.add_edge(START, 'intake')
    graph.add_edge('intake', 'search')
    graph.add_edge('search', END)
    return graph.compile(checkpointer=saver)


CHILD = r'''
import os,sys
from pathlib import Path
from typing import TypedDict
from langgraph.graph import StateGraph, START, END
from scripts import investigation_checkpoint as cp
# Freeze only compatibility for the process-death experiment. Separate tests
# below verify the real signature, including private runtime settings.
cp._compatibility_digest=lambda:'qa-process-boundary-v1'
class State(TypedDict,total=False):
 question:str
 rows:dict
receipt=Path(sys.argv[1]); boundary=sys.argv[2]
def transport():
 with receipt.open('a') as out: out.write('dispatched\n');out.flush();os.fsync(out.fileno())
 if boundary=='before_response':os._exit(81)
 return {},{'results':[{'record_id':'independent-receipt'}]}
def search(state):
 _,rows=cp.durable_tool_call('splunk_run_query',{'query':'search index=qa | head 1'},'qa',transport)
 os._exit(82)
with cp.request_scope('qa-user','qa-process-death',{'q':'test'}),cp.graph_run() as run:
 graph=StateGraph(State);graph.add_node('intake',lambda state:{'question':state['question']});graph.add_node('search',search)
 graph.add_edge(START,'intake');graph.add_edge('intake','search');graph.add_edge('search',END)
 graph.compile(checkpointer=run.saver).invoke({'question':'test'},run.config,durability='sync')
'''


@pytest.mark.parametrize('boundary,exit_code', [('before_response',81), ('after_response',82)])
def test_actual_worker_death_releases_lock_and_never_repeats_dispatch(tmp_path, monkeypatch, boundary, exit_code):
    store = tmp_path / 'graphs'
    monkeypatch.setenv('AGTSMITH_GRAPH_CHECKPOINT_ROOT', str(store))
    monkeypatch.setattr(cp, '_compatibility_digest', lambda: 'qa-process-boundary-v1')
    receipt = tmp_path / 'dispatches.txt'
    child = subprocess.run([sys.executable, '-c', CHILD, str(receipt), boundary],
                           cwd=Path(__file__).resolve().parents[2], env=os.environ.copy(),
                           capture_output=True, text=True, timeout=20)
    assert child.returncode == exit_code, child.stderr
    assert receipt.read_text().splitlines() == ['dispatched']
    with cp.request_scope('qa-user', 'qa-process-death', {'q':'test'}), cp.graph_run() as run:
        assert cp.recovery_available()
        graph = recovery_graph(run.saver, lambda: pytest.fail('previous dispatch must never execute again'))
        assert graph.get_state(run.config).next == ('search',)
        if boundary == 'before_response':
            with pytest.raises(cp.CheckpointRecoveryError, match='external_action_outcome_unknown'):
                graph.invoke(None, run.config, durability='sync')
        else:
            result = graph.invoke(None, run.config, durability='sync')
            assert result['rows']['results'] == [{'record_id':'independent-receipt'}]
            assert run.replayed == [{'kind':'mcp', 'action_sha256': run.replayed[0]['action_sha256']}]
    assert receipt.read_text().splitlines() == ['dispatched']
    assert store.stat().st_mode & 0o777 == 0o700
    for path in store.iterdir():
        assert path.stat().st_mode & 0o077 == 0, path.name


def test_real_policy_signature_rejects_changed_role_setting_without_exposing_it(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_GRAPH_CHECKPOINT_ROOT', str(tmp_path / 'graphs'))
    monkeypatch.setenv('AGTSMITH_QA_POLICY_SENTINEL', 'private-prior-policy')
    with cp.request_scope('qa-user', 'policy-change', {'q':'test'}), cp.graph_run() as run:
        saved_identity = run.investigation_id
    monkeypatch.setenv('AGTSMITH_QA_POLICY_SENTINEL', 'private-new-policy')
    with cp.request_scope('qa-user', 'policy-change', {'q':'test'}):
        with pytest.raises(cp.CheckpointRecoveryError, match='runtime_changed') as failure:
            with cp.graph_run():
                pytest.fail('changed role policy must not recover old authority')
    assert 'private-prior-policy' not in str(failure.value)
    assert 'private-new-policy' not in str(failure.value)
    assert saved_identity not in str(failure.value)


def test_durable_receipts_are_not_shared_between_authenticated_principals(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_GRAPH_CHECKPOINT_ROOT', str(tmp_path / 'graphs'))
    dispatched = []
    for username in ('qa-alice', 'qa-bob', 'qa-alice'):
        with cp.request_scope(username, 'same-client-submission', {'q':'test'}), cp.graph_run() as run:
            receipt = run.operation('mcp', {'query':'same-query'},
                                    lambda: dispatched.append(username) or {'owner':username})
            assert receipt == {'owner':username}
    assert dispatched == ['qa-alice','qa-bob']


def test_delivery_recovery_lookup_failure_keeps_unknown_delivery_identity(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_GRAPH_CHECKPOINT_ROOT', str(tmp_path / 'graphs'))
    def interrupted_delivery():
        raise RuntimeError('worker lost after case persistence may have committed')
    with cp.request_scope('qa-user', 'delivery-lookup-failed', {'q':'test'}), cp.graph_run() as run:
        with pytest.raises(RuntimeError):
            run.operation('delivery', {'request_id':'req_01234567'}, interrupted_delivery)
    def unavailable_case_store():
        raise sqlite3.DatabaseError('private-backend-detail')
    with cp.request_scope('qa-user', 'delivery-lookup-failed', {'q':'test'}), cp.graph_run() as run:
        with pytest.raises(cp.CheckpointRecoveryError) as failure:
            run.operation('delivery', {'request_id':'req_01234567'},
                          lambda: pytest.fail('unknown delivery must never persist again'),
                          recover=unavailable_case_store)
    assert failure.value.action_kind == 'delivery'
    assert 'private-backend-detail' not in str(failure.value)
