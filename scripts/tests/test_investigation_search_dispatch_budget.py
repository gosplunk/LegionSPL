"""Real graph/action/transport boundary, independent of semantic approval.

Only the HTTP service boundary is replaced. An old unbounded helper must not
consume the final search, and durable recovery must never refund searches.
"""
import json
from unittest.mock import patch

import pytest
import httpx
from langgraph.graph import StateGraph, START, END
import langgraph_multi_model_soc as graph
import minimal_question_to_answer as transport
from playbook_observation import call_observed_node
from scripts import investigation_checkpoint as cp
from scripts.investigation_search_budget import (
    InvestigationSearchBudgetExceeded, authorized_answer_dispatch,
    configured_search_limit, investigation_search_budget,
)
from scripts.mcp_dispatch_ledger import tracked_mcp_dispatches


@pytest.fixture
def service(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_GRAPH_CHECKPOINT_ROOT', str(tmp_path/'graphs'))
    monkeypatch.setenv('AGTSMITH_MAX_EVIDENCE_QUERIES', '5')
    monkeypatch.setattr(cp, '_compatibility_digest', lambda: 'test-runtime')
    monkeypatch.setattr(transport, '_mcp_headers', lambda: {})
    calls = []
    def call(client, headers, payload):
        if payload['method'] == 'initialize':
            return 200, {}
        calls.append(payload['params']['arguments'])
        return 200, {'result': {'structuredContent': {'results': [], 'total_rows': 0, 'truncated': False}}}
    monkeypatch.setattr(transport, 'mcp_call', call)
    return calls


def query(n):
    return {'query': f'search index=fixture n={n} | head 1', 'earliest_time': '100', 'latest_time': '200', 'row_limit': 1}


def test_legacy_fanout_cannot_spend_answer_reservation_and_resume_does_not_refund(service, monkeypatch):
    crash = [True]
    def discovery(state):
        for n in range(104):
            try:
                transport.run_splunk_query_args(query(n), intent='field_strategy_verification')
            except InvestigationSearchBudgetExceeded:
                break
        return {'discovery_stopped': n}
    def answer(state):
        # This harness tests dispatch/persistence; product nodes enter this
        # scope only after their unchanged independent query authority check.
        with authorized_answer_dispatch():
            data = transport.run_splunk_query_args(query('answer'), intent='candidate_answer_search')
        if crash.pop() if crash else False:
            raise RuntimeError('worker_died_after_saved_answer_response')
        return {'output': {'supported': True, 'rows': data['structured']['results']}}
    def build(*, checkpointer=None):
        builder = StateGraph(dict)
        builder.add_node('discovery_step', lambda s: call_observed_node('discovery_step', discovery, s))
        builder.add_node('run_tool', lambda s: call_observed_node('run_tool', answer, s))
        builder.add_edge(START, 'discovery_step')
        builder.add_edge('discovery_step', 'run_tool')
        builder.add_edge('run_tool', END)
        return builder.compile(checkpointer=checkpointer)
    monkeypatch.setattr(graph, 'build_graph', build)
    with cp.request_scope('analyst', 'stable-submission', {'question': 'q'}):
        with pytest.raises(RuntimeError, match='worker_died') as caught:
            graph.run_multi_model_soc('q')
    assert len(service) == 5
    assert caught.value.search_dispatch_budget['used'] == 5
    assert caught.value.search_dispatch_budget['blocked_attempts'] == 1
    assert [r['graph_node'] for r in caught.value.actual_mcp_dispatches['calls']] == ['discovery_step']*4+['run_tool']
    # The failed discovery preflight did not create an unknown MCP operation;
    # the reserved answer actually dispatched and its saved response resumes.
    for _ in range(2):
        with cp.request_scope('analyst', 'stable-submission', {'question': 'q'}):
            result = graph.run_multi_model_soc('q')['result']
        assert result['supported'] is True
        assert result['search_dispatch_budget']['used'] == 5
        assert result['search_dispatch_budget']['remaining'] == 0
        assert result['actual_mcp_dispatches']['total_dispatched'] == 5
        assert len(service) == 5


def test_purpose_string_does_not_grant_answer_reservation(service):
    with investigation_search_budget() as budget, tracked_mcp_dispatches() as ledger:
        for n in range(4):
            transport.run_splunk_query_args(query(n))
        with pytest.raises(InvestigationSearchBudgetExceeded, match='answer_search_reserved'):
            transport.run_splunk_query_args(query('unverified'), intent='candidate_answer_search')
        with authorized_answer_dispatch():
            transport.run_splunk_query_args(query('answer'))
            with pytest.raises(InvestigationSearchBudgetExceeded, match='budget_exhausted'):
                transport.run_splunk_query_args(query('extra'))
    assert len(service) == ledger['total_dispatched'] == budget['used'] == 5


def test_new_investigation_does_not_inherit_parent_answer_authority(service, monkeypatch):
    monkeypatch.setenv('AGTSMITH_MAX_EVIDENCE_QUERIES', '1')
    with investigation_search_budget() as parent, authorized_answer_dispatch():
        with investigation_search_budget() as child:
            with pytest.raises(InvestigationSearchBudgetExceeded):
                transport.run_splunk_query_args(query('child'))
            assert child['used'] == 0
        transport.run_splunk_query_args(query('parent'))
    assert parent['used'] == len(service) == 1


@pytest.mark.parametrize('backend_status,correctable', [(400,True),(403,False),(503,False),(None,False)])
def test_failed_dispatch_receipt_survives_restart_and_only_explicit_query_rejection_allows_correction(
        service, monkeypatch, backend_status, correctable):
    attempts = []
    def rejected(client, headers, payload):
        if payload['method'] == 'initialize':
            return 200, {}
        attempts.append(payload['params']['arguments'])
        if backend_status is None:
            raise httpx.ReadTimeout('lost response')
        return 200, {'result': {'structuredContent': {'status_code': backend_status, 'error': 'query rejected'}}}
    with cp.request_scope('analyst', 'rejected-query', {'q': 'test'}), cp.graph_run() as run:
        with investigation_search_budget(), tracked_mcp_dispatches(), patch.object(transport, 'mcp_call', rejected):
            with authorized_answer_dispatch(), pytest.raises(Exception) as caught:
                transport.run_splunk_query_args(query('bad'))
        assert isinstance(caught.value, transport.MCPRequestTimeout if backend_status is None else transport.MCPToolExecutionError)
    with cp.request_scope('analyst', 'rejected-query', {'q': 'test'}), cp.graph_run() as run:
        receipts = run.receipts('mcp')
        assert len(receipts) == 1
        assert receipts[0]['status'] == ('outcome_unknown' if backend_status is None else 'backend_error')
        with investigation_search_budget(receipts) as budget, tracked_mcp_dispatches():
            with authorized_answer_dispatch():
                with pytest.raises(cp.CheckpointRecoveryError):
                    transport.run_splunk_query_args(query('bad'))
                if correctable:
                    transport.run_splunk_query_args(query('corrected'))
                    assert len(service) == 1 and budget['used'] == 2
                else:
                    with pytest.raises(cp.CheckpointRecoveryError, match='outcome_unknown'):
                        transport.run_splunk_query_args(query('corrected'))
                    assert not service and budget['used'] == 1
    assert len(attempts) == 1


@pytest.mark.parametrize('setting,expected', [('0',0),('5',5),('8',8),('100',32),('-1',0),('bad',5)])
def test_configured_scheduler_and_dispatch_limits_are_one_contract(monkeypatch, setting, expected):
    from semantic_candidate_select import new_query_budget, reserve_query
    monkeypatch.setenv('AGTSMITH_MAX_EVIDENCE_QUERIES', setting)
    assert configured_search_limit() == new_query_budget()['limit'] == expected
    budget = new_query_budget()
    for _ in range(expected):
        accepted, budget = reserve_query(budget, purpose='probe')
        assert accepted
    assert reserve_query(budget, purpose='extra')[0] is False
