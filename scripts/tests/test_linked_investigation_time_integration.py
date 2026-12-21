"""Real claim/delivery + graph + MCP normalization for delayed linked requests.

Only environment/model/network service boundaries use the independent native
corpus. Case SQL storage, server parsing and claims, durable graph checkpoints,
pivot resolution, semantic decisions, final SPL execution/decoding and response
delivery are production code. No expected answers enter model input.
"""
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timezone
from unittest.mock import patch
import sqlite3
import json
import time

import pytest

import case_store
import langgraph_multi_model_soc as graph
import minimal_question_to_answer as transport
import web_ui_server as web
from scripts import investigation_checkpoint as checkpoint
from scripts.inference_tasks import TASK_TRACKER
from scripts.tests.test_generic_investigation_discovery import (
    GenericNativeOracle, ORACLE_NOW, epoch, execute_small_spl,
)
from scripts.tests.test_clarification_outcome_selection import ConflictingOutcomeOracle, REPLY


USER = {'username': 'independent-linked-time-fixture', 'role': 'analyst'}
ROLLING = {'earliest_time': '-1h', 'latest_time': 'now'}
QUESTION = ('Show up to 20 PowerShell process creation records '
            'in index=fixture_archive in the last hour.')


@pytest.fixture
def isolated_server(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_GRAPH_CHECKPOINT_ROOT', str(tmp_path / 'graphs'))
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH', str(tmp_path / 'semantics.json'))
    monkeypatch.setenv('AGTSMITH_CASE_BACKEND', 'sqlite')
    monkeypatch.setattr(case_store, 'CASE_ROOT', tmp_path / 'cases')
    monkeypatch.setattr(case_store, 'SQLITE_CASE_DB_PATH', tmp_path / 'cases' / 'cases.sqlite3')
    monkeypatch.setattr(web, 'AUDIT_ROOT', tmp_path / 'audit')
    monkeypatch.setattr(web, 'QUERY_AUDIT_LOG', tmp_path / 'audit' / 'queries.jsonl')
    monkeypatch.setattr(web, 'ARTIFACTS_ROOT', tmp_path / 'artifacts')
    # This fixture changes wall time, never the monotonic request runtime budget.
    clock = {'now': int(ORACLE_NOW)}
    monkeypatch.setattr(checkpoint.time, 'time', lambda: clock['now'])
    return clock


class LinkedNativeTransport(GenericNativeOracle):
    def __init__(self):
        super().__init__()
        self.bounds = deepcopy(ROLLING)
        self.args.update(ROLLING)
        self.dispatches = []
        self.returned_by_dispatch = []
        # Same schema/entity after the two-hour delay makes a drifting window
        # return the wrong population, rather than merely an innocuous zero.
        later = deepcopy(next(row for row in self.records if row['record_id'] == 'process-powershell-observed'))
        later.update(record_id='later-window-control', _time=datetime.fromtimestamp(
            ORACLE_NOW + 5400, timezone.utc).isoformat())
        self.records.append(later)

    def mcp(self, _client, _headers, payload):
        if payload['method'] == 'initialize':
            return 200, {'result': {}}
        assert payload['method'] == 'tools/call'
        assert payload['params']['name'] == 'splunk_run_query'
        args = deepcopy(payload['params']['arguments'])
        # Record before evaluation so a malformed query cannot conceal dispatch.
        self.dispatches.append(args)
        assert str(args['earliest_time']) not in {'-1h', '-60m'}
        assert str(args['latest_time']) != 'now'
        available = [deepcopy(row) for row in self.records
                     if epoch(args['earliest_time']) <= epoch(row['_time']) < epoch(args['latest_time'])]
        if 'inventory_cards' in args['query']:
            pairs = sorted({(row['index'], row['sourcetype']) for row in available})
            rows = [{'inventory_cards': [json.dumps({'index': i, 'sourcetype': st, 'sources': []}) for i, st in pairs], 'source_pair_count': len(pairs)}]
        else:
            rows = execute_small_spl(available, args['query'])
        self.returned_by_dispatch.append(deepcopy(rows))
        cap = args.get('row_limit', 100)
        return 200, {'result': {'structuredContent': {
            'results': rows[:cap], 'total_rows': len(rows), 'truncated': len(rows) > cap}}}

    @contextmanager
    def server_services(self):
        real_query = transport.run_splunk_query_args

        def provider(**kwargs):
            task = TASK_TRACKER.begin(role=kwargs['call_role'], model='fixture-' + kwargs['call_role'],
                                      node_id='independent-provider-boundary')
            try:
                result = self.model(**kwargs)
            except Exception as exc:
                TASK_TRACKER.finish(task, success=False, error=type(exc).__name__)
                raise
            TASK_TRACKER.finish(task, success=True, metrics={'provider': 'independent_fixture'})
            return result

        with self.patched_services(), \
             patch.object(transport, 'run_splunk_query_args', real_query), \
             patch.object(graph, 'run_splunk_query_args', real_query), \
             patch.object(transport, '_mcp_headers', return_value={}), \
             patch.object(transport, 'mcp_call', side_effect=self.mcp), \
             patch.object(graph, 'call_ollama_json', side_effect=provider), \
             patch.object(web, '_require_grounded_environment_if_configured'):
            yield


class LinkedAuthenticationTransport(ConflictingOutcomeOracle):
    def __init__(self):
        super().__init__()
        self.bounds = deepcopy(ROLLING)
        self.args.update(ROLLING)
        self.dispatches, self.returned_by_dispatch = [], []
        later = deepcopy(self.records[0])
        later.update(record_id='later-ambiguous-auth-control', _time=datetime.fromtimestamp(
            ORACLE_NOW + 5400, timezone.utc).isoformat())
        self.records.append(later)
        self.sample = deepcopy(self.records)

    mcp = LinkedNativeTransport.mcp
    server_services = LinkedNativeTransport.server_services


def submit(data, *, expected_status='complete'):
    parsed, error = web._parse_ask_request_data(deepcopy(data), user=USER)
    assert error is None, error
    response = web._execute_ask_request(parsed, USER)
    assert response['result']['execution_status'] == expected_status, response['result'].get('summary')
    if expected_status == 'complete':
        assert response['result']['outcome']['success'] is True
    assert response['result']['case_context']['backend'] == 'sqlite'
    saved = case_store.load_case_node(response['result']['case_context']['case_id'],
                                     response['result']['case_context']['node_id'])
    assert saved['request_id'] == response['result']['request_id']
    claim = case_store.read_investigation_request_checkpoint(
        username=USER['username'], client_submission_id=data['client_submission_id'])
    assert claim['status'] == 'completed'
    assert claim['response']['result']['request_id'] == response['result']['request_id']
    return response


def assert_original_window(calls):
    assert calls, 'No actual tools/call crossed the production MCP boundary'
    for args in calls:
        if 'inventory_cards' in args['query']:
            # Inventory may observe an older bounded window, but its end must
            # stay anchored to the original request across delayed resumes.
            assert epoch(args['latest_time']) == ORACLE_NOW
            assert ORACLE_NOW - 7 * 86400 <= epoch(args['earliest_time']) <= ORACLE_NOW - 3600
            continue
        assert (epoch(args['earliest_time']), epoch(args['latest_time'])) == (ORACLE_NOW - 3600, ORACLE_NOW), args


def test_delayed_signed_pivot_full_server_graph_keeps_original_window_and_replays(isolated_server, tmp_path):
    scenario = LinkedNativeTransport()
    with scenario.server_services():
        parent_response = submit({'question': QUESTION, 'mode': 'live', 'pipeline': 'multi_model',
            'write_artifact': False, 'client_submission_id': 'linked-time-parent-0001'})
        parent = parent_response['result']
        assert_original_window(scenario.dispatches)
        assert parent['rows_returned'] == 1
        assert parent['graph_checkpoint']['request_anchor_epoch'] == ORACLE_NOW
        saved_parent = case_store.load_case_node(parent['case_context']['case_id'], parent['case_context']['node_id'])
        chosen = next(pivot for pivot in saved_parent['investigation']['pivots']
                      if pivot['pivot_kind'] == 'inspect_entity' and pivot['target_field'] == 'host')
        assert chosen['proposed_time'] == ROLLING
        pivot_request = {'question': chosen['next_question'], 'mode': 'live', 'pipeline': 'multi_model',
            'write_artifact': False, 'client_submission_id': 'linked-time-pivot-0001',
            'case_id': parent['case_context']['case_id'], 'parent_node_id': parent['case_context']['node_id'],
            'pivot_context': {'case_id': parent['case_context']['case_id'],
                              'current_node_id': parent['case_context']['node_id']},
            'pivot_candidate': {'signature': chosen['signature']}}
        isolated_server['now'] += 7200
        first_child_dispatch = len(scenario.dispatches)
        child_response = submit(pivot_request)
        child = child_response['result']
        assert_original_window(scenario.dispatches[first_child_dispatch:])
        assert child['rows_returned'] == 1
        assert child['case_context']['case_id'] == parent['case_context']['case_id']
        assert child['case_context']['parent_node_id'] == parent['case_context']['node_id']
        assert child['investigation']['evidence']['parent_packet_id'] == parent['investigation']['evidence']['packet_id']
        assert child['graph_checkpoint']['request_anchor_epoch'] == ORACLE_NOW
        assert child['graph_checkpoint']['worker_started_at_epoch'] == ORACLE_NOW + 7200
        assert 'host="fixture-process-host"' in child['query_args']['query']
        assert not any(pivot.get('pivot_kind') == 'inspect_entity'
                       and pivot.get('target_field') == 'host'
                       and pivot.get('target_values') == ['fixture-process-host']
                       for pivot in child['investigation']['pivots'])
        assert any(pivot.get('pivot_kind') == 'related_events'
                   and pivot.get('scope_change', {}).get('broadens') is True
                   for pivot in child['investigation']['pivots'])
        assert all(epoch(row['_time']) < ORACLE_NOW for row in child['sample_rows'])
        assert any((call.get('context_manifest') or {}).get('purpose') == 'security_evidence_analysis'
                   for call in scenario.calls)

        # Real admission replays the committed response, without graph entry,
        # model calls, discovery or another case node even after a further delay.
        isolated_server['now'] += 7200
        before = (len(scenario.dispatches), len(scenario.calls))
        replay = submit(pivot_request)
        assert replay['request_replay']['search_redispatched'] is False
        assert replay['result']['request_id'] == child['request_id']
        assert replay['result']['case_context'] == child['case_context']
        assert (len(scenario.dispatches), len(scenario.calls)) == before

    # Verify real durable delivery receipts, not only the result's projection.
    receipts = []
    for path in (tmp_path / 'graphs').glob('*.sqlite3'):
        with sqlite3.connect(path) as conn:
            receipts += conn.execute("SELECT kind,status FROM legion_operations WHERE kind='delivery'").fetchall()
    assert receipts == [('delivery', 'completed'), ('delivery', 'completed')]


def test_delayed_signed_zero_result_time_extension_keeps_original_end(isolated_server):
    scenario = LinkedNativeTransport()
    original = next(row for row in scenario.records if row['record_id'] == 'process-powershell-observed')
    original['_time'] = datetime.fromtimestamp(ORACLE_NOW - 7200, timezone.utc).isoformat()
    early = deepcopy(original)
    early.update(record_id='extension-earliest-control', _time=datetime.fromtimestamp(
        ORACLE_NOW - 14400, timezone.utc).isoformat())
    outside = deepcopy(original)
    outside.update(record_id='before-extension-control', _time=datetime.fromtimestamp(
        ORACLE_NOW - 14401, timezone.utc).isoformat())
    scenario.records.extend([early, outside])
    corpus = deepcopy(scenario.records)
    with scenario.server_services():
        parent = submit({'question': QUESTION, 'mode': 'live', 'pipeline': 'multi_model',
            'write_artifact': False, 'client_submission_id': 'linked-zero-parent-0001'})['result']
        assert parent['rows_returned'] == 0
        assert_original_window(scenario.dispatches)
        saved = case_store.load_case_node(parent['case_context']['case_id'], parent['case_context']['node_id'])
        selected = next(pivot for pivot in saved['investigation']['pivots'] if pivot['pivot_kind'] == 'extend_time')
        assert selected['proposed_time'] == {'earliest_time': '-4h', 'latest_time': 'now'}
        assert selected['scope_change']['broadens'] is True
        assert selected['effective_time'] == {'earliest_time': str(int(ORACLE_NOW - 14400)),
                                              'latest_time': str(int(ORACLE_NOW))}
        isolated_server['now'] += 7200
        first_extension = len(scenario.dispatches)
        scenario.bounds = deepcopy(selected['proposed_time'])
        scenario.args.update(scenario.bounds)
        request = {'question': selected['next_question'], 'mode': 'live', 'pipeline': 'multi_model',
            'write_artifact': False, 'client_submission_id': 'linked-zero-extension-0001',
            'case_id': parent['case_context']['case_id'], 'parent_node_id': parent['case_context']['node_id'],
            'pivot_context': {'case_id': parent['case_context']['case_id'],
                              'current_node_id': parent['case_context']['node_id']},
            'pivot_candidate': {'signature': selected['signature']}}
        child = submit(request)['result']
        assert scenario.records == corpus
        assert scenario.dispatches[first_extension:]
        for args in scenario.dispatches[first_extension:]:
            assert (epoch(args['earliest_time']), epoch(args['latest_time'])) == (ORACLE_NOW - 14400, ORACLE_NOW)
        assert child['rows_returned'] == 2
        assert {epoch(row['_time']) for row in child['sample_rows']} == {ORACLE_NOW - 14400, ORACLE_NOW - 7200}
        assert child['graph_checkpoint']['request_anchor_epoch'] == ORACLE_NOW
        assert child['case_context']['parent_node_id'] == parent['case_context']['node_id']
        assert child['investigation']['evidence']['parent_packet_id'] == parent['investigation']['evidence']['packet_id']


def test_provider_timeout_failure_then_delayed_explicit_linked_retry_preserves_clock(isolated_server, monkeypatch):
    scenario = LinkedNativeTransport()
    monotonic = time.monotonic
    elapsed = {'seconds': 0, 'timeout_raised': False}
    monkeypatch.setattr(time, 'monotonic', lambda: monotonic() + elapsed['seconds'])
    original_provider = scenario.model

    def provider(**kwargs):
        if not elapsed['timeout_raised']:
            assert kwargs['call_role'].startswith('planner')
            elapsed['timeout_raised'] = True
            scenario.calls.append(deepcopy(kwargs))
            # Real elapsed-provider semantics: this one call consumes the
            # entire configured request budget before it reports a timeout.
            elapsed['seconds'] += 601
            isolated_server['now'] += 601
            raise TimeoutError('Independent provider timed out after request deadline')
        from scripts.runtime_config import bound_investigation_timeout
        bound_investigation_timeout(180)
        return original_provider(**kwargs)

    scenario.model = provider
    with scenario.server_services():
        request = {'question': QUESTION, 'mode': 'live', 'pipeline': 'multi_model',
            'write_artifact': False, 'client_submission_id': 'linked-time-failed-0001'}
        parsed, error = web._parse_ask_request_data(request, user=USER)
        assert error is None
        with pytest.raises(Exception) as failure:
            web._execute_ask_request(parsed, USER)
        assert len(scenario.dispatches) == 1 and 'inventory_cards' in scenario.dispatches[0]['query']
        assert_original_window(scenario.dispatches)
        assert not getattr(failure.value, 'failed_result_body', {}), 'Timeout must precede a final graph output'
        saved_failure = failure.value.failed_case_result
        # Fresh visibility discovery ran before the provider timed out. The
        # conservative failure receipt cannot claim that no tool query ran.
        assert saved_failure['execution_status'] == 'unknown'
        assert saved_failure['graph_checkpoint']['request_anchor_epoch'] == ORACLE_NOW
        assert saved_failure['case_context']['node_type'] == 'failure'
        claimed = case_store.read_investigation_request_checkpoint(
            username=USER['username'], client_submission_id=request['client_submission_id'])
        assert claimed['status'] == 'failed'
        persisted = case_store.load_case_node(saved_failure['case_context']['case_id'],
                                              saved_failure['case_context']['node_id'])
        assert persisted['graph_checkpoint']['request_anchor_epoch'] == ORACLE_NOW
        isolated_server['now'] = int(ORACLE_NOW + 7200)
        retry = {**request, 'client_submission_id': 'linked-time-new-attempt-0001',
            'case_id': saved_failure['case_context']['case_id'],
            'parent_node_id': saved_failure['case_context']['node_id'],
            'request_time_bounds': deepcopy(ROLLING)}
        child = submit(retry)['result']
        assert_original_window(scenario.dispatches)
        assert child['rows_returned'] == 1
        assert child['graph_checkpoint']['request_anchor_epoch'] == ORACLE_NOW
        assert child['graph_checkpoint']['worker_started_at_epoch'] == ORACLE_NOW + 7200
        assert child['case_context']['parent_node_id'] == saved_failure['case_context']['node_id']
        assert all(epoch(row['_time']) < ORACLE_NOW for row in child['sample_rows'])

def test_delayed_auth_clarification_full_server_claim_graph_preserves_original_time(isolated_server):
    scenario = LinkedAuthenticationTransport()
    corpus = deepcopy(scenario.records)
    with scenario.server_services():
        parent_response = submit({'question': 'Show failed authentication activity in the last hour.',
            'mode': 'live', 'pipeline': 'multi_model', 'write_artifact': False,
            'client_submission_id': 'linked-auth-pending-0001'}, expected_status='not_executed')
        parent = parent_response['result']
        assert parent['semantic_clarification']['required'] is True
        assert 'authentication_sample_multiple_contexts_or_outcomes' in parent['semantic_clarification']['reasons']
        assert parent['graph_checkpoint']['request_anchor_epoch'] == ORACLE_NOW
        assert_original_window(scenario.dispatches)
        assert not any(call['purpose'] == 'candidate_answer_search'
                       for call in parent['actual_mcp_dispatches']['calls'])
        reply = {'question': REPLY, 'clarification_response': REPLY,
            'clarification_request_id': parent['request_id'],
            'clarification_investigation_id': parent['investigation_id'],
            'case_id': parent['case_context']['case_id'], 'parent_node_id': parent['case_context']['node_id'],
            'mode': 'live', 'pipeline': 'multi_model', 'write_artifact': False,
            'client_submission_id': 'linked-auth-reply-0001'}
        isolated_server['now'] += 7200
        first_reply_dispatch = len(scenario.dispatches)
        child = submit(reply)['result']
        assert scenario.records == corpus, 'Clarification must not swap to unambiguous source records'
        assert_original_window(scenario.dispatches[first_reply_dispatch:])
        assert child['rows_returned'] == 1
        assert child['sample_rows'][0]['record_id'] == 'conflicting-auth-record'
        assert child['graph_checkpoint']['request_anchor_epoch'] == ORACLE_NOW
        assert child['graph_checkpoint']['worker_started_at_epoch'] == ORACLE_NOW + 7200
        assert child['clarification_context']['identity_verification'] == 'request_and_investigation'
        assert child['case_context']['case_id'] == parent['case_context']['case_id']
        assert child['case_context']['parent_node_id'] == parent['case_context']['node_id']
        assert child['case_context']['node_type'] == 'clarification'
        assert 'action' in child['query_args']['query'] and 'failure' in child['query_args']['query']
        assert 'outcome=' not in child['query_args']['query']
        isolated_server['now'] += 7200
        before = (len(scenario.dispatches), len(scenario.calls))
        replay = submit(reply)
        assert replay['request_replay']['search_redispatched'] is False
        assert replay['result']['case_context'] == child['case_context']
        assert (len(scenario.dispatches), len(scenario.calls)) == before
