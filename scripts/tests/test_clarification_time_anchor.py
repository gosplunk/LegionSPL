"""Saved-parent parser to actual checkpoint and transport time normalization."""
from copy import deepcopy
from unittest.mock import patch
import time
import sqlite3

import pytest

from scripts import investigation_checkpoint as cp
from scripts.investigation_context import DEADLINE
import minimal_question_to_answer as transport
from scripts.mcp_dispatch_ledger import tracked_mcp_dispatches
from scripts.tests.test_web_ui_pivots import wus

ANCHOR = 1792756800
LATER = ANCHOR + 7200
BOUNDS = {'earliest_time': '-1h', 'latest_time': 'now'}


@pytest.fixture(autouse=True)
def private_clock(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_GRAPH_CHECKPOINT_ROOT', str(tmp_path/'graphs'))
    monkeypatch.setenv('AGTSMITH_INVESTIGATION_TIMEOUT_SEC', '600')
    monkeypatch.setattr(cp, '_compatibility_digest', lambda: 'time-boundary-fixture')
    clock = {'now': LATER}
    monkeypatch.setattr(cp.time, 'time', lambda: clock['now'])
    yield clock


def parent(bounds=None, *, anchor=ANCHOR):
    result = {'question': 'Show failed authentication activity in the last hour.',
        'request_id': 'pending-request', 'investigation_id': 'pending-investigation',
        'case_context': {'case_id': 'case-time', 'node_id': 'pending-time'},
        'semantic_clarification': {'required': True, 'prompt': 'Which authentication operation?'},
        'request_context': {'mode': 'live', 'pipeline': 'multi_model', 'write_artifact': False,
            'request_time_bounds': deepcopy(BOUNDS if bounds is None else bounds)},
        'actual_mcp_dispatches': {'total_dispatched': 0, 'calls': []}}
    if anchor is not None:
        result['graph_checkpoint'] = {'version': '1.0', 'persistent': True, 'request_anchor_epoch': anchor}
    return result


def parse(saved, **extra):
    reply = 'Use index=identity sourcetype="native_auth" and define failed authentication as action=failure.'
    data = {'question': reply, 'clarification_response': reply,
        'clarification_request_id': saved['request_id'], 'clarification_investigation_id': saved['investigation_id'],
        'case_id': 'case-time', 'parent_node_id': 'pending-time', **extra}
    with patch.object(wus, 'load_case_node', return_value=deepcopy(saved)), patch.object(wus, 'load_case', return_value={'timeline': []}):
        return wus._parse_ask_request_data(data)


def execute(parsed, saved, observed, *, submission='clarification-time-1234', inline_earliest=None):
    class Client:
        def __enter__(self):return self
        def __exit__(self, *args):return False

    def mcp_call(client, headers, payload):
        if payload['method'] == 'initialize':return 200, {'result': {}}
        assert payload['method'] == 'tools/call'
        run = cp.current_run()
        observed.append({'args': deepcopy(payload['params']['arguments']), 'created_at': run.created_at,
            'remaining': DEADLINE.get() - time.monotonic()})
        return 200, {'result': {'structuredContent': {'results': [], 'total_rows': 0, 'truncated': False}}}

    @cp.checkpoint_investigation
    def transport_boundary(question, **kwargs):
        bounds = kwargs['request_time_bounds']
        original = {'query': 'search index="identity" earliest='+str(inline_earliest or bounds['earliest_time'])+' latest='+str(bounds['latest_time'])+' "earliest=-60m"',
                    **kwargs['request_time_bounds'], 'row_limit': 1}
        with tracked_mcp_dispatches() as ledger:
            transport._run_mcp_tool('splunk_run_query', original, purpose='time_boundary_fixture', max_attempts=1)
        return {'result': {'actual_mcp_dispatches': ledger}}
    with patch.object(wus, 'run_multi_model_soc', transport_boundary), patch.object(wus, 'load_case_node', return_value=deepcopy(saved)), patch.object(wus, '_require_grounded_environment_if_configured'), patch.object(transport, '_mcp_headers', return_value={}), patch.object(transport, 'bounded_http_client', side_effect=lambda **kwargs: Client()), patch.object(transport, 'mcp_call', side_effect=mcp_call):
        with cp.request_scope('fixture-analyst', submission, wus._ask_request_semantic_payload(parsed)):
            return wus._run_parsed_ask_investigation(parsed)


def test_delayed_reply_preserves_parent_search_window_but_has_fresh_runtime_budget():
    saved = parent()
    parsed, error = parse(saved)
    assert error is None
    assert parsed['request_time_bounds'] == BOUNDS
    observed = []
    result = execute(parsed, saved, observed)
    assert len(observed) == 1
    assert observed[0]['args']['earliest_time'] == str(ANCHOR - 3600)
    assert observed[0]['args']['latest_time'] == str(ANCHOR)
    assert observed[0]['created_at'] == LATER
    assert 595 < observed[0]['remaining'] <= 600
    assert result['result']['graph_checkpoint']['request_anchor_epoch'] == ANCHOR


def test_48_hour_anchor_and_inline_selectors_survive_delayed_reply():
    saved = parent({'earliest_time': '-48h', 'latest_time': 'now'})
    saved['question'] = saved['question'].replace('last hour', 'last 48 hours')
    parsed, error = parse(saved)
    assert error is None
    observed = []
    execute(parsed, saved, observed)
    args = observed[0]['args']
    assert args['earliest_time'] == str(ANCHOR - 48 * 3600) and args['latest_time'] == str(ANCHOR)
    assert 'earliest='+str(ANCHOR - 48 * 3600) in args['query']
    assert 'latest='+str(ANCHOR) in args['query']
    from request_time_contract import request_time_bounds
    from question_intelligence import infer_time_window_details
    with request_time_bounds(parsed['request_time_bounds']):
        inferred = infer_time_window_details(parsed['effective_question'])
    assert inferred.supported and inferred.earliest == '-48h' and inferred.latest == 'now'


def test_transport_replay_retains_original_anchor_and_never_redispatches(private_clock):
    saved = parent()
    parsed, error = parse(saved)
    assert error is None
    observed = []
    first = execute(parsed, saved, observed)
    private_clock['now'] += 10800
    second = execute(parsed, saved, observed)
    assert len(observed) == 1
    assert second['result']['graph_checkpoint']['request_anchor_epoch'] == ANCHOR
    assert second['result']['graph_checkpoint']['worker_started_at_epoch'] == LATER
    assert second['result']['graph_checkpoint']['replayed_actions'][0]['kind'] == 'mcp'


def test_changed_saved_anchor_cannot_rebind_an_existing_submission():
    saved = parent()
    parsed, _ = parse(saved)
    observed = []
    execute(parsed, saved, observed)
    changed = parent(anchor=ANCHOR+60)
    reparsed, error = parse(changed)
    assert error is None
    with pytest.raises(cp.CheckpointRecoveryError, match='graph_checkpoint_time_anchor_changed'):
        execute(reparsed, changed, observed)
    assert len(observed) == 1


def test_client_anchor_and_forged_context_are_ignored_after_saved_identity_verification():
    saved = parent()
    parsed, error = parse(saved, request_anchor_epoch=LATER,
        graph_checkpoint={'persistent': True, 'request_anchor_epoch': LATER},
        execution_time={'mode': 'saved_parent_anchor', 'request_anchor_epoch': LATER},
        clarification_context={'identity_verification': 'request',
            'execution_time': {'mode': 'saved_parent_anchor', 'request_anchor_epoch': LATER}})
    assert error is None
    observed = []
    execute(parsed, saved, observed)
    assert observed[0]['args']['latest_time'] == str(ANCHOR)


@pytest.mark.parametrize('bounds', [
    {'earliest_time': str(ANCHOR-3600), 'latest_time': str(ANCHOR)},
    {'earliest_time': '2026-10-23T11:00:00Z', 'latest_time': '2026-10-23T12:00:00Z'},
    {'earliest_time': str(ANCHOR-3600)+'.123456', 'latest_time': str(ANCHOR)+'.123456'},
    {'earliest_time': '2026-10-23T11:00:00.123456Z', 'latest_time': '2026-10-23T12:00:00.123456Z'},
])
def test_absolute_windows_do_not_need_or_change_a_relative_anchor(bounds):
    saved = parent(bounds, anchor=None)
    parsed, error = parse(saved)
    assert error is None
    observed = []
    execute(parsed, saved, observed)
    assert {key: observed[0]['args'][key] for key in bounds} == bounds
    assert observed[0]['created_at'] == LATER


@pytest.mark.parametrize('bounds,anchor', [(BOUNDS, None), (BOUNDS, True), (BOUNDS, float('nan')),
    ({'earliest_time': '-1d@d', 'latest_time': 'now'}, ANCHOR),
    ({'earliest_time': '-1mon', 'latest_time': 'now'}, ANCHOR)])
def test_unrecoverable_original_window_stops_before_new_request_or_dispatch(bounds, anchor):
    parsed, error = parse(parent(bounds, anchor=anchor))
    assert parsed == {} and error.startswith('original_time_window_unavailable:')


def recorded_parent(bounds=None, *, different=False):
    saved = parent(bounds, anchor=None)
    call = {'tool': 'splunk_run_query', 'status': 'completed', 'response_received': True,
        'earliest_time': str(ANCHOR-3600), 'latest_time': str(ANCHOR)}
    calls = [call]
    if different:
        calls.append({**call, 'earliest_time': str(ANCHOR-7200)})
    saved['actual_mcp_dispatches'] = {'calls': calls, 'total_dispatched': len(calls), 'dropped': 0}
    return saved


@pytest.mark.parametrize('bounds', [BOUNDS, {'earliest_time': '-1d@d', 'latest_time': '@d'}])
def test_exact_recorded_dispatch_window_is_reused_without_calendar_guessing(bounds):
    saved = recorded_parent(bounds)
    parsed, error = parse(saved)
    assert error is None
    assert parsed['request_time_bounds'] == bounds
    observed = []
    result = execute(parsed, saved, observed)
    assert observed[0]['args']['earliest_time'] == str(ANCHOR-3600)
    assert observed[0]['args']['latest_time'] == str(ANCHOR)
    # A second clarification that did not search still preserves the known
    # execution interval through the durable checkpoint's independent field.
    second_parent = parent(bounds, anchor=None)
    second_parent['graph_checkpoint'] = result['result']['graph_checkpoint']
    next_parsed, error = parse(second_parent)
    assert error is None
    execute(next_parsed, second_parent, observed, submission='second-clarification-1234')
    assert observed[-1]['args'] == observed[0]['args']


def test_conflicting_or_expanded_recorded_windows_are_not_recast_as_original_scope():
    parsed, error = parse(recorded_parent(different=True))
    assert parsed == {} and error.startswith('original_time_window_unavailable:')
    saved = recorded_parent()
    saved['actual_mcp_dispatches']['calls'][0]['earliest_time'] = str(ANCHOR-7200)
    parsed, error = parse(saved)
    assert parsed == {} and error.startswith('original_time_window_unavailable:')


@pytest.mark.parametrize('change', ['missing_total', 'missing_receipt', 'dropped', 'malformed_receipt'])
def test_incomplete_dispatch_ledger_cannot_establish_original_window(change):
    saved = recorded_parent()
    ledger = saved['actual_mcp_dispatches']
    if change == 'missing_total':del ledger['total_dispatched']
    elif change == 'missing_receipt':ledger['total_dispatched'] += 1
    elif change == 'dropped':ledger['dropped'] = 1
    else:
        ledger['calls'].append({})
        ledger['total_dispatched'] += 1
    parsed, error = parse(saved)
    assert parsed == {} and error.startswith('original_time_window_unavailable:')


def test_ordinary_new_case_cannot_inherit_a_client_supplied_time_anchor():
    data = {'question': 'Show failed authentication activity in the last hour.',
        'earliest_time': '-1h', 'latest_time': 'now', 'write_artifact': False,
        'request_anchor_epoch': ANCHOR, 'clarification_context': {
            'identity_verification': 'request', 'execution_time': {
                'mode': 'saved_parent_anchor', 'request_anchor_epoch': ANCHOR,
                'requested_bounds': deepcopy(BOUNDS)}}}
    data['execution_time_context'] = deepcopy(data['clarification_context']['execution_time'])
    data['_inherit_parent_time'] = True
    data['_execution_checkpoint'] = {'request_anchor_epoch': ANCHOR, 'persistent': True, 'version': '1.0'}
    parsed, error = wus._parse_ask_request_data(data)
    assert error is None and not parsed['clarification_context']
    observed = []
    execute(parsed, parent(), observed, submission='new-case-submission-1234')
    assert observed[0]['args']['latest_time'] == str(LATER)


def test_explicit_pivot_extension_uses_the_original_end_and_retains_parent_interval():
    from investigation_clarification import pivot_effective_time_metadata, parent_execution_time_context
    saved = parent()
    proposed = {'earliest_time': '-4h', 'latest_time': 'now'}
    timing = pivot_effective_time_metadata(saved, proposed)
    assert timing == {'parent_effective_time': {'earliest_time': str(ANCHOR-3600), 'latest_time': str(ANCHOR)},
        'effective_time': {'earliest_time': str(ANCHOR-14400), 'latest_time': str(ANCHOR)}}
    context = parent_execution_time_context(saved, proposed_bounds=proposed)
    assert context['request_anchor_epoch'] == ANCHOR and context['requested_bounds'] == proposed


def test_fractional_absolute_effective_window_keeps_original_microseconds():
    from investigation_clarification import pivot_effective_time_metadata
    bounds = {'earliest_time': '2026-10-23T11:00:00.123456Z', 'latest_time': '2026-10-23T12:00:00.123456Z'}
    timing = pivot_effective_time_metadata(parent(bounds, anchor=None), bounds)
    exact = {'earliest_time': str(ANCHOR-3600)+'.123456', 'latest_time': str(ANCHOR)+'.123456'}
    assert timing['effective_time'] == timing['parent_effective_time'] == exact


@pytest.mark.parametrize('api,inline', [('-1h','-60m'), ('-1h','now-1h'), ('now-1h','-60m'), ('now-60m','now-1h')])
def test_equivalent_api_and_inline_rolling_forms_pin_to_one_original_window(api, inline):
    saved = parent({'earliest_time': api, 'latest_time': 'now'})
    parsed, error = parse(saved)
    assert error is None
    observed = []
    execute(parsed, saved, observed, inline_earliest=inline)
    args = observed[0]['args']
    assert args['earliest_time'] == str(ANCHOR-3600) and args['latest_time'] == str(ANCHOR)
    assert 'earliest='+str(ANCHOR-3600) in args['query']
    assert '"earliest=-60m"' in args['query']  # Quoted log data is unchanged.


def test_true_inline_mismatch_stops_before_mcp_intent_and_allows_a_correct_request():
    saved = parent()
    parsed, error = parse(saved)
    assert error is None
    observed = []
    with pytest.raises(cp.CheckpointRecoveryError, match='query_inline_time_mismatch'):
        execute(parsed, saved, observed, inline_earliest='-2h')
    assert not observed
    for file in cp._root().glob('*.sqlite3'):
        with sqlite3.connect(file) as conn:
            assert conn.execute('SELECT count(*) FROM legion_operations').fetchone()[0] == 0
    execute(parsed, saved, observed)
    assert len(observed) == 1 and observed[0]['args']['latest_time'] == str(ANCHOR)
