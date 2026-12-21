"""Actual parser defaults from persisted linked steps; no service execution."""
from copy import deepcopy
from unittest.mock import patch
import pytest
from scripts.tests.test_web_ui_pivots import wus

PARENT = {'question': 'Historical records', 'mode': {'effective_mode': 'demo'},
    'request_time_bounds': {'earliest_time': '1534755878', 'latest_time': '1534778280'},
    'case_context': {'case_id': 'saved-case', 'node_id': 'saved-node'}}


def parse(payload, parent=None):
    with patch.object(wus, 'load_case_node', return_value=deepcopy(parent or PARENT)), patch.object(
            wus, '_botsv3_index_available', return_value=True):
        return wus._parse_ask_request_data(deepcopy(payload))


def test_stale_new_settings_cannot_change_saved_followup_environment_or_unspecified_time():
    result, error = parse({'question': 'Show related activity for the same host.',
        'case_id': 'saved-case', 'parent_node_id': 'saved-node', 'mode': 'live'})
    assert not error
    assert result['mode'] == 'demo' and result['mode_payload']['demo_effective']
    assert result['request_time_bounds'] == PARENT['request_time_bounds']


@pytest.mark.parametrize('question', ['Show related activity in the last 24 hours.', 'Show related activity over all time.'])
def test_explicit_question_time_remains_authority_over_parent_historical_window(question):
    result, error = parse({'question': question, 'case_id': 'saved-case', 'parent_node_id': 'saved-node'})
    assert not error and result['mode'] == 'demo'
    assert not result['request_time_bounds']
    assert question in result['effective_question']


def test_explicit_api_time_and_environment_change_are_retained():
    result, error = parse({'question': 'Show related activity.', 'case_id': 'saved-case',
        'parent_node_id': 'saved-node', 'mode': 'live', 'followup_mode_override': True,
        'earliest_time': '-24h', 'latest_time': 'now'})
    assert not error and result['mode'] == 'live'
    assert result['request_time_bounds'] == {'earliest_time': '-24h', 'latest_time': 'now'}


def test_new_investigation_remains_independent_of_saved_parent_and_keeps_global_mode():
    result, error = parse({'question': 'Show related activity.', 'mode': 'live'})
    assert not error and result['mode'] == 'live'
    assert not result['request_time_bounds'] and not result['case_id']


def test_foreign_parent_is_rejected_before_inheriting_any_context():
    foreign = {**PARENT, 'case_context': {'case_id': 'different', 'node_id': 'saved-node'}}
    result, error = parse({'question': 'Show related activity.', 'case_id': 'saved-case',
        'parent_node_id': 'saved-node'}, foreign)
    assert not result and error


def test_failed_parent_candidate_time_cannot_replace_original_analyst_window():
    parent = {'question': 'Show failed authentication activity in the last hour.',
        'supported': False, 'execution_status': 'not_executed', 'mode': {'effective_mode': 'live'},
        'query_args': {'earliest_time': '-90d', 'latest_time': 'now'}, 'case_context': PARENT['case_context']}
    result, error = parse({'question': 'Show related activity.', 'case_id': 'saved-case', 'parent_node_id': 'saved-node'}, parent)
    assert not error and result['request_time_bounds'] == {'earliest_time': '-1h', 'latest_time': 'now'}


def test_completed_metadata_parent_does_not_turn_inventory_args_into_search_time():
    parent = {'question': 'List available indexes.', 'supported': True, 'execution_status': 'complete',
        'results_complete': True, 'selected_tool': 'splunk_get_indexes', 'query_args': {'row_limit': 100},
        'mode': {'effective_mode': 'live'}, 'case_context': PARENT['case_context']}
    result, error = parse({'question': 'Show their sourcetypes.', 'case_id': 'saved-case', 'parent_node_id': 'saved-node'}, parent)
    assert not error and result['mode'] == 'live' and not result['request_time_bounds']


def test_verified_executed_legacy_historical_query_bounds_can_supply_saved_default():
    parent = {key: deepcopy(value) for key, value in PARENT.items() if key != 'request_time_bounds'}
    parent.update(supported=True, execution_status='complete', results_complete=True,
        selected_tool='splunk_run_query', query_args={**PARENT['request_time_bounds'], 'query': 'search index=botsv3'})
    result, error = parse({'question': 'Show related activity.', 'case_id': 'saved-case', 'parent_node_id': 'saved-node'}, parent)
    assert not error and result['request_time_bounds'] == PARENT['request_time_bounds']


@pytest.mark.parametrize('bounds', [{'earliest_time': 'bad', 'latest_time': 'now'},
    {'earliest_time': '1534778280', 'latest_time': '1534755878'}, {'earliest_time': '-1h'}])
def test_malformed_saved_bounds_require_action_before_graph(bounds):
    result, error = parse({'question': 'Show related activity.', 'case_id': 'saved-case', 'parent_node_id': 'saved-node'},
        {**PARENT, 'request_time_bounds': bounds})
    assert not result and 'invalid time bounds' in error


def test_saved_structured_bounds_must_still_match_original_explicit_question_time():
    result, error = parse({'question': 'Show related activity.', 'case_id': 'saved-case', 'parent_node_id': 'saved-node'},
        {**PARENT, 'question': 'Show failed logins in the last hour.',
         'request_time_bounds': {'earliest_time': '-90d', 'latest_time': 'now'}})
    assert not result and 'invalid time bounds' in error


@pytest.mark.parametrize('linked', [False, True])
def test_unavailable_historical_scope_never_silently_becomes_current_environment(linked):
    data = {'question': 'Show related activity.', 'mode': 'demo'}
    if linked:
        data.update(case_id='saved-case', parent_node_id='saved-node', mode='live')
    with patch.object(wus, 'load_case_node', return_value=deepcopy(PARENT)), patch.object(
            wus, '_botsv3_index_available', return_value=False):
        result, error = wus._parse_ask_request_data(data)
    assert not result and 'Historical Dataset is unavailable' in error


@pytest.mark.parametrize('explicit_current', [False, True])
def test_legacy_unavailable_historical_fallback_requires_explicit_current_selection(explicit_current):
    parent = {**PARENT, 'mode': {'requested_mode': 'demo', 'effective_mode': 'live',
        'available': False, 'demo_effective': False}}
    with patch.object(wus, 'load_case_node', return_value=parent), patch.object(
            wus, '_botsv3_index_available', return_value=False):
        result, error = wus._parse_ask_request_data({'question': 'Show related activity.', 'mode': 'live',
            'case_id': 'saved-case', 'parent_node_id': 'saved-node', 'followup_mode_override': explicit_current})
    if explicit_current:
        assert not error and result['mode'] == 'live'
    else:
        assert not result and 'Historical Dataset is unavailable' in error


def test_actual_sqlite_saved_node_supplies_defaults_without_client_bounds(tmp_path, monkeypatch):
    import case_store
    monkeypatch.setattr(case_store, 'case_store_backend', lambda: 'sqlite')
    monkeypatch.setattr(case_store, 'CASE_ROOT', tmp_path)
    monkeypatch.setattr(case_store, 'SQLITE_CASE_DB_PATH', tmp_path/'cases.sqlite')
    body = deepcopy(PARENT)
    body.update(request_id='fixture-saved-historical', supported=True, execution_status='complete',
        rows_returned=0, total_rows=0, summary='Completed scoped search returned zero records.')
    context = case_store.persist_case_result(session_id='fixture', question=body['question'],
        result_body=body, graph_case_state={}, case_id=None, parent_node_id=None, node_type='investigation')
    with patch.object(wus, 'load_case_node', side_effect=case_store.load_case_node), patch.object(
            wus, '_botsv3_index_available', return_value=True):
        result, error = wus._parse_ask_request_data({'question': 'Show related activity.', 'mode': 'live',
            'case_id': context['case_id'], 'parent_node_id': context['node_id']})
    assert not error and result['mode'] == 'demo'
    assert result['request_time_bounds'] == PARENT['request_time_bounds']
