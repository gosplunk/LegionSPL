"""Saved-parent HTTP context through the normal graph dispatch boundary."""
from copy import deepcopy
from unittest.mock import patch

import pytest

from scripts.tests.test_web_ui_pivots import wus
from scripts.tests.test_investigation_system_evidence_integration import CASES, returned_result
from investigation_evidence import build_evidence_packet


def saved_parent():
    result = returned_result(CASES['benign_single_auth_failure'])
    packet = build_evidence_packet(result['question'], result)
    result['investigation'] = {'version': '2.0', 'evidence': packet,
        'analysis': {'status': 'not_needed'}, 'pivots': []}
    result['case_context'] = {'case_id': 'saved-case', 'node_id': 'saved-parent'}
    return result


def child_request():
    return {'question': 'Show application events in index="child" over the last 24 hours.',
        'case_id': 'saved-case', 'parent_node_id': 'saved-parent',
        'mode': 'live', 'pipeline': 'multi_model', 'write_artifact': False,
        'earliest_time': '-24h', 'latest_time': 'now',
        # A client envelope has no authority and is never forwarded.
        'parent_investigation': {'evidence': {'packet_id': 'forged-client-packet'}}}


def test_ordinary_followup_loads_saved_evidence_and_preserves_current_request_authority():
    parent = saved_parent()
    original = deepcopy(parent)
    observed = {}
    def graph(question, **kwargs):
        observed.update(question=question, **kwargs)
        child = returned_result(CASES['benign_single_auth_failure'])
        return {'result': {'investigation': {'evidence': build_evidence_packet(question, child,
            parent=kwargs['parent_investigation'].get('evidence'))}}}
    with patch.object(wus, 'load_case_node', return_value=parent) as load, \
            patch.object(wus, '_require_grounded_environment_if_configured'), \
            patch.object(wus, 'run_multi_model_soc', side_effect=graph):
        parsed, error = wus._parse_ask_request_data(child_request())
        assert error is None, error
        response = wus._run_parsed_ask_investigation(parsed)
    assert load.call_count == 2  # Admission plus dispatch-time expiry check.
    assert all(call.args == ('saved-case', 'saved-parent') for call in load.call_args_list)
    assert observed['question'] == child_request()['question']
    assert observed['request_time_bounds'] == {'earliest_time': '-24h', 'latest_time': 'now'}
    assert observed['parent_investigation']['evidence']['packet_id'] == parent['investigation']['evidence']['packet_id']
    assert 'forged-client-packet' not in str(observed)
    packet = response['result']['investigation']['evidence']
    assert packet['parent_packet_id'] == parent['investigation']['evidence']['packet_id']
    assert packet['packet_id'] != packet['parent_packet_id']
    assert parent == original


@pytest.mark.parametrize('parent', [None, {'case_context': {'case_id': 'different-case', 'node_id': 'saved-parent'}},
                                   {'case_context': {'case_id': 'saved-case', 'node_id': 'different-node'}}])
def test_missing_or_mismatched_saved_parent_is_rejected_before_dispatch(parent):
    with patch.object(wus, 'load_case_node', return_value=parent), \
            patch.object(wus, 'run_multi_model_soc') as graph:
        parsed, error = wus._parse_ask_request_data(child_request())
    assert not parsed and 'Reopen' in error
    graph.assert_not_called()


def test_parent_node_without_case_cannot_create_lineage():
    request = child_request(); request['case_id'] = ''
    with patch.object(wus, 'load_case_node') as load:
        parsed, error = wus._parse_ask_request_data(request)
    assert not parsed and 'Reopen' in error
    load.assert_not_called()


def test_parent_disappearing_after_parse_stops_before_graph_with_actionable_error():
    with patch.object(wus, 'load_case_node', side_effect=[saved_parent(), None]), \
            patch.object(wus, '_require_grounded_environment_if_configured'), \
            patch.object(wus, 'run_multi_model_soc') as graph:
        parsed, error = wus._parse_ask_request_data(child_request())
        assert error is None
        with pytest.raises(ValueError) as failure:
            wus._run_parsed_ask_investigation(parsed)
    public = wus._public_error_payload(failure.value)
    assert public['code'] == 'PARENT_CONTEXT_UNAVAILABLE'
    assert 'Reopen' in public['message']
    graph.assert_not_called()


def test_legacy_parent_keeps_case_link_without_fabricating_evidence_packet():
    legacy = {'question': 'A prior saved question.',
              'case_context': {'case_id': 'saved-case', 'node_id': 'saved-parent'}}
    with patch.object(wus, 'load_case_node', return_value=legacy), \
            patch.object(wus, '_require_grounded_environment_if_configured'), \
            patch.object(wus, 'run_multi_model_soc', return_value={'result': {}}) as graph:
        parsed, error = wus._parse_ask_request_data(child_request())
        assert error is None
        wus._run_parsed_ask_investigation(parsed)
    assert parsed['case_id'] == 'saved-case' and parsed['parent_node_id'] == 'saved-parent'
    assert graph.call_args.kwargs['parent_investigation'] == {}
    assert graph.call_args.args[0] == child_request()['question']


def test_explicit_retry_is_bound_to_failed_parent_and_has_a_separate_persistable_action():
    parent=saved_parent();parent.update(request_id='req_failed',outcome={'code':'failed'},execution_status='complete')
    data={**child_request(),'question':parent['question'],'retry_of_request_id':'req_failed'}
    data.pop('earliest_time');data.pop('latest_time')
    with patch.object(wus,'load_case_node',return_value=parent):
        parsed,error=wus._parse_ask_request_data(data)
        assert error is None
        assert parsed['request_action']['kind']=='retry'
        assert parsed['request_action']['prior_request_id']=='req_failed'
        assert parsed['request_action']['prior_execution_status']=='complete'
        assert 'new validated attempt' in parsed['request_action']['completed_work_policy']
        for updates in [{'retry_of_request_id':'req_other'},{'question':'Different question'},{'case_id':'','parent_node_id':''}]:
            _,error=wus._parse_ask_request_data({**data,**updates})
            assert error is not None
        parent['outcome']={'code':'complete'}
        _,error=wus._parse_ask_request_data(data)
        assert error is not None


def test_retry_absolute_display_bounds_reconcile_to_original_rolling_question_and_saved_clock():
    parent={'question':'Show failed authentication activity in the last 7 days','request_id':'req_failed',
        'case_context':{'case_id':'saved-case','node_id':'saved-parent'},'outcome':{'code':'failed'},
        'graph_checkpoint':{'version':'1.0','persistent':True,'request_anchor_epoch':1793041566,
            'execution_time':{'mode':'request_start','request_anchor_epoch':1793041566}},'request_time_bounds':{}}
    data={'question':parent['question'],'case_id':'saved-case','parent_node_id':'saved-parent',
        'retry_of_request_id':'req_failed','earliest_time':'1792436766','latest_time':'1793041566'}
    with patch.object(wus,'load_case_node',return_value=parent):
        parsed,error=wus._parse_ask_request_data(data)
        assert error is None,error
        assert parsed['request_time_bounds']=={'earliest_time':'-7d','latest_time':'now'}
        assert wus._resolve_ask_execution_time(parsed)['request_anchor_epoch']==1793041566
        assert parsed['request_action']['effective_time']=={'earliest_time':'1792436766','latest_time':'1793041566'}
        _,error=wus._parse_ask_request_data({**data,'latest_time':'1793041567'})
        assert error and 'time range differs' in error


def test_cold_investigation_enters_fresh_discovery_without_global_admin_profile():
    with patch.object(wus, 'get_runtime_secret', return_value='1'), \
            patch.object(wus, 'load_environment_profile', return_value={}), \
            patch.object(wus, 'run_multi_model_soc', return_value={'result': {}}) as graph:
        response = wus._run_parsed_ask_investigation({'effective_question': 'Show DNS queries in the last hour',
            'pipeline': 'multi_model', 'write_artifact': False})
    assert response == {'result': {}}
    graph.assert_called_once()


def test_live_mode_preparation_does_not_probe_historical_inventory_outside_graph_budget():
    for indexes, expected in [([], False), ([{'index': 'botsv3', 'sourcetypes': []}], True)]:
        with patch.object(wus, 'load_environment_profile', return_value={'indexes': indexes}), \
                patch.object(wus, 'run_splunk_get_indexes', side_effect=AssertionError('Unbudgeted inventory dispatch')):
            mode = wus._mcp_chat_mode_payload('live')
        assert mode['effective_mode'] == 'live'
        assert mode['demo_effective'] is False
        assert mode['available'] is expected
