"""Missing residency evidence must never become a freshly reported zero."""
from unittest import mock

import pytest

from inference_telemetry import normalize_ollama_payloads
from inference_nodes import InferenceNode, InferenceNodeManager, NodeRegistry
from ollama_ops_monitor import probe_ollama_host

STAMP = '2026-10-23T16:00:00+00:00'


@pytest.mark.parametrize('payload,reachable,known', [
    ({'models': []}, True, True),
    ({'models': [{'name': 'Exact/Model:Q4_K_M', 'size_vram': 0}]}, True, True),
    ({}, True, False), (None, True, False), ({'models': None}, True, False),
    ({'models': 'not a list'}, True, False),
    ({'models': [{}]}, True, False), ({'models': [{'name': ''}]}, True, False),
    ({'models': []}, False, False),
])
def test_agent_residency_requires_a_valid_actual_report(payload, reachable, known):
    with mock.patch('inference_telemetry.utc_now_iso', return_value=STAMP):
        result = normalize_ollama_payloads({}, {'models': []}, payload, reachable=reachable)
    assert result['models_loaded_known'] is known
    assert result['models_loaded_checked_at'] == (STAMP if known else '')
    assert isinstance(result['models_loaded'], list)  # legacy consumers keep their list contract


@pytest.mark.parametrize('status,payload,known', [
    (200, {'models': []}, True),
    (200, {'models': [{'name': 'exact:tag', 'size_vram': 0}]}, True),
    (200, {}, False), (200, {'models': None}, False),
    (200, {'models': [{}]}, False), (200, {'models': [{'name': '   '}]}, False),
    (503, {}, False), (404, {}, False),
])
def test_probe_connectivity_does_not_imply_residency(status, payload, known):
    response = lambda code, body: mock.Mock(status_code=code, json=mock.Mock(return_value=body))
    with mock.patch('ollama_ops_monitor.httpx.Client') as client, \
         mock.patch('ollama_ops_monitor.utc_now_iso', return_value=STAMP):
        session = client.return_value.__enter__.return_value
        session.get.side_effect = [response(200, {'version': 'fixture'}),
                                   response(200, {'models': []}), response(status, payload)]
        result = probe_ollama_host('http://fixture:11434', timeout=1)
    assert result['connected'] is True
    assert result['models_loaded_known'] is known
    assert result['models_loaded_checked_at'] == (STAMP if known else '')
    assert [call.args[0] for call in session.get.call_args_list] == [
        'http://fixture:11434/api/version', 'http://fixture:11434/api/tags',
        'http://fixture:11434/api/ps']  # the existing three GETs, no new lifecycle call


def registry(tmp_path, telemetry=''):
    result = NodeRegistry(tmp_path/'nodes.json', tmp_path/'secrets.json')
    result.save([InferenceNode('fixture', 'Fixture', True, 'http://fixture:11434', telemetry)])
    return result


@pytest.mark.parametrize('connected,known,rows,expected', [
    (True, True, [], True), (True, True, [{'name': 'model'}], True),
    (True, False, [], False), (True, None, [], False),
    (False, True, [], False), (True, True, None, False),
])
def test_manager_keeps_provenance_alongside_direct_array(tmp_path, connected, known, rows, expected):
    report = {'connected': connected, 'models_loaded': rows,
              'models_loaded_known': known, 'models_loaded_checked_at': STAMP if known else ''}
    with mock.patch('inference_nodes.probe_ollama_host', return_value=report):
        result = InferenceNodeManager(registry(tmp_path)).refresh_node('fixture')['ollama']
    assert result['models_loaded_known'] is expected
    assert result['models_loaded'] == rows  # no changes to existing residency data


@pytest.mark.parametrize('agent_known', [None, False, True])
def test_agent_override_cannot_borrow_direct_probe_provenance(tmp_path, agent_known):
    direct = {'connected': True, 'models_loaded': [{'name': 'direct'}],
              'models_loaded_known': True, 'models_loaded_checked_at': STAMP}
    agent = {'reachable': True, 'models_loaded': [{'name': 'agent'}]}
    if agent_known is not None:
        agent['models_loaded_known'] = agent_known
    snapshot = {'schema_version': 1, 'node': {'id': 'fixture'}, 'timestamp': STAMP,
                'ollama': agent, 'compute': {'accelerators': []}, 'logs': {}}
    with mock.patch('inference_nodes.probe_ollama_host', return_value=direct), \
         mock.patch('inference_nodes.httpx.Client') as client:
        client.return_value.__enter__.return_value.get.return_value = mock.Mock(
            status_code=200, json=mock.Mock(return_value=snapshot))
        result = InferenceNodeManager(registry(tmp_path, 'http://telemetry')).refresh_node('fixture')['ollama']
    assert result['models_loaded'] == [{'name': 'agent'}]
    assert result['models_loaded_known'] is (agent_known is True)
    assert result['models_loaded_checked_at'] == (STAMP if agent_known else '')


@pytest.mark.parametrize('connected,known,rows,expected', [
    (True, True, [], True), (True, False, [], False),
    (True, True, [{'name': 'model'}], True), (False, True, [], False),
])
def test_legacy_summary_exposes_evidence_without_reinterpreting_existing_count(connected, known, rows, expected):
    from ollama_ops_monitor import collect_analyst_ops_summary
    snapshot = {'ollama': {'connected': connected, 'host': 'http://fixture',
                          'models_loaded': rows, 'models_loaded_known': known,
                          'models_loaded_checked_at': STAMP},
                'gpu': {}, 'cpu': {}, 'compute': {}}
    with mock.patch('ollama_ops_monitor.collect_ops_snapshot', return_value=snapshot):
        result = collect_analyst_ops_summary('http://fixture')
    assert result['models_loaded'] == len(rows)
    assert result['models_loaded_known'] is expected
    assert result['models_loaded_checked_at'] == STAMP
