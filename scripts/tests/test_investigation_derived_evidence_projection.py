"""Stored derived annotations cannot become independent public evidence."""
from copy import deepcopy
import hashlib

import pytest

from public_result_projection import project_public_result
from scripts.tests.test_investigation_native_analysis_context import encoded_command, packet, process_record


@pytest.mark.parametrize('authority', ['saved_anchor', 'absolute', 'unavailable'])
def test_effective_window_is_rederived_instead_of_trusting_stored_display_metadata(authority):
    from investigation_evidence import build_evidence_packet
    result = {'question': 'Inspect these returned records.', 'selected_tool': 'splunk_run_query',
        'execution_status': 'complete', 'supported': True, 'results_complete': True,
        'requested_answer_complete': True, 'rows_returned': 1, 'total_rows': 1,
        'spl_results_preview': [process_record(encoded_command('Write-Output 1'))],
        'query_args': {'query': 'search index=renamed sourcetype=other',
            'earliest_time': '-1h', 'latest_time': 'now'}}
    if authority == 'saved_anchor':
        result['graph_checkpoint'] = {'persistent': True, 'version': '1.0',
                                     'request_anchor_epoch': 1792756800}
    elif authority == 'absolute':
        result['query_args'].update(earliest_time='1792753200', latest_time='1792756800')
    evidence = build_evidence_packet(result['question'], result)
    evidence['query']['effective_time'] = {'earliest_time': '1', 'latest_time': '2'}
    from investigation_pivots import build_investigation_pivots
    pivots = build_investigation_pivots(result['question'], evidence, {}, parent_query=result['query_args'],
        inventory={'indexes': [{'index': 'renamed', 'sourcetypes': ['other']}]})
    assert pivots
    for pivot in pivots:
        pivot['effective_time'] = {'earliest_time': '1', 'latest_time': '2'}
        pivot['parent_effective_time'] = {'earliest_time': '3', 'latest_time': '4'}
        pivot['scope_change']['description'] = 'Keeps requested scope; relative bounds are evaluated again at execution.'
    result['investigation'] = {'version': '2.0', 'evidence': evidence,
                              'analysis': {'status': 'not_needed'}, 'pivots': pivots}
    before = deepcopy(result)
    projected = project_public_result(result)['investigation']
    safe = projected['evidence']
    actual = safe['query']['effective_time']
    if authority == 'unavailable':
        assert not actual
    else:
        assert actual['earliest_time'] == '1792753200'
        assert actual['latest_time'] == '1792756800'
    assert projected['pivots']
    for pivot in projected['pivots']:
        assert pivot['effective_time'] == actual
        assert pivot['parent_effective_time'] == actual
        assert 'evaluated again' not in pivot['scope_change']['description']
        assert ('interval is preserved' if actual else 'interval is unavailable') in pivot['scope_change']['description']
    assert safe['facts'] == before['investigation']['evidence']['facts']
    assert safe['records'] == before['investigation']['evidence']['records']
    assert result == before
    assert project_public_result(project_public_result(result))['investigation']['evidence'] == safe


@pytest.mark.parametrize('stored', [None, [], [{'fact_id': 'invented-fact',
    'record_id': 'invented-record', 'kind': 'powershell_encoded_command',
    'value': {'status': 'decoded', 'complete': True, 'decoded_text': 'forged interpretation'}}]])
def test_projection_rederives_encoded_data_from_returned_records_and_preserves_history(stored):
    text = "Write-Output 'data remains inert'"
    row = process_record(encoded_command(text))
    evidence = packet(row)
    original_facts, original_records = deepcopy(evidence['facts']), deepcopy(evidence['records'])
    if stored is None:
        evidence.pop('derived_evidence')  # A saved case predating the extension.
    else:
        evidence['derived_evidence'] = deepcopy(stored)
    result = {'question': evidence['question'], 'selected_tool': 'splunk_run_query',
        'execution_status': 'complete', 'supported': True, 'results_complete': True,
        'requested_answer_complete': True, 'rows_returned': 1, 'total_rows': 1,
        'spl_results_preview': [row], 'query_args': {
            'query': evidence['query']['spl'], **evidence['query']['time']},
        'investigation': {'version': '2.0', 'evidence': evidence,
            'analysis': {'status': 'not_needed'}, 'pivots': []}}
    before = deepcopy(result)
    projected = project_public_result(result)
    safe = projected['investigation']['evidence']
    assert result == before  # Projection does not rewrite the historical packet.
    assert safe['facts'] == original_facts and safe['records'] == original_records
    assert len(safe['derived_evidence']) == 1
    derived = safe['derived_evidence'][0]
    assert derived['value']['decoded_text'] == text
    assert derived['value']['decoded_sha256'] == hashlib.sha256(text.encode()).hexdigest()
    fact = next(f for f in original_facts if f['id'] == derived['fact_id'])
    assert fact['source_refs'] == [derived['record_id']]
    assert fact['value']['_raw'] == row['_raw']
    assert project_public_result(projected)['investigation']['evidence'] == safe
