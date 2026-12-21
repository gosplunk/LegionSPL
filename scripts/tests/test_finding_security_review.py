"""Saved Findings assessment, mapping and evidence lineage through the real review nodes."""
from copy import deepcopy
import json
from unittest.mock import patch

from investigation_evidence import build_evidence_packet
import langgraph_multi_model_soc as graph
from public_result_projection import project_public_result


def finding_result(case):
    """Only the retained rows and provider response are fixtures."""
    bounds = {'earliest_time': '1794844800', 'latest_time': '1794931200'}
    if case == 'supported':
        event = {'eventSource': 'iam.amazonaws.com', 'eventName': 'ListUsers', 'eventType': 'AwsApiCall',
                 'userIdentity': {'type': 'IAMUser'}, 'eventID': 'fixture-cloud-event'}
        question = 'Investigate observed AWS IAM account discovery on CLOUD-AUDIT.'
        index, sourcetype, host = 'security', 'aws:cloudtrail', 'CLOUD-AUDIT'
        rows = [{**event, '_time': '2026-11-16T19:05:00Z', '_raw': json.dumps(event)}]
    else:
        question = 'Investigate failed logons on JUPITER.'
        index, sourcetype, host = 'windows', 'XmlWinEventLog:Security', 'JUPITER'
        rows = [{'_time': '2026-11-16T14:' + minute + ':00Z', 'Channel': 'Security', 'EventCode': '4625',
                 'source': 'WinEventLog:Security', 'TargetUserName': 'fixture-account'} for minute in ('25', '34')]
    for row in rows:
        row.update(index=index, sourcetype=sourcetype, host=host)
    rid = 'fixture-finding-' + case
    result = {'supported': True, 'validation_passed': True, 'results_complete': True,
        'requested_answer_complete': True, 'question': question, 'request_id': rid, 'investigation_id': rid,
        'selected_tool': 'splunk_run_query', 'execution_status': 'complete',
        'query_args': {'query': f'search index="{index}" sourcetype="{sourcetype}" host="{host}"', **bounds},
        'coverage_authority': {'datasets': [{'index': index, 'sourcetype': sourcetype}]},
        'splunk_search_url_base': 'https://splunk.example.test/en-US/app/search/search',
        'rows_returned': len(rows), 'total_rows': len(rows), 'spl_results_preview': rows}
    calls = []

    def select(**kwargs):
        options = kwargs['user_payload']['choices']['significance']
        selection = next((item for item in options if item['text'].startswith('T1087.004')), options[0])
        calls.append({'id': str(len(calls) + 1), 'role': kwargs['call_role'], 'model': 'fixture-security-reviewer',
            'success': True, 'status': 'complete', 'metrics': {'response_model': 'fixture-security-reviewer',
                'evidence_record_id': kwargs['context_manifest']['evidence_record_id']}})
        return {'significance_ids': [selection['id']], 'hypothesis_ids': [], 'alternative_ids': [],
                'attack_candidate_ids': [], 'evidence_topics': ['preceding_activity']}

    packet = build_evidence_packet(question, result)
    state = {'question': question, 'supported': True, 'validation_ok': True, 'investigation_evidence': packet}
    with patch.object(graph, '_call_ollama_json', side_effect=select), patch.object(graph, '_runtime_model', return_value='fixture-security-reviewer'):
        state.update(graph.security_evidence_review_node(state))
        state.update(graph.investigation_attack_node(state))
    result.update(actual_model_calls=calls, actual_model_call_count=len(calls), investigation={'version': '2.0', 'evidence': packet,
        'analysis': state['investigation_analysis'], 'attack': state['investigation_attack'], 'pivots': []})
    return project_public_result(result)


def test_saved_reviewer_mapping_matches_local_definition_and_original_record():
    from attack_catalog import load_attack_catalog
    result = finding_result('supported')
    inv = result['investigation']
    assert inv['analysis']['status'] == 'complete'
    assert inv['analysis']['role'] == 'security_reviewer' and result['actual_model_calls'][0]['metrics']['response_model']
    assert inv['attack']['review_status'] == 'mapped'
    mapping, = inv['attack']['supported']
    assert mapping['technique_id'] == 'T1087.004'
    assert mapping['name'] == load_attack_catalog()['techniques']['T1087.004']['name']
    assert mapping['origin'] == 'security_reviewer' and mapping['rationale']
    assert mapping['record_ids'] == [inv['evidence']['records'][0]['id']]
    with patch.object(graph, '_call_ollama_json', side_effect=AssertionError('saved result re-dispatched')):
        assert project_public_result(json.loads(json.dumps(result)))['investigation'] == inv


def test_two_logons_reviewed_with_attribution_withheld_and_skipped_review_distinct():
    result = finding_result('ambiguous')
    inv = result['investigation']
    assert inv['analysis']['status'] == 'complete'
    assert len(inv['attack']['reviewed_record_ids']) == 2
    assert inv['attack']['review_status'] == 'insufficient_evidence'
    assert inv['attack']['supported'] == inv['attack']['candidates'] == []
    assert project_public_result(result)['investigation'] == inv
    skipped = deepcopy(result)
    skipped['investigation']['analysis'] = {'status': 'not_needed'}
    assert project_public_result(skipped)['investigation']['attack']['review_status'] == 'not_assessed'


def test_original_catalog_selection_replays_with_original_receipt():
    from investigation_evidence import (specialist_record_units, _specialist_prompt_hash,
        specialist_unit_receipt, validate_specialist_unit, combine_specialist_units, validate_saved_specialist_analysis)
    from scripts.tests.test_investigation_behaviors import packet, native

    evidence = packet([{'_raw': native()}])
    unit, = specialist_record_units(evidence, catalog_version='1.0')
    old = unit['choice_catalog']
    selection = {'significance_ids': [old['significance'][0]['id']], 'hypothesis_ids': [],
                 'alternative_ids': [], 'attack_candidate_ids': [], 'evidence_topics': ['preceding_activity']}
    checked = validate_specialist_unit(selection, evidence, unit)
    checked['supplied_unit_receipt'] = specialist_unit_receipt(unit, _specialist_prompt_hash(unit, evidence['question']))
    saved = combine_specialist_units([(unit, checked)], evidence)
    assert validate_saved_specialist_analysis(saved, evidence) == saved
    assert not any('technique_id' in choice for choice in old['significance'])
    assert any(choice.get('technique_id') == 'T1059.001' for choice in
               specialist_record_units(evidence)[0]['choice_catalog']['significance'])


def detector_case(modifier=lambda event: None, **extra_fields):
    event = {'rule': {'id': 'fixture-behavior-91'}, 'event': {'kind': 'alert', 'category': 'file', 'action': 'file-deleted'},
             'file': {'path': '/tmp/fixture-document'}, 'threat': {'technique': {'id': 'T1070.004', 'name': 'File Deletion'}}}
    modifier(event)
    from scripts.tests.test_investigation_behaviors import packet
    return packet([{'_raw': json.dumps(event), **extra_fields}])


def test_detector_tag_is_a_reviewer_hypothesis_with_record_and_action_anchors():
    from investigation_evidence import (build_specialist_prompts, combine_specialist_units,
        specialist_unit_receipt, validate_saved_specialist_analysis, validate_specialist_unit)
    from investigation_behaviors import build_attack_context
    packet = detector_case()
    unit, _, prompt = build_specialist_prompts(packet, packet['question'])[0]
    choices = unit['choice_catalog']
    candidate, = choices['attack_candidates']
    proposal = {'significance_ids': [], 'hypothesis_ids': [], 'alternative_ids': [x['id'] for x in choices['alternatives'][:2]],
                'attack_candidate_ids': [candidate['id']], 'evidence_topics': ['preceding_activity']}
    reviewed = validate_specialist_unit(proposal, packet, unit)
    reviewed['supplied_unit_receipt'] = specialist_unit_receipt(unit, prompt.manifest['packet_hash'])
    analysis = combine_specialist_units([(unit, reviewed)], packet)
    assert validate_saved_specialist_analysis(analysis, packet) == analysis
    assert {a['field_path'] for a in analysis['attack_candidates'][0]['evidence_anchors']} == {
        'detector.threat.technique.id', 'detector.event.action', 'detector.file.path'}
    attack = build_attack_context(packet, analysis)
    assert attack['candidates'] == attack['supported'] == []
    assert attack['review_status'] == 'insufficient_evidence'
    assert any(r.get('technique_id') == 'T1070.004' and r['reason'] == 'cited_records_do_not_establish_technique'
               for r in attack['rejected'])


def test_detector_tags_require_typed_action_canonical_identity_and_corroboration():
    from investigation_evidence import specialist_record_units
    def ids(packet, **kwargs):
        return [choice['technique_id'] for unit in specialist_record_units(packet, **kwargs)
                for choice in unit['choice_catalog']['attack_candidates']]

    assert ids(detector_case(), catalog_version='1.1') == []
    assert ids(detector_case(lambda e: e['threat']['technique'].update(name='Something else'))) == []
    assert ids(detector_case(lambda e: e['threat']['technique'].update(id='T9999'))) == []
    assert ids(detector_case(lambda e: e.pop('file'))) == []
    assert ids(detector_case(lambda e: e['event'].pop('action'))) == []
    assert ids(detector_case(lambda e: e['event'].update(category='authentication', code='4625'))) == []
    assert ids(detector_case(lambda e: e['threat']['technique'].update(id='T1110.003', name='Password Spraying'))) == []
    assert ids(detector_case(**{'event.action': 'file-created'})) == []
    def sigma(event):
        event.pop('threat')
        event['rule']['tags'] = ['attack.t1070.004', 'unrelated']
    assert ids(detector_case(sigma)) == ['T1070.004']
    def ecs_array(event):
        event['threat']['technique'] = [{'id': 'T1070', 'subtechnique': [
            {'id': 'T1070.004', 'name': 'File Deletion'}]}]
    assert ids(detector_case(ecs_array)) == ['T1070.004']


def test_live_preview_links_original_records_and_requires_completed_search_receipt():
    from hashlib import sha256
    from public_result_projection import live_finding_preview
    result = finding_result('ambiguous')
    packet = result['investigation']['evidence']
    args = result['query_args']
    receipt = {'tool': 'splunk_run_query', 'response_received': True, 'status': 'completed',
               'query_sha256': sha256(args['query'].encode()).hexdigest(),
               'earliest_time': args['earliest_time'], 'latest_time': args['latest_time']}
    result['actual_mcp_dispatches'] = {'calls': [receipt]}
    view = live_finding_preview(result, packet)
    assert view['executed_query_args'] == args
    assert [row['id'] for row in view['investigation']['evidence']['records']] == [r['id'] for r in packet['records']]
    assert 'actual_mcp_dispatches' not in view
    assert 'analysis' not in view['investigation']
    receipt['status'] = 'dispatched'
    assert 'executed_query_args' not in live_finding_preview(result, packet)


def test_native_failed_logon_role_fields_and_historical_replay():
    from investigation_evidence import (build_specialist_prompts, finding_evidence_context,
        specialist_record_units, validate_specialist_unit, specialist_unit_receipt, _specialist_prompt_hash,
        combine_specialist_units, validate_saved_specialist_analysis)
    from scripts.tests.test_investigation_behaviors import packet

    raw = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><EventID>4625</EventID><Channel>Security</Channel><Computer>TEST</Computer>
        <Provider Name="Microsoft-Windows-Security-Auditing"/></System>
      <EventData><Data Name="SubjectUserName">reporter</Data><Data Name="SubjectDomainName">TEST</Data>
        <Data Name="TargetUserName">-</Data><Data Name="IpAddress">-</Data></EventData></Event>"""
    evidence = packet([{'_raw': raw, 'host': 'TEST', 'EventCode': '4625', '_time': t} for t in
                       ('2026-11-17T20:36:34Z', '2026-11-17T20:37:32Z', '2026-11-17T20:39:00Z')])
    ctx = finding_evidence_context(evidence)
    assert ctx['observation'].startswith('3 retained Windows Security 4625 records')
    assert 'subject is TEST\\reporter' in ctx['observation'] and 'None supplies a target' in ctx['observation']
    assert ctx['record_ids'] == [row['id'] for row in evidence['records']]
    assert 'TargetUserName and IpAddress' in ctx['next_check'] and 'EventData XML' in ctx['next_check']
    unit, _, prompt = build_specialist_prompts(evidence, evidence['question'])[0]
    options = unit['choice_catalog']
    assert options['applicability'] == 'windows_security_failed_logon'
    assert 'target account and source address unresolved' in options['significance'][0]['text']
    assert options['attack_candidates'] == [] and 'authorization_context' not in prompt.payload['evidence_topics']
    old = specialist_record_units(evidence, catalog_version='1.2')[0]
    issued = {'significance_ids': [old['choice_catalog']['significance'][0]['id']], 'hypothesis_ids': [],
              'alternative_ids': [], 'attack_candidate_ids': [], 'evidence_topics': ['authorization_context']}
    review = validate_specialist_unit(issued, evidence, old)
    review['supplied_unit_receipt'] = specialist_unit_receipt(old, _specialist_prompt_hash(old, evidence['question']))
    saved = combine_specialist_units([(old, review)], evidence)
    assert validate_saved_specialist_analysis(saved, evidence) == saved
    assert 'change record' in saved['follow_up_questions'][0]['question']


def test_catalog_valid_technique_with_a_mixed_or_unrelated_citation_is_withheld():
    from investigation_behaviors import build_attack_context
    from scripts.tests.test_investigation_behaviors import packet
    cloud = finding_result('supported')['investigation']['evidence']['records'][0]['fields']
    failure = {'EventCode': '4625', 'Channel': 'Security', 'TargetUserName': '-'}
    evidence = packet([cloud, failure])
    fact_ids = [f['id'] for f in evidence['facts'] if f['kind'] == 'record']
    review = {'status': 'complete', 'kind': 'security', 'review_units': [
        {'record_id': row['id'], 'status': 'complete'} for row in evidence['records']]}
    for cited in (fact_ids, fact_ids[1:]):
        proposal = {'technique_id': 'T1087.004', 'evidence_refs': cited,
                    'rationale': 'The cited records appear to show cloud account discovery.'}
        attack = build_attack_context(evidence, {**review, 'interpretations': [proposal], 'attack_candidates': [proposal]})
        assert attack['review_status'] == 'insufficient_evidence'
        assert not attack['supported'] and not attack['candidates']
        assert {'technique_id': 'T1087.004', 'reason': 'cited_records_do_not_establish_technique'} in attack['rejected']


def test_supported_enumeration_only_offers_applicable_reviewer_choices():
    from investigation_evidence import build_specialist_prompts, specialist_response_schema
    evidence = finding_result('supported')['investigation']['evidence']
    unit, _, _ = build_specialist_prompts(evidence, evidence['question'])[0]
    schema = specialist_response_schema(unit)['properties']
    assert schema['significance_ids']['items']['enum']
    for field in ('hypothesis_ids', 'attack_candidate_ids', 'alternative_ids'):
        assert schema[field]['maxItems'] == 0
