"""Quoted-record contract delivery; real gates, no inference or live search.

The packet mirrors the captured request's empty roles, false raw parsing,
empty extraction segments and advisory rex fallback using synthetic sources.
"""
from copy import deepcopy
from unittest.mock import patch

import pytest

from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent
from request_time_contract import request_time_bounds
from regex_sme import RegexContractError, detect_slots
from spl_prompt_packets import make_prompt_packet
from spl_writer_prompt import (build_repair_system_prompt, build_writer_system_prompt,
                               build_writer_user_payload, raw_record_prompt_context)
from scripts.tests.test_raw_record_search_contract import _literal_corpus, QUESTION, QUERY, BOUNDS


def contract():
    with request_time_bounds(BOUNDS):
        return build_analyst_requirement_contract(QUESTION).to_dict()


def strategy():
    return {'roles': {}, 'raw_parse_required': False, 'fallback_extractions': [],
            'fallback_kind': 'rex', 'trusted_fields': [], 'forbid_unnecessary_extraction': False,
            'source_field_inventory': {'domains': [{'index': 'fixture', 'sourcetype': 'native'}],
                **BOUNDS, 'observed_fields': ['Message', 'host', 'index', 'sourcetype'],
                'population_inventory_complete': False, 'transport_complete': True}}


def system(raw=None, fields=None, **kwargs):
    return build_writer_system_prompt(question=QUESTION,
        analyst_requirement_contract=raw if raw is not None else contract(),
        field_strategy_output=fields if fields is not None else strategy(), **kwargs)


@pytest.mark.parametrize('compact', [False, True])
def test_captured_empty_extraction_shape_delivers_literal_meaning_without_rex_example(compact):
    authoritative, fields = contract(), strategy()
    before = deepcopy((authoritative, fields))
    prompt = system(authoritative, fields, compact=compact)
    payload = build_writer_user_payload(question=QUESTION,
        planner_output={'selected_tool': 'splunk_run_query', 'intent': 'event_discovery_with_security_assessment'},
        analyst_requirement_contract=authoritative, field_strategy_output=fields,
        result_collection_budget={'row_limit': 20, 'owner': 'original_request_and_operator'},
        compact=compact, allow_template_fallback=False)
    packet = make_prompt_packet('writer', prompt, payload)
    guide = packet.payload['raw_record_search']
    assert guide['literal'] == 'needle.exe' and guide['record_limit'] == 20
    assert guide['extraction_required'] is False
    assert 'unfielded term in the initial search' in guide['guidance']
    assert 'head N' in prompt and 'head limit=N' in prompt and 'never use head - N' in prompt
    assert 'transport row_limit alone does not authorize head' in prompt
    assert 'immutable analyst requirements' in prompt
    assert 'Regex payloads remain owned by Regex SME' in prompt
    assert '__LEGION_REX_SLOT_rx0__' not in prompt and 'extract latency' not in prompt
    assert 'Few-shot gold examples' not in prompt
    assert packet.payload['analyst_requirement_contract']['required_literals'] == authoritative['required_literals']
    if compact:
        assert packet.payload['authoritative_requirements']['required_literals'] == authoritative['required_literals']
    assert payload['field_strategy']['fallback_kind'] == 'rex'  # advisory facts are not rewritten
    assert (authoritative, fields) == before


@pytest.mark.parametrize('mutation', [
    'missing_strategy', 'missing_roles', 'missing_raw_flag', 'raw_required', 'role_required',
    'registered_extraction', 'other_question_hash', 'wrong_literal', 'wrong_limit', 'extra_requirement',
])
def test_uncertain_or_contrary_requirements_keep_full_regex_placeholder_guidance(mutation):
    raw, fields = contract(), strategy()
    if mutation == 'missing_strategy': fields = {}
    if mutation == 'missing_roles': fields.pop('roles')
    if mutation == 'missing_raw_flag': fields.pop('raw_parse_required')
    if mutation == 'raw_required': fields['raw_parse_required'] = True
    if mutation == 'role_required': fields['roles'] = {'latency': {'mode': 'rex_required'}}
    if mutation == 'registered_extraction': fields['fallback_extractions'] = ['rex field=_raw "(?<latency>.*)"']
    if mutation == 'other_question_hash': raw['population_authority']['question_sha256'] = '0' * 64
    if mutation == 'wrong_literal': raw['required_literals'][0]['value'] = 'different.exe'
    if mutation == 'wrong_limit': raw['required_literals'][1]['value'] = '10'
    if mutation == 'extra_requirement': raw['required_outputs'] = ['latency']
    assert raw_record_prompt_context(QUESTION, raw, fields) is None
    prompt = system(raw, fields, compact=True)
    assert '__LEGION_REX_SLOT_rx0__' in prompt and 'regex_requirements:' in prompt
    assert 'extract latency' in prompt


def test_general_and_repair_prompt_explain_literal_kinds_without_changing_contract():
    for prompt in (build_writer_system_prompt(compact=True), build_repair_system_prompt(compact=True)):
        assert 'raw_search_term is an event-population filter' in prompt
        assert 'record_limit is an explicit first-N raw-record requirement' in prompt
        assert 'do not replace it with a guessed native field' in prompt
        assert 'preserve' in prompt.lower() and 'time' in prompt


def test_actual_repair_call_receives_the_existing_literal_contract_and_guidance_once():
    import spl_query_repair as repair
    calls = []
    def stop_at_inference(**kwargs):
        calls.append(kwargs)
        raise ValueError('synthetic stopped at model transport')
    with patch.object(repair, 'call_ollama_json', side_effect=stop_at_inference), \
         patch.object(repair, 'build_role_rag_context', return_value=''):
        repair.attempt_query_repair_once(question=QUESTION,
            failed_query_args={'query': QUERY.replace('head 20', 'head - 20'), **BOUNDS, 'row_limit': 20},
            failure_reason='INTENT_SCOPE_INVALID_COMMAND:head', model='fixture-repair',
            requirement_contract=contract(), field_strategy=strategy(), allow_template_fallback=False)
    assert len(calls) == 1 and calls[0]['call_role'] == 'repair'
    assert 'unfielded term in the initial search' in calls[0]['system_prompt']
    assert calls[0]['user_payload']['analyst_requirement_contract']['required_literals'] == contract()['required_literals']
    assert calls[0]['user_payload']['correction_boundary']['attempt_limit'] == 1


def test_real_graph_writer_receives_corrected_packet_and_runs_independently_defined_records():
    scenario = _literal_corpus()
    state = scenario.run(QUESTION, time_bounds=BOUNDS)
    writer = next(call for call in scenario.calls if call['call_role'] == 'writer')
    assert state['field_strategy_output']['raw_parse_required'] is False
    assert state['field_strategy_output']['fallback_extractions'] == []
    assert writer['user_payload']['raw_record_search']['literal'] == 'needle.exe'
    assert '__LEGION_REX_SLOT_rx0__' not in writer['system_prompt']
    assert writer['user_payload']['authoritative_requirements']['required_literals'] == contract()['required_literals']
    assert scenario.returned_ids == [f'match-{i}' for i in range(20)]
    assert state['output']['execution_status'] == 'complete'
    assert all(args['earliest_time'] == BOUNDS['earliest_time'] and args['latest_time'] == BOUNDS['latest_time']
               for args in scenario.searches)


def test_original_malformed_rex_and_head_still_fail_without_regex_generation_or_final_search():
    malformed = 'search index="fixture" sourcetype="native" | rex field=_raw m="needle.exe" | head - 20'
    with pytest.raises(RegexContractError, match='REGEX_REX_FORM_UNSUPPORTED'):
        detect_slots(malformed, [], {'question': QUESTION})
    assert not evaluate_candidate_intent(contract(), {'query': malformed, **BOUNDS, 'row_limit': 20})['passed']
    scenario = _literal_corpus(malformed)
    state = scenario.run(QUESTION, time_bounds=BOUNDS)
    assert not scenario.searches
    assert state['validation_reason'] == 'REGEX_REX_FORM_UNSUPPORTED'
    assert state['output']['execution_status'] == 'not_executed'
    assert not any(call['call_role'] in {'regex_sme', 'query_repair'} for call in scenario.calls)


def test_legitimate_typed_extraction_keeps_real_specialist_slot_contract():
    from scripts.tests.test_regex_sme import request, requirement
    fields = strategy()
    fields['raw_parse_required'] = True
    assert '__LEGION_REX_SLOT_rx0__' in system(fields=fields, compact=True)
    query = 'search index=fixture sourcetype=native | rex field=_raw "__LEGION_REX_SLOT_rx0__"'
    template, requests = detect_slots(query, [requirement(request())],
        {'field_discovery_output': {'raw_events': ['user=alice latency=42']}})
    assert template == query and len(requests) == 1
    assert requests[0]['requested_captures'] == [{'field': 'latency', 'type': 'number'}]
    assert requests[0]['representative_events'] == ['user=alice latency=42']


def test_live_wording_and_unquoted_source_shape_keep_literal_search_separate_from_extraction():
    question = ('Show first 20 records containing "powershell.exe" in index=fixture '
                'sourcetype=native and assess their security significance.')
    with request_time_bounds(BOUNDS):
        raw = build_analyst_requirement_contract(question).to_dict()
    fields = strategy()
    prompt = build_writer_system_prompt(question=question, analyst_requirement_contract=raw,
        field_strategy_output=fields, compact=True)
    payload = build_writer_user_payload(question=question,
        planner_output={'intent': 'event_discovery_with_security_assessment', 'selected_tool': 'splunk_run_query'},
        analyst_requirement_contract=raw, field_strategy_output=fields,
        compact=True, allow_template_fallback=False)
    assert payload['raw_record_search']['literal'] == 'powershell.exe'
    assert payload['raw_record_search']['record_limit'] == 20
    assert payload['raw_record_search']['extraction_required'] is False
    assert 'powershell.exe' not in prompt  # data is carried in the typed packet, not a special-case rule
    assert '__LEGION_REX_SLOT_rx0__' not in prompt
    assert payload['field_strategy']['source_field_inventory']['population_inventory_complete'] is False
    assert '_raw' not in payload['field_strategy']['source_field_inventory']['observed_fields']
