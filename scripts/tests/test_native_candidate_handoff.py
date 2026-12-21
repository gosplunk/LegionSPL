"""Producer/consumer controls: no inference or backend searches."""
from copy import deepcopy
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import langgraph_multi_model_soc as mm
from analyst_requirements import build_analyst_requirement_contract
from spl_prompt_packets import compact_planner_output
from spl_writer_prompt import build_writer_user_payload


def candidate(query):
    return {"selected_tool": "splunk_run_query", "intent": "analytical_grouped", "source": "writer_model",
            "tool_args": {"query": query, "earliest_time": "-7d", "latest_time": "now", "row_limit": 100}}


def state_for(question, query):
    return {"question": question, "analyst_requirement_contract": build_analyst_requirement_contract(question).to_dict(),
            "writer_output": candidate(query), "planner_output": {}}


def test_normalizer_preserves_cloud_population_grouping_and_input():
    question = 'In index=botsv3 sourcetype=aws:cloudtrail, count events by sourceIPAddress over the last 7 days.'
    original = candidate('search index=botsv3 sourcetype=aws:cloudtrail | stats count by sourceIPAddress')
    snapshot = deepcopy(original)
    normalized = mm._normalize_candidate(original, question, fallback_reason='test')
    assert normalized['tool_args']['query'] == snapshot['tool_args']['query']
    assert original == snapshot
    normalized['tool_args']['query'] = 'changed'
    assert original == snapshot


def test_normalizer_preserves_literal_whitespace_and_inline_time_for_validation():
    original = candidate('search index=foo message="a  b earliest=-1h" earliest=-2h | stats count by host')
    normalized = mm._normalize_candidate(original, 'Count events by host in index=foo', fallback_reason='test')
    assert normalized['tool_args']['query'] == original['tool_args']['query']


def test_missing_writer_query_is_not_template_success():
    original = candidate('')
    normalized = mm._normalize_candidate(original, 'Show Windows process creation', fallback_reason='test')
    assert normalized['tool_args']['query'] == ''
    assert mm.validate_query_args(normalized['tool_args'])[1] == 'missing_query'


def test_wrong_aggregate_cannot_pass_reviewer_firewall_by_grouping_substring():
    state = state_for('In index=foo count distinct host values by source over the last 7 days.',
                      'search index=foo | stats dc(host) by source')
    valid = state['writer_output']
    wrong = candidate('search index=foo | stats count(host) by source')
    assert mm._contract_candidate_compatible(state, valid)
    assert not mm._contract_candidate_compatible(state, wrong)
    assert mm._select_contract_compatible_replacement(state, valid, wrong) == (valid, False)


def test_unsafe_reviewer_proposal_never_replaces_valid_query():
    state = state_for('Count events by host in index=foo over the last 7 days.',
                      'search index=foo | stats count by host')
    wrong = candidate('search index=foo | stats count by host | outputlookup x.csv')
    assert mm._contract_candidate_compatible(state, state['writer_output'])
    assert not mm._contract_candidate_compatible(state, wrong)


def test_operational_reviewer_preserves_good_writer_and_records_rejected_proposal():
    state = state_for('Count events by host in index=foo over the last 7 days.',
                      'search index=foo | stats count by host')
    wrong = 'search index=foo | stats count by source'
    with patch.object(mm, '_call_ollama_json', return_value={
            'approved': True, 'revised_tool_args': {'query': wrong}, 'rationale': 'proposal'}):
        result = mm.spl_validate_node(state)
    assert result['final_plan']['tool_args']['query'] == state['writer_output']['tool_args']['query']
    assert result['spl_validation_output']['proposal_accepted'] is False
    assert result['spl_validation_output']['proposed_candidate']['tool_args']['query'] == wrong


def test_invalid_and_reconciled_plans_cannot_deliver_stale_prose():
    for valid in (False, True):
        original = {'intent': 'cloud', 'likely_fields': ['operation'], 'search_strategy_summary': 'count operation',
                    'analytical_plan': {'analysis': {'measures': [{'function': 'dc', 'field': 'eventName'}]}},
                    'analytical_plan_status': {'valid': valid}}
        packet = compact_planner_output(original)
        assert 'operation' not in str(packet)
        assert ('analytical_plan' in packet) is valid
        assert original['likely_fields'] == ['operation']


def test_writer_receives_population_authority_and_full_rank_requirements():
    question = 'In index=foo EventCode=3 count events by host over the last 7 days.'
    contract = build_analyst_requirement_contract(question).to_dict()
    packet = build_writer_user_payload(question=question, planner_output={}, analyst_requirement_contract=contract,
                                       compact=True, allow_template_fallback=False)
    assert packet['authoritative_requirements']['population'] == packet['analyst_requirement_contract']['population_authority']
    assert '3' in str(packet['authoritative_requirements']['population'])
    assert 'canonical_template_query' not in packet


def test_planner_proposal_does_not_become_the_writer_execution_contract():
    state = state_for('Count events by host in index=foo over the last 7 days.',
                      'search index=foo | stats count by host')
    state['planner_output'] = {'analytical_plan_status': {'valid': True}, 'analytical_plan': {
        'version': '1.0', 'datasets': [{'index': 'foo', 'filters': []}], 'normalizations': [],
        'analysis': {'dimensions': ['source'], 'measures': [{'name': 'count', 'function': 'count'}],
                     'output_fields': ['source', 'count']},
        'execution': {'earliest': '-7d', 'latest': 'now', 'row_limit': 100}}}
    state.update(final_plan=state['writer_output'], validation_ok=True, supported=True)
    assert mm._analyst_requirement_report(state, state['writer_output'])['passed']
    output = mm.semantic_gate_node(state)
    assert output['validation_ok'] is True
    assert output.get('validation_reason') != 'semantic_recovery_pending'
    wrong = candidate('search index=foo | stats count by source')
    assert not mm._analyst_requirement_report(state, wrong)['passed']


def test_compatible_cosmetic_reviewer_proposal_keeps_accepted_writer():
    state = state_for('Count events by host in index=foo over the last 7 days.',
                      'search index=foo | stats count by host')
    proposal = candidate('search index=foo | stats count AS count by host')
    assert mm._contract_candidate_compatible(state, proposal)
    assert mm._select_contract_compatible_replacement(state, state['writer_output'], proposal) == (state['writer_output'], False)


def test_field_packet_preserves_all_bounded_bindings_scope_and_advisory_authority():
    from spl_prompt_packets import compact_field_bind
    original = {'field_hints': [f'field{i}' for i in range(30)],
                'binding_scope': {'indexes': ['prefix' + ('x' * 500)]},
                'role_mappings': {'entity': [f'field{i}' for i in range(20)]}}
    packet = compact_field_bind(original)
    assert {key: packet[key] for key in original} == original
    assert packet['hint_authority']['status'] == 'advisory_candidates'
    packet['field_hints'].append('mutation')
    assert len(original['field_hints']) == 30


def test_native_time_modifiers_lower_equivalent_instants_and_reject_unproved_formats():
    question = 'Count events by host in index=foo from 2018-08-20 00:00:00 UTC to 2018-08-21 00:00:00 UTC.'
    def make(query):
        return mm._normalize_candidate(candidate(query), question, fallback_reason='test')
    epoch = make('search index=foo earliest=1534723200 latest=1534809600 | stats count by host')
    state = state_for(question, epoch['tool_args']['query'])
    assert mm._analyst_requirement_report(state, epoch)['passed']
    for spelling in ('2018-08-20T00:00:00Z', '"2018-08-20T00:00:00Z"'):
        normalized = make(f'search index=foo earliest={spelling} | stats count by host')
        assert 'earliest=1534723200' in normalized['tool_args']['query']
        assert mm._analyst_requirement_report(state, normalized)['passed']
        assert normalized['query_normalizations'][-1]['reason'] == 'equivalent_inline_absolute_instants'
    for spelling in ('2018-08-20', '"2018-08-20"', '2018-08-20T00:00:01Z'):
        invalid = make(f'search index=foo earliest={spelling} | stats count by host')
        report = mm._analyst_requirement_report(state, invalid)
        assert not report['passed']
        assert any('INVALID_TIME_SELECTOR' in str(value) for value in report['failures'])
        from semantic_disposition import classify_semantic_disposition
        disposition = classify_semantic_disposition(report['failures'])
        assert disposition['guardrail_disposition'] != 'safety_block'
        assert disposition['final_query_allowed'] is False
        assert not mm._contract_candidate_compatible(state, invalid)
    wrong = make('search index=foo earliest=1534723201 latest=1534809600 | stats count by host')
    assert not mm._analyst_requirement_report(state, wrong)['passed']


def test_compact_writer_receives_role_and_time_transport_guidance():
    from spl_writer_prompt import build_writer_system_prompt
    prompt = build_writer_system_prompt(compact=True)
    assert 'Resolve semantic_role concepts through verified native field bindings' in prompt
    assert 'do not use conceptual names as literal fields' in prompt
    assert 'tool_args.earliest_time/latest_time' in prompt
    assert 'never inline SPL time' in prompt


def test_writer_repair_decision_consumes_verified_measure_binding():
    question = 'Using only index=foo, count distinct destination IPs grouped by Protocol. Return exactly these columns: Protocol destinations.'
    good = candidate('search index=foo | stats dc(DestinationIp) as destinations by Protocol')
    for trusted in (True, False):
        state = state_for(question, good['tool_args']['query'])
        state['planner_output'] = {'selected_tool': 'splunk_run_query'}
        state['field_strategy_output'] = {'roles': {'dest_ip': {
            'semantic_role': 'dest_ip', 'binding_status': 'verified' if trusted else 'unverified',
            'trusted_fields': ['DestinationIp'],
        }}}
        with patch.object(mm, '_preferred_analytical_candidate', return_value=(None, {})), patch.object(
            mm, '_template_override_mode', return_value='never'
        ), patch.object(mm, 'retrieve_saved_query_shortcut', return_value={}), patch.object(
            mm, 'RAG_ENABLED', False
        ), patch.object(mm, '_call_ollama_json', return_value=deepcopy(good)), patch.object(
            mm, '_revise_writer_if_invalid', side_effect=lambda question, proposal, **kwargs: proposal
        ) as repair:
            result = mm.writer_node(state)
        assert result['raw_writer_output']['tool_args']['query'] == good['tool_args']['query']
        assert repair.call_count == (0 if trusted else 1)


def test_plural_ip_role_phrases_keep_explicit_aggregation_semantics():
    for phrase, role in [('source IPs', 'src_ip'), ('destination IPs', 'dest_ip'), ('client IPs', 'src_ip')]:
        for mode, function in [('distinct', 'dc'), ('non-null', 'count')]:
            contract = build_analyst_requirement_contract(f'Count {mode} {phrase} by Protocol in index=foo.').to_dict()
            assert [(item['function'], item.get('semantic_role')) for item in contract['measures']] == [(function, role)]
    literal = build_analyst_requirement_contract('Count distinct IPs by Protocol in index=foo.').to_dict()
    assert literal['measures'][0]['field'] == 'IPs'
