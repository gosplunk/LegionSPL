"""Incomplete or absent transport evidence must never become a successful answer."""
import sys
from pathlib import Path
from unittest.mock import patch
import pytest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import langgraph_multi_model_soc as mm
from spl_candidate_validation import ResultValidationSpec, validate_result_evidence, result_evidence_completeness
from semantic_candidate_select import score_live_evidence
from spl_result_render import render_factual_result


@pytest.mark.parametrize('structured', [
    {'results': [{'host': 'a', 'count': '1'}], 'total_rows': 2},
    {'results': [{'host': 'a', 'count': '1'}], 'total_rows': 1, 'truncated': True},
    {'results': [{'host': 'a', 'count': '1'}], 'total_rows': 1, 'is_partial': True},
])
def test_incomplete_evidence_fails_both_live_validators(structured):
    data = {'structured': structured}
    assert result_evidence_completeness(data) == 'incomplete'
    for report in (validate_result_evidence(ResultValidationSpec(), data), score_live_evidence({}, data)):
        assert report['rejected'] is True
        assert report['status'] == 'RESULT_EVIDENCE_INCOMPLETE'


def test_explicit_empty_is_complete_but_missing_and_error_are_not():
    assert result_evidence_completeness({'structured': {'results': [], 'total_rows': 0}}) == 'complete'
    assert result_evidence_completeness({}) == 'not_executed'
    assert result_evidence_completeness({'isError': True, 'structured': {'results': []}}) == 'error'


def test_native_terminal_summary_retains_incomplete_status_even_in_observe_mode():
    state = {'question': 'Count events by host in index=foo', 'supported': True, 'validation_ok': True,
             'final_plan': {'selected_tool': 'splunk_run_query', 'tool_args': {
                 'query': 'search index=foo | stats count by host', 'earliest_time': '-7d', 'latest_time': 'now', 'row_limit': 100}},
             'semantic_candidate_output': {'version': '2.0'},
             'splunk_data': {'structured': {'results': [{'host': 'a', 'count': '1'}], 'total_rows': 2}}}
    with patch('spl_plan_migration.analytical_planner_mode', return_value='observe'):
        state.update(mm.post_execution_node(state))
    assert state['validation_ok'] is False
    with patch.object(mm, '_summarize_with_timeout', side_effect=AssertionError('Incomplete evidence must not trigger narrative inference')):
        out = mm.summarize_node(state)['output']
    assert out['supported'] is False
    assert out['execution_status'] == 'incomplete'
    assert out['results_complete'] is False
    assert 'incomplete' in out['summary']
    assert 'safety policy' not in out['summary']


def test_absent_terminal_search_cannot_be_marked_supported():
    with patch.object(mm, '_summarize_with_timeout', side_effect=AssertionError('No execution')):
        out = mm.summarize_node({'question': 'Count events', 'supported': True, 'validation_ok': True})['output']
    assert out['supported'] is False
    assert out['execution_status'] == 'not_executed'
    assert 'No search execution' in out['summary']


def test_deterministic_renderer_does_not_invent_validated_zero():
    assert 'has not been established' in render_factual_result({'spl_results_preview': []})
    assert 'No complete verified result' in render_factual_result({'execution_status': 'incomplete'})


def test_summary_packet_marks_preview_and_preserves_execution_time():
    payload = mm._compact_summary_context({'question': 'q', 'results_complete': True, 'rows_returned': 30,
        'query_args': {'earliest_time': '1', 'latest_time': '2'}, 'evidence': {'top_entities': [{'n': i} for i in range(25)]}})
    assert payload['evidence_preview_only'] is True
    assert payload['displayed_evidence_rows'] == 5
    assert payload['query_args']['earliest_time'] == '1'


@pytest.mark.parametrize('row_count,complete,visible', [(52, True, 52), (101, False, 100)])
def test_collected_rows_survive_response_assembly_with_honest_budget_completeness(row_count, complete, visible):
    from result_collection_budget import build_result_collection_budget
    from public_result_projection import project_public_result
    rows = [{'host': f'host-{i:03d}', 'count': i} for i in range(row_count)]
    state = {'question': 'Count events by host in index=foo', 'supported': True, 'validation_ok': True,
             'result_collection_budget': build_result_collection_budget({}),
             'final_plan': {'selected_tool': 'splunk_run_query', 'tool_args': {
                 'query': 'search index=foo | stats count by host', 'earliest_time': '-7d',
                 'latest_time': 'now', 'row_limit': 100}},
             'splunk_data': {'structured': {'results': rows, 'total_rows': row_count, 'truncated': False}}}
    with patch.object(mm, '_topology_settings', return_value={'final_summary': False}), patch.object(
            mm, '_summarize_with_timeout', side_effect=AssertionError('No generation')):
        raw = mm.summarize_node(state)['output']
    public = project_public_result(raw)
    assert raw['spl_results_preview'] == rows[:visible]
    assert public['spl_results_preview'] == rows[:visible]
    assert public['results_complete'] is complete
    assert public['requested_answer_complete'] is complete
    assert public['execution_status'] == ('complete' if complete else 'incomplete')
    assert raw['transport_results_complete'] is True
    assert len(state['splunk_data']['structured']['results']) == row_count


def selection_with_complete_probe(rows=1):
    from semantic_candidate_select import select_semantic_candidate
    query = {'query': 'search index=foo | stats count by host',
             'earliest_time': '-7d', 'latest_time': 'now', 'row_limit': 100}
    calls = []
    def probe(args, timeout):
        calls.append(args)
        count = min(rows, args['row_limit'])
        return {'structured': {'results': [{'host': str(i), 'count': '2'} for i in range(count)],
                               'total_rows': rows, 'truncated': count < rows}}
    selected = select_semantic_candidate(candidates=[{
        'selected_tool': 'splunk_run_query', 'source': 'writer_model', 'tool_args': query,
        'semantic_coverage': {'passed': True, 'static_score': 1.0, 'hard_failures': [],
                              'spec': {'output_fields': ['host', 'count']}}}],
        mode='enforce', probe_runner=probe)
    return query, selected, calls


@pytest.mark.parametrize('rows,expected_calls', [(0, 1), (1, 1), (8, 2)])
def test_complete_candidate_probe_is_reused_by_actual_run_tool(rows, expected_calls):
    from analyst_requirements import build_analyst_requirement_contract
    from semantic_candidate_select import reusable_candidate_result
    query, selected, calls = selection_with_complete_probe(rows)
    assert len(calls) == expected_calls
    assert selected['selected_candidate']['validation_decision'] == 'approved'
    assert reusable_candidate_result(selected, query)['execution_reused'] is True
    assert '_completed_probe' not in str(selected['ranked_candidates'])
    question = 'Count events by host in index=foo over the last 7 days.'
    state = {'question': question, 'validation_ok': True, 'supported': True,
             'analyst_requirement_contract': build_analyst_requirement_contract(question).to_dict(),
             'final_plan': {'selected_tool': 'splunk_run_query', 'tool_args': query},
             'semantic_candidate_output': selected, 'query_budget_output': selected['query_budget']}
    with patch.object(mm, 'run_splunk_query_args', side_effect=AssertionError('Duplicate execution')):
        result = mm.run_tool_node(state)
    assert result['splunk_data']['execution_reused'] is True
    assert result['splunk_data']['structured']['total_rows'] == rows
    assert result['query_budget_output'] == selected['query_budget']
    from public_result_projection import project_public_result
    with patch.object(mm, '_topology_settings', return_value={'final_summary': False}):
        output = mm.summarize_node({**state, **result})['output']
    public = project_public_result(output)
    assert public['execution_reused'] is True
    assert public['execution_origin'] == result['splunk_data']['execution_origin']


@pytest.mark.parametrize('mutation', ['query', 'time', 'id', 'truncated', 'missing_truncated', 'total', 'cap', 'blocked'])
def test_probe_receipt_cannot_reuse_changed_partial_or_unapproved_evidence(mutation):
    from semantic_candidate_select import reusable_candidate_result
    query, selected, _ = selection_with_complete_probe()
    if mutation == 'query': query['query'] += ' | head 1'
    elif mutation == 'time': query['earliest_time'] = '-24h'
    elif mutation == 'id': selected['selected_candidate_id'] = 'different'
    elif mutation == 'truncated': selected['reusable_execution']['data']['structured']['truncated'] = True
    elif mutation == 'missing_truncated': selected['reusable_execution']['data']['structured'].pop('truncated')
    elif mutation == 'total': selected['reusable_execution']['data']['structured']['total_rows'] = 2
    elif mutation == 'cap': selected['reusable_execution']['probe_args']['row_limit'] = 101
    elif mutation == 'blocked': selected['blocked'] = True
    assert reusable_candidate_result(selected, query) is None
