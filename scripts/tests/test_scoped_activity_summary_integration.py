"""Scoped answers come from executed evidence, never a plausible model story.

Actual graph, discovery, query/semantic gates and summary selection run here.
Only external transports use deterministic fixtures, with every HTTP fenced.
"""
from copy import deepcopy
from unittest.mock import patch

import pytest

import langgraph_multi_model_soc as graph
from public_result_projection import project_public_result
from scripts.tests.test_authentication_evidence_independence import IndependentScenario, event
from scripts.tests.test_investigation_discovery_gate import Scenario, QUESTION


HALLUCINATED_SUMMARY = (
    '- Requested: Show failed authentication activity in the last hour.\n'
    '- Executed cross-platform search on both Linux and Windows.\n'
    '- No failed authentication events exist anywhere in the fleet.\n'
    '- Confidence: The query verified every machine and all authentication logs.\n'
    '- Next: No additional checks are needed.'
)


def run_summary_boundary(scenario):
    with scenario.patched(), patch.object(
        graph, '_summarize_with_timeout', return_value=HALLUCINATED_SUMMARY,
    ) as model_summary:
        state = graph.build_graph().invoke({'question': QUESTION}, {'recursion_limit': 60})
    return state, model_summary


class OmittedSourceScenario(IndependentScenario):
    def __init__(self, *, records=()):
        super().__init__(records=records, multiple=True)
        # Inventory relevance is available, but this source has no independent
        # outcome definition and its returned sample cannot establish one.
        self.inputs.profile['sourcetype_semantics']['auth:independent'].pop('semantic_mappings')

    def probe(self, args, **kwargs):
        data = super().probe(args, **kwargs)
        if 'auth:independent' in args['query'] and 'table *' in args['query']:
            # An explicit authentication/rejected record now independently
            # establishes native meaning. Use an actually opaque value for
            # this deliberately unresolved source instead.
            data['structured']['results'] = [{
                'event_kind': 'authentication', 'decision': 'R17',
                '_raw': 'event_kind=authentication decision=R17'}]
            data['structured']['total_rows'] = 1
        return data


def test_captured_quoted_linux_zero_cannot_claim_windows_execution():
    scenario = IndependentScenario(documented=True)
    profile = scenario.inputs.profile
    old = scenario.sources[0]
    profile['indexes'] = [{'index': 'linux', 'sourcetypes': ['linux_audit']}]
    profile['sourcetype_to_indexes'] = {'linux_audit': ['linux']}
    profile['sourcetype_field_inventory']['linux_audit'] = profile['sourcetype_field_inventory'].pop(old)
    profile['sourcetype_semantics']['linux_audit'] = profile['sourcetype_semantics'].pop(old)
    scenario.index, scenario.sources = 'linux', ['linux_audit']
    # Same quoted, inline-time query shape as normal-2a88a04. Native format
    # applicability is still established by real discovery, not by its name.
    scenario.args['query'] = ('search index="linux" sourcetype="linux_audit" '
                              'type=USER_AUTH res=failed earliest=-1h latest=now')
    state, model_summary = run_summary_boundary(scenario)
    model_summary.assert_not_called()
    assert len(scenario.searches) == 1
    assert state['output']['execution_status'] == 'complete'
    assert state['output']['rows_returned'] == 0
    public = project_public_result(state['output'])
    assert public['summary'] == state['output']['summary']
    for result in (state['output'], public):
        assert 'linux/linux_audit' in result['summary']
        assert 'cross-platform' not in result['summary'].lower()
        assert 'windows' not in result['summary'].lower()
        assert result['coverage_authority']['datasets'][0]['index'] == 'linux'


@pytest.mark.parametrize('omitted_source', [False, True])
@pytest.mark.parametrize('records', [[], [event('actual-record', action='failure')]], ids=['executed-zero', 'executed-records'])
def test_complete_scoped_activity_uses_facts_before_hallucinated_summary_model(records, omitted_source):
    scenario = (OmittedSourceScenario if omitted_source else IndependentScenario)(records=records)
    state, model_summary = run_summary_boundary(scenario)
    output = state['output']
    assert len(scenario.searches) == 1, state.get('validation_reason')
    assert output['execution_status'] == 'complete'
    assert output['rows_returned'] == len(records)
    assert output['query_args']['earliest_time'] == '-1h'
    assert output['query_args']['latest_time'] == 'now'
    assert output['coverage_authority']['status'] == 'REQUEST_SCOPED'
    assert output['coverage_authority']['completeness_proven'] is False
    # The deliberately misleading proposal is never needed for these facts.
    model_summary.assert_not_called()
    public = project_public_result(output)
    assert public['summary'] == output['summary']
    assert public['execution_status'] == output['execution_status']
    assert public['rows_returned'] == output['rows_returned']
    assert public['query_args'] == output['query_args']
    for result in (output, public):
        summary = result['summary']
        assert 'last hour' in summary or ('-1h' in summary and 'now' in summary)
        assert 'identity/auth:fixture' in summary
        assert 'Complete environment coverage is not established' in summary
        assert 'unique login-attempt count' in summary
        assert HALLUCINATED_SUMMARY not in summary
        assert 'cross-platform' not in summary
        assert 'both Linux and Windows' not in summary
        assert 'No event query ran' not in summary
        if not records:
            assert any(phrase in summary.lower() for phrase in (
                'no result rows', 'zero matching', '0 matching',
                'no matching records were returned in the searched sources and time window'))
            assert 'anywhere in the fleet' not in summary
        if omitted_source:
            assert '1 other inventory source was not included in the answer search' in summary
            assert 'identity/auth:independent' not in summary
            assert any(row.get('sourcetype') == 'auth:independent' or
                       row.get('dataset', {}).get('sourcetype') == 'auth:independent'
                       for row in result['coverage_authority']['unsearched_datasets'])
            assert 'not included in the answer search' in summary
            assert any(row['sourcetype'] == 'auth:independent'
                       for row in result['coverage_authority']['unsearched_datasets'])


def test_unresolved_discovery_is_not_presented_as_executed_zero():
    scenario = Scenario(semantics=False)
    state, model_summary = run_summary_boundary(scenario)
    model_summary.assert_not_called()
    assert not scenario.searches
    assert scenario.probes
    output = state['output']
    assert output['execution_status'] == 'not_executed'
    assert state['validation_reason'].startswith('discovery_incomplete:')
    for result in (output, project_public_result(output)):
        assert result['semantic_clarification']['required'] is False
        assert 'No final answer search ran' in result['summary']
        assert 'zero matching' not in result['summary'].lower()
        assert 'no failed authentication events' not in result['summary'].lower()


class IncompleteScenario(IndependentScenario):
    def search(self, args, **kwargs):
        result = super().search(args, **kwargs)
        result['structured'].update(truncated=True, total_rows=9)
        return result


def test_incomplete_final_transport_never_becomes_a_zero_or_complete_scope_answer():
    scenario = IncompleteScenario()
    state, model_summary = run_summary_boundary(scenario)
    assert scenario.searches
    output = state['output']
    assert output['execution_status'] != 'complete'
    assert output['supported'] is False
    model_summary.assert_not_called()
    for result in (output, project_public_result(output)):
        assert result['execution_status'] != 'complete'
        summary = result['summary'].lower()
        assert 'zero matching' not in summary
        assert 'no matching records were returned in the searched sources and time window' not in summary
        assert 'no failed authentication events' not in summary
        assert HALLUCINATED_SUMMARY.lower() not in summary


@pytest.fixture(scope='module')
def actual_completed_scoped_zero():
    scenario = IndependentScenario()
    state, summary = run_summary_boundary(scenario)
    summary.assert_not_called()
    assert len(scenario.searches) == 1
    return state['output']


def test_verified_scope_summary_is_concise_but_diagnostic_coverage_is_retained(actual_completed_scoped_zero):
    from public_result_projection import with_scoped_coverage_note
    from spl_result_render import render_factual_result
    raw = deepcopy(actual_completed_scoped_zero)
    raw['coverage_authority']['unsearched_datasets'] = [
        {'index': 'excluded-' + str(i), 'sourcetype': 'private-layout'} for i in range(63)]
    raw['coverage_authority']['dataset_provenance'] = [{
        'dataset': raw['coverage_authority']['datasets'][0], 'kind': 'unknown'}]
    public = project_public_result(raw)
    summary = public['summary']
    assert len(summary) < 700
    assert summary.count('Scope:') == 1
    assert '**Searched scope**' not in summary and '**Coverage**' not in summary
    assert 'No matching records were returned' in summary
    assert '-1h to now' in summary
    assert 'provenance is unknown' in summary
    assert '63 other inventory sources were not included in the answer search' in summary
    assert 'excluded-0' not in summary
    assert len(public['coverage_authority']['unsearched_datasets']) == 63
    assert with_scoped_coverage_note(summary, raw) == summary
    # Only the exact verified renderer may be deduplicated. A modified prose
    # statement is retained, even when it uses a similar heading.
    modified = render_factual_result(raw) + '\n- **Coverage**: Material historical observation.'
    assert modified in with_scoped_coverage_note(modified, raw)


@pytest.mark.parametrize('mutation', [
    'conflicting_total', 'answer_incomplete', 'transport_incomplete',
    'aggregate_query', 'changed_source', 'changed_time', 'changed_outcome',
    'completion_failed', 'authority_missing', 'unsupported', 'interpretive_question',
])
def test_scoped_summary_eligibility_rejects_invalidated_execution_receipts(actual_completed_scoped_zero, mutation):
    from spl_summary_authority import verified_scoped_record_summary_eligibility
    original = actual_completed_scoped_zero
    snapshot = deepcopy(original)
    assert verified_scoped_record_summary_eligibility(original)[0] is True
    candidate = deepcopy(original)
    if mutation == 'conflicting_total': candidate['total_rows'] = 1
    elif mutation == 'answer_incomplete':
        candidate['requested_answer_complete'] = False
        candidate['executed_scope_answer_complete'] = False
    elif mutation == 'transport_incomplete': candidate['transport_results_complete'] = False
    elif mutation == 'aggregate_query': candidate['query_args']['query'] += ' | stats count'
    elif mutation == 'changed_source':
        candidate['query_args']['query'] = candidate['query_args']['query'].replace('auth:fixture', 'auth:other')
    elif mutation == 'changed_time': candidate['query_args']['earliest_time'] = '-24h'
    elif mutation == 'changed_outcome':
        candidate['query_args']['query'] = candidate['query_args']['query'].replace('action=failure', 'action=success')
    elif mutation == 'completion_failed': candidate['analytical_completion']['passed'] = False
    elif mutation == 'authority_missing': candidate['coverage_authority']['authorized'] = False
    elif mutation == 'unsupported': candidate['supported'] = False
    elif mutation == 'interpretive_question': candidate['question'] = 'Explain why authentication failed in the last hour.'
    assert candidate != snapshot, mutation
    eligible, reason = verified_scoped_record_summary_eligibility(candidate)
    assert eligible is False, mutation
    assert reason
    if mutation == 'interpretive_question': assert reason == 'interpretation_path_preserved'
    assert original == snapshot


def test_unassessed_source_is_partial_question_with_usable_scoped_evidence():
    scenario = OmittedSourceScenario(records=[event('retained-record', action='failure')])
    state, _ = run_summary_boundary(scenario)
    output = state['output']
    assert output['execution_status'] == 'complete'
    assert output['supported'] is True
    assert output['executed_scope_answer_complete'] is True
    assert output['requested_answer_complete'] is False
    assert output['partial_findings_supported'] is True
    assert output['rows_returned'] == 1
    public = project_public_result(output)
    assert public['requested_answer_complete'] is False
    assert public['executed_scope_answer_complete'] is True
    assert public['spl_results_preview']
    from investigation_evidence import build_evidence_packet
    packet = build_evidence_packet(output['question'], output)
    assert packet['query']['answer_supported'] is True
    assert packet['query']['completeness']['requested_answer_complete'] is False


def test_legacy_saved_packet_without_new_scope_completion_field_remains_readable(actual_completed_scoped_zero):
    legacy = deepcopy(actual_completed_scoped_zero)
    legacy.pop('executed_scope_answer_complete')
    packet = legacy['investigation']['evidence']
    packet['query']['completeness'].pop('executed_scope_answer_complete')
    snapshot = deepcopy(legacy)
    public = project_public_result(legacy)
    assert public['investigation']['evidence']['packet_id'] == packet['packet_id']
    assert public['investigation']['evidence']['facts'] == packet['facts']
    assert public['investigation']['evidence']['records'] == packet['records']
    assert public['investigation']['evidence']['query']['answer_supported'] is True
    assert 'executed_scope_answer_complete' not in public['investigation']['evidence']['query']['completeness']
    assert legacy == snapshot
