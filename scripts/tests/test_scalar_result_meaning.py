"""Scalar meaning survives the actual graph and final public projection."""
from copy import deepcopy
import json

import pytest

from public_result_projection import project_public_result
from spl_candidate_validation import scalar_event_count_meaning
from scripts.tests.test_http_count_compiler_contract import TypedHttpCountOracle
from scripts.tests.test_http_discovery_lifecycle import WINDOW, parse_http_reply, invoke_parsed_http


class ScalarWireOracle(TypedHttpCountOracle):
    def __init__(self, *, wire='string', **kwargs):
        super().__init__(index='botsv3', source='access_combined', distractors=0, **kwargs)
        self.wire = wire

    def evaluate(self, args):
        data = super().evaluate(args)
        if self.wire == 'string':
            for row in data['structured']['results']:
                row['events'] = str(row['events'])
        return data


def count_question():
    return f'In the historical BOTSv3 dataset, count HTTP server error records {WINDOW}.'


@pytest.fixture(autouse=True)
def private_cache(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH', str(tmp_path / 'auth.json'))


@pytest.mark.parametrize('zero', [True, False])
@pytest.mark.parametrize('wire', ['string', 'integer'])
def test_actual_security_profile_count_uses_typed_numeric_meaning_through_public_projection(zero, wire):
    oracle = ScalarWireOracle(zero=zero, wire=wire)
    state = oracle.run(count_question())
    assert state['review_profile'] == 'security'  # The earlier ordinary-source fixture hid this boundary.
    output = state['output']
    original = deepcopy(output)
    public = project_public_result(output)
    expected = '0' if zero else '2'
    assert output == original
    assert public['execution_status'] == 'complete'
    assert public['rows_returned'] == 1
    assert public['spl_results_preview'] == [{'events': expected if wire == 'string' else int(expected)}]
    assert f'**{expected} matching event records**' in public['summary']
    assert 'Complete environment coverage is not established' in public['summary']
    meaning = public['investigation']['evidence']['query']['result_meaning']
    assert meaning['kind'] == 'scalar_event_count' and meaning['value'] == expected
    assert meaning['zero'] is zero
    assert len(oracle.final_dispatches) == 1 and len(oracle.probes) == 1
    assert '| head 50 | table *' in oracle.probes[0]['query']
    assert state['field_strategy_output']['http_source_bindings'][0]['binding']['semantic_support']['kind'] == 'native-http-response/1'
    if zero:
        assert [call['call_role'] for call in oracle.calls] == ['planner']
        assert public['investigation']['analysis']['status'] == 'not_needed'
        assert public['investigation']['analysis']['reason'] == 'validated_zero_matching_events'
        assert not public['investigation']['pivots']
        assert not public['investigation']['attack']['supported']
    wire_public = json.loads(json.dumps(public))
    assert project_public_result(wire_public) == wire_public


def test_saved_http_measure_clarification_reports_string_zero_without_specialist_call():
    oracle = ScalarWireOracle(zero=True)
    question = f'In the historical BOTSv3 dataset, how many HTTP server errors occurred {WINDOW}.'
    pending = oracle.run(question)
    assert pending['semantic_clarification']['required'] is True
    assert not oracle.calls and not oracle.probes and not oracle.searches
    parent = project_public_result(pending['output'])
    parent.update(question=question, request_id='http-parent-request',
        investigation_id='http-parent-investigation',
        semantic_clarification=deepcopy(pending['semantic_clarification']),
        analyst_requirement_contract=deepcopy(pending['analyst_requirement_contract']),
        case_context={'case_id':'http-case','node_id':'http-pending'},
        request_context={'mode':'live','pipeline':'multi_model','write_artifact':False,
                         'request_time_bounds':deepcopy(oracle.bounds)})
    parsed, error = parse_http_reply(parent, 'Count matching log records')
    assert error is None
    state = invoke_parsed_http(oracle, parsed)
    public = project_public_result(state['output'])
    assert public['execution_status'] == 'complete'
    assert public['spl_results_preview'] == [{'events':'0'}]
    assert '**0 matching event records**' in public['summary']
    assert public['investigation']['analysis']['status'] == 'not_needed'
    assert [call['call_role'] for call in oracle.calls] == ['planner']
    assert all(args[key] == value for args in oracle.searches for key, value in oracle.bounds.items())


@pytest.fixture(scope='module')
def completed_scalar():
    oracle = ScalarWireOracle(zero=True)
    state = oracle.run(count_question())
    assert state['output']['execution_status'] == 'complete'
    return state['output']


@pytest.mark.parametrize('mutation', [
    'ordinary_event', 'field_count', 'distinct_count', 'grouped', 'transform', 'post_filter',
    'different_measure', 'different_question', 'different_time', 'incomplete', 'unproved',
    'missing_row', 'multiple_rows', 'null', 'nonnumeric', 'boolean', 'negative', 'fractional',
    'boolean_total', 'transport_incomplete', 'forged_zero',
])
def test_scalar_meaning_requires_validated_measure_projection_and_actual_scalar(completed_scalar, mutation):
    result = deepcopy(completed_scalar)
    args = result['query_args']
    if mutation == 'ordinary_event':args['query'] = args['query'].split('|')[0]
    elif mutation == 'field_count':args['query'] = args['query'].replace('stats count as', 'stats count(events) as')
    elif mutation == 'distinct_count':args['query'] = args['query'].replace('stats count as', 'stats dc(events) as')
    elif mutation == 'grouped':args['query'] = args['query'].replace('stats count as events', 'stats count as events by host')
    elif mutation == 'transform':args['query'] += ' | eval events=0'
    elif mutation == 'post_filter':args['query'] += ' | search events=0'
    elif mutation == 'different_measure':result['analyst_requirement_contract']['measures'][0]['field'] = 'events'
    elif mutation == 'different_question':result['question'] += ' for tenant beta'
    elif mutation == 'different_time':args['latest_time'] = '2026-10-23T14:00:00Z'
    elif mutation == 'incomplete':result['execution_status'] = 'incomplete'
    elif mutation == 'unproved':result['analytical_completion']['passed'] = False
    elif mutation == 'missing_row':result.update(spl_results_preview=[], rows_returned=0, total_rows=0)
    elif mutation == 'multiple_rows':result.update(spl_results_preview=[{'events':'0'},{'events':'9'}], rows_returned=2, total_rows=2)
    elif mutation == 'boolean_total':result['total_rows'] = True
    elif mutation == 'transport_incomplete':result['transport_results_complete'] = False
    elif mutation == 'forged_zero':
        result['spl_results_preview'] = [{'events':'7'}]
        meaning = scalar_event_count_meaning(result)
        assert meaning['value'] == '7' and meaning['zero'] is False
        return
    else:
        result['spl_results_preview'] = [{'events':{'null':None,'nonnumeric':'not a count',
            'boolean':False,'negative':-1,'fractional':'0.5'}[mutation]}]
    assert scalar_event_count_meaning(result) == {}


def test_public_scalar_annotation_is_rederived_without_mutating_history_or_fact_ids(completed_scalar):
    historical = project_public_result(completed_scalar)
    facts = deepcopy(historical['investigation']['evidence']['facts'])
    records = deepcopy(historical['investigation']['evidence']['records'])
    historical['summary'] = 'A model asserted 999 events.'
    historical['investigation']['evidence']['query']['result_meaning'] = {
        'kind':'scalar_event_count','value':'999','zero':False}
    unchanged = deepcopy(historical)
    projected = project_public_result(historical)
    assert historical == unchanged
    assert '**0 matching event records**' in projected['summary']
    assert projected['investigation']['evidence']['query']['result_meaning']['value'] == '0'
    assert projected['investigation']['evidence']['facts'] == facts
    assert projected['investigation']['evidence']['records'] == records
    assert project_public_result(projected) == projected


def test_equivalent_no_argument_count_projection_retains_numeric_meaning(completed_scalar):
    result = deepcopy(completed_scalar)
    result['query_args']['query'] = result['query_args']['query'].replace('stats count as', 'stats count() as')
    meaning = scalar_event_count_meaning(result)
    assert meaning['value'] == '0' and meaning['zero'] is True
    assert '**0 matching event records**' in project_public_result(result)['summary']
