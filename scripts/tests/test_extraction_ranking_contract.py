"""Regression cases for the request-owned extraction, population and ordered prefix."""
import pytest

from analyst_requirements import (
    build_analyst_requirement_contract, evaluate_candidate_requirements, authoritative_requirement_preflight,
)
from intent_scope import evaluate_intent_scope
from spl_plan_migration import normalize_analytical_plan_candidate

PATTERN = '<EventID(?:[[:space:]]+[^>]*)?>(?<xml_event_id>[0-9]+)</EventID>'
BOUNDS = 'earliest=1796063370 latest=1796066970'
FIXED = (
    'Search {scope} using the fixed time window ' + BOUNDS +
    '. Extract xml_event_id from _raw using rex with this exact pattern: ' + PATTERN +
    '. Exclude events where the extraction found no ID. Return the five most frequent IDs with '
    'columns xml_event_id and events. Sort by event count descending, then by event ID ascending to break ties.'
)
SPL = ('search index=windows sourcetype=XmlWinEventLog | rex field=_raw "' + PATTERN +
       '" | where isnotnull(xml_event_id) | stats count AS events BY xml_event_id'
       ' | sort 0 -events +xml_event_id | head 5')
NATIVE_ARGS = {'query': SPL, 'earliest_time': '1796063370', 'latest_time': '1796066970', 'row_limit': 100}
ASSIGNMENTS = 'events matching index=windows sourcetype=XmlWinEventLog'
NATURAL = 'the windows index and XmlWinEventLog sourcetype'


@pytest.mark.parametrize('scope', [ASSIGNMENTS, NATURAL])
def test_exact_rex_and_tie_are_executable_request_requirements(scope):
    question = FIXED.format(scope=scope)
    contract = build_analyst_requirement_contract(question)
    assert authoritative_requirement_preflight(contract) == []
    assert contract.to_dict()['dataset_locks'] == {'indexes': ['windows'], 'sourcetypes': ['XmlWinEventLog']}
    assert contract.dimensions == ('xml_event_id',)
    assert contract.output_projection == ('xml_event_id', 'events')
    assert (contract.time.earliest, contract.time.latest) == ('1796063370', '1796066970')
    assert type(contract).from_dict(contract.to_dict()).to_dict() == contract.to_dict()
    scope_report = evaluate_intent_scope(contract, NATIVE_ARGS)
    assert scope_report['passed'], scope_report['failures']
    candidate = evaluate_candidate_requirements(contract, NATIVE_ARGS)
    assert candidate['passed'], candidate['failures']
    plan = normalize_analytical_plan_candidate(question, {
        'datasets': [{'index': 'windows', 'sourcetype': 'XmlWinEventLog'}],
        'analysis': {'measures': [{'function': 'count', 'name': 'event_count'}]},
        'execution': {'row_limit': 100},
    })
    assert plan['analysis']['measures'] == [{'function': 'count', 'name': 'events'}]
    assert plan['analysis']['dimensions'] == ['xml_event_id']
    assert plan['analysis']['output_fields'] == ['xml_event_id', 'events']
    assert [(r['field'], r['direction'], r['limit']) for r in plan['analysis']['ranking']] == [
        ('events', 'desc', 5), ('xml_event_id', 'asc', 5),
    ]


@pytest.mark.parametrize(('before', 'after'), [
    (PATTERN, PATTERN.replace('EventID', 'EventId')),
    ('field=_raw', 'field=message'),
    ('| rex', '| eval _raw=host | rex'),
    (' +xml_event_id', ''),
    (' +xml_event_id', ' -xml_event_id'),
    ('-events +xml_event_id', '+xml_event_id -events'),
    ('head 5', 'head 7'),
    ('AS events', 'AS total'),
    (' BY xml_event_id', ' BY host'),
    (' | where isnotnull(xml_event_id)', ''),
    (' | rex field=_raw "' + PATTERN + '" | where isnotnull(xml_event_id)',
     ' | where isnotnull(xml_event_id) | rex field=_raw "' + PATTERN + '"'),
])
def test_candidate_cannot_discard_one_requirement(before, after):
    contract = build_analyst_requirement_contract(FIXED.format(scope=ASSIGNMENTS))
    args = dict(NATIVE_ARGS, query=SPL.replace(before, after))
    assert not evaluate_candidate_requirements(contract, args)['passed'] or not evaluate_intent_scope(contract, args)['passed']


@pytest.mark.parametrize('capture', ['sensor_code', 'sensorCode', 'XMLSensorCode'])
def test_extracted_dimension_and_measure_alias_on_unfamiliar_source(capture):
    question = (FIXED.format(scope='the sensorlake index and acme:metric sourcetype')
                .replace('xml_event_id', capture).replace('EventID', 'Code')
                .replace('event ID ascending', 'sensor code ascending').replace('frequent IDs', 'frequent codes')
                .replace('and events. Sort', 'and frequency. Sort'))
    query = (SPL.replace('windows', 'sensorlake').replace('XmlWinEventLog', 'acme:metric')
             .replace('EventID', 'Code').replace('xml_event_id', capture)
             .replace('AS events', 'AS frequency').replace('-events', '-frequency'))
    contract = build_analyst_requirement_contract(question)
    assert contract.to_dict()['dataset_locks'] == {'indexes': ['sensorlake'], 'sourcetypes': ['acme:metric']}
    assert contract.measures[0].name == 'frequency'
    plan = normalize_analytical_plan_candidate(question, {'analysis': {'measures': [{'function': 'count', 'name': 'count'}]}})
    assert plan['analysis']['dimensions'] == [capture]
    assert plan['analysis']['output_fields'] == [capture, 'frequency']
    assert plan['analysis']['ranking'][-1]['field'] == capture
    args = dict(NATIVE_ARGS, query=query)
    assert evaluate_candidate_requirements(contract, args)['passed']
    assert evaluate_intent_scope(contract, args)['passed']


def test_genuine_order_expression_stays_an_intake_block():
    question = FIXED.format(scope=ASSIGNMENTS).replace('event ID ascending', 'abs(xml_event_id) ascending')
    import langgraph_multi_model_soc as graph
    state = graph.ingest_question({'question': question})
    decision = graph.guardrail_check(state)
    assert decision['validation_reason'] == 'ORDERING_EXPRESSION_UNSUPPORTED'
    disposition = decision['semantic_disposition_output']
    assert disposition['hard_blocks'] == ['ORDERING_EXPRESSION_UNSUPPORTED']
    assert not disposition['recoverable_gaps']
    assert not disposition['candidate_execution_allowed']

def test_verbatim_pattern_is_opaque_to_scope_time_and_order_prose():
    from regex_sme import spl_string
    # These PCRE comments are data. They resemble requests to unrelated parsers.
    pattern = r'(?<xml_event_id>\b[0-9]+)(?#order by abs(score) earliest=0 index=other)'
    question = FIXED.format(scope=ASSIGNMENTS).replace(PATTERN, "`" + pattern + "`")
    contract = build_analyst_requirement_contract(question)
    assert contract.derivations[0].pattern == pattern
    assert authoritative_requirement_preflight(contract) == []
    assert contract.to_dict()['dataset_locks'] == {'indexes': ['windows'], 'sourcetypes': ['XmlWinEventLog']}
    assert (contract.time.earliest, contract.time.latest) == ('1796063370', '1796066970')
    query = SPL.replace('"' + PATTERN + '"', spl_string(pattern))
    args = dict(NATIVE_ARGS, query=query)
    assert evaluate_candidate_requirements(contract, args)['passed']
    assert evaluate_intent_scope(contract, args)['passed']
