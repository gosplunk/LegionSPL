"""Activity retrieval and analytical counts have distinct immutable output shapes."""
import json

import pytest

from analyst_requirements import build_analyst_requirement_contract, evaluate_candidate_requirements
from spl_writer_prompt import build_writer_system_prompt, build_writer_user_payload

AUTH = 'Show failed authentication activity in the last hour.'
OPERATIONAL = ('Show application events with status>=500 in index=service_fixture '
               'sourcetype=application_records in the last hour.')


@pytest.mark.parametrize('question', [AUTH, OPERATIONAL, 'Find authentication failures in the last 60 minutes.'])
def test_record_retrieval_shape_is_authoritative_even_without_grouping(question):
    contract = build_analyst_requirement_contract(question)
    assert [(item.kind, item.value) for item in contract.required_literals if item.kind == 'result_shape'] == [('result_shape', 'records')]
    assert not contract.measures
    for compact in (False, True):
        system = build_writer_system_prompt(question=question, analyst_requirement_contract=contract.to_dict(),
            intent='failed_login_activity', compact=compact)
        assert 'result_shape requirement is records' in system
        assert 'No grouping requested does not mean count' in system
        assert 'SPL stats count is valid' not in system
        assert 'Few-shot gold examples' not in system
        # Ordinary activity bindings retain the full extraction-stage boundary.
        assert 'regex_requirements' in system
        payload = build_writer_user_payload(question=question, planner_output={'selected_tool': 'splunk_run_query'},
            analyst_requirement_contract=contract.to_dict(), compact=compact,
            canonical_template_query='search index=template | stats count')
        assert payload['requested_result_shape']['kind'] == 'records'
        assert not payload.get('canonical_template_query')
        assert any(item['kind'] == 'result_shape' for item in payload['analyst_requirement_contract']['required_literals'])


@pytest.mark.parametrize('question', [
    'How many failed logons have I had in the last 24 hours?',
    'Count authentication events in the last hour.',
    'Show failed authentication event counts by host in the last hour.',
    'Show failures grouped by host.', 'Show application events summary.',
    'Show application events summarized.', 'Show application events statistical summary.',
    'Have there been any failed logons in the last hour?',
    'Which indexes have data in the last hour?',
])
def test_counts_summaries_grouping_inventory_and_existence_are_not_forced_to_records(question):
    contract = build_analyst_requirement_contract(question)
    assert not any(item.kind == 'result_shape' for item in contract.required_literals)
    system = build_writer_system_prompt(question=question, analyst_requirement_contract=contract.to_dict(), compact=True)
    assert 'result_shape requirement is records' not in system
    assert 'SPL stats count is valid' in system


def test_legitimate_explicit_record_count_keeps_its_count_operation():
    question = 'Count records in index=fixture sourcetype=native in the last hour.'
    contract = build_analyst_requirement_contract(question)
    assert any(measure.function == 'count' for measure in contract.measures)
    result = evaluate_candidate_requirements(contract.to_dict(), {'query': 'search index=fixture sourcetype=native | stats count',
        'earliest_time': '-1h', 'latest_time': 'now', 'row_limit': 100})
    assert result['passed'], result['failures']


def test_result_shape_survives_full_wire_and_compact_immutable_contract_exports():
    from analyst_requirements import parse_analyst_requirement_contract, compact_contract
    original = build_analyst_requirement_contract(AUTH)
    restored = parse_analyst_requirement_contract(json.loads(json.dumps(original.to_dict())))
    assert restored.to_dict() == original.to_dict()
    assert {'value': 'records', 'kind': 'result_shape', 'source': 'analyst_text', 'required': True} in compact_contract(restored)['required_literals']
    assert restored.population_authority.question_sha256 == original.population_authority.question_sha256


@pytest.mark.parametrize('question,query', [
    ('Show Cisco ASA events in index=network.', 'search index=network sourcetype="cisco:asa"'),
    ('How many Cisco ASA events are in index=network?', 'search index=network sourcetype="cisco:asa" | stats count'),
    ('Show Cisco ASA event counts by host in index=network.', 'search index=network sourcetype="cisco:asa" | stats count by host'),
])
def test_independent_legacy_wording_has_valid_record_and_requested_count_contracts(question, query):
    # These literals are independent expected candidates, not copied from the
    # template under test. This checks contract meaning, not source permission.
    contract = build_analyst_requirement_contract(question)
    report = evaluate_candidate_requirements(contract, {'query': query, 'earliest_time': contract.time.earliest,
        'latest_time': contract.time.latest, 'row_limit': 100}, field_strategy={})
    assert report['passed'], report['failures']


@pytest.mark.parametrize('command', ['stats count', 'stats values(host)', 'timechart count', 'chart count', 'top host'])
def test_contract_rejects_collapsing_event_rows_independently_of_domain_template(command):
    contract = build_analyst_requirement_contract(OPERATIONAL)
    result = evaluate_candidate_requirements(contract.to_dict(), {'query':
        'search index=service_fixture sourcetype=application_records status>=500 | ' + command,
        'earliest_time': '-1h', 'latest_time': 'now', 'row_limit': 100})
    assert not result['passed']
    assert 'REQUIRED_RESULT_SHAPE_MISMATCH:records' in result['failures']


@pytest.mark.parametrize('operational', [False, True])
@pytest.mark.parametrize('wrong_count', [False, True])
def test_actual_graph_writer_receives_record_shape_and_only_matching_shape_executes(operational, wrong_count):
    from scripts.tests.test_investigation_system_graph_integration import CorpusGraph
    scenario = CorpusGraph('operational_application_performance' if operational else 'auth_distribution_with_alternatives',
                           operational=operational)
    question = OPERATIONAL if operational else AUTH
    if wrong_count:scenario.args['query'] += ' | stats count'
    state = scenario.run(question)
    writer = next(call for call in scenario.calls if call['call_role'] == 'writer')
    assert 'result_shape requirement is records' in writer['system_prompt']
    assert writer['user_payload']['requested_result_shape']['kind'] == 'records'
    assert any(item['kind'] == 'result_shape' for item in writer['user_payload']['analyst_requirement_contract']['required_literals'])
    if wrong_count:
        assert not scenario.searches
        assert state['output']['execution_status'] == 'not_executed'
        assert 'REQUIRED_RESULT_SHAPE_MISMATCH' in json.dumps(state)
    else:
        # The five-row candidate probe may require one separately budgeted
        # completeness retrieval. This is not a later-stage failure retry.
        assert scenario.searches and len(scenario.probes) + len(scenario.searches) <= 5
        assert all('| stats' not in row['query'] for row in scenario.searches)
        assert state['output']['execution_status'] == 'complete'
        assert state['output']['rows_returned'] > 0
        assert state['query_budget_output']['used'] <= 5
