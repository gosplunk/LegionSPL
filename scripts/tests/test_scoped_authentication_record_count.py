"""Explicit one-time record scope needs no claim of complete fleet coverage."""
from unittest.mock import patch

import pytest

import langgraph_multi_model_soc as graph
from analyst_execution_gate import require_analyst_query_authorized
from analyst_requirements import build_analyst_requirement_contract
from event_investigation_planning import authentication_scope_question
from intent_scope import evaluate_candidate_intent


QUESTION = ('Count records in index=linux sourcetype=linux_audit where type=USER_AUTH and res=failed '
            'in the last 24 hours, broken down by host.')
ARGS = dict(query='search index=linux sourcetype=linux_audit type=USER_AUTH res=failed | stats count as events by host',
            earliest_time='-24h', latest_time='now', row_limit=100)


def test_unresolved_scope_offers_one_actionable_record_count_without_selecting_candidates():
    scope = {'authorized': False, 'discovery': {'candidates': [
        {'dataset': {'index': 'candidate-linux', 'sourcetype': 'candidate-audit'}},
        {'dataset': {'index': 'botsv3', 'sourcetype': 'sample-audit'}}]}}
    question = authentication_scope_question(scope)
    assert question.count('?') == 1
    assert 'Which index and sourcetype' in question
    assert 'event-type and outcome filters' in question
    assert 'one-time scoped count' in question and 'requested time range' in question
    assert 'multiple records may describe one attempt' in question
    assert 'will not establish coverage of every machine' in question
    assert 'No event query ran and no alternate dataset was used.' in question
    for unapproved in ('candidate-linux', 'candidate-audit', 'botsv3', 'sample-audit'):
        assert unapproved not in question
    assert 'administrator' not in question and 'review coverage' not in question


def test_already_reviewed_scope_keeps_specific_field_and_access_question():
    question = authentication_scope_question({'authorized': True,
        'datasets': [{'index': 'reviewed', 'sourcetype': 'reviewed:auth'}]})
    assert question == ('Can you confirm the authentication outcome field/value and read access for reviewed/reviewed:auth '
                        'over the requested time range? No event query ran and no alternate dataset was used.')


def test_explicit_record_count_passes_full_final_intent_gate_without_coverage_certificate():
    contract = build_analyst_requirement_contract(QUESTION)
    assert not contract.coverage_request
    assert not contract.predicates
    assert contract.dimensions == ('host',)
    assert contract.measures[0].function == 'count'
    assert {(p.field, p.operator, p.value, p.authority) for p in contract.population_authority.predicates} == {
        ('index', '=', 'linux', 'USER_EXPLICIT'), ('sourcetype', '=', 'linux_audit', 'USER_EXPLICIT'),
        ('type', '=', 'USER_AUTH', 'USER_EXPLICIT'), ('res', '=', 'failed', 'USER_EXPLICIT')}
    with patch('coverage_runtime._runtime_inputs', side_effect=AssertionError('No persistent coverage approval required')) as registry:
        report = require_analyst_query_authorized(QUESTION, ARGS, requirement_contract=contract)
    assert report['passed'] and report['intent_scope']['selection_proof_complete']
    assert report['intent_scope']['coverage_authority'] is None
    assert report['captured']['time']['earliest'] == '-24h'
    assert report['captured']['time']['latest'] == 'now'
    registry.assert_not_called()


@pytest.mark.parametrize('query,earliest', [
    ('search index=linux sourcetype=linux_audit res=failed | stats count as events by host', '-24h'),
    ('search index=linux sourcetype=linux_audit type=USER_AUTH | stats count as events by host', '-24h'),
    ('search index=botsv3 sourcetype=linux_audit type=USER_AUTH res=failed | stats count as events by host', '-24h'),
    (ARGS['query'], '-7d'),
    ('search index=linux sourcetype=linux_audit type=USER_AUTH res=failed | stats dc(user) as events by host', '-24h'),
    ('search index=linux sourcetype=linux_audit type=USER_AUTH res=failed | stats count as events', '-24h'),
])
def test_population_measure_grouping_and_time_changes_cannot_reach_execution(query, earliest):
    args = {**ARGS, 'query': query, 'earliest_time': earliest}
    contract = build_analyst_requirement_contract(QUESTION)
    report = evaluate_candidate_intent(contract, args)
    assert not report['passed'] and not report['semantic_disposition']['candidate_execution_allowed']
    with pytest.raises(PermissionError, match='analyst_execution_blocked'):
        require_analyst_query_authorized(QUESTION, args, requirement_contract=contract)


def test_broad_unreviewed_count_still_clarifies_before_generation_or_execution():
    question = 'how many failed logins did I have in the last 24 hours?'
    profile = {'indexes': [{'index': 'linux', 'sourcetypes': ['linux_audit']}]}
    with patch.object(graph, 'load_environment_profile', return_value=profile), patch.object(
        graph, '_call_ollama_json', side_effect=AssertionError('No model before scope')) as model, patch.object(
        graph, '_summarize_with_timeout', side_effect=AssertionError('No summary model')) as summary, patch.object(
        graph, 'run_splunk_query_args', side_effect=AssertionError('No execution before scope')) as run:
        result = graph.build_graph().invoke({'question': question})
    assert result['output']['execution_status'] == 'not_executed'
    assert result['validation_reason'] == 'semantic_clarification_required'
    assert result['coverage_authority']['authorized'] is False
    assert 'matching records or unique authentication attempts' in result['output']['summary']
    assert result['output']['summary'].count('?') == 1
    for call in (model, summary, run):
        call.assert_not_called()


def test_natural_record_question_reaches_planning_without_implying_final_scope_authority():
    question = 'How many failed Linux authentication records were logged in the last 24 hours, broken down by host?'
    profile = {'indexes': [{'index': 'linux', 'sourcetypes': ['linux_audit']}]}
    state = graph.ingest_question({'question': question})
    assert not state['analyst_requirement_contract'].get('coverage_request')
    with patch('coverage_registry_store.load_reviewed_registry', side_effect=AssertionError('No completeness review required')) as registry, patch.object(
        graph, 'load_environment_profile', return_value=profile), patch.object(
        graph, '_call_ollama_json', side_effect=AssertionError('Guardrail must not generate')) as model, patch.object(
        graph, 'run_splunk_query_args', side_effect=AssertionError('Guardrail must not execute')) as run:
        result = graph.guardrail_check(state)
    assert result['supported']
    assert graph.route_after_guardrail(result) == 'planner'
    assert not result.get('semantic_clarification')
    assert state['analyst_requirement_contract']['time']['earliest'] == '-24h'
    assert state['analyst_requirement_contract']['dimensions'] == ['host']
    # Admission to planning grants no source or event-definition authority.
    # Even a plausible Linux record query must pass the actual final gate.
    with pytest.raises(PermissionError, match='analyst_execution_blocked'):
        require_analyst_query_authorized(question, ARGS,
            requirement_contract=state['analyst_requirement_contract'])
    for call in (registry, model, run):
        call.assert_not_called()


@pytest.mark.parametrize('question', [
    'How many failed Linux authentication records were logged in the last 24 hours for administrators?',
    'How many failed Linux authentication records were logged in the last 24 hours, excluding service accounts?',
    'How many failed Linux authentication records were logged in the last 24 hours in index=linux?',
    QUESTION,
])
def test_record_scope_recognizer_never_swallows_unknown_qualifiers_or_explicit_scope(question):
    from event_investigation_planning import authentication_record_count_needs_scope
    with patch('coverage_registry_store.load_reviewed_registry', side_effect=AssertionError('Not this bounded request')) as registry:
        assert not authentication_record_count_needs_scope(question, build_analyst_requirement_contract(question))
    registry.assert_not_called()


def test_existing_reviewed_authentication_scope_defers_to_ordinary_grounding_without_authorizing_it():
    from types import SimpleNamespace
    from event_investigation_planning import authentication_record_count_needs_scope
    from run_coverage_authority_cohort import fixture_inputs
    question = 'How many failed Linux authentication records were logged in the last 24 hours, broken down by host?'
    inputs = fixture_inputs({'certified_datasets': [{'index': 'reviewed', 'sourcetype': 'reviewed:auth'}],
                             'environment_id': 'fixture', 'status': 'complete'})
    original = build_analyst_requirement_contract(question).to_dict()
    with patch('coverage_registry_store.load_reviewed_registry', return_value=SimpleNamespace(registry=inputs.registry)):
        assert not authentication_record_count_needs_scope(question, original)
    assert original == build_analyst_requirement_contract(question).to_dict()
    assert not original.get('coverage_request')
    assert not original['dataset_locks']['indexes']


def test_explicit_one_time_question_continues_from_guardrail_without_persistent_review():
    profile = {'indexes': [{'index': 'linux', 'sourcetypes': ['linux_audit']}]}
    state = graph.ingest_question({'question': QUESTION})
    with patch.object(graph, 'load_environment_profile', return_value=profile), patch(
        'coverage_registry_store.load_reviewed_registry', side_effect=AssertionError('No persistent review required')) as registry:
        result = graph.guardrail_check(state)
    assert result['supported']
    assert not result.get('semantic_clarification')
    assert not state['analyst_requirement_contract'].get('coverage_request')
    registry.assert_not_called()


def test_legitimate_metadata_inventory_keeps_metadata_tool_without_scope_clarification():
    question = 'List indexes I can access.'
    state = graph.ingest_question({'question': question})
    state.update(supported=True, planner_output={'selected_tool': 'splunk_get_indexes',
        'tool_args': {}, 'intent': 'inventory', 'reason': 'fixture inventory proposal'})
    with patch.object(graph, '_preferred_analytical_candidate', return_value=(None, {})), patch.object(
        graph, 'retrieve_saved_query_shortcut', return_value={}), patch.object(
        graph, '_template_override_mode', return_value='never'), patch.object(graph, 'RAG_ENABLED', False), patch.object(
        graph, 'build_resolved_domain_hints', return_value={}), patch.object(graph, 'load_environment_profile', return_value={}), patch.object(
        graph, '_call_ollama_json', side_effect=AssertionError('No writer needed')):
        result = graph.writer_node(state)
    assert result.get('supported', True)
    assert result['writer_output']['selected_tool'] == 'splunk_get_indexes'
    assert result['writer_output']['reason'] == 'writer_bypass_non_query_tool'
    assert not result.get('semantic_clarification')
