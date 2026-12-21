"""Synthetic administrative mappings and transport fixtures, never live evidence."""

from fixture_semantic_probe import complete_semantic_probe_verifier
from copy import deepcopy
from dataclasses import replace
from unittest.mock import patch

import pytest

import langgraph_multi_model_soc as graph
from analyst_execution_gate import require_analyst_query_authorized
from analyst_requirements import build_analyst_requirement_contract
from coverage_runtime import resolve_coverage
from environment_coverage_authority import TrustedCoverageRegistry
from environment_profile import KNOWN_SOURCETYPE_SEMANTICS
from event_investigation_planning import authentication_event_scope, recover_metadata_event_tool
from run_coverage_authority_cohort import fixture_inputs
from semantic_coverage_concepts import requested_concept
from spl_field_binding import bind_fields_for_plan
from spl_field_strategy import resolve_field_strategy

QUESTION = 'Did I have any failed logins on any of my machines in the last 7 days?'
DATASETS = [{'index': 'identity', 'sourcetype': 'auth:a'},
            {'index': 'identity', 'sourcetype': 'auth:b'}]
QUERY = 'search index=identity (sourcetype="auth:a" OR sourcetype="auth:b") action=failure'
ARGS = {'query': QUERY, 'earliest_time': '-7d', 'latest_time': 'now', 'row_limit': 100}
PROPOSAL = {'selected_tool': 'splunk_get_metadata', 'tool_args': {'type': 'hosts'},
            'intent': 'unknown', 'reason': 'inventory first', 'confidence': .8}


@pytest.fixture
def reviewed():
    inputs = fixture_inputs({'certified_datasets': DATASETS, 'environment_id': 'synthetic',
                             'status': 'complete'})
    registry = {'description': 'Fixture machine authentication events',
                'use_cases': ['identity_auth_activity'], 'field_aliases': {},
                'confidence': 'high', 'sources': ['fixture:admin-mapping'],
                'semantic_mappings': {'authentication_outcome': {
                    'kind': 'value_map', 'fields': ['action'],
                    'values': {'success': ['success'], 'failure': ['failure']},
                    'complete_attempt_universe': True, 'mapping_version': 'fixture_v1'}}}
    with patch('coverage_runtime._runtime_inputs', return_value=inputs), patch.dict(
        KNOWN_SOURCETYPE_SEMANTICS, {'auth:a': registry, 'auth:b': registry}
    ), patch.object(graph, 'RAG_ENABLED', False), patch.object(
        graph, '_template_override_mode', return_value='never'
    ), patch.object(graph, 'load_environment_profile', return_value=inputs.profile), patch(
        'environment_profile.load_environment_profile', return_value=inputs.profile
    ), patch('spl_structure_validate.load_environment_profile', return_value=inputs.profile):
        yield inputs


def state_with_strategy(reviewed, *, inaccessible=False):
    contract = build_analyst_requirement_contract(QUESTION).to_dict()
    with patch('spl_field_binding.suggest_domains_for_question', side_effect=AssertionError('No ranking')):
        bound = bind_fields_for_plan(QUESTION, PROPOSAL, profile=reviewed.profile)
    def fields(*_args):
        if inaccessible:
            raise PermissionError('fixture access denied')
        return {'action', 'host', '_time', '_raw', 'user', 'src'}
    strategy = resolve_field_strategy(
        QUESTION, PROPOSAL, field_bind_output=bound, profile=reviewed.profile,
        verifier=fields, semantic_value_verifier=complete_semantic_probe_verifier(lambda _request: {
            'sampled_events': 20, 'populated_events': 20, 'recognized_events': 20,
            'recognized_distinct': 2, 'required_literal_hits': 0,
            'observed_values': ['success', 'failure']}),
        analyst_requirement_contract=contract,
    )
    return {**graph.ingest_question({'question': QUESTION}), 'supported': True,
            'planner_output': deepcopy(PROPOSAL), 'field_bind_output': bound,
            'field_strategy_output': strategy, 'analyst_requirement_contract': contract}


def test_reported_question_has_event_predicate_and_exact_seven_day_scope(reviewed):
    state = state_with_strategy(reviewed)
    contract = state['analyst_requirement_contract']
    assert contract['time']['earliest'] == '-7d' and contract['time']['latest'] == 'now'
    assert contract['predicates'][0]['semantic_role'] == 'authentication_outcome'
    assert contract['predicates'][0]['value'] == 'failure'
    assert graph.guardrail_check(state)['supported']
    assert state['field_bind_output']['candidate_domains'] == DATASETS
    assert state['field_strategy_output']['roles']['authentication_outcome']['binding_status'] == 'verified'
    assert require_analyst_query_authorized(QUESTION, ARGS, requirement_contract=contract,
        field_strategy=state['field_strategy_output'])['passed']


def test_reviewed_union_discovery_does_not_guess_a_sourcetype_or_cross_pair(reviewed):
    state = state_with_strategy(reviewed)
    with patch('spl_field_discovery.discover_fields_for_plan',
               side_effect=AssertionError('Generic discovery cannot represent exact pairs')):
        result = graph.field_discovery_node(state)
    assert result['field_discovery_output']['skipped'] is True
    assert result['field_bind_output']['candidate_domains'] == DATASETS
    verified = state['field_strategy_output']['domain_verifications']
    assert {(d['index'], d['sourcetype']) for d in verified} == {
        (d['index'], d['sourcetype']) for d in DATASETS}


def test_authoritative_scope_reaches_planner_even_without_rag(reviewed):
    state = graph.ingest_question({'question': QUESTION})
    with patch.object(graph, '_call_ollama_json', return_value=deepcopy(PROPOSAL)) as call:
        result = graph.planner_node(state)
    assert call.call_count == 1
    payload = call.call_args.kwargs['user_payload']
    assert payload['event_investigation_scope']['datasets'] == [
        {**d, 'source': '', 'datamodel': ''} for d in DATASETS]
    assert payload['event_investigation_scope']['authority'] == 'reviewed_coverage'
    assert payload['event_investigation_scope']['earliest_time'] == '-7d'
    assert 'These cannot prove event occurrence' in call.call_args.kwargs['system_prompt']
    assert result['raw_planner_proposal']['selected_tool'] == 'splunk_get_metadata'
    assert result['planner_output']['intent'] == 'failed_login_activity'
    assert result['planner_output']['selected_tool'] == 'splunk_get_metadata'


@pytest.mark.parametrize('tool', ['splunk_get_info', 'splunk_get_indexes', 'splunk_get_metadata'])
def test_wrong_metadata_tool_gets_one_normal_grounded_writer_handoff(reviewed, tool):
    state = state_with_strategy(reviewed)
    state['planner_output']['selected_tool'] = tool
    with patch.object(graph, 'retrieve_saved_query_shortcut', return_value={}), patch.object(
        graph, 'build_resolved_domain_hints', return_value=''
    ), patch.object(graph, '_call_ollama_json', return_value={
        'selected_tool': 'splunk_run_query', 'tool_args': deepcopy(ARGS), 'confidence': .9
    }) as call:
        output = graph.writer_node(state)
    assert call.call_count == 1 and call.call_args.kwargs['call_role'] == 'writer'
    assert output['writer_output']['selected_tool'] == 'splunk_run_query'
    recovery = output['planner_output']['event_tool_recovery']
    assert recovery['attempts'] == recovery['max_attempts'] == 1
    assert recovery['original_tool'] == tool and recovery['status'] == 'grounded_writer'
    assert state['planner_output']['selected_tool'] == tool  # original evidence unchanged
    assert 'recovery_attempts=1' in str(output['stage_logs'])
    require_analyst_query_authorized(QUESTION, output['writer_output']['tool_args'],
        requirement_contract=state['analyst_requirement_contract'],
        field_strategy=state['field_strategy_output'])


def test_metadata_inventory_remains_metadata_without_coverage_or_recovery():
    question = 'List sourcetypes.'
    contract = build_analyst_requirement_contract(question).to_dict()
    assert authentication_event_scope(contract) == {}
    assert requested_concept(question) is None
    proposal = {**PROPOSAL, 'tool_args': {'type': 'sourcetypes'}}
    assert recover_metadata_event_tool(proposal, contract, {}) is proposal
    with patch.object(graph, '_preferred_analytical_candidate', return_value=(None, {})), patch.object(
        graph, 'retrieve_saved_query_shortcut', return_value={}
    ), patch.object(graph, 'RAG_ENABLED', False), patch.object(
        graph, 'build_resolved_domain_hints', return_value=''
    ), patch.object(graph, '_call_ollama_json', side_effect=AssertionError('No generation')):
        result = graph.writer_node({'question': question, 'supported': True,
            'analyst_requirement_contract': contract, 'planner_output': proposal})
    assert result['writer_output']['selected_tool'] == 'splunk_get_metadata'


@pytest.mark.parametrize('missing', ['no_review', 'removed_source', 'ambiguous_reviews'])
def test_unreviewed_stale_or_ambiguous_coverage_allows_planning_but_not_final_execution(reviewed, missing):
    inputs = reviewed
    if missing == 'no_review':
        inputs = replace(inputs, registry=TrustedCoverageRegistry())
    elif missing == 'removed_source':
        profile = deepcopy(inputs.profile)
        profile['indexes'][0]['sourcetypes'].remove('auth:b')
        inputs = replace(inputs, profile=profile)
    else:
        original = inputs.registry.reviewed_claims[0]
        alternate = replace(original, claim_id='independent-dataset-mapping', datasets=original.datasets[:1])
        inputs = replace(inputs, registry=TrustedCoverageRegistry((original, alternate)),
            review_records=inputs.review_records + (replace(inputs.review_records[0], certificate=alternate),))
    with patch('coverage_runtime._runtime_inputs', return_value=inputs), patch.object(
        graph, '_call_ollama_json', side_effect=AssertionError('No inference without authority')):
        state = graph.ingest_question({'question': QUESTION})
        result = graph.guardrail_check(state)
    assert result['supported'] is True
    assert graph.route_after_guardrail(result) == 'planner'
    assert result['coverage_authority']['planning_allowed'] is True
    assert result['coverage_authority']['authorized'] is False
    assert result['semantic_disposition_output']['final_query_allowed'] is False
    with patch('coverage_runtime._runtime_inputs', return_value=inputs), pytest.raises(PermissionError):
        require_analyst_query_authorized(QUESTION, ARGS,
            requirement_contract=state['analyst_requirement_contract'])


def test_live_access_failure_does_not_become_zero_failed_logins(reviewed):
    state = state_with_strategy(reviewed, inaccessible=True)
    with patch.object(graph, 'retrieve_saved_query_shortcut', return_value={}), patch.object(
        graph, 'build_resolved_domain_hints', return_value=''
    ), patch.object(graph, '_call_ollama_json', side_effect=AssertionError('No recovery inference')):
        state.update(graph.writer_node(state))
    assert state['supported'] is False
    assert state['planner_output']['event_tool_recovery']['attempts'] == 0
    assert state['planner_output']['event_tool_recovery']['reason'] == 'authentication_binding_unverified_or_inaccessible'
    state.update(graph.validate_final_plan_node(state))
    result = graph.summarize_node(state)['output']
    assert result['execution_status'] == 'not_executed'
    assert 'No event query ran' in result['summary']
    assert 'no failed logins' not in result['summary'].lower()


@pytest.mark.parametrize('query', [
    QUERY.replace('index=identity', 'index=botsv3'),
    QUERY.replace('index=identity', 'index=*'),
    'search index=identity sourcetype="auth:a" action=failure',
    QUERY + ' OR (index=botsv3 sourcetype="auth:a" action=failure)',
])
def test_sample_substitution_wildcards_and_partial_scope_cannot_execute(reviewed, query):
    state = state_with_strategy(reviewed)
    with pytest.raises(PermissionError):
        require_analyst_query_authorized(QUESTION, {**ARGS, 'query': query},
            field_strategy=state['field_strategy_output'])


def test_time_change_and_unverified_failure_projection_cannot_execute(reviewed):
    state = state_with_strategy(reviewed)
    with pytest.raises(PermissionError):
        require_analyst_query_authorized(QUESTION, {**ARGS, 'earliest_time': '-24h'},
            field_strategy=state['field_strategy_output'])
    with pytest.raises(PermissionError):
        require_analyst_query_authorized(QUESTION, ARGS, field_strategy={})


def test_malformed_planner_response_uses_existing_bounded_fallback(reviewed):
    with patch.object(graph, '_planner_role_candidates', return_value=[('fixture-planner', 'planner')]), patch.object(
        graph, '_call_ollama_json', return_value=['malformed response']
    ) as call:
        output = graph.planner_node(graph.ingest_question({'question': QUESTION}))
    assert call.call_count == 1
    assert call.call_args.kwargs['call_role'] == 'planner'
    assert output['planner_output']['selected_tool'] == 'splunk_run_query'
    assert output['planner_output']['source'] == 'planner_fallback'
    assert output['planner_output']['tool_args']['earliest_time'] == '-7d'


def test_unknown_machine_qualifier_is_not_silently_erased():
    assert requested_concept(QUESTION.replace('my machines', 'my production tenant machines')) is None


def test_new_linux_logon_wording_with_metadata_proposal_asks_for_one_dataset():
    question = 'Do I have any failed logons in the last 24 hours on my linux machines?'
    state = graph.ingest_question({'question': question})
    state.update(supported=True, planner_output=deepcopy(PROPOSAL))
    with patch.object(graph, '_preferred_analytical_candidate', return_value=(None, {})), patch.object(
        graph, 'retrieve_saved_query_shortcut', return_value={}
    ), patch.object(graph, 'RAG_ENABLED', False), patch.object(
        graph, 'build_resolved_domain_hints', return_value=''
    ), patch.object(graph, '_call_ollama_json', side_effect=AssertionError('No generation without scope')):
        result = graph.writer_node(state)
    assert result['supported'] is False
    assert result['guardrail_reason'].count('?') == 1
    assert 'Which index and sourcetype' in result['guardrail_reason']
    assert state['analyst_requirement_contract']['time']['earliest'] == '-24h'


@pytest.mark.parametrize('qualifier,outcome', [('failed', 'failure'), ('successful', 'success')])
@pytest.mark.parametrize('verb', ['have I had', 'did I have'])
@pytest.mark.parametrize('noun', ['logins', 'logons'])
def test_logon_count_wording_preserves_measure_predicate_and_time(qualifier, outcome, verb, noun):
    question = f'how many {qualifier} {noun} {verb} in the last 24 hours?'
    contract = build_analyst_requirement_contract(question)
    assert dict(contract.coverage_request)['operation'] == 'count'
    assert requested_concept(question).qualifier == qualifier
    assert len(contract.measures) == 1 and contract.measures[0].function == 'count'
    assert any(p.semantic_role == 'authentication_outcome' and p.value == outcome for p in contract.predicates)
    assert contract.time.earliest == '-24h' and contract.time.latest == 'now'


@pytest.mark.parametrize('question', ['how many failed logons have I had in the last 24 hours?',
                                    'how many failed logins did I have in the last 24 hours?'])
def test_exact_live_count_clarifies_records_versus_attempts_before_inference_or_discovery(question):
    profile = {'indexes': [{'index': 'linux', 'sourcetypes': ['linux_audit']}]}
    with patch.object(graph, 'load_environment_profile', return_value=profile), patch.object(
        graph, '_call_ollama_json', side_effect=AssertionError('No inference before scope review')
    ) as model, patch.object(graph, '_summarize_with_timeout', side_effect=AssertionError('No summary inference')) as summary, patch.object(
        graph, 'run_splunk_query_args', side_effect=AssertionError('No event or discovery query')
    ) as query, patch('minimal_question_to_answer.run_splunk_query_args',
        side_effect=AssertionError('No sample dataset discovery')) as discovery:
        result = graph.build_graph().invoke({'question': question})
    output = result['output']
    assert output['supported'] is False and output['execution_status'] == 'not_executed'
    assert result['validation_reason'] == 'semantic_clarification_required'
    assert output['summary'].count('?') == 1
    assert 'matching records or unique authentication attempts' in output['summary']
    assert result['analyst_requirement_contract']['time']['earliest'] == '-24h'
    assert result['coverage_authority']['authorized'] is False
    for call in (model, summary, query, discovery):
        call.assert_not_called()


@pytest.mark.parametrize('extra', [' for administrators', ' on my linux machines', ' excluding service accounts'])
def test_count_recognizer_does_not_discard_unknown_population_qualifiers(extra):
    question = 'how many failed logons have I had in the last 24 hours'
    assert requested_concept(question + extra) is None


def test_valid_zero_result_search_is_executed_and_not_a_missing_search(reviewed):
    from semantic_candidate_select import new_query_budget
    state = state_with_strategy(reviewed)
    state.update(validation_ok=True, query_budget_output=new_query_budget(), final_plan={'selected_tool': 'splunk_run_query',
                 'intent': 'failed_login_activity', 'tool_args': deepcopy(ARGS)})
    with patch.object(graph, 'run_splunk_query_args', return_value={
        'structured': {'results': [], 'total_rows': 0, 'truncated': False}
    }) as run:
        state.update(graph.run_tool_node(state))
    run.assert_called_once()
    assert run.call_args.args[0]['earliest_time'] == '-7d'
    assert state['splunk_data']['structured']['total_rows'] == 0
    with patch.object(graph, '_summarize_with_timeout', return_value='No matching events were returned.'):
        result = graph.summarize_node(state)['output']
    assert result['execution_status'] != 'not_executed'
    assert result['selected_tool'] == 'splunk_run_query'
    assert 'No event query ran' not in result['summary']


def test_complete_fixture_graph_uses_recovery_then_normal_execution_gates(reviewed):
    state = state_with_strategy(reviewed)
    roles = []
    def model(**kwargs):
        role = kwargs['call_role']
        roles.append(role)
        if role == 'planner':
            return deepcopy(PROPOSAL)
        if role == 'writer':
            return {'selected_tool': 'splunk_run_query', 'tool_args': deepcopy(ARGS)}
        if role in {'analyst_reviewer', 'security_reviewer', 'peer_reviewer', 'peer_reviewer_2'}:
            return {'approved': True, 'confidence': .9, 'revised_tool_args': deepcopy(ARGS),
                    'revised_selected_tool': 'splunk_run_query', 'issues': []}
        if role == 'evidence_reviewer':
            return {'confidence': .9, 'evidence_quality': 'good', 'key_findings': ['Fixture match']}
        raise AssertionError('Unexpected inference role: ' + role)
    rows = [{'_time': 'fixture', 'host': 'fixture-machine', 'action': 'failure',
             'user': 'fixture-user', 'src': '192.0.2.1', '_raw': 'fixture authentication failure'}]
    with patch.object(graph, '_call_ollama_json', side_effect=model), patch(
        'spl_field_strategy.resolve_field_strategy', return_value=state['field_strategy_output']
    ), patch('spl_domain_knowledge.bind_domain_knowledge_for_plan', return_value={'matched': False}), patch.object(
        graph, 'retrieve_saved_query_shortcut', return_value={}
    ), patch.object(graph, 'run_splunk_query_args', return_value={
        'structured': {'results': rows, 'total_rows': 1, 'truncated': False}
    }) as transport, patch('spl_candidate_validation.validate_spl_with_parser', return_value={
        'status': 'SPL_PARSE_PASSED', 'passed': True, 'available': True
    }), patch.object(graph, '_summarize_with_timeout', return_value='Fixture authentication match.'):
        result = graph.build_graph().invoke({'question': QUESTION})
    assert roles.count('planner') == 1 and roles.count('writer') == 1
    assert 'planner_repair' not in roles
    assert transport.called, result.get('output')
    assert result['output']['supported'], result['output']
    assert result['output']['execution_status'] == 'complete'
    assert result['planner_output']['event_tool_recovery']['attempts'] == 1
    assert result['output']['planner']['raw_proposal']['selected_tool'] == 'splunk_get_metadata'
    assert all(c.args[0]['earliest_time'] == '-7d' for c in transport.call_args_list)


def test_diagnostics_distinguish_actual_fallback_model_and_preserve_raw_proposal():
    state = graph.ingest_question({'question': QUESTION})
    state.update(supported=False, validation_ok=False,
                 planner_output={'planner_model_used': 'fixture-fallback-model'},
                 raw_planner_proposal=deepcopy(PROPOSAL))
    output = graph.summarize_node(state)['output']
    assert output['planner_model'] == output['planner']['model'] == 'fixture-fallback-model'
    assert output['planner']['raw_proposal'] == PROPOSAL
