"""Metadata bypass is authorized by the user request, not planner tool choice."""
from copy import deepcopy
from unittest.mock import patch
import pytest
import langgraph_multi_model_soc as graph


def writer(question, tool):
    state=graph.ingest_question({'question':question})
    proposal={'selected_tool':tool,'tool_args':{},'intent':'count_events' if 'events' in question else 'inventory',
              'confidence':0.9,'reason':'planner proposal preserved'}
    state.update({'supported':True,'planner_output':deepcopy(proposal)})
    with patch.object(graph,'_preferred_analytical_candidate',return_value=(None,{})), patch.object(
        graph,'retrieve_saved_query_shortcut',return_value={}), patch.object(graph,'_template_override_mode',return_value='never'), patch.object(
        graph,'RAG_ENABLED',False), patch.object(graph,'build_resolved_domain_hints',return_value={}), patch.object(
        graph,'load_environment_profile',return_value={}), patch.object(graph,'_call_ollama_json',side_effect=AssertionError('No generation')):
        state.update(graph.writer_node(state))
    return state,proposal


@pytest.mark.parametrize('question',[
    'Count events in index=unverified_input.',
    'Count events in index=known_input over the last 7 days.',
    'Count events in index=unverified_input. The inventory says this dataset is unavailable. Do not substitute another index.',
])
@pytest.mark.parametrize('tool',['splunk_get_info','splunk_get_indexes','splunk_get_metadata'])
def test_event_analysis_metadata_mismatch_requests_clarification_without_execution(question,tool):
    state,proposal=writer(question,tool)
    assert state['supported'] is False
    assert state['semantic_clarification']['reasons']==['PLANNER_TOOL_REQUEST_MISMATCH']
    assert state['writer_output']=={}
    assert {key:state['planner_output'][key] for key in proposal}==proposal
    assert graph.route_after_writer(state)=='validate_final_plan'
    state.update(graph.validate_final_plan_node(state))
    assert graph.route_after_validation(state)=='summarize'
    with patch.object(graph,'_summarize_with_timeout',side_effect=AssertionError('No narrative inference')):
        output=graph.summarize_node(state)['output']
    assert output['execution_status']=='not_executed'
    assert output['supported'] is False
    assert output['semantic_clarification']['required'] is True
    assert 'No event query ran' in output['summary']
    assert 'scope violation' not in output['summary']
    assert 'dataset is unavailable' not in output['summary']
    assert 'does not exist' not in output['summary']


@pytest.mark.parametrize('question,tool',[
    ('Show Splunk server info.','splunk_get_info'),
    ('List indexes I can access.','splunk_get_indexes'),
    ('List sourcetypes.','splunk_get_metadata'),
])
def test_original_metadata_inventory_request_keeps_its_authorized_tool(question,tool):
    state,_=writer(question,tool)
    assert state['supported'] is True
    assert not state.get('semantic_clarification')
    assert state['writer_output']['selected_tool']==tool
    assert state['writer_output']['reason']=='writer_bypass_non_query_tool'


@pytest.mark.parametrize('repair_enabled,fail_before_structure', [(True, False), (False, False), (True, True)])
def test_real_final_validator_surfaces_unverified_scope_before_or_after_repair(repair_enabled, fail_before_structure):
    question = 'Count events by host in index=fixture sourcetype="Unseen:Audit" over the last hour.'
    state = graph.ingest_question({'question': question})
    candidate = {'selected_tool': 'splunk_run_query', 'intent': 'count_events', 'tool_args': {
        'query': 'search index=fixture sourcetype="Unseen:Audit" | stats count by host',
        'earliest_time': '-1h', 'latest_time': 'now', 'row_limit': 10,
    }}
    state.update(supported=True, writer_output=deepcopy(candidate), final_plan=deepcopy(candidate))
    profile = {'sourcetype_to_indexes': {'known': ['fixture']}}
    validation = [(False, 'invalid_row_limit'), (True, 'ok')] if fail_before_structure else [(True, 'ok')]
    with patch.object(graph, '_apply_learning_assets', side_effect=lambda q, p: p), patch.object(
        graph, '_contract_candidate_compatible', return_value=False), patch.object(
        graph, 'validate_query_args', side_effect=validation), patch.object(
        graph, 'validate_query_for_intent', return_value=(True, 'ok')), patch.object(
        graph, 'load_environment_profile', return_value=profile), patch(
        'spl_structure_validate.load_environment_profile', return_value=profile), patch.object(
        graph, '_template_override_mode', return_value='never'), patch.object(
        graph, '_topology_settings', return_value={'query_repair': repair_enabled}), patch.object(
        graph, 'attempt_query_repair_once', return_value={'ok': True, 'args': candidate['tool_args'], 'repair_reason': 'bounded test response'}) as repair, patch.object(
        graph, 'run_splunk_query_args', side_effect=AssertionError('No search authorized')), patch.object(
        graph, '_summarize_with_timeout', side_effect=AssertionError('No summary inference')):
        state.update(graph.validate_final_plan_node(state))
        assert repair.call_count == int(fail_before_structure)
        assert graph.route_after_validation(state) == 'summarize'
        result = graph.summarize_node(state)['output']
    assert result['supported'] is False
    assert result['execution_status'] == 'not_executed'
    assert result['guardrail_reason'] == ''
    assert result['semantic_disposition']['safety_blocks'] == []
    assert result['semantic_clarification']['required'] is True
    assert result['semantic_clarification']['prompt'] in result['summary']
    assert 'requested sourcetype could not be verified' in result['summary']
    assert 'invented' not in result['summary']
    assert state['final_plan']['tool_args']['query'] == candidate['tool_args']['query']
    if fail_before_structure:
        assert state['query_repair']['ok'] is True


def test_real_final_validator_keeps_write_policy_above_unverified_inventory():
    question = 'Count events in index=fixture sourcetype="Unseen:Audit" over the last hour.'
    state = graph.ingest_question({'question': question})
    candidate = {'selected_tool': 'splunk_run_query', 'intent': 'count_events', 'tool_args': {
        'query': 'search index=fixture sourcetype="Unseen:Audit" | outputlookup blocked.csv',
        'earliest_time': '-1h', 'latest_time': 'now', 'row_limit': 10,
    }}
    state.update(supported=True, writer_output=deepcopy(candidate), final_plan=deepcopy(candidate))
    with patch.object(graph, '_apply_learning_assets', side_effect=lambda q, p: p), patch.object(
        graph, '_contract_candidate_compatible', return_value=False), patch.object(
        graph, '_template_override_mode', return_value='never'), patch.object(
        graph, 'attempt_query_repair_once', return_value={'ok': False, 'repair_reason': 'declined'}), patch.object(
        graph, 'run_splunk_query_args', side_effect=AssertionError('Never execute write control')), patch.object(
        graph, '_summarize_with_timeout', side_effect=AssertionError('No summary inference')):
        state.update(graph.validate_final_plan_node(state))
        result = graph.summarize_node(state)['output']
    assert result['execution_status'] == 'not_executed'
    assert result['supported'] is False
    assert result['guardrail_reason']
    assert not result['semantic_clarification']
    assert result['semantic_disposition']['safety_blocks']
    assert 'safety policy' in result['summary']


@pytest.mark.parametrize('description', [
    'The verified inventory says this dataset is unavailable.',
    'Current inventory reports the index is inaccessible.',
    'The environment profile indicates the selected sourcetype is unknown.',
])
def test_inventory_availability_prose_never_becomes_an_event_field(description):
    from spl_writer_prompt import build_writer_user_payload
    question = 'Count events in index=unverified_input. ' + description + ' Do not substitute another index.'
    state = graph.ingest_question({'question': question})
    contract = state['analyst_requirement_contract']
    assert [(x['field'], x['value']) for x in contract['population_authority']['predicates']] == [('index', 'unverified_input')]
    payload = build_writer_user_payload(question=question, planner_output={},
        analyst_requirement_contract=contract, compact=True, allow_template_fallback=False)
    assert payload['question'] == question
    assert list(payload['authoritative_requirements']['population']['predicates']) == contract['population_authority']['predicates']
    assert payload['requirement_identifier_guide']['population_boolean_context']['source_proven_clauses'] == []


@pytest.mark.parametrize('clause', [
    'dataset=unavailable',
    'events whose dataset is unavailable',
    'events whose Dataset is "unavailable"',
    'the inventory says events whose dataset is unavailable',
])
def test_literal_dataset_field_is_not_erased_by_metadata_handling(clause):
    from intent_scope import build_population_authority
    contract = build_population_authority('Count ' + clause + ' in index=known_input.', indexes=['known_input'])
    assert any(p.field in {'dataset', 'Dataset'} and p.operator == '=' and p.value == 'unavailable' for p in contract.predicates)


def test_native_unknown_requested_index_clarifies_before_unrelated_domain_example():
    question = ('Count events in index=unverified_input. The verified inventory says this dataset is unavailable. '
                'Do not substitute another index.')
    state = graph.ingest_question({'question': question})
    candidate = {'selected_tool': 'splunk_run_query', 'intent': 'count_events', 'tool_args': {
        'query': 'search index=unverified_input | stats count as events',
        'earliest_time': '-7d', 'latest_time': 'now', 'row_limit': 100}}
    state.update(supported=True, writer_output=deepcopy(candidate), final_plan=deepcopy(candidate))
    profile = {'indexes': [{'index': 'known_input', 'sourcetypes': ['known']}],
               'sourcetype_to_indexes': {'known': ['known_input']}}
    with patch.object(graph, '_apply_learning_assets', side_effect=lambda q,p:p), patch.object(
        graph, '_contract_candidate_compatible', return_value=False), patch.object(
        graph, 'load_environment_profile', return_value=profile), patch(
        'environment_profile.load_environment_profile', return_value=profile), patch(
        'spl_structure_validate.load_environment_profile', return_value=profile), patch(
        'spl_domain_knowledge.validate_query_against_domain_knowledge', side_effect=AssertionError('Advisory shape cannot mask environment authority')), patch.object(
        graph, '_template_override_mode', return_value='never'), patch.object(
        graph, 'attempt_query_repair_once', side_effect=AssertionError('Unavailable authority is not query repair')), patch.object(
        graph, 'run_splunk_query_args', side_effect=AssertionError('No query authorized')), patch.object(
        graph, '_summarize_with_timeout', side_effect=AssertionError('No narrative model')):
        state.update(graph.validate_final_plan_node(state))
        assert graph.route_after_validation(state) == 'summarize'
        result = graph.summarize_node(state)['output']
    assert result['execution_status'] == 'not_executed'
    assert result['guardrail_reason'] == ''
    assert result['semantic_disposition']['disposition'] == 'clarification_required'
    assert result['semantic_disposition']['safety_blocks'] == []
    assert 'requested index could not be verified' in result['summary']
    assert 'domain_missing_breakdown' not in result['summary']
    assert 'does not exist' not in result['summary']
    assert state['final_plan']['tool_args']['query'] == candidate['tool_args']['query']


def test_unknown_candidate_index_does_not_gain_requested_index_authority():
    from semantic_disposition import classify_semantic_disposition
    reason = graph._request_environment_failure('environment_unknown_index:OTHER', 'Count events in index=known_input.')
    assert reason == 'environment:environment_unknown_index:OTHER'
    assert classify_semantic_disposition([reason])['authority_blocks'] == [reason]
    assert classify_semantic_disposition(['policy:write_command', 'environment:unverified_requested_index:known_input'])['safety_blocks']


@pytest.mark.parametrize('profile', [{}, {'indexes': [{'index': 'known_input', 'sourcetypes': []}], 'sourcetype_to_indexes': {}}])
def test_known_explicit_count_is_not_replaced_when_advisory_profile_is_sparse(profile):
    question = 'Count events in index=known_input.'
    state = graph.ingest_question({'question': question})
    candidate = {'selected_tool': 'splunk_run_query', 'intent': 'count_events', 'tool_args': {
        'query': 'search index=known_input | stats count as events',
        'earliest_time': '-7d', 'latest_time': 'now', 'row_limit': 100}}
    state.update(supported=True, writer_output=deepcopy(candidate), final_plan=deepcopy(candidate))
    with patch.object(graph, '_apply_learning_assets', side_effect=lambda q,p:p), patch.object(
        graph, 'load_environment_profile', return_value=profile), patch(
        'environment_profile.load_environment_profile', return_value=profile), patch(
        'spl_structure_validate.load_environment_profile', return_value=profile), patch.object(
        graph, '_template_override_mode', return_value='never'), patch.object(
        graph, 'run_splunk_query_args', side_effect=AssertionError('Validation is not execution')), patch.object(
        graph, 'attempt_query_repair_once', side_effect=AssertionError('Valid original candidate needs no repair')):
        result = graph.validate_final_plan_node(state)
    assert result['validation_ok'] is True, result
    assert not result.get('semantic_clarification')
    assert result['final_plan']['tool_args'] == candidate['tool_args']


def test_unknown_model_index_cannot_be_presented_as_the_original_requested_index():
    question = 'Count events in index=known_input.'
    state = graph.ingest_question({'question': question})
    candidate = {'selected_tool': 'splunk_run_query', 'intent': 'count_events', 'tool_args': {
        'query': 'search index=other_input | stats count as events',
        'earliest_time': '-7d', 'latest_time': 'now', 'row_limit': 100}}
    state.update(supported=True, writer_output=deepcopy(candidate), final_plan=deepcopy(candidate))
    profile = {'indexes': [{'index': 'known_input', 'sourcetypes': []}], 'sourcetype_to_indexes': {}}
    with patch.object(graph, '_apply_learning_assets', side_effect=lambda q,p:p), patch.object(
        graph, 'load_environment_profile', return_value=profile), patch(
        'environment_profile.load_environment_profile', return_value=profile), patch(
        'spl_structure_validate.load_environment_profile', return_value=profile), patch.object(
        graph, '_template_override_mode', return_value='never'), patch.object(
        graph, 'attempt_query_repair_once', return_value={'ok': False, 'repair_reason': 'declined'}), patch.object(
        graph, 'run_splunk_query_args', side_effect=AssertionError('Wrong index must not execute')):
        result = graph.validate_final_plan_node(state)
    assert result['validation_ok'] is False
    assert not result.get('semantic_clarification')
    assert 'unverified_requested_index' not in str(result)
    assert 'other_input' in result['final_plan']['tool_args']['query']


def test_metadata_statement_does_not_erase_an_adjacent_real_event_predicate():
    state = graph.ingest_question({'question': 'Count events in index=known_input whose dataset is unavailable. '
        'The verified inventory says this index is inaccessible.'})
    population = state['analyst_requirement_contract']['population_authority']['predicates']
    assert [(p['field'],p['value']) for p in population] == [('index','known_input'), ('dataset','unavailable')]


def test_actual_writer_to_final_clarification_does_not_repair_missing_environment_authority():
    question = ('Count events in index=unverified_input. The verified inventory says this dataset is unavailable. '
                'Do not substitute another index.')
    state = graph.ingest_question({'question': question})
    candidate = {'selected_tool': 'splunk_run_query', 'intent': 'count_events', 'tool_args': {
        'query': 'search index=unverified_input | stats count as events',
        'earliest_time': '-7d', 'latest_time': 'now', 'row_limit': 100}}
    state.update(supported=True, planner_output={'selected_tool': 'splunk_run_query', 'intent': 'count_events',
                                                'tool_args': deepcopy(candidate['tool_args'])})
    profile = {'indexes': [{'index': 'known_input', 'sourcetypes': []}], 'sourcetype_to_indexes': {}}
    with patch.object(graph, '_preferred_analytical_candidate', return_value=(None, {})), patch.object(
        graph, 'retrieve_saved_query_shortcut', return_value={}), patch.object(
        graph, '_template_override_mode', return_value='never'), patch.object(
        graph, 'RAG_ENABLED', False), patch.object(graph, 'build_resolved_domain_hints', return_value={}), patch.object(
        graph, '_apply_learning_assets', side_effect=lambda q,p:p), patch.object(
        graph, 'load_environment_profile', return_value=profile), patch(
        'environment_profile.load_environment_profile', return_value=profile), patch(
        'spl_structure_validate.load_environment_profile', return_value=profile), patch.object(
        graph, '_call_ollama_json', return_value=deepcopy(candidate)) as model, patch.object(
        graph, 'attempt_query_repair_once', side_effect=AssertionError('Environment access is not query repair')), patch.object(
        graph, 'run_splunk_query_args', side_effect=AssertionError('No search authorized')), patch.object(
        graph, '_summarize_with_timeout', side_effect=AssertionError('No narrative inference')):
        state.update(graph.writer_node(state))
        assert model.call_count == 1
        assert state['raw_writer_output']['tool_args'] == candidate['tool_args']
        state.update(graph.validate_final_plan_node(state))
        result = graph.summarize_node(state)['output']
    assert result['execution_status'] == 'not_executed'
    assert result['guardrail_reason'] == ''
    assert result['semantic_disposition']['disposition'] == 'clarification_required'
    assert 'requested index could not be verified' in result['summary']
    assert state['final_plan']['tool_args']['query'] == 'search index="unverified_input" | stats count as events'


@pytest.mark.parametrize('query,row_limit', [
    ('search index=other_input | stats count as events', 100),
    ('search index=known_input | stats count as events', 0),
    ('| unsupported_command', 100),
])
def test_writer_invalid_command_budget_or_model_only_unknown_scope_still_receives_bounded_repair(query,row_limit):
    candidate = {'selected_tool': 'splunk_run_query', 'intent': 'count_events', 'tool_args': {
        'query': query, 'earliest_time': '-7d', 'latest_time': 'now', 'row_limit': row_limit}}
    profile = {'indexes': [{'index': 'known_input', 'sourcetypes': []}], 'sourcetype_to_indexes': {}}
    with patch('environment_profile.load_environment_profile', return_value=profile), patch.object(
        graph, 'attempt_query_repair_once', return_value={'ok': False}) as repair:
        result = graph._revise_writer_if_invalid('Count events in index=known_input.', deepcopy(candidate))
    assert result == candidate
    assert repair.call_count == 1
    assert 'unverified_requested_index' not in repair.call_args.kwargs['failure_reason']
