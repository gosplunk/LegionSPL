"""Advisory plans cannot demand another model before the grounded writer path."""
from copy import deepcopy
from unittest.mock import patch
import pytest
import langgraph_multi_model_soc as graph
from analyst_requirements import build_analyst_requirement_contract


def state():
    question='Count events by host in index=fixture over the last 24 hours.'
    plan={'version':'1.0','datasets':[{'index':'fixture'}], 'normalizations':[],
          'analysis':{'dimensions':['host'],'measures':[{'name':'events','function':'count'}],
                      'output_fields':['host','events']},
          'execution':{'earliest':'-24h','latest':'now','row_limit':100,'materialization':'bounded'}}
    return {'question':question,'analyst_requirement_contract':build_analyst_requirement_contract(question).to_dict(),
            'planner_output':{'intent':'count_events','analytical_plan':plan,
                              'analytical_plan_status':{'valid':True,'errors':[]}},
            'field_bind_output':{},'field_strategy_output':{}}


@pytest.mark.parametrize('mode',['prefer','observe','enforce'])
def test_failed_compiler_semantics_only_replans_when_enforced(mode):
    original=state()
    snapshot=deepcopy(original)
    report={'passed':False,'hard_failures':['INTENT_SCOPE_UNPROVEN:synthetic_proof_gap'],
            'semantic_disposition':{'disposition':'bounded_recovery','candidate_execution_allowed':False,
                                    'candidate_repair_needed':True}}
    with patch.dict('os.environ',{'AGTSMITH_ANALYTICAL_PLANNER_MODE':mode}), patch.object(
        graph,'validate_query_against_environment',return_value=(True,'ok')), patch(
        'spl_semantic_coverage.evaluate_semantic_coverage',return_value=report), patch.object(
        graph,'_call_ollama_json',return_value={}) as model:
        candidate,diagnostics=graph._preferred_analytical_candidate(original)
    assert candidate is None
    assert original==snapshot
    assert model.call_count==int(mode=='enforce')
    assert diagnostics['repair_attempted']==(mode=='enforce')
    assert diagnostics['semantic_coverage']==report
    if mode!='enforce':
        assert diagnostics['repair_skipped_reason']=='advisory_plan_not_repaired'
    else:
        assert model.call_args.kwargs['call_role']=='planner_repair'


@pytest.mark.parametrize('mode',['prefer','observe','enforce'])
def test_unresolved_binding_only_replans_when_enforced(mode):
    original=state()
    original['planner_output']['analytical_plan']['datasets'][0]['filters']=[
        {'semantic_role':'unverified_role','op':'eq','value':'value'}]
    with patch.dict('os.environ',{'AGTSMITH_ANALYTICAL_PLANNER_MODE':mode}), patch.object(
        graph,'_call_ollama_json',return_value={}) as model:
        candidate,diagnostics=graph._preferred_analytical_candidate(original)
    assert candidate is None
    assert model.call_count==int(mode=='enforce')
    assert diagnostics['errors']==['SEMANTIC_ROLE_UNRESOLVED:unverified_role']
    if mode!='enforce':
        assert diagnostics['repair_skipped_reason']=='advisory_plan_not_repaired'


def test_valid_preferred_compiler_still_selected_without_model():
    with patch.dict('os.environ',{'AGTSMITH_ANALYTICAL_PLANNER_MODE':'prefer'}), patch.object(
        graph,'validate_query_against_environment',return_value=(True,'ok')), patch.object(
        graph,'_call_ollama_json',side_effect=AssertionError('unnecessary inference')):
        candidate,diagnostics=graph._preferred_analytical_candidate(state())
    assert candidate and diagnostics['selected']
    assert 'stats count as events by host' in candidate['tool_args']['query']
    assert diagnostics['semantic_coverage']['passed']


def test_clear_original_intent_keeps_bounded_repair_despite_invalid_planner_claim():
    from analyst_requirements import authoritative_requirement_preflight
    original=state()
    initial=graph.ingest_question({'question':original['question']})
    initial['planner_output']={'analytical_plan_status':{'valid':False,
        'errors':['RATIO_NUMERATOR_SEMANTICS_UNRESOLVED']}}
    assert authoritative_requirement_preflight(initial['analyst_requirement_contract'])==[]
    with patch('environment_profile.load_environment_profile',return_value={}), \
            patch.dict('os.environ',{'AGTSMITH_ANALYTICAL_PLANNER_MODE':'enforce'}), \
            patch.object(graph,'_call_ollama_json',return_value={
                'analytical_plan':deepcopy(original['planner_output']['analytical_plan'])}) as model:
        assert graph.guardrail_check(initial)['supported'] is True
        output=graph._process_planner_analytical_plan(original['question'],
            {**initial['planner_output'],'analytical_plan':{}}, planner_model='fixture',
            requirement_contract=initial['analyst_requirement_contract'])
    assert model.call_count==1 and model.call_args.kwargs['call_role']=='planner_repair'
    assert output['analytical_plan_status']['valid']
    assert output['analytical_plan_status']['repair_succeeded']


def test_unsafe_compiled_candidate_cannot_be_selected_or_repaired():
    original=state()
    dangerous={'selected_tool':'splunk_run_query','tool_args':{
        'query':'search index=fixture | outputlookup forbidden.csv',
        'earliest_time':'-24h','latest_time':'now','row_limit':100}}
    with patch.dict('os.environ',{'AGTSMITH_ANALYTICAL_PLANNER_MODE':'enforce'}), patch(
        'spl_plan_migration.compile_bound_analytical_plan',return_value=dangerous), patch.object(
        graph,'validate_query_against_environment',return_value=(True,'ok')), patch.object(
        graph,'_call_ollama_json',side_effect=AssertionError('unsafe compiler output never replans')):
        candidate,diagnostics=graph._preferred_analytical_candidate(original)
    assert candidate is None and diagnostics['terminal_failure']
    assert diagnostics['fallback_reason']=='COMPILED_CANDIDATE_REJECTED'
    assert any('query_policy:' in error for error in diagnostics['errors'])


def test_unavailable_event_request_stays_queryless_after_advisory_binding_gap():
    question='Count events in index=unverified_input. The verified inventory says this dataset is unavailable.'
    original=graph.ingest_question({'question':question})
    proposal=state()['planner_output']
    proposal['selected_tool']='splunk_get_info'
    proposal['analytical_plan']['datasets']=[{'index':'unverified_input',
        'filters':[{'semantic_role':'unverified_role','op':'eq','value':'value'}]}]
    original.update(supported=True,planner_output=proposal)
    with patch.dict('os.environ',{'AGTSMITH_ANALYTICAL_PLANNER_MODE':'prefer'}), patch.object(
        graph,'retrieve_saved_query_shortcut',return_value={}), patch.object(
        graph,'_template_override_mode',return_value='never'), patch.object(
        graph,'RAG_ENABLED',False), patch.object(graph,'build_resolved_domain_hints',return_value={}), patch.object(
        graph,'_call_ollama_json',side_effect=AssertionError('Advisory or metadata mismatch must not generate')), patch.object(
        graph,'run_splunk_query_args',side_effect=AssertionError('No event search authorized')), patch.object(
        graph,'_summarize_with_timeout',side_effect=AssertionError('No summary model needed')):
        original.update(graph.writer_node(original))
        assert original['writer_output']=={}
        assert original['planner_output']['analytical_plan_execution']['repair_skipped_reason']=='advisory_plan_not_repaired'
        original.update(graph.validate_final_plan_node(original))
        result=graph.summarize_node(original)['output']
    assert result['execution_status']=='not_executed'
    assert result['semantic_clarification']['required'] is True
    assert not result.get('query_args')
    assert not result.get('generated_spl')

@pytest.mark.parametrize('mode',['prefer','enforce'])
def test_compiler_collection_narrowing_cannot_hide_unproven_query_bound(mode):
    original=state()
    original['result_collection_budget']={'version':1,'owner':'native_request','row_limit':100,'operator_cap':200}
    original['planner_output']['analytical_plan']['execution']['row_limit']=200
    snapshot=deepcopy(original)
    with patch.dict('os.environ',{'AGTSMITH_ANALYTICAL_PLANNER_MODE':mode}), patch.object(
        graph,'validate_query_against_environment',return_value=(True,'ok')), patch.object(
        graph,'_call_ollama_json',side_effect=AssertionError('compiler eligibility makes no provider call')):
        candidate,diagnostics=graph._preferred_analytical_candidate(original)
    assert candidate is None and original==snapshot
    assert diagnostics['fallback_reason']=='COMPILED_EXECUTION_AUTHORITY_UNPROVEN'
    assert diagnostics['compiler_route_selected']==('blocked' if mode=='enforce' else 'bounded_writer')
    assert diagnostics['terminal_failure']==(mode=='enforce')
    assert 'analyst_execution_blocked:intent:INTENT_SCOPE_UNPROVEN' in diagnostics['errors'][0]


def test_compiler_native_collection_and_execution_authority_agree_without_model():
    original=state()
    original['result_collection_budget']={'version':1,'owner':'native_request','row_limit':100,'operator_cap':200}
    with patch.dict('os.environ',{'AGTSMITH_ANALYTICAL_PLANNER_MODE':'prefer'}), patch.object(
        graph,'validate_query_against_environment',return_value=(True,'ok')), patch.object(
        graph,'_call_ollama_json',side_effect=AssertionError('eligible compiler remains deterministic')):
        candidate,diagnostics=graph._preferred_analytical_candidate(original)
    assert candidate is not None
    assert candidate['tool_args']['row_limit']==100
    assert diagnostics['execution_authority']['passed']
