"""Only proved nonfiltering derivations can compose with a scoped NOT witness."""
from copy import deepcopy
from dataclasses import replace
import os
from unittest.mock import Mock, patch
import pytest
from analyst_requirements import build_analyst_requirement_contract
from conditional_negation_proof import eligible_probe, probe_spec, proven_negation_query, verify_conditional_negation
from intent_scope import evaluate_candidate_intent
from result_collection_budget import build_result_collection_budget
from scripts.inference_tasks import tracked_investigation

QUESTION=('Using only index=fixture, sourcetype="example", for Mode=7 with present nonempty Token, '
          'split on the literal comma, measure the string length of the first element, and count events by segment_length. '
          'Return exactly these columns: segment_length count. '
          'Use the absolute time window from 2026-01-01 00:00:00 UTC to 2026-01-02 00:00:00 UTC.')
QUERY=('search index=fixture sourcetype="example" Mode=7 Token=* NOT Token="" '
       '| eval segment_length=len(mvindex(split(Token,","),0)) | stats count by segment_length')


@pytest.fixture
def native():
    contract=build_analyst_requirement_contract(QUESTION)
    args={'query':QUERY,'earliest_time':'2026-01-01T00:00:00Z','latest_time':'2026-01-02T00:00:00Z','row_limit':100}
    state={'question':QUESTION,'supported':True,'analyst_requirement_contract':contract.to_dict(),
           'final_plan':{'selected_tool':'splunk_run_query','tool_args':args},'field_strategy_output':{},
           'result_collection_budget':build_result_collection_budget(contract.to_dict(),requested_limit=100)}
    data={'structured':{'results':[{'_cn_events':'11','_cn_present_0':'11','_cn_multi_0':'0'}],
                        'total_rows':1,'truncated':False}}
    with tracked_investigation('nonfiltering-derivation-unit'), patch(
        'environment_profile.validate_query_against_environment',return_value=(True,'ok')):
        yield contract,args,state,data


def test_complete_native_source_witness_preserves_derivation_and_is_not_repeated(native):
    contract,args,state,data=native
    before=deepcopy(state)
    assert not evaluate_candidate_intent(contract,args)['passed']
    spec=eligible_probe(contract,args)
    assert spec and spec['fields']==['Token']
    assert 'eval segment_length' not in spec['args']['query']
    assert 'NOT' not in spec['args']['query']
    assert spec['args']['row_limit']==1
    assert spec['identity']['remaining_stages'][0]=='eval segment_length=len(mvindex(split(Token,","),0))'
    assert spec['identity']['nonfiltering_derivations'][0]['derivation']==contract.derivations[0].to_dict()
    runner=Mock(return_value=data)
    update=verify_conditional_negation(state,runner)
    assert runner.call_count==1
    assert runner.call_args.args[1]<=15
    report=evaluate_candidate_intent(contract,args,field_strategy=update['field_strategy_output'])
    assert report['passed'],report['failures']
    assert state==before
    assert verify_conditional_negation({**state,**update},runner)=={}
    assert runner.call_count==1


@pytest.mark.parametrize('change',[
    {'query':QUERY.replace('index=fixture','index=other')},
    {'query':QUERY.replace('Mode=7','Mode=8')},
    {'query':QUERY.replace('NOT Token=""','NOT Token="excluded"')},
    {'earliest_time':'2026-01-01T00:00:01Z'},
    {'latest_time':'2026-01-03T00:00:00Z'},
    {'query':QUERY.replace(' | eval segment_length',' | eval Token=null() | eval segment_length')},
    {'query':QUERY.replace(' | stats',' | where segment_length>0 | stats')},
    {'query':QUERY.replace(' | eval segment_length',' | eval irrelevant=coalesce(a,b) | eval segment_length')},
    {'query':QUERY.replace('len(mvindex','unknown(mvindex')},
    {'query':QUERY.replace('split(Token,","),0','split(Token,":"),0')},
    {'query':QUERY.replace(' | stats',' | eval segment_length=len(mvindex(split(Token,","),0)) | stats')},
])
def test_wrong_authority_or_transform_cannot_probe_or_borrow_evidence(native,change):
    contract,args,state,data=native
    update=verify_conditional_negation(state,Mock(return_value=data))
    changed={**args,**change}
    mutated=deepcopy(state);mutated['final_plan']['tool_args']=changed
    runner=Mock(return_value=data)
    assert verify_conditional_negation(mutated,runner)=={}
    runner.assert_not_called()
    assert proven_negation_query(contract,changed,update['field_strategy_output']) is None


@pytest.mark.parametrize('output',['Token','Mode','index','sourcetype','host','source','_time','_raw','_indextime'])
def test_even_declared_derivation_cannot_overwrite_a_source_or_internal_field(native,output):
    contract,args,_,_=native
    modified=replace(contract,derivations=(replace(contract.derivations[0],output=output),))
    candidate=dict(args,query=QUERY.replace('segment_length',output))
    assert probe_spec(modified,candidate) is None


@pytest.mark.parametrize('mutation',[{'_cn_present_0':'10'},{'_cn_present_0':'0'},
                                     {'_cn_multi_0':'1'},{'_cn_events':'0'}, {'_cn_events':True},
                                     {'_cn_present_0':None}, 'truncated','missing_row'])
def test_null_missing_multivalue_and_incomplete_counts_do_not_authorize(native,mutation):
    contract,args,state,data=native
    data=deepcopy(data)
    if mutation=='truncated':data['structured']['truncated']=True
    elif mutation=='missing_row':data['structured']['results']=[]
    else:data['structured']['results'][0].update(mutation)
    update=verify_conditional_negation(state,Mock(return_value=data))
    assert proven_negation_query(contract,args,update.get('field_strategy_output',{})) is None
    assert not evaluate_candidate_intent(contract,args,field_strategy=update.get('field_strategy_output',{}))['passed']


def test_stage_bytes_and_request_identity_cannot_reuse_witness(native):
    contract,args,state,data=native
    update=verify_conditional_negation(state,Mock(return_value=data))
    changed=dict(args,query=QUERY.replace('len(', 'length('))
    assert eligible_probe(contract,changed) is not None # separately supported equivalent
    assert proven_negation_query(contract,changed,update['field_strategy_output']) is None
    with tracked_investigation('different-investigation'):
        assert proven_negation_query(contract,args,update['field_strategy_output']) is None
    with patch('conditional_negation_proof._active_binding',return_value={'investigation_id':'nonfiltering-derivation-unit','endpoint_sha256':'other'}):
        assert proven_negation_query(contract,args,update['field_strategy_output']) is None


def test_real_writer_validator_selector_and_execution_preserve_query_and_reuse_result(native):
    import langgraph_multi_model_soc as graph
    from analyst_execution_gate import require_analyst_query_authorized
    _,args,state,data=native
    profile={'indexes':[{'index':'fixture','sourcetypes':['example']}],
             'sourcetype_to_indexes':{'example':['fixture']}}
    rows=[{'segment_length':'0','count':'1'},{'segment_length':'4','count':'10'}]
    def transport(query_args,**kwargs):
        if '_cn_events' in query_args['query']:
            return data
        return {'structured':{'results':rows,'total_rows':2,'truncated':False}}
    candidate={**deepcopy(state['final_plan']),'intent':'search','source':'injected_control'}
    with patch.dict(os.environ,{'LANGGRAPH_ENABLE_QUERY_REPAIR':'0','AGTSMITH_TEMPLATE_OVERRIDE':'never'}), patch.object(
        graph,'load_environment_profile',return_value=profile), patch('spl_structure_validate.load_environment_profile',return_value=profile), patch.object(
        graph,'_apply_learning_assets',side_effect=lambda question,plan:plan), patch.object(graph,'_preferred_analytical_candidate',return_value=(None,{})), patch.object(
        graph,'retrieve_saved_query_shortcut',return_value={}), patch.object(graph,'RAG_ENABLED',False), patch.object(
        graph,'_call_ollama_json',return_value=deepcopy(candidate)) as model, patch.object(
        graph,'_revise_writer_if_invalid',side_effect=AssertionError('valid candidate must await native proof')), patch(
        'spl_candidate_validation.validate_spl_with_parser',return_value={'status':'SPL_PARSE_PASSED','passed':True,'available':True}), patch.object(
        graph,'run_splunk_query_args',side_effect=transport) as run:
        ingested=graph.ingest_question({'question':QUESTION})
        ingested.update(supported=True,planner_output={'selected_tool':'splunk_run_query'},field_strategy_output={})
        written=graph.writer_node(ingested)
        assert model.call_count==1
        assert written['writer_output']['pending_native_verification']
        # Existing dataset-envelope quoting is separate from proof; the
        # population, derivation and original model proposal stay intact.
        expected_args=dict(args,query=QUERY.replace('index=fixture','index="fixture"'))
        assert written['writer_output']['tool_args']==expected_args
        assert candidate['tool_args']==args
        ingested.update(written,final_plan=deepcopy(written['writer_output']))
        validated=graph.validate_final_plan_node(ingested)
        assert validated['validation_ok'],validated.get('validation_reason')
        assert validated['final_plan']['tool_args']==expected_args
        assert run.call_count==1
        require_analyst_query_authorized(QUESTION,validated['final_plan']['tool_args'],
            requirement_contract=ingested['analyst_requirement_contract'],field_strategy=validated['field_strategy_output'])
        selected=graph.semantic_candidate_select_node({**ingested,**validated})
        assert selected['validation_ok'],selected.get('validation_reason')
        final=graph.run_tool_node({**ingested,**validated,**selected})
        assert final['splunk_data']['structured']['results']==rows
        assert run.call_count==2 # One native witness, one reused final-result probe.
        graph.validate_final_plan_node({**ingested,**validated,**selected})
        assert run.call_count==2
