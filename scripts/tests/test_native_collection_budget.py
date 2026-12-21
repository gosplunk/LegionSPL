"""Native model-to-probe collection authority; all external producers are fixtures."""
from copy import deepcopy
from unittest.mock import patch
import os
import pytest
import langgraph_multi_model_soc as graph
import scripts.runtime_config as runtime
from result_collection_budget import build_result_collection_budget, apply_native_model_collection_budget, require_collection_within_budget
from semantic_candidate_select import select_semantic_candidate, reusable_candidate_result

QUESTION = "In index=foo count events by host over the last 7 days."
QUERY = 'search index="foo" | stats count by host'

def proposed(limit=10):
    return {"selected_tool": "splunk_run_query", "intent": "custom_query", "source": "writer_model",
            "tool_args": {"query": QUERY, "earliest_time": "-7d", "latest_time": "now", "row_limit": limit}}

def state_for(limit=None):
    return graph.ingest_question({"question": QUESTION, "requested_result_row_limit": limit})

def select(candidate, budget=None, total=15):
    calls=[]
    def probe(args, timeout):
        require_collection_within_budget(args, budget)
        calls.append(deepcopy(args))
        returned=min(total, args['row_limit'])
        return {'structured': {'results': [{'host': str(i), 'count': '1'} for i in range(returned)],
                               'total_rows': total, 'truncated': returned < total}}
    output=select_semantic_candidate(candidates=[{**candidate, 'semantic_coverage': {
        'passed': True, 'static_score': 1.0, 'hard_failures': [], 'spec': {'output_fields': ['host','count']}}}],
        mode='enforce', probe_runner=probe)
    return output,calls


def test_real_native_writer_payload_budget_and_raw_candidate_reach_complete_probe():
    state=state_for()
    state['planner_output']={'selected_tool':'splunk_run_query','intent':'custom_query','tool_args':{'row_limit':100}}
    raw=proposed(10)
    with patch.object(graph,'_preferred_analytical_candidate',return_value=(None,{})), patch.object(
        graph,'retrieve_saved_query_shortcut',return_value={}), patch.object(graph,'_template_override_mode',return_value='never'), patch.object(
        graph,'RAG_ENABLED',False), patch.object(graph,'build_resolved_domain_hints',return_value={}), patch.object(
        graph,'load_environment_profile',return_value={}), patch.object(graph,'_call_ollama_json',return_value=deepcopy(raw)) as call:
        output=graph.writer_node(state)
    assert call.call_count==1
    assert call.call_args.kwargs['user_payload']['result_collection_budget']['row_limit']==100
    assert output['raw_writer_output']['tool_args']['row_limit']==10
    native=output['writer_output']
    assert native['tool_args']=={**raw['tool_args'],'row_limit':100}
    assert native['collection_budget_adjustments'][0]['before']==10
    selected,calls=select(native,state['result_collection_budget'])
    assert [c['row_limit'] for c in calls]==[5,100]
    assert selected['blocked'] is False
    assert len(reusable_candidate_result(selected,native['tool_args'])['structured']['results'])==15
    state.update({'validation_ok':True,'supported':True,'final_plan':native,
                  'semantic_candidate_output':selected,'query_budget_output':selected['query_budget']})
    with patch.object(graph,'run_splunk_query_args',side_effect=AssertionError('Duplicate final dispatch')):
        executed=graph.run_tool_node(state)
    assert executed['splunk_data']['execution_reused'] is True
    assert len(executed['splunk_data']['structured']['results'])==15


@pytest.mark.parametrize('trusted_cap', [None,10])
def test_generic_injected_candidates_and_explicit_low_request_caps_remain_incomplete(trusted_cap):
    budget=None if trusted_cap is None else state_for(trusted_cap)['result_collection_budget']
    raw=proposed(10)
    candidate=graph._normalize_candidate(raw,QUESTION,fallback_reason='injected') if budget is None else apply_native_model_collection_budget(raw,budget,producer='writer')
    selected,calls=select(candidate,budget)
    assert [c['row_limit'] for c in calls]==[5,10]
    assert selected['blocked'] is True
    assert selected['selected_candidate']['live_evidence']['status']=='probe_incomplete'
    assert candidate['tool_args']['query']==QUERY


def test_operator_saved_cap_wins_and_is_frozen_at_ingest(tmp_path):
    path=tmp_path/'ui.env';path.write_text('AGTSMITH_MAX_RESULT_ROWS=10\n')
    with patch.object(runtime,'UI_ENV_PATH',path), patch.dict(os.environ,{},clear=True):
        state=state_for()
        path.write_text('AGTSMITH_MAX_RESULT_ROWS=200\n')
        candidate=apply_native_model_collection_budget(proposed(5),state['result_collection_budget'],producer='writer')
    assert candidate['tool_args']['row_limit']==10
    selected,calls=select(candidate,state['result_collection_budget'])
    assert selected['blocked'] is True
    assert max(c['row_limit'] for c in calls)==10


@pytest.mark.parametrize('value',[None,0,-1,201,True,'10'])
def test_invalid_native_caps_are_not_repaired_into_accepted_candidates(value):
    budget=state_for()['result_collection_budget'];raw=proposed(value)
    assert apply_native_model_collection_budget(raw,budget,producer='writer')==raw
    state={'question':QUESTION,'result_collection_budget':budget}
    assert graph._normalize_native_model_candidate(raw,state,producer='writer',fallback_reason='test')['tool_args']['row_limit']==value
    with pytest.raises(PermissionError): require_collection_within_budget(raw['tool_args'],budget)


@pytest.mark.parametrize('budget',[None,{}, {'version':99,'owner':'native_request','row_limit':100}, {'version':1,'owner':'planner','row_limit':100}])
def test_unknown_authority_never_expands_a_model_cap(budget):
    raw=proposed(10)
    assert apply_native_model_collection_budget(raw,budget,producer='writer')==raw


def test_request_ranking_limit_preserves_api_topn_semantics():
    budget=build_result_collection_budget({'ranking':{'limit':5}})
    raw=proposed(10);raw['tool_args']['query']=QUERY+' | sort 0 - count host'
    result=apply_native_model_collection_budget(raw,budget,producer='writer')
    assert result['tool_args']['row_limit']==5
    assert result['tool_args']['query']==raw['tool_args']['query']


@pytest.mark.parametrize('value',['oops','0','201'])
def test_invalid_operator_budget_fails_before_proposal_generation(value):
    with patch.dict(os.environ,{'AGTSMITH_MAX_RESULT_ROWS':value}):
        with pytest.raises(ValueError,match='invalid_operator_result_row_cap'):state_for()


@pytest.mark.parametrize('value',[0,201,True,'10'])
def test_native_api_rejects_invalid_explicit_collection_authority(value):
    import web_ui_server as ui
    parsed,error=ui._parse_ask_request_data({'question':QUESTION,'result_row_limit':value})
    assert parsed=={}
    assert 'result_row_limit' in error


def test_native_api_caller_budget_reaches_ingest_without_model_authority():
    import web_ui_server as ui
    parsed,error=ui._parse_ask_request_data({'question':QUESTION,'result_row_limit':10})
    assert error is None
    with patch.object(ui,'_require_grounded_environment_if_configured'), patch.object(ui,'run_multi_model_soc',return_value={}) as run:
        ui._run_parsed_ask_investigation(parsed)
    assert run.call_args.kwargs['result_row_limit']==10
    def invoke(app,initial,**kwargs):
        assert initial['requested_result_row_limit']==10
        ingested=graph.ingest_question(initial)
        assert ingested['result_collection_budget']['row_limit']==10
        return {'output':{'supported':False}}
    with patch.object(graph,'build_graph',return_value=object()), patch.object(graph,'_invoke_multi_model_graph',side_effect=invoke):
        graph.run_multi_model_soc(QUESTION,result_row_limit=10)


def test_absent_model_transport_cap_gets_controller_budget():
    raw=proposed();del raw['tool_args']['row_limit']
    result=apply_native_model_collection_budget(raw,state_for()['result_collection_budget'],producer='writer')
    assert result['tool_args']['row_limit']==100
    assert 'row_limit' not in raw['tool_args']
    assert result['collection_budget_adjustments'][0]['before'] is None


@pytest.mark.parametrize('budget', [None,{}])
def test_unknown_supplied_budget_or_explicit_lower_cap_cannot_reach_submission(budget):
    # None here selects a real request cap10; empty dict is unknown authority.
    state=state_for(10)
    if budget is not None: state['result_collection_budget']=budget
    plan=proposed(100)
    selected,_=select(plan,total=1)
    state.update({'validation_ok':True,'supported':True,'final_plan':plan,
                  'semantic_candidate_output':selected,'query_budget_output':selected['query_budget']})
    with patch.object(graph,'run_splunk_query_args',side_effect=AssertionError('Unauthorized dispatch')):
        output=graph.run_tool_node(state)
    assert output['supported'] is False
    assert output['guardrail_reason'] in {'request_result_collection_cap_exceeded','unknown_result_collection_budget'}
