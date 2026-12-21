"""Runtime identity proofs never borrow evaluator or sampled field facts."""
from copy import deepcopy
from unittest.mock import Mock, patch
import time
import pytest
from analyst_requirements import build_analyst_requirement_contract, _query_sort_specs
from intent_scope import evaluate_candidate_intent
from lossless_numeric_cast_proof import probe_spec, proven_query, verify_lossless_numeric_cast
from numeric_sort_proof import verify_numeric_sort

QUESTION = ('In index=fixture extract JSON paths Category and Size from _raw into Kind and Amount. '
            'Sum Amount as Total by Kind. Return Kind, Total. '
            'Use the absolute time window from 2026-09-28 14:00:00 UTC to 2026-09-29 14:00:00 UTC.')
QUERY = ('search index=fixture | eval Kind=spath(_raw,"Category") | eval Amount=spath(_raw,"Size") '
         '| eval Amount=tonumber(Amount) | stats sum(Amount) as Total by Kind | table Kind Total')

@pytest.fixture(autouse=True)
def boundary():
    with patch('conditional_negation_proof._active_binding', return_value={'investigation_id':'unit-request','endpoint_sha256':'unit-backend'}), patch('environment_profile.validate_query_against_environment', return_value=(True,'ok')):
        yield

def state():
    c=build_analyst_requirement_contract(QUESTION)
    return {'supported':True,'question':QUESTION,'analyst_requirement_contract':c.to_dict(),
            'final_plan':{'selected_tool':'splunk_run_query','tool_args':dict(query=QUERY,earliest_time=c.time.earliest,latest_time=c.time.latest,row_limit=100)},'field_strategy_output':{}}

def data():
    return {'structured':{'results':[{'_lc_events':'10','_lc_present_0':'9','_lc_canonical_0':'9','_lc_multi_0':'0','_lc_bad_0':'0'}],'truncated':False,'total_rows':1}}

def test_null_preserving_identity_is_bound_and_does_not_change_candidate():
    s=state();original=deepcopy(s);run=Mock(return_value=data());update=verify_lossless_numeric_cast(s,run)
    assert run.call_count==1
    probe,timeout=run.call_args.args
    assert probe['row_limit']==1 and timeout<=15 and probe['earliest_time']==s['final_plan']['tool_args']['earliest_time']
    assert 'tonumber(Amount)' not in probe['query'].split('| stats')[0]
    assert '9007199254740991' in probe['query']
    assert s==original
    c=build_analyst_requirement_contract(QUESTION);args=s['final_plan']['tool_args'];strategy=update['field_strategy_output']
    assert proven_query(c,args,strategy)==QUERY.replace(' | eval Amount=tonumber(Amount)','')
    assert evaluate_candidate_intent(c,args,field_strategy=strategy)['passed']
    assert not evaluate_candidate_intent(c,args,field_strategy={})['passed']
    assert verify_lossless_numeric_cast({**s,**update},run)=={}
    assert run.call_count==1

@pytest.mark.parametrize('kind',['missing_all','null_all','empty','decimal','padded','negative','ip','malformed','mixed','too_large','multivalue','truncated','partial','backend_error','boolean','missing_count'])
def test_incomplete_or_noncanonical_domains_never_prove_identity(kind):
    s=state();d=data();row=d['structured']['results'][0]
    if kind in {'missing_all','null_all'}:row['_lc_present_0']=row['_lc_canonical_0']='0'
    elif kind=='empty':row['_lc_events']='0'
    elif kind in {'decimal','padded','negative','ip','malformed','mixed'}:row['_lc_canonical_0']='8'
    elif kind=='too_large':row['_lc_bad_0']='1'
    elif kind=='multivalue':row['_lc_multi_0']='1'
    elif kind=='truncated':d['structured']['truncated']=True
    elif kind=='partial':d['structured']['total_rows']=2
    elif kind=='backend_error':d['error']='backend unavailable'
    elif kind=='boolean':row['_lc_canonical_0']=True
    else:row.pop('_lc_present_0')
    update=verify_lossless_numeric_cast(s,Mock(return_value=d));strategy=update.get('field_strategy_output',{})
    assert proven_query(build_analyst_requirement_contract(QUESTION),s['final_plan']['tool_args'],strategy) is None
    assert not evaluate_candidate_intent(s['analyst_requirement_contract'],s['final_plan']['tool_args'],field_strategy=strategy)['passed']

@pytest.mark.parametrize('kind',['query','scope','lower','upper','cap','request','backend','investigation'])
def test_changed_identity_cannot_reuse_runtime_proof(kind):
    s=state();update=verify_lossless_numeric_cast(s,Mock(return_value=data()));c=build_analyst_requirement_contract(QUESTION);args=deepcopy(s['final_plan']['tool_args'])
    if kind=='query':args['query']+=' | fields Kind Total'
    elif kind=='scope':args['query']=args['query'].replace('index=fixture','index=other')
    elif kind=='lower':args['earliest_time']='1790604001'
    elif kind=='upper':args['latest_time']='1790690401'
    elif kind=='cap':args['row_limit']=7
    elif kind=='request':c=build_analyst_requirement_contract(QUESTION+' Keep Kind=Regular.')
    changed={'investigation_id':'other' if kind=='investigation' else 'unit-request','endpoint_sha256':'other' if kind=='backend' else 'unit-backend'}
    with patch('conditional_negation_proof._active_binding',return_value=changed):
        assert proven_query(c,args,update['field_strategy_output']) is None

@pytest.mark.parametrize('kind',['unsafe','wrong_path','wrong_input','non_self','overwrite','relative','wrong_scope','wrong_time','wrong_aggregate','disabled','bool_cap'])
def test_unjustified_or_unauthorized_candidates_do_not_probe(kind):
    s=state();args=s['final_plan']['tool_args']
    changes={'unsafe':(' | table Kind Total',' | collect index=fixture'), 'wrong_path':('"Size"','"Other"'),
             'wrong_input':('spath(_raw,"Size")','spath(Other,"Size")'),
             'non_self':('Amount=tonumber(Amount)','Amount=tonumber(Other)'),
             'overwrite':(' | eval Amount=tonumber',' | eval Amount=Other | eval Amount=tonumber'),
             'wrong_scope':('index=fixture','index=other'),'wrong_aggregate':('sum(Amount)','count(Amount)')}
    if kind in changes:args['query']=args['query'].replace(*changes[kind])
    elif kind=='relative':args.update(earliest_time='-7d',latest_time='now')
    elif kind=='wrong_time':args['earliest_time']='1790604001'
    elif kind=='disabled':s['supported']=False
    else:args['row_limit']=True
    runner=Mock(return_value=data());verify_lossless_numeric_cast(s,runner);runner.assert_not_called()

def test_deadline_cancel_timeout_and_budget_are_bounded():
    from scripts.investigation_context import DEADLINE
    for budget in [{'limit':0},{'limit':5,'evidence_probe_seconds':45}]:
        run=Mock();verify_lossless_numeric_cast(dict(state(),query_budget_output=budget),run);run.assert_not_called()
    token=DEADLINE.set(time.monotonic()-1)
    try:
        run=Mock();verify_lossless_numeric_cast(state(),run);run.assert_not_called()
    finally:DEADLINE.reset(token)
    run=Mock(side_effect=TimeoutError());s=state();update=verify_lossless_numeric_cast(s,run)
    assert not proven_query(build_analyst_requirement_contract(QUESTION),s['final_plan']['tool_args'],update['field_strategy_output'])
    assert verify_lossless_numeric_cast({**s,**update},run)=={} and run.call_count==1

def test_global_sign_and_per_field_sign_preserve_tied_secondary_direction():
    prefix='search index=fixture | stats count as Processes by host | '
    assert _query_sort_specs(prefix+'sort - Processes, host')==[('Processes','desc','auto'),('host','desc','auto')]
    assert _query_sort_specs(prefix+'sort -Processes, host')==[('Processes','desc','auto'),('host','asc','auto')]
    assert not _query_sort_specs(prefix+'sort - Processes, +host')
    assert not _query_sort_specs(prefix+'sort - Processes, host desc')
    q='In index=fixture count events as Events by host. Order by Events descending then host alphabetically ascending.'
    for form,expected in [('sort 0 -num(Events) str(host)',True),('sort 0 - num(Events) str(host)',False)]:
        report=evaluate_candidate_intent(build_analyst_requirement_contract(q),dict(query=prefix.replace('Processes','Events')+form,earliest_time='-7d',latest_time='now',row_limit=100),field_strategy={})
        assert report['passed']==expected,report['failures']

def test_count_output_sort_and_json_group_share_one_complete_domain_probe():
    q=('In index=fixture extract top-level JSON path Category from _raw into Kind. '
       'Count distinct Owner as People by Kind. Return Kind, People. Order by People numerically descending, then Kind alphabetically ascending. '
       'Use the absolute time window from 2026-09-28 14:00:00 UTC to 2026-09-29 14:00:00 UTC.')
    c=build_analyst_requirement_contract(q);query='search index=fixture | spath input=_raw path=Category output=Kind | stats dc(Owner) as People by Kind | sort -People Kind'
    args=dict(query=query,earliest_time=c.time.earliest,latest_time=c.time.latest,row_limit=100)
    s={'supported':True,'question':q,'analyst_requirement_contract':c.to_dict(),'final_plan':{'selected_tool':'splunk_run_query','tool_args':args},'field_strategy_output':{}}
    response={'structured':{'results':[{'_ns_events':'10','_ns_present_0':'10','_ns_multi_0':'0','_ns_lexical_0':'10'}],'truncated':False,'total_rows':1}}
    run=Mock(return_value=response);up=verify_numeric_sort(s,run);assert run.call_count==1
    assert evaluate_candidate_intent(c,args,field_strategy=up['field_strategy_output'])['passed']
    for old,new in [('dc(Owner)','count(Owner)'),('-People Kind','People Kind'),('path=Category','path=Other')]:
        assert not evaluate_candidate_intent(c,dict(args,query=query.replace(old,new)),field_strategy=up['field_strategy_output'])['passed']
    bad=deepcopy(up['field_strategy_output']);bad['numeric_sort_witness']['complete']=False
    assert not evaluate_candidate_intent(c,args,field_strategy=bad)['passed']
    for change in [dict(args,row_limit=7),dict(args,earliest_time='1790604001'),dict(args,latest_time='1790690401')]:
        assert not evaluate_candidate_intent(c,change,field_strategy=up['field_strategy_output'])['passed']
    with patch('conditional_negation_proof._active_binding',return_value={'investigation_id':'unit-request','endpoint_sha256':'different-backend'}):
        assert not evaluate_candidate_intent(c,args,field_strategy=up['field_strategy_output'])['passed']
    duplicate=query.replace('dc(Owner) as People','dc(Owner) as People values(Owner) as People')
    from numeric_sort_proof import probe_spec as sort_spec
    assert sort_spec(c,dict(args,query=duplicate)) is None
