"""All-event count equivalence requires complete request-bound scalar evidence."""
from copy import deepcopy
from unittest.mock import Mock,patch
import pytest,time
from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent
from event_count_proof import probe_spec,proven_query,verify_event_count
Q='In index=fixture, from 2026-09-28 14:00:00 UTC inclusive to 2026-09-29 14:00:00 UTC exclusive, count events as Events by Kind. Return Kind, Events in that order.'
QUERY='search index=fixture | stats count(ticket) as Events by Kind | table Kind Events'
@pytest.fixture(autouse=True)
def boundary():
 with patch('conditional_negation_proof._active_binding',return_value={'investigation_id':'unit-count','endpoint_sha256':'unit-backend'}),patch('environment_profile.validate_query_against_environment',return_value=(True,'ok')):yield

def state():
 c=build_analyst_requirement_contract(Q);return {'supported':True,'question':Q,'analyst_requirement_contract':c.to_dict(),'final_plan':{'selected_tool':'splunk_run_query','tool_args':dict(query=QUERY,earliest_time=c.time.earliest,latest_time=c.time.latest,row_limit=100)},'field_strategy_output':{}}
def data():return {'structured':{'results':[dict(_ec_events='20',_ec_values_0='20',_ec_present_0='20',_ec_multi_0='0',_ec_empty_0='0')],'truncated':False,'total_rows':1}}

def test_complete_scalar_count_proof_preserves_executable_query_and_runs_once():
 s=state();old=deepcopy(s);runner=Mock(return_value=data());u=verify_event_count(s,runner);c=build_analyst_requirement_contract(Q)
 assert s==old and runner.call_count==1 and runner.call_args.args[0]['row_limit']==1 and runner.call_args.args[1]<=15
 assert proven_query(c,s['final_plan']['tool_args'],u['field_strategy_output'])==QUERY.replace('count(ticket)','count')
 assert evaluate_candidate_intent(c,s['final_plan']['tool_args'],field_strategy=u['field_strategy_output'])['passed']
 assert not evaluate_candidate_intent(c,s['final_plan']['tool_args'])['passed']
 assert verify_event_count({**s,**u},runner)=={} and runner.call_count==1

@pytest.mark.parametrize('fault',['missing','null','empty','multivalue','malformed','truncated','partial','boolean','backend'])
def test_incomplete_or_unproven_values_cannot_count_as_events(fault):
 s=state();d=data();r=d['structured']['results'][0]
 if fault in ('missing','null'):r['_ec_present_0']='19'
 elif fault=='empty':r['_ec_empty_0']='1'
 elif fault=='multivalue':r['_ec_multi_0']='1'
 elif fault=='malformed':r['_ec_values_0']='21'
 elif fault=='boolean':r['_ec_events']=True
 elif fault=='truncated':d['structured']['truncated']=True
 elif fault=='partial':d['structured']['total_rows']=2
 else:d['error']='backend unavailable'
 u=verify_event_count(s,Mock(return_value=d));assert proven_query(build_analyst_requirement_contract(Q),s['final_plan']['tool_args'],u.get('field_strategy_output',{})) is None

@pytest.mark.parametrize('fault',['query','scope','lower','upper','cap','request','backend','investigation'])
def test_complete_witness_cannot_cross_identity(fault):
 s=state();u=verify_event_count(s,Mock(return_value=data()));a=deepcopy(s['final_plan']['tool_args']);c=build_analyst_requirement_contract(Q)
 if fault=='query':a['query']+=' | head 1'
 elif fault=='scope':a['query']=a['query'].replace('fixture','other')
 elif fault=='lower':a['earliest_time']='1790604001'
 elif fault=='upper':a['latest_time']='1790690401'
 elif fault=='cap':a['row_limit']=7
 elif fault=='request':c=build_analyst_requirement_contract(Q+' Keep Kind=regular.')
 with patch('conditional_negation_proof._active_binding',return_value={'investigation_id':'different'if fault=='investigation'else'unit-count','endpoint_sha256':'different'if fault=='backend'else'unit-backend'}):assert proven_query(c,a,u['field_strategy_output']) is None

@pytest.mark.parametrize('fault',['unsafe','condition','wrong_count','wrong_alias','wrong_scope','relative','bool_cap','disabled'])
def test_other_candidate_defects_do_not_receive_a_probe(fault):
 s=state();a=s['final_plan']['tool_args']
 if fault=='unsafe':a['query']+=' | collect index=fixture'
 elif fault=='condition':a['query']=a['query'].replace('count(ticket)','count(eval(ticket="yes"))')
 elif fault=='wrong_count':a['query']=a['query'].replace('count(ticket)','dc(ticket)')
 elif fault=='wrong_alias':a['query']=a['query'].replace('as Events','as Other')
 elif fault=='wrong_scope':a['query']=a['query'].replace('fixture','other')
 elif fault=='relative':a.update(earliest_time='-7d',latest_time='now')
 elif fault=='bool_cap':a['row_limit']=True
 else:s['supported']=False
 runner=Mock(return_value=data());verify_event_count(s,runner);runner.assert_not_called()

def test_expired_deadline_and_duplicate_failed_probe_are_bounded():
 from scripts.investigation_context import DEADLINE
 token=DEADLINE.set(time.monotonic()-1)
 try:runner=Mock();verify_event_count(state(),runner);runner.assert_not_called()
 finally:DEADLINE.reset(token)
 s=state();runner=Mock(side_effect=TimeoutError());u=verify_event_count(s,runner);assert verify_event_count({**s,**u},runner)=={}and runner.call_count==1


@pytest.mark.parametrize('field',['_time','payload.Size','ip_value','text_value'])
def test_proof_depends_on_census_not_a_name_or_numeric_type_allowlist(field):
 s=state();s['final_plan']['tool_args']['query']=QUERY.replace('ticket',field)
 u=verify_event_count(s,Mock(return_value=data()))
 assert evaluate_candidate_intent(s['analyst_requirement_contract'],s['final_plan']['tool_args'],field_strategy=u['field_strategy_output'])['passed']

def test_quoted_count_text_does_not_create_a_proof_or_modify_a_literal():
 s=state();s['final_plan']['tool_args']['query']='search index=fixture | stats count(eval(ticket="count(other)")) as Events by Kind | table Kind Events'
 runner=Mock();verify_event_count(s,runner);runner.assert_not_called()

@pytest.mark.parametrize('budget',[{'limit':0},{'limit':5,'evidence_probe_seconds':45}])
def test_shared_proof_budget_cannot_be_bypassed(budget):
 runner=Mock();verify_event_count(dict(state(),query_budget_output=budget),runner);runner.assert_not_called()
