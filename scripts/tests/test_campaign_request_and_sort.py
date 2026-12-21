"""Shared request identities and bounded sort proofs at producer/consumer edges."""
from copy import deepcopy
from unittest.mock import Mock, patch
import pytest
from analyst_requirements import build_analyst_requirement_contract, evaluate_candidate_requirements
from intent_scope import evaluate_candidate_intent
from numeric_sort_proof import probe_spec, verify_numeric_sort, proven_numeric_fields
from request_output_contract import requested_ordering
from request_interpretation import interpret_request
from spl_requirement_identifiers import requirement_identifier_guide

WINDOW='from 2026-09-28 14:00:00 UTC inclusive to 2026-09-29 14:00:00 UTC exclusive'
@pytest.mark.parametrize('field',['status','method','process','action','operation','State','nested.Kind'])
def test_explicit_projection_anchors_group_identifier_without_a_literal_marker(field):
 q=f'In index=fixture, sourcetype stream:http, {WINDOW}, for each {field}, count events as Events. Return {field}, Events.'
 c=build_analyst_requirement_contract(q)
 assert c.dimensions==(field.casefold(),),c.dimensions
 assert c.output_projection==(field,'Events')
 assert any(x.kind=='literal_dimension' and x.value==field for x in c.required_literals)
 a=dict(query=f'search index=fixture sourcetype="stream:http" | stats count as Events by {field} | table {field} Events',earliest_time=c.time.earliest,latest_time=c.time.latest,row_limit=100)
 assert evaluate_candidate_intent(c,a)['passed']
 assert evaluate_candidate_requirements(c,a)['passed']
 wrong={**a,'query':a['query'].replace('by '+field,'by Other')}
 assert not evaluate_candidate_requirements(c,wrong)['passed']

@pytest.mark.parametrize('article',['','the '])
def test_chained_magnitude_ranking_preserves_every_key_and_comparison(article):
 q=f'Count events as Jobs and distinct worker as Workers by slot. Return the four slot groups with {article}most Workers, then {article}most Jobs, breaking remaining ties by slot numerically ascending. Return slot, Workers, Jobs.'
 assert requested_ordering(q)==[('Workers','desc','auto'),('Jobs','desc','auto'),('slot','asc','num')]
 c=build_analyst_requirement_contract(q)
 assert dict(c.ranking)['limit']==4
 a=dict(query='search index=fixture | stats count as Jobs dc(worker) as Workers by slot | sort 0 -num(Workers) -num(Jobs) num(slot) | head 4 | table slot Workers Jobs',earliest_time='-7d',latest_time='now',row_limit=4)
 assert evaluate_candidate_requirements(c,a)['passed']
 for old,new in [('-num(Workers) -num(Jobs)','-num(Jobs) -num(Workers)'),('num(slot)','-num(slot)'),(' num(slot)',''),('head 4','head 3'),('sort 0','sort 2')]:
  assert not evaluate_candidate_requirements(c,dict(a,query=a['query'].replace(old,new)))['passed'],(old,new)

@pytest.mark.parametrize('recipient',['network-review@example.invalid','HTTP-GET@network.invalid','dns.traffic@ssh.invalid','network@localhost'])
def test_email_atoms_do_not_supply_service_or_network_population(recipient):
 q=f'In index=fixture, sourcetype stream:http, {WINDOW}, sum bytes_in as Bytes by http_method and sendemail the report to {recipient}.'
 c=build_analyst_requirement_contract(q)
 assert not any(x.kind=='dest_port' for x in c.required_literals)
 assert not any(x.semantic_role=='dest_port'for x in c.predicates)
 assert interpret_request(q,dataset_locks=c.to_dict()['dataset_locks'])['disposition']=='refuse'
 q=f'Count network HTTP connections to destination port 8080 by host and sendemail the report to {recipient}.'
 assert any(x.semantic_role=='dest_port' and x.value==8080 for x in build_analyst_requirement_contract(q).predicates)


def sort_state():
 q=f'In index=fixture, {WINDOW}, for each code, sum Size and divide that sum by 1000, naming the result KB. Return KB, code; order code numerically ascending.'
 c=build_analyst_requirement_contract(q);a=dict(query='search index=fixture | stats sum(Size) as Total by code | eval KB=Total/1000 | sort code | rename Total as Unused | table KB code',earliest_time=c.time.earliest,latest_time=c.time.latest,row_limit=100)
 return dict(supported=True,question=q,analyst_requirement_contract=c.to_dict(),final_plan=dict(selected_tool='splunk_run_query',tool_args=a),field_strategy_output={})

def evidence():return {'structured':{'results':[{'_ns_events':'20','_ns_present_0':'20','_ns_numeric_0':'20','_ns_multi_0':'0'}],'truncated':False,'total_rows':1}}

@pytest.fixture
def boundary():
 with patch('conditional_negation_proof._active_binding',return_value={'investigation_id':'unit-sort-schema','endpoint_sha256':'unit-backend'}),patch('environment_profile.validate_query_against_environment',return_value=(True,'ok')):
  yield

def test_unrelated_injective_helper_rename_allows_bound_probe_without_changing_candidate(boundary):
 s=sort_state();original=deepcopy(s);run=Mock(return_value=evidence());up=verify_numeric_sort(s,run)
 assert run.call_count==1 and s==original
 assert run.call_args.args[0]['row_limit']==1 and run.call_args.args[1]<=15
 c=build_analyst_requirement_contract(s['question']);a=s['final_plan']['tool_args'];assert proven_numeric_fields(c,a,up['field_strategy_output'])=={'code'}
 assert evaluate_candidate_intent(c,a,field_strategy=up['field_strategy_output'])['passed']
 assert verify_numeric_sort({**s,**up},run)=={} and run.call_count==1

@pytest.mark.parametrize('old,new',[
 ('Total as Unused','Total as code'),('Total as Unused','code as Different'),('Total as Unused','Missing as Unused'),('Total as Unused','Total as KB'),('Total as Unused','Total as U, KB as U'),('Total as Unused','* as U'),('sort code','sort - code'),('sort code','sort -code'),('sort code','sort str(code)'),('sort code','sort code | head 1')])
def test_changed_key_collision_direction_lexical_and_limit_do_not_gain_authority(boundary,old,new):
 s=sort_state();s['final_plan']['tool_args']['query']=s['final_plan']['tool_args']['query'].replace(old,new);run=Mock(return_value=evidence());up=verify_numeric_sort(s,run)
 c=build_analyst_requirement_contract(s['question']);r=evaluate_candidate_intent(c,s['final_plan']['tool_args'],field_strategy=up.get('field_strategy_output',{}))
 assert not r['passed'],(old,new,r)

@pytest.mark.parametrize('kind',['missing','multi','mixed','numeric_string_failure','incomplete','partial','empty','error','malformed'])
def test_incomplete_or_nonscalar_domain_does_not_prove_numeric_order(boundary,kind):
 d=evidence();r=d['structured']['results'][0]
 if kind=='missing':r['_ns_present_0']='19'
 elif kind=='multi':r['_ns_multi_0']='1'
 elif kind in {'mixed','numeric_string_failure'}:r['_ns_numeric_0']='19'
 elif kind=='incomplete':d['structured']['truncated']=True
 elif kind=='partial':d['structured']['total_rows']=2
 elif kind=='empty':r['_ns_events']='0'
 elif kind=='error':d['error']='unavailable'
 else:r['_ns_events']=True
 s=sort_state();up=verify_numeric_sort(s,Mock(return_value=d));assert not proven_numeric_fields(build_analyst_requirement_contract(s['question']),s['final_plan']['tool_args'],up.get('field_strategy_output',{}))

@pytest.mark.parametrize('changed',['query','window','cap','request','backend','incomplete'])
def test_witness_identity_and_completeness_are_immutable(boundary,changed):
 s=sort_state();up=verify_numeric_sort(s,Mock(return_value=evidence()));a=deepcopy(s['final_plan']['tool_args']);q=s['question'];strategy=deepcopy(up['field_strategy_output'])
 if changed=='query':a['query']=a['query'].replace('index=fixture','index=other')
 elif changed=='window':a['latest_time']='2026-09-29T14:00:01Z'
 elif changed=='cap':a['row_limit']=7
 elif changed=='request':q+=' Keep code=200.'
 elif changed=='incomplete':strategy['numeric_sort_witness']['complete']=False
 with patch('conditional_negation_proof._active_binding',return_value={'investigation_id':'unit-sort-schema','endpoint_sha256':'other'if changed=='backend'else'unit-backend'}):
  assert not proven_numeric_fields(build_analyst_requirement_contract(q),a,strategy)


def test_unprojected_native_identifier_keeps_established_semantic_role():
 c=build_analyst_requirement_contract('Count events by sourceIPAddress.')
 assert c.dimensions==('src_ip',)
 assert any(x.kind=='literal_dimension' and x.value=='sourceIPAddress' for x in c.required_literals)


@pytest.mark.parametrize('field',['status','response_code','latency','payload.Size'])
@pytest.mark.parametrize('lower_kind,upper_kind,lo,hi',[('', 'inclusive','>=','<='),('exclusive','exclusive','>','<'),('inclusive','exclusive','>=','<')])
def test_numeric_ranges_are_literal_conjunctions_not_endpoint_equalities(field,lower_kind,upper_kind,lo,hi):
 q=f'In index=fixture, keep {field} from 400 {lower_kind} through 499 {upper_kind}. Count events as Events. Return Events.'
 c=build_analyst_requirement_contract(q)
 assert not any(p.semantic_role=='http_status' for p in c.predicates)
 assert {(p.field,p.operator,p.value)for p in c.population_authority.predicates if p.field==field}=={(field,lo,'400'),(field,hi,'499')}
 a=dict(query=f'search index=fixture {field}{lo}400 {field}{hi}499 | stats count as Events | table Events',earliest_time='-7d',latest_time='now',row_limit=100)
 assert evaluate_candidate_intent(c,a)['passed']
 for query in [a['query'].replace(hi+'499',hi+'498'),a['query'].replace(lo+'400','=400'),a['query'].replace(hi+'499','<=500')]:
  if query!=a['query']: assert not evaluate_candidate_intent(c,{**a,'query':query})['passed']

@pytest.mark.parametrize('clause',['keep status from 499 through 400 inclusive','do not keep status from 400 through 499 inclusive','keep status from 400 to 499','keep status from 400 through 499 inclusive or status=200'])
def test_unproven_numeric_ranges_never_mint_population_authority(clause):
 c=build_analyst_requirement_contract('In index=fixture, '+clause+'. Count events as Events. Return Events.')
 assert c.population_authority.unresolved_population_terms
 assert not evaluate_candidate_intent(c,dict(query='search index=fixture status>=400 status<=499 | stats count as Events | table Events',earliest_time='-7d',latest_time='now',row_limit=100))['passed']


@pytest.mark.parametrize('command',['bin','bucket'])
@pytest.mark.parametrize('arguments',['_time span=1h','span=60m _time','_time span=3600s'])
def test_plain_occupied_bins_share_complete_alias_contract(command, arguments):
 q='In index=fixture, count events as Requests in occupied hourly buckets. Return _time, Requests in that order. Sort _time ascending.'
 c=build_analyst_requirement_contract(q)
 assert c.time.time_bin == '1h'
 a=dict(query=f'search index=fixture | {command} {arguments} | stats count as Requests by _time | sort _time | table _time, Requests',earliest_time='-7d',latest_time='now',row_limit=100)
 assert evaluate_candidate_intent(c,a)['passed']
 for wrong in ['_time span=30m','bytes span=1h','_time span=1h aligntime=now','_time span=1d']:
  assert not evaluate_candidate_intent(c,{**a,'query':a['query'].replace(arguments,wrong)})['passed']
 assert not evaluate_candidate_intent(c,{**a,'query':'search index=fixture | stats count as Requests by _time | bucket _time span=1h | sort _time | table _time, Requests'})['passed']
