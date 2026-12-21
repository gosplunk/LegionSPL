from pathlib import Path
from unittest.mock import patch
import tempfile
import pytest
from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent
from recovery_contract import repair_contract_feedback
from runtime_config import parse_env_file
from scripts.inference_tasks import tracked_investigation, claim_query_repair

Q='In index=fixture, from 2026-09-28 14:00:00 UTC inclusive to 2026-09-29 14:00:00 UTC exclusive, for each code sum Size and divide that sum by 1000, naming the result KB. Return code, KB in that order; order code numerically ascending.'
QUERY='search index=fixture | stats sum(Size) as Total by code | eval KB=Total/1000 | sort 0 num(code)'
def report(query):
 c=build_analyst_requirement_contract(Q)
 return evaluate_candidate_intent(c,dict(query=query,earliest_time=c.time.earliest,latest_time=c.time.latest,row_limit=100))
def test_projection_is_public_only_and_does_not_rewrite_analytical_query():
 r=report(QUERY)
 assert r['passed'],r['failures']
 assert r['public_projection_correction']['columns']==['code','KB']
 assert r['public_projection_correction']['dropped_columns']==['Total']
 assert r['public_projection_correction']['meaning_changed'] is False
def test_projection_schema_does_not_obstruct_or_replace_numeric_proof():
 r=report(QUERY.replace('sort 0 num(code)','sort code'))
 assert not r['passed'] and 'REQUIRED_NUMERIC_SORT_MISSING:code' in r['failures']
 assert 'EXACT_OUTPUT_SCHEMA_MISMATCH' not in r['failures']
 assert r['public_projection_correction']['pending_numeric_type_checks']
@pytest.mark.parametrize('wording',['divide that sum by 1000, naming the result KB','divide the sum by 1000, naming the result KB','divide the sum by 1000 as KB'])
def test_unit_operation_and_alias_are_equivalent_unambiguous_wordings(wording):
 c=build_analyst_requirement_contract(Q.replace('divide that sum by 1000, naming the result KB',wording))
 assert c.derivations[0].output=='KB' and c.derivations[0].divisor==1000
 assert evaluate_candidate_intent(c,{'query':QUERY,'earliest_time':c.time.earliest,'latest_time':c.time.latest,'row_limit':100})['passed']
@pytest.mark.parametrize('query',[
 QUERY.replace('/1000','/1024'),QUERY.replace('sum(Size)','count'),QUERY.replace('by code','by Other'),
 QUERY.replace('num(code)','-num(code)'),QUERY.replace('search index=fixture','search index=other'),
 QUERY+' | table code Total', QUERY+' | table KB code',QUERY+' | table code KB Total',
 QUERY.replace('eval KB=','eval kb='),QUERY.replace(' | sort',' | head 2 | sort')])
def test_projection_cannot_recover_wrong_meaning_missing_or_explicit_wrong_outputs(query):
 assert not report(query)['passed']
def test_bare_count_and_field_count_are_not_empty_parentheses():
 q='In index=fixture, count events as Events by host. Return host, Events.'
 c=build_analyst_requirement_contract(q)
 for expr in ['count','count()','count(foo)','count(*)']:
  r=evaluate_candidate_intent(c,dict(query='search index=fixture | stats '+expr+' as Events by host'))
  if expr=='count':assert r['passed'],r
  if expr=='count()':assert 'SPL_COUNT_EMPTY_ARGUMENT' in r['failures'] and r['semantic_disposition']['disposition']=='bounded_recovery'
  if expr in ['count(foo)','count(*)']:assert not r['passed']
def test_sort_feedback_preserves_request_and_warns_global_minus_not_sort_zero():
 c=build_analyst_requirement_contract('In index=fixture count events as Events by host. Return host, Events. Rank Events descending and break ties by host alphabetically ascending; top 4.')
 f=repair_contract_feedback(c,{'query':'| sort - Events host','row_limit':4,'earliest_time':'-24h','latest_time':'now'},'REQUIRED_SORT_PRECEDENCE_MISSING')
 assert f['final_columns']==['host','Events'] and f['collection_limit']==4
 assert any(x['literal']=='host:asc'for x in f['ranking'])
 assert 'detached minus' in f['sort_syntax'] and 'not the sort direction' in f['sort_syntax']
def test_quoted_models_and_empty_profile_do_not_decode_secret_values():
 with tempfile.TemporaryDirectory()as d:
  p=Path(d)/'ui.env';p.write_text("OLLAMA_MODEL_QUERY_WRITER='org/model:Q4_K_M'\nAGTSMITH_MODEL_PROFILE=''\nSPLUNK_LAB_BEARER_TOKEN='opaque-token'\nOTHER='legitimate'\n")
  _,v=parse_env_file(p)
 assert v['OLLAMA_MODEL_QUERY_WRITER']=='org/model:Q4_K_M'
 assert v['AGTSMITH_MODEL_PROFILE']==''
 assert v['SPLUNK_LAB_BEARER_TOKEN']=="'opaque-token'" and v['OTHER']=="'legitimate'"
def test_native_review_repair_limit_shared_and_new_investigation_resets():
 with patch('runtime_config.get_runtime_setting',return_value='1'):
  with tracked_investigation('a'):
   claim_query_repair()
   with pytest.raises(RuntimeError,match='native_query_repair_limit_exhausted'):claim_query_repair()
  with tracked_investigation('b'):claim_query_repair()
def test_default_does_not_change_stage_local_repair_defaults():
 with patch('runtime_config.get_runtime_setting',return_value='0'):
  claim_query_repair();claim_query_repair()
def test_native_writer_hook_cannot_spend_repair_on_legacy_fixed_group():
 from langgraph_multi_model_soc import _revise_writer_if_invalid
 c=build_analyst_requirement_contract(Q)
 proposal={'selected_tool':'splunk_run_query','intent':'stream_http_activity','tool_args':{'query':QUERY}}
 with patch('langgraph_multi_model_soc.attempt_query_repair_once')as repair,patch('langgraph_multi_model_soc.validate_query_for_intent',return_value=(False,'intent_contract_missing_group_6')):
  out=_revise_writer_if_invalid(Q,proposal,state={'analyst_requirement_contract':c.to_dict()})
  repair.assert_not_called()
 assert out['tool_args']==proposal['tool_args'] and out['repair_deferred_to']=='native_contract_validation'
def test_runtime_deferred_repair_is_a_proposal_and_not_execution_authority():
 import spl_query_repair as r
 c=build_analyst_requirement_contract(Q)
 with patch.object(r,'build_role_rag_context',return_value=''),patch.object(r,'template_to_query_args',return_value={}),patch.object(r,'call_ollama_json',return_value={'query':QUERY,'earliest_time':c.time.earliest,'latest_time':c.time.latest,'row_limit':100}),patch.object(r,'_validate_query',return_value=(False,'analyst_requirement:REQUIRED_NUMERIC_SORT_MISSING:code')):
  out=r.attempt_query_repair_once(question=Q,failed_query_args={'query':QUERY},failure_reason='REQUIRED_NUMERIC_SORT_MISSING:code',model='installed',requirement_contract=c,allow_template_fallback=False,defer_runtime_validation=True)
 assert out['ok'] and out['requires_native_revalidation'] is True
 assert out['validation_reason'].startswith('analyst_requirement:')
@pytest.mark.parametrize('model',["'org/model:Q4'",'"org/model:Q4"','','model\nother'])
def test_malformed_model_configuration_fails_without_HTTP(model):
 import ollama_client
 with patch('httpx.Client.post')as post:
  with pytest.raises(ValueError,match='invalid_configured_model_tag'):
   ollama_client.call_ollama_json(model=model,system_prompt='',user_payload={})
  post.assert_not_called()
def test_uninstalled_review_model_fails_after_catalog_before_chat():
 import ollama_client,os
 from unittest.mock import Mock
 response=Mock();response.json.return_value={'models':[]}
 with patch.dict(os.environ,{'AGTSMITH_VERIFY_INSTALLED_MODELS':'1'}),patch('httpx.Client.get',return_value=response),patch('httpx.Client.post')as post:
  with pytest.raises(ValueError,match='configured_model_not_installed'):
   ollama_client.call_ollama_json(model='org/uninstalled:Q4',system_prompt='',user_payload={},timeout=3)
  post.assert_not_called()
@pytest.mark.parametrize('image_id,source,passes',[('sha256:fixed','revision',True),('sha256:other','revision',False),('sha256:fixed','other',False)])
def test_review_launcher_uses_immutable_image_source_not_runtime_override(image_id,source,passes):
 from scripts.launch_review_worker import verify_image_identity
 image={'Id':'sha256:fixed','Config':{'Env':['AGTSMITH_IMAGE_SOURCE_REVISION=revision','AGTSMITH_SOURCE_REVISION=runtimeoverride']}}
 if passes:verify_image_identity(image,image_id,source)
 else:
  with pytest.raises(ValueError):verify_image_identity(image,image_id,source)
@pytest.mark.parametrize('magnitude',['least','fewest','smallest'])
def test_mixed_magnitude_ranking_keeps_every_direction_and_numeric_tie(magnitude):
 from request_output_contract import requested_ordering
 q=f'In index=fixture, count distinct worker as Workers and events as Jobs by slot. Return the four slot groups with the {magnitude} Workers, then the most Jobs, breaking remaining ties by slot numerically ascending. Return slot, Workers, Jobs in that order.'
 assert requested_ordering(q)==[('Workers','asc','auto'),('Jobs','desc','auto'),('slot','asc','num')]
 c=build_analyst_requirement_contract(q)
 a={'query':'search index=fixture | stats dc(worker) as Workers count as Jobs by slot | sort 0 num(Workers) -num(Jobs) num(slot) | head 4 | table slot Workers Jobs','row_limit':4}
 assert evaluate_candidate_intent(c,a)['passed']
 a['query']=a['query'].replace('-num(Jobs)','num(Jobs)')
 assert not evaluate_candidate_intent(c,a)['passed']
@pytest.mark.parametrize('path',['/api/chat','/api/generate','/api/embed','/api/embeddings'])
def test_observer_accounts_inference_outside_JSON_wrapper_and_preserves_terminal(path):
 import httpx,json,types,os
 from scripts.review_observer import install
 with tempfile.TemporaryDirectory()as folder,patch.dict(os.environ,{'SMITH_REVIEW_EXTERNAL_HTTP_CAP':'1'}):
  mod=types.SimpleNamespace(call_ollama_json=lambda **kwargs:{})
  real=httpx.Client.post
  with patch.object(httpx.Client,'post',lambda self,url,*a,**kw:httpx.Response(200,json={'done':True,'response':'{}','eval_count':2})):
   original_call,original_post=install(folder,'unit-source',mod,httpx)
   try:
    with httpx.Client()as client:
     client.post('http://unit'+path,json={'model':'installed'})
     with pytest.raises(RuntimeError,match='external_review_HTTP_cap_exhausted'):client.post('http://unit'+path,json={'model':'installed'})
    ledger=json.loads((Path(folder)/'actual_http_call_ledger.json').read_text());assert len(ledger['calls'])==1 and ledger['calls'][0]['HTTP_path']==path
    records=[json.loads(f.read_text())for f in Path(folder).glob('*.json')if f.name!='actual_http_call_ledger.json']
    assert any(x.get('actual_http_response',{}).get('terminal',{}).get('done')is True and x['status']=='returned'for x in records)
   finally:httpx.Client.post=original_post


def test_redundant_magnitude_and_semantic_measure_ordering_preserve_literal_tie():
 from request_output_contract import requested_ordering
 q='Find the three Category values with the fewest Records. Sort by event count ascending, then Category alphabetically ascending to break ties.'
 assert requested_ordering(q,field_bindings={'event count':'Records'})==[('event count','asc','auto'),('Category','asc','str')]
 assert requested_ordering(q.replace('count ascending','count descending'),field_bindings={'event count':'Records'})==[]
 assert requested_ordering(q,field_bindings={'event count':'Other'})==[]

@pytest.mark.parametrize('aggregate',['greatest sum of bytes as Total','fewest distinct actor values','most count of events'])
def test_aggregate_ranking_prose_remains_owned_by_measure_contract(aggregate):
 from request_output_contract import unsupported_ordering_clauses
 assert not unsupported_ordering_clauses('Return four category groups with '+aggregate+'; break ties by category alphabetically.')


def test_exhausted_native_budget_preserves_original_repair_diagnostics():
 import langgraph_multi_model_soc as mm
 import os
 from scripts.inference_tasks import tracked_investigation,claim_query_repair,query_repair_budget_available
 q='In index=sample sourcetype=Example count events as Records by host. Return host, Records in that order.'
 proposal={'selected_tool':'splunk_run_query','tool_args':{'query':'search index=sample sourcetype=Example | stats count as Wrong by host','earliest_time':'-7d','latest_time':'now','row_limit':100},'source':'writer'}
 profile={'indexes':[{'index':'sample','sourcetypes':['Example']}],'sourcetype_to_indexes':{'Example':['sample']}}
 def repair(**kwargs):
  claim_query_repair()
  return {'ok':True,'attempted':True,'args':proposal['tool_args'],'repair_reason':'Original observed model proposal','raw_preview':'original evidence'}
 with patch.dict(os.environ,{'AGTSMITH_QUERY_REPAIR_LIMIT':'1','AGTSMITH_TEMPLATE_OVERRIDE':'never','LANGGRAPH_ENABLE_QUERY_REPAIR':'1'}),tracked_investigation('regression-budget'),patch.object(mm,'load_environment_profile',return_value=profile),patch('spl_structure_validate.load_environment_profile',return_value=profile),patch.object(mm,'attempt_query_repair_once',side_effect=repair)as model:
  state=mm.ingest_question({'question':q});state.update(supported=True,final_plan=proposal,writer_output=proposal)
  assert query_repair_budget_available()
  out=mm.validate_final_plan_node(state)
  assert out['validation_reason']=='semantic_recovery_pending'
  assert out['semantic_disposition_output']['final_query_allowed']is False
  assert model.call_count==1
  assert out['query_repair']['raw_preview']=='original evidence'
  assert out['query_repair']['repair_reason']=='Original observed model proposal'
  assert out['query_repair']['additional_repair_skipped']=='native_query_repair_limit_exhausted'
  assert out['query_repair']['ok']is False


def test_unproven_transition_preserves_actual_prior_repair_receipt():
 import langgraph_multi_model_soc as mm,time
 receipt={'ok':False,'attempted':True,'repair_reason':'Original response','args':{'query':'original candidate'}}
 disposition={'disposition':'unproven_warning','final_query_allowed':False}
 with patch.object(mm,'_semantic_disposition_for_failures',return_value=disposition),patch('semantic_disposition.semantic_disposition_mode',return_value='prefer'):
  out=mm._recoverable_validation_payload({'question':'Synthetic'},plan={},requirement_report={'failures':['unproven']},failure_reason='unproven',started=time.monotonic(),query_repair=receipt)
 assert out['query_repair']==receipt


def test_epoch_modulo_math_cannot_authorize_scale_sensitive_grouping():
 from decimal import Decimal
 from analyst_derivations import RequiredDerivation, proves_derivation
 d=RequiredDerivation('epoch_bucket','_time','Slot',seconds=900)
 # Equal numbers with different scale need not be one backend grouping key.
 keys=['1534775400.000','1534775400.000000000','1534775400.0000000000']
 assert len(set(keys))==3 and len({Decimal(x)for x in keys})==1
 for scope in [{'earliest':'1534773600','latest':'1534777200'}, {'earliest':'-1','latest':'1'}, None]:
  assert not proves_derivation('eval Slot=(_time-(_time % 900))',d,time_bounds=scope)
 assert proves_derivation('eval Slot=floor(_time/900)*900',d)
 assert not proves_derivation('eval Slot=floor(_time/1800)*1800',d)
 assert not proves_derivation('eval slot=floor(_time/900)*900',d)

def test_bucket_repair_feedback_identifies_representation_without_reference_query():
 c=build_analyst_requirement_contract('In index=fixture, count events as Events in occupied 15-minute UTC buckets. Use Slot as numeric Unix epoch at the start of each bucket. Return Slot, Events; order Slot numerically ascending.')
 f=repair_contract_feedback(c,{'query':'search index=fixture | eval Slot=_time-(_time % 900) | stats count as Events by Slot'}, 'INTENT_SCOPE_UNPROVEN:pre_aggregation_eval')
 assert 'decimal scales' in f['bucket_representation']
 assert f['final_columns']==['Slot','Events']
 assert 'reference' not in json_text(f)

def json_text(value):
 import json
 return json.dumps(value)
