"""New trial integration only. No real model, inference, qualification or Codex calls."""
import copy,json,time
from unittest.mock import patch
import pytest
from tests.lab_orchestrator.test_jupiter_managed_dispatch import env
from tests.lab_orchestrator.test_jupiter_qualification import live as qualification_live
from services.lab_orchestrator import ornith_trial as t,ornith_comparison as cmp,adapters,studio_entry,studio_activity
from private_workers.jupiter.trial_v1 import contract,comparison
from private_workers.jupiter.trial_v1.common import Refused,digest

def accepted(c):
 proof=t.pinned('training_acceptance.json',t.ACCEPTANCE_SHA)
 c.ledger.put('jupiter_qualification_result','retained-qualification',{'run_id':contract.QUALIFICATION_RUN,'result':proof['result'],'publication':{'manifest_sha256':proof['manifest_sha256']}})
def reviewed(env):
 c,_,_=env;accepted(c);j=c.queue('ornith_trial_review',{},'test','ornith-review-001');task=c.ledger.claim('test-review',operations=True);op=c.ledger.get('lab_operation',j['id']);result=adapters.run(c,task,op);return c,t.plan(c,result['run_id'])
def live(p=None,state=None):
 w=qualification_live();w['runtime']['managed_trial']={'source_sha256':contract.source_identity(),'runs':[]}
 if p and state:w['runtime']['managed_trial']['runs']=[{'job_id':p['id'],'state':state,'owned_process_alive':False}]
 return w

def test_review_immutable_scope_no_dispatch(env):
 c,p=reviewed(env);assert not c.ledger.list('lab_worker_dispatch');assert p['spec']['recipe']['max_updates']==4
 assert len(p['lessons'])==16 and len(set(x['id'] for x in p['lessons']))==16
 assert p['spec']['data']['selected_ids_sha256']==digest(contract.pins()['selected_ids'])
 assert not set(x['id'] for x in p['lessons'])&set(x['id'] for x in t.curriculum()['development_questions'])
 assert p['spec']['resource_policy']['initial_pause_after_update'] is None
 assert p['spec']['model']['revision']=='489cb97981b8654bcfcf30ce1f94ed1b62e07b53'
 assert p['spec']['recipe']['sequence_length']==512

def test_accepted_status_survives_offline_no_start(env):
 c,p=reviewed(env)
 with patch.object(t.outbound_worker,'observation',return_value={'connectivity':'offline','stale':True}):
  view=t.project(c);assert view['acceptance']['verified'] and view['acceptance']['label']=='Training and recovery verified';assert not view['can_prepare'] and not view['can_start'];assert 'JUPITER_AGENT_OFFLINE' in view['blockers']
 with patch.object(t.outbound_worker,'observation',return_value=live()):
  view=t.project(c);assert view['can_prepare'] and not view['can_start'];assert not view['preparation_starts_training']

def test_preparation_dispatch_contains_no_execution_grant(env):
 c,p=reviewed(env);task={'run_id':'lab_'+'e'*32};op={'operation':'ornith_trial_prepare','arguments':{'run_id':p['id'],'configuration_sha256':p['configuration_sha256']},'actor':'test'}
 with patch.object(t.outbound_worker,'observation',return_value=live()),patch.object(c,'reserve'),patch.object(t.managed,'wait_for_result',return_value={'outcome':'completed'}):
  assert t.dispatch(c,task,op)['outcome']=='completed'
 d=c.ledger.get('lab_worker_dispatch',task['run_id']);assert set(d['arguments'])=={'spec','configuration_sha256'} and d['operation']=='ornith_trial_prepare'
 assert not c.ledger.list('jupiter_qualification_authorization')

def test_start_requires_native_preparation_and_fresh_resources(env):
 c,p=reviewed(env);op={'operation':'training_launch','arguments':{'run_id':p['id'],'configuration_sha256':p['configuration_sha256']},'actor':'test'}
 with patch.object(t.outbound_worker,'observation',return_value=live()):assert t.dispatch(c,{'run_id':'lab_'+'e'*32},op)['code']=='TRIAL_PREPARE_OR_CONFIRMED_PAUSE_REQUIRED'
 w=live(p,'PREPARED');w['gpus'][0]['used_bytes']=6*2**30
 with patch.object(t.outbound_worker,'observation',return_value=w):assert t.dispatch(c,{'run_id':'lab_'+'e'*32},op)['code']=='INSUFFICIENT_GPU_HEADROOM'
 assert not c.ledger.list('lab_worker_dispatch')

def test_closed_scope_rejects_expansion_and_qualification_grant(env):
 c,p=reviewed(env);bad=copy.deepcopy(p['spec']);bad['recipe']['max_updates']=5
 with pytest.raises(Refused):contract.validate(bad,p['settings'],False)
 with pytest.raises(Refused):contract.validate_grant({'schema':'JUPITER_QUALIFICATION_GRANT_V1'},p['spec'],p['settings'])

def test_start_grant_separate_and_duplicate_dispatch_rejected(env):
 c,p=reviewed(env);task={'run_id':'lab_'+'e'*32};op={'operation':'training_launch','arguments':{'run_id':p['id'],'configuration_sha256':p['configuration_sha256']},'actor':'test'}
 with patch.object(t.outbound_worker,'observation',return_value=live(p,'PREPARED')),patch.object(c,'reserve'),patch.object(t.managed,'wait_for_result',return_value={'outcome':'completed'}):
  assert t.dispatch(c,task,op)['outcome']=='completed'
  assert t.dispatch(c,{'run_id':'lab_'+'f'*32},op)['code']=='PRIOR_DISPATCH_RECONCILE_NO_RETRY'
 d=c.ledger.get('lab_worker_dispatch',task['run_id']);g=d['arguments']['authorization'];assert g['updates_max']==4 and g['records_max']==16 and g['schema']=='LEGION_ORNITH_TRIAL_GRANT_V1'
 assert len(c.ledger.list('lab_worker_dispatch'))==1

def test_published_qualification_identity_required(env):
 c,_,_=env;assert not t.acceptance(c)['verified'];accepted(c);assert t.acceptance(c)['verified']
 assert t.pinned('training_acceptance.json',t.ACCEPTANCE_SHA)['manifest_sha256']=='c824b0fab45a1356108239a58a3b620438857d5cb91968a4c001eaa1370aac14'

def test_comparison_is_four_development_questions_separate_eight_responses(env):
 c,p=reviewed(env);spec=comparison.build_spec('lab_'+'c'*32,p['spec'],'b'*64)
 assert len(spec['questions'])==4 and all(x['split']=='development' for x in spec['questions']);assert spec['limits']=={'wall_seconds':1800,'model_loads':1,'responses':8,'training_updates':0}
 assert spec['source_run']==p['id'] and spec['source_checkpoint']=='checkpoint-000004'
 assert not c.ledger.list(cmp.KIND)

def test_comparison_reuses_saved_answer_codex_bundle(env):
 from services.lab_orchestrator import codex_review
 c,p=reviewed(env);spec=comparison.build_spec('lab_'+'c'*32,p['spec'],'b'*64);rid=spec['run_id'];plan={'id':rid,'trial_id':p['id'],'config':spec,'configuration_sha256':digest(spec),'initial':{'state':'prepared'}};c.ledger.put(cmp.KIND,rid,plan)
 answers=[{'question_id':q['id'],'side':side,'answer':q['target'],'state':'completed','truncated':False,'correct':True} for q in spec['questions'] for side in ['before','after']]
 c.ledger.put('ornith_comparison_result',rid,{'id':rid,'native':{'run_id':rid,'state':'completed','answers':answers,'completed_answers':8,'owned_process_alive':False}})
 with patch.object(t.outbound_worker,'observation',return_value=live()):
  v=cmp.resolve(c,[],rid);assert v['worker']=='jupiter' and v['result']['evaluated']==4
  bundle=codex_review.build_bundle(v);assert len(bundle['responses'])==8 and bundle['identities']['source_run']==p['id']
 assert not c.ledger.list('codex_review_plan') and not c.ledger.list('lab_worker_dispatch')

def test_comparison_bridge_uses_qualified_interpreter_without_changing_trial(tmp_path,monkeypatch):
 from private_workers.jupiter import comparison_bridge as bridge
 from types import SimpleNamespace
 exe=tmp_path/'python.exe';exe.touch();monkeypatch.setattr(bridge,'PYTHON',str(exe));(tmp_path/'trial-config.json').write_text(json.dumps({'python':str(exe)}))
 job={'job_id':'lab_'+'a'*32,'operation':'ornith_comparison_prepare','arguments':{},'installation_id':'fixture'};calls=[]
 def run(args,**kw):
  calls.append((args,kw));return SimpleNamespace(returncode=0,stdout=json.dumps({**job,'outcome':'completed'}),stderr='')
 monkeypatch.setattr(bridge.subprocess,'run',run);assert bridge.dispatch(tmp_path,job)['outcome']=='completed'
 assert calls[0][0][0]==str(exe) and calls[0][0][1:4]==['-I','-B','-X'] and calls[0][1]['timeout']==90
 assert json.loads(calls[0][1]['input'])==job

def test_comparison_bridge_uncertain_timeout_does_not_retry(tmp_path,monkeypatch):
 from private_workers.jupiter import comparison_bridge as bridge
 exe=tmp_path/'python.exe';exe.touch();monkeypatch.setattr(bridge,'PYTHON',str(exe));(tmp_path/'trial-config.json').write_text(json.dumps({'python':str(exe)}));calls=[]
 def run(*a,**kw):calls.append(a);raise bridge.subprocess.TimeoutExpired(a,90)
 monkeypatch.setattr(bridge.subprocess,'run',run);job={'job_id':'lab_'+'b'*32,'operation':'comparison_start','arguments':{},'installation_id':'fixture'}
 assert bridge.dispatch(tmp_path,job)['outcome']=='needs_reconciliation' and len(calls)==1

@pytest.mark.parametrize('mutation',['questions','parent','checkpoint','tokens','arms','training','package','leak'])
def test_prompt_candidate_keeps_source_and_rejects_expanded_or_leaking_recipe(env,mutation):
 from private_workers.jupiter.candidate_v1.candidate_contract import build_spec,validate_shape
 c,p=reviewed(env);old=comparison.build_spec('lab_'+'c'*32,p['spec'],'b'*64);before=copy.deepcopy(old)
 v=build_spec('lab_'+'d'*32,old,'Construct only the requested classic SPL. Do not report unknown results.','lab_'+'e'*32,'f'*64,'a'*64)
 assert validate_shape(v,old,'a'*64) and old==before
 assert v['questions']==old['questions'] and v['prompt_arms']['before']==old['system_suffix']
 if mutation=='questions':v['questions']=v['questions'][:-1]
 elif mutation=='parent':v['parent_sha256']='1'*64
 elif mutation=='checkpoint':v['source_checkpoint']='checkpoint-000003'
 elif mutation=='tokens':v['max_new_tokens']=208
 elif mutation=='arms':v['prompt_arms']['before']='changed control'
 elif mutation=='training':v['limits']={**v['limits'],'training_updates':1}
 elif mutation=='package':v['candidate_package_sha256']='2'*64
 else:v=build_spec(v['run_id'],old,old['questions'][0]['target'],v['campaign_id'],v['candidate_sha256'],'a'*64)
 with pytest.raises(AssertionError):validate_shape(v,old,'a'*64)


def test_prompt_mode_review_bundle_identifies_same_checkpoint_and_both_instructions(env):
 from private_workers.jupiter.candidate_v1.candidate_contract import build_spec
 from services.lab_orchestrator import codex_review
 c,p=reviewed(env);prior=comparison.build_spec('lab_'+'c'*32,p['spec'],'b'*64);spec=build_spec('lab_'+'d'*32,prior,'Construct only the requested classic SPL. Do not report unknown results.','lab_'+'e'*32,'f'*64,'a'*64)
 c.ledger.put(cmp.KIND,spec['run_id'],{'id':spec['run_id'],'trial_id':p['id'],'config':spec,'configuration_sha256':digest(spec),'initial':{'state':'completed','answers':[{'question_id':q['id'],'side':side,'answer':'fixture SPL','state':'completed','truncated':False} for q in spec['questions'] for side in ['before','after']]}})
 with patch.object(t.outbound_worker,'observation',return_value=live()):v=cmp.current(c,[],spec['run_id'])
 assert 'current prompt' in v['before'] and 'candidate prompt' in v['after']
 g=codex_review.build_bundle(v)['generation_settings'];assert g['checkpoint_for_both_arms']=='b'*64 and g['prompt_arms']==spec['prompt_arms']
