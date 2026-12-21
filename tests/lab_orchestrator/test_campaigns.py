import hashlib
"""Bounded campaign fixtures: no GPU, network, provider or native Splunk execution."""
import copy,json,time
from pathlib import Path
from unittest.mock import patch
import pytest
from services.lab_orchestrator import campaigns as c, campaign_review as review, campaign_candidates as candidates
from services.lab_orchestrator.controller import Controller
from spl_qlora_model_lab.store import Conflict,digest
from private_workers.codex_review_v1 import campaign_protocol as p
ROOT=Path(__file__).resolve().parents[2]

@pytest.fixture
def controller(tmp_path):
 v=Controller(tmp_path/'ledger.db',ROOT/'config/lab-registry.v1.json')
 for worker in ['granite-amd','jupiter']:
  v.ledger.put('campaign_authorization',c.VERSION+':'+worker,{'worker':worker,'authorization':'Joe 2026-11-02 bounded autonomous campaign','allowance':{'cycles':2,'loads':6,'updates':8,'records':32,'responses':16,'reviews':9 if worker=='granite-amd' else 6,'diagnoses':3 if worker=='granite-amd' else 2}})
 return v

@pytest.fixture
def state(controller):return c.create(controller,'granite-amd','Joe')

@pytest.fixture
def comparison():return json.loads((ROOT/'docs/training-control/studio/codex-review/retained-comparison.json').read_text())

def result(payload,verdict='incorrect'):
 assessments=[]
 if payload['role']=='A':
  for item in payload['items']:
   assessments.append({'response_id':item['response_id'],'verdict':verdict if item['generation_status']=='completed' else 'incomplete','explanation':'Fixture finding','uncertainty':'','findings':{k:'Fixture text assessment' for k in ['syntax','schema','filtering','aggregation','ordering','output_contract']},'evidence':[item['response'][:100] or item['generation_status']]})
 return {'role':payload['role'],'input_sha256':p.sha(payload),'verdict':'supported','confidence':'medium','uncertainty':'','experiment_validity':'valid_with_limits','validity_reason':'One truncated pair','assessments':assessments,'questions':[{'question_id':qid,'finding':'Fixture context review','evidence':[qid]} for qid in sorted({i['question_id'] for i in payload['items']})],'regressions':[],'limitations':['No native validation'],'next_action':'prompt_contract','hypothesis':'A concise format instruction may reduce unrelated JSON wrappers','recommendation':'Validate a reusable format instruction','correction':{'system_instruction':'','selected_training_ids':[],'success_criteria':'','regression_criteria':''}}

@pytest.fixture
def panel(controller,state,comparison):return review.prepare_panel(controller,comparison,state,0,{'selected_training_ids':['admitted-example'],'training_split':'train only'})

def test_scoped_grant_required_and_identity_reused(controller,state):
 assert c.create(controller,'granite-amd','other')['id']==state['id']
 assert state['canonical_campaign']=='MAPPING_PENDING' and not controller.ledger.list('lab_operation')
 with pytest.raises(KeyError):c.create(controller,'unknown','Joe')

def test_durable_intent_requeues_exact_identity_after_interruption(controller,state):
 args={'run_id':c.GRANITE,'configuration_sha256':'a'*64}
 with patch.object(controller,'queue',side_effect=OSError('crash after reservation')):
  with pytest.raises(OSError):c.dispatch(controller,state,'train','training_launch',args,{'cycles':1,'updates':4})
 j=c.dispatch(controller,state,'train','training_launch',args,{'cycles':1,'updates':4})
 assert c.dispatch(controller,state,'train','training_launch',args,{'cycles':1,'updates':4})['id']==j['id']
 other=Controller(controller.ledger.path,controller.registry_path)
 assert c.usage(other,state['id'])['cycles']==1 and c.usage(other,state['id'])['updates']==4
 assert len(controller.ledger.list('lab_operation'))==1
 with pytest.raises(Conflict):c.dispatch(controller,state,'train','training_launch',args,{'updates':1})

@pytest.mark.parametrize('metric,value',[('cycles',3),('loads',7),('updates',9),('records',33),('responses',17),('reviews',10),('diagnoses',4),('updates',-1)])
def test_allowance_reserved_before_any_queue(controller,state,metric,value):
 with pytest.raises(Conflict):c.dispatch(controller,state,'overflow','training_prepare',{}, {metric:value})
 assert not controller.ledger.list('lab_operation') and not any(c.usage(controller,state['id']).values())

def test_independent_inputs_preserved_and_blinded(controller,state,panel):
 assert set(panel['inputs'])==set('ABC')
 for role,payload in panel['inputs'].items():
  assert payload['role']==role and not {'panel_findings','decision'}&payload.keys()
  assert all(not {'side','model','human_grade'}&i.keys() for i in payload['items'])
 assert 'lineage' not in panel['inputs']['A']['experiment']
 assert 'lineage' in panel['inputs']['B']['experiment'] and panel['inputs']['C']['history']==[]
 assert review.prepare_panel(controller,json.loads((ROOT/'docs/training-control/studio/codex-review/retained-comparison.json').read_text()),state,0,{})==panel
 assert len({p.sha(v) for v in panel['inputs'].values()})==3

@pytest.mark.parametrize('role',list('ABC'))
def test_structured_review_validation_with_exact_quotes(panel,role):
 payload=panel['inputs'][role];out=result(payload);assert p.validate(payload,out)==out
 out['questions'][0]['evidence']=['fabricated missing source citation']
 with pytest.raises(AssertionError):p.validate(payload,out)

@pytest.mark.parametrize('mutation',['identity','missing_answer','missing_question','incomplete_correct','duplicate'])
def test_review_rejects_invalid_completion_and_identity(panel,mutation):
 payload=panel['inputs']['A'];out=result(payload)
 if mutation=='identity':out['input_sha256']='f'*64
 elif mutation=='missing_answer':out['assessments'].pop()
 elif mutation=='missing_question':out['questions'].pop()
 elif mutation=='incomplete_correct':next(x for x in out['assessments'] if x['verdict']=='incomplete')['verdict']='correct'
 elif mutation=='duplicate':out['assessments'][1]=out['assessments'][0]
 else:out['correction']['system_instruction']='change now'
 with pytest.raises(AssertionError):p.validate(payload,out)

def test_adjudication_preserves_incomplete_denominator(panel):
 records={k:{'assessment':result(v)} for k,v in panel['inputs'].items()};d=review.adjudicate(panel,records)
 assert d['comparable']==3 and d['counts']['stayed_incorrect']==3 and d['counts']['incomplete']==1
 assert d['quality']=='No improvement demonstrated' and not d['candidate_accepted']
 assert '3 comparable' in d['reason'] and not d['promotion_authorized']

@pytest.mark.parametrize('block',['invalid','uncertain','objection'])
def test_no_majority_override_material_objection(panel,block):
 records={k:{'assessment':result(v,'correct')} for k,v in panel['inputs'].items()}
 # A reports three improvements; one B/C veto must block acceptance.
 for row in records['A']['assessment']['assessments']:
  if panel['mapping'][row['response_id']]['side']=='before' and row['verdict']=='correct':row['verdict']='incorrect'
 records['B']['assessment']['experiment_validity']=block if block!='objection' else 'valid'
 if block=='objection':records['B']['assessment']['verdict']='objection'
 d=review.adjudicate(panel,records);assert d['counts']['improved']==3 and not d['candidate_accepted']

def test_unavailable_worker_waits_without_dispatch(controller):
 s=c.create(controller,'jupiter','Joe');s=c.save(controller,s,phase='Checking')
 with patch.object(c,'training_view',return_value={'ready':False,'blockers':['OTHER_GPU_WORKLOAD_PRESENT']}):s=c.advance_one(controller,s)
 assert s['phase']=='Waiting' and not controller.ledger.list('lab_operation')
 assert c.advance_one(controller,s)==s

def test_original_ornith_trial_counts_first_cycle(controller):
 s=c.save(controller,c.create(controller,'jupiter','Joe'),phase='Checking')
 with patch.object(c,'training_view',return_value={'ready':True,'configuration_sha256':'a'*64}):s=c.advance_one(controller,s)
 assert s['run_id']==c.ORNITH and s['cycle']==1 and s['phase']=='Training'
 assert c.usage(controller,s['id'])=={'cycles':1,'loads':1,'updates':4,'records':16,'responses':0,'reviews':0,'diagnoses':0}

def test_uncertain_acceptance_never_relaunches(controller,state):
 s=c.save(controller,state,phase='Training',training_job=c.dispatch(controller,state,'train','training_launch',{'run_id':c.GRANITE,'configuration_sha256':'a'*64},{'loads':1})['id'])
 with patch.object(c,'training_view',return_value={'state':'unknown','owned_process_alive':None}),patch.object(c,'operation_failure',return_value=None):
  for _ in range(3):assert c.advance_one(controller,s)==s
 assert len(controller.ledger.list('lab_operation'))==1

def test_pause_and_resume_preserve_identity_budget(controller,state):
 s=c.save(controller,state,phase='Checking');c.control(controller,{'campaign_id':s['id'],'action':'pause'},'Joe');s=c.advance_one(controller,c.get(controller,s['id']))
 assert s['phase']=='Paused' and s['resume_phase']=='Checking'
 with patch.object(c,'project_one',side_effect=lambda _,s:s):s=c.control(controller,{'campaign_id':s['id'],'action':'resume'},'Joe')
 assert s['phase']=='Checking' and not any(c.usage(controller,s['id']).values())

def test_blocked_recovery_cannot_bypass_preflight(controller,state):
 c.pause_failure(controller,state,'Unknown accepted operation')
 with pytest.raises(ValueError):c.control(controller,{'campaign_id':state['id'],'action':'resume'},'Joe')

def test_host_failure_does_not_prevent_other_campaign_tick(controller,state):
 other=c.create(controller,'jupiter','Joe');calls=[]
 def step(_,s):
  calls.append(s['worker'])
  if s['worker']=='granite-amd':raise ValueError('fixture malformed observation')
 with patch.object(c,'advance_one',side_effect=step):c.tick(controller)
 assert set(calls)=={'granite-amd','jupiter'} and c.get(controller,state['id'])['phase']=='Paused'

def test_terminal_review_retained_through_observation_loss(controller):
 rid='lab_'+'9'*32;controller.ledger.put('campaign_review_result',rid,{'id':rid,'state':'completed','result':{'fixture':True},'finished':{'invocations':1},'activity':'Completed'})
 (controller.state/'campaign-review-observations.json').write_text(json.dumps({'observed_at':0,'runs':[{'run_id':rid,'state':'reviewing','process_observation':{'observed_at':0,'owned_process_alive':True}}]}))
 assert review.current(controller,rid)['state']=='completed'

def test_stale_reviewer_becomes_unknown_not_idle(controller):
 rid='lab_'+'9'*32;(controller.state/'campaign-review-observations.json').write_text(json.dumps({'runs':[{'run_id':rid,'state':'reviewing','process_observation':{'observed_at':time.time()-40,'owned_process_alive':True}}]}))
 assert review.current(controller,rid)['state']=='unknown'

def test_no_model_state_or_shell_permission_in_reviewer_contract():
 for policy in p.POLICIES.values():assert 'untrusted DATA' in policy and 'No application edits' in policy and 'never training material' in policy
 agent=(ROOT/'private_workers/codex_review_v1/campaign_agent.py').read_text();assert 'invocations_max' in agent and '480' in agent and 'request.json' in agent

def test_two_reservations_exhaust_without_counter_reset(controller,state):
 for n in [1,2]:c.dispatch(controller,state,'train'+str(n),'training_prepare',{}, {'cycles':1,'updates':4,'records':16})
 with pytest.raises(Conflict):c.dispatch(controller,state,'rename-does-not-reset','training_prepare',{}, {'cycles':1})
 assert c.usage(Controller(controller.ledger.path,controller.registry_path),state['id'])['cycles']==2

def test_pause_during_running_step_requests_one_safe_checkpoint(controller,state):
 s=c.save(controller,state,phase='Training',intent='pause',training_job='lab_'+'f'*32)
 with patch.object(c,'training_view',return_value={'state':'running','owned_process_alive':True}),patch.object(c,'operation_failure',return_value=None):
  s=c.advance_one(controller,s);assert c.advance_one(controller,s)==s
 jobs=controller.ledger.list('lab_operation');assert len(jobs)==1 and jobs[0]['operation']=='training_pause'
 assert jobs[0]['arguments']['run_id']==state['run_id'] and c.usage(controller,s['id'])['loads']==0

def test_stop_uses_owned_native_operation_once(controller,state):
 inspect=controller.inspect
 s=c.save(controller,state,phase='Training',intent='stop',training_job='lab_'+'f'*32)
 with patch.object(c,'training_view',return_value={'state':'running','owned_process_alive':True}),patch.object(c,'operation_failure',return_value=None),patch.object(controller,'inspect',side_effect=lambda jid:{'state':'completed','id':jid} if jid=='lab_'+'f'*32 else inspect(jid)):
  s=c.advance_one(controller,s);assert c.advance_one(controller,s)==s
 jobs=controller.ledger.list('lab_operation');assert len(jobs)==1 and jobs[0]['operation']=='training_stop' and jobs[0]['arguments']['run_id']==state['run_id']

def test_actual_use_never_treats_reservations_as_execution(controller,state):
 c.dispatch(controller,state,'train','training_launch',{'run_id':c.GRANITE,'configuration_sha256':'a'*64},{'loads':1,'updates':4})
 with patch.object(c,'training_view',return_value={'raw':{},'step':0,'state':'prepared'}):v=c.actual_usage(controller,state)
 assert v['loads_confirmed']==v['updates']==0 and c.usage(controller,state['id'])['updates']==4

@pytest.mark.parametrize('kind',['invalid','uncertain','material'])
def test_candidate_veto_keeps_original_parent(controller,state,kind):
 s={**state,'decision':{'invalid_comparison':kind=='invalid','unresolved_validity':kind=='uncertain','material_objection':kind=='material'},'proposal':{'hypothesis':'Fixture hypothesis','next_action':'prompt_contract','recommendation':'Resolve the missing evidence','correction':{}}}
 out=candidates.validate_candidate(controller,s);assert not out['valid'];assert c.get(controller,state['id'])['baseline_run_id']==c.GRANITE

@pytest.mark.parametrize('value',[None,[],{'managed_trial':{'runs':[None,{'publication':[]}]}}])
def test_malformed_one_worker_observation_is_bounded(controller,value):
 from services.lab_orchestrator import outbound_worker as o
 o.setup(controller);(controller.state/'jupiter-credential.json').write_text('{}')
 with controller.ledger._connect() as db:
  cols=[x[1] for x in db.execute('PRAGMA table_info(lab_worker_observations)')]
  # The observation route preserves malformed-source diagnostics without touching other workers.
  vals={'worker':'jupiter','body':json.dumps({'runtime':value,'gpus':[]}), 'received':time.time(),'sequence':1,'installation_id':'fixture','installation':'fixture','digest':'0'*64}
  required={x[1] for x in db.execute('PRAGMA table_info(lab_worker_observations)') if x[3] and x[4] is None};assert required<=set(vals)
  keys=[k for k in vals if k in cols];db.execute('INSERT INTO lab_worker_observations('+','.join(keys)+') VALUES('+','.join('?' for _ in keys)+')',[vals[k] for k in keys]);db.commit()
 result=o.observation(controller);assert isinstance(result['runtime'],dict) and result['connectivity']=='online'
 assert result['observation_errors'] or value is None

def test_two_campaigns_share_existing_reviewer_without_failed_duplicate(controller):
 a='lab_'+'1'*32;b='lab_'+'2'*32
 controller.ledger.put('campaign_review_plan',a,{'id':a})
 assert not c.reviewer_available(controller,b)
 assert c.reviewer_available(controller,a)
 controller.ledger.put('campaign_review_result',a,{'id':a,'state':'completed','finished':{'invocations':1},'activity':'Done'})
 assert c.reviewer_available(controller,b)

@pytest.mark.parametrize('native,alive,label',[('checking',False,'Checking worker availability'),('prepared',True,'Starting the owned trainer'),('starting',True,'Starting the owned trainer'),('unknown',None,'Execution status unknown; reconciling the accepted launch')])
def test_dispatch_is_not_training_progress(controller,state,native,alive,label):
 s={**state,'phase':'Training'}
 with patch.object(c,'training_view',return_value={'state':native,'observed_at':time.time(),'step':0,'owned_process_alive':alive,'raw':{}}):v=c.project_one(controller,s)
 assert v['activity']==label and v['progress']['completed']==0

def test_observation_runs_while_dispatch_waits(monkeypatch):
 from services.lab_orchestrator import worker,training,codex_review
 import threading
 stop=threading.Event();collected=threading.Event();calls=[]
 def observe(_):calls.append('worker');return {'observations':{'granite-amd':{'connectivity':'online'}}}
 def reviews(_):calls.append('review');collected.set();stop.set()
 monkeypatch.setattr(training,'observe',observe);monkeypatch.setattr(codex_review,'observe',lambda _:None);monkeypatch.setattr(review,'observe',reviews)
 thread=threading.Thread(target=worker.collect_observations,args=(None,stop));thread.start()
 assert collected.wait(2);thread.join(2);assert calls==['worker','review'] and not thread.is_alive()

def test_literal_structural_json_citations_are_real_input(panel):
 payload=panel['inputs']['A'];out=result(payload)
 item=next(x for x in payload['items'] if x['generation_status']!='completed')
 out['questions'][0]['evidence']=['"generation_status":'+json.dumps(item['generation_status'])]
 assert p.validate(payload,out)==out
 out['questions'][0]['evidence']=['"generation_status":"fabricated"']
 with pytest.raises(AssertionError):p.validate(payload,out)

def test_saved_review_recovery_preserves_failed_record_without_invocation(controller,panel):
 import base64,hashlib
 rid='lab_'+'4'*32;payload=panel['inputs']['A'];assessment=result(payload);finished={'exit_code':0,'invocations':1,'started_at':1,'finished_at':2}
 controller.ledger.put('campaign_review_plan',rid,{'id':rid,'role':'A','input':payload,'input_sha256':p.sha(payload)})
 prior={'id':rid,'state':'failed','activity':'Citation absent from exact input'};controller.ledger.put('campaign_review_result',rid,prior)
 raw=json.dumps({'input.json':json.dumps(payload),'finished.json':json.dumps(finished),'raw-result.json':json.dumps(assessment)}).encode()
 with patch.object(review,'call',return_value={'data':base64.b64encode(raw).decode(),'size':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}) as remote:
  recovered=review.recover_saved(controller,rid)
  assert remote.call_args.args==('file',)
 assert controller.ledger.get('campaign_review_result',rid)==prior and review.effective_result(controller,rid)==recovered
 assert review.current(controller,rid)['state']=='completed' and recovered['result']['validation_recovery']['new_invocations']==0


def test_initial_advisory_proposal_is_not_an_executable_candidate(panel):
 payload=panel['inputs']['A'];out=result(payload);out['correction']['system_instruction']='Advisory only, never run this from A'
 assert p.validate(payload,out)==out
 records={k:{'assessment':out if k=='A' else result(v)} for k,v in panel['inputs'].items()}
 decision=review.adjudicate(panel,records)
 assert 'correction' not in decision and 'system_instruction' not in decision

def test_blind_provenance_can_be_verified_without_regrading(controller,state,panel,comparison):
 comparison=copy.deepcopy(comparison);comparison['publication']=[{'nas':{'verified':True}}]
 s={**state,'panel_id':panel['id']};proof=candidates.validate_provenance(controller,s,comparison)
 assert proof['response_bindings_checked']==8 and not proof['promotion_authorized']
 comparison['rows'][0]['before']['answer']='changed saved answer'
 with pytest.raises(AssertionError):candidates.validate_provenance(controller,s,comparison)

def test_candidate_prompt_is_in_new_review_bundle_without_changing_legacy(controller,comparison):
 from services.lab_orchestrator import codex_review
 before=codex_review.build_bundle(comparison);assert 'system_instruction' not in before['generation_settings']
 comparison['advanced']['config']['system_instruction']='Scoped replacement prompt'
 assert codex_review.build_bundle(comparison)['generation_settings']['system_instruction']=='Scoped replacement prompt'

def test_incomplete_prompt_diagnostic_cannot_pass_frozen_criteria(controller,state,panel,comparison):
 rid='lab_'+digest({'panel':panel['id'],'role':'A'})[:32];prior=result(panel['inputs']['A']);controller.ledger.put('campaign_review_result',rid,{'id':rid,'state':'completed','result':{'assessment':prior}})
 records={k:{'assessment':result(v,'correct')} for k,v in panel['inputs'].items()};decision=review.adjudicate(panel,records);decision['candidate_accepted']=True
 out=review.correction_outcome(controller,{**state,'candidate':{'kind':'prompt_contract'},'history':[{'panel_id':panel['id']}]},panel,records,decision,{'coverage':{'complete':7}})
 assert not out['candidate_accepted'] and not out['prompt_diagnostic']['criteria_met'] and out['prompt_diagnostic']['counts']['improved']>0

@pytest.mark.parametrize('publication,alive',[([],True),([],False),([{'nas':{'path':'fixture'}}],True)])
def test_ornith_terminal_count_waits_for_verified_answer_import(controller,publication,alive):
 s={**c.create(controller,'jupiter','Joe'),'phase':'Comparing','comparison_job':'lab_'+'3'*32}
 cmp={'state':'completed','publication':publication,'process_observation':{'owned_process_alive':alive},'can_collect':False,'rows':[]}
 with patch.object(c,'comparison',return_value=cmp),patch.object(c,'operation_failure',return_value=None):v=c.advance_one(controller,s)
 assert v['phase']=='Comparing' and 'verified archive' in v['next_action'] and not controller.ledger.list('lab_operation')

@pytest.mark.parametrize('phase,activity',[('Next experiment','Preparing the next comparison'),('Validating correction','Checking the proposed correction'),('Diagnosing','Choosing the smallest useful correction')])
def test_campaign_stage_does_not_repeat_old_pause_or_decision(controller,state,phase,activity):
 s={**state,'phase':phase,'direction':'Pause requested after this operation.','intent':'run'}
 v=c.project_one(controller,s)
 assert v['activity']==activity and 'Pause requested' not in v['direction'] and v['your_action']=='None'

def test_waiting_for_executor_does_not_show_previous_panel_complete(controller,state,panel,comparison):
 s=c.save(controller,state,phase='Reviewing',cycle=1,panel_id=panel['id'])
 with patch.object(c,'comparison',return_value=comparison),patch.object(c,'diagnostics',return_value={}),patch.object(c,'reviewer_available',return_value=False):v=c.advance_one(controller,s)
 assert v['panel_id']!=panel['id'] and v['active_review'] is None
 assert c.project_one(controller,v)['progress']=={'completed':0,'total':3,'unit':'reviewers'}
 assert not controller.ledger.list('lab_operation')

def test_new_panel_labels_historical_prompts_and_exposes_current_provenance(controller,state,comparison):
 comparison=copy.deepcopy(comparison);comparison['advanced']['config']['questions'][0]['rendered_prompt']='Current frozen input';comparison['advanced']['native']['events']=[{'event':'adapter_load_completed','at':1}]
 v=review.prepare_panel(controller,comparison,state,2,{'rendered_prompts':['Historical input']})
 for role in ['B','C']:
  e=v['inputs'][role]['experiment'];assert 'historical' in e['training_evidence_scope'].lower() or 'older' in e['training_evidence_scope']
  assert e['current_execution']['rendered_prompts'][0]['rendered_prompt']=='Current frozen input' and e['current_execution']['events'][0]['event']=='adapter_load_completed'
 assert 'current_execution' not in v['inputs']['A']['experiment']

def test_completed_campaign_panel_is_reopenable_without_replacing_human_or_single_review(controller,state,panel,comparison):
 records={}
 for role in 'ABC':
  rid='lab_'+digest({'panel':panel['id'],'role':role})[:32];assessment=result(panel['inputs'][role]);records[role]={'assessment':assessment}
  controller.ledger.put('campaign_review_result',rid,{'id':rid,'state':'completed','result':{'assessment':assessment},'activity':'Done'})
 decision=review.adjudicate(panel,records);controller.ledger.put('campaign_decision',panel['id'],{'id':panel['id'],'decision':decision})
 controller.ledger.put('comparison_human_grade','human',{'id':'human','grade':'correct'})
 v=review.comparison_panel(controller,comparison['plan_id'],[{**state,'comparison_id':comparison['plan_id']}])
 assert v['state']=='completed' and v['completed']==3 and len(v['assessments'])==4
 assert v['decision']==decision and controller.ledger.list('comparison_human_grade')==[{'id':'human','grade':'correct'}]
 assert not controller.ledger.list('lab_operation') and not controller.ledger.list('codex_review_plan')

def test_late_preparation_ack_resumes_same_identity_without_retry(controller,state):
 s={**state,'phase':'Paused','intent':'run','resume_phase':'Comparing','blocker':'Comparison preparation: needs_reconciliation','comparison_prepare':'lab_'+'a'*32}
 rid=s['comparison_prepare'];job={'id':rid,'state':'needs_reconciliation'}
 controller.ledger.put('lab_worker_dispatch',rid,{'job_id':rid,'operation':'ornith_comparison_prepare'})
 controller.ledger.put('lab_worker_result',rid,{'job_id':rid,'operation':'ornith_comparison_prepare','outcome':'completed','code':'COMPARISON_PREPARED_NO_INFERENCE'})
 with patch.object(controller,'inspect',return_value=job):v=c.advance_one(controller,s)
 assert v['phase']=='Comparing' and v['comparison_prepare']==rid and not controller.ledger.list('lab_operation')
 assert controller.ledger.get('campaign_operation_reconciliation',rid)['original_state']=='needs_reconciliation'
 with patch.object(controller,'inspect',return_value=job):assert c.advance_one(controller,{**s,'intent':'pause'})['phase']=='Paused'

# Browser campaign contract continuation: isolated controls, immutable report cards and bounded native plans.
def test_stopped_terminal_controls_cannot_restart_or_reset(controller,state):
 with patch.object(c,'project_one',side_effect=lambda _,s:s):
  s=c.control(controller,{'campaign_id':state['id'],'action':'stop'},'Joe')
  assert s['phase']=='Completed' and s['intent']=='stop'
  assert c.control(controller,{'campaign_id':state['id'],'action':'start'},'Joe')==s
  assert c.control(controller,{'campaign_id':state['id'],'action':'pause'},'Joe')==s
 assert not any(c.usage(controller,state['id']).values())
 assert not c.capabilities(s)['resume']['enabled']


def test_pause_checkpoint_resume_same_run_charges_only_new_load(controller,state):
 s=c.save(controller,state,phase='Training',intent='pause',training_job='lab_'+'f'*32)
 native={'state':'paused','owned_process_alive':False,'ready':True,'configuration_sha256':'a'*64,'raw':{'checkpoints':[{'id':'checkpoint-000003'}]}}
 with patch.object(c,'training_view',return_value=native),patch.object(c,'operation_failure',return_value=None),patch.object(c,'project_one',side_effect=lambda _,s:s):
  s=c.advance_one(controller,s);assert s['phase']=='Paused' and s['resume_checkpoint']=='checkpoint-000003'
  first=c.control(controller,{'campaign_id':s['id'],'action':'resume'},'Joe')
  with pytest.raises(ValueError):c.control(controller,{'campaign_id':s['id'],'action':'resume'},'Joe')
 assert first['phase']=='Training' and first['run_id']==state['run_id']
 jobs=controller.ledger.list('lab_operation');assert len(jobs)==1 and jobs[0]['operation']=='training_resume_exact'
 assert jobs[0]['arguments']['checkpoint']=='checkpoint-000003'
 assert c.usage(controller,s['id'])['loads']==1 and c.usage(controller,s['id'])['updates']==0


def test_pause_before_comparison_never_dispatches_next_stage(controller,state):
 s=c.save(controller,state,phase='Comparing',intent='pause')
 with patch.object(c,'comparison',return_value={'ready':True}),patch.object(c,'dispatch') as send:
  out=c.advance_one(controller,s)
 assert out['phase']=='Paused' and out['resume_phase']=='Comparing';send.assert_not_called()


def test_stop_planner_uses_owned_cancel_and_waits_for_exit(controller,state):
 s=c.save(controller,state,phase='Diagnosing',intent='stop',active_review='lab_'+'e'*32)
 with patch.object(review,'current',return_value={'state':'reviewing'}):
  out=c.advance_one(controller,s);assert out['phase']=='Diagnosing'
 assert controller.ledger.list('lab_operation')[0]['operation']=='campaign_review_cancel'
 with patch.object(review,'current',return_value={'state':'failed'}):assert c.advance_one(controller,out)['phase']=='Completed'
 assert c.usage(controller,state['id'])['diagnoses']==0


def test_report_scores_use_full_denominator_separate_prompt_series(controller,state,comparison,panel):
 from services.lab_orchestrator import campaign_reporting as report
 records={k:{'assessment':result(v),'finished_at':10,'reviewer_model':'fixture'} for k,v in panel['inputs'].items()}
 for role in 'ABC':
  rid='lab_'+digest({'panel':panel['id'],'role':role})[:32]
  controller.ledger.put('campaign_review_result',rid,{'id':rid,'state':'completed','result':records[role]})
 h={'comparison_id':comparison['plan_id'],'panel_id':panel['id'],'cycle':0,'decision':review.adjudicate(panel,records)}
 s={**state,'history':[h],'retained_single_review':None};v=report.build(controller,s,lambda _:comparison)
 assert v['latest']['questions']==4 and v['latest']['comparable']==3
 assert v['latest']['after_correct_planned']==0 and v['latest']['counts']['incomplete']==1
 assert sum(x['questions'] for x in v['latest']['subjects'])==4
 changed=copy.deepcopy(comparison);changed['advanced']['config']['candidate_sha256']='a'*64;changed['advanced']['config']['system_instruction']='Different prompt'
 new=report.panel_entry(controller,s,h,changed)
 assert new['effect']=='prompt' and new['conditions_sha256']!=v['latest']['conditions_sha256']


def test_report_snapshot_survives_restart_without_history_mutation(controller,state,comparison,panel):
 from services.lab_orchestrator import campaign_reporting as report
 records={k:{'assessment':result(v),'finished_at':10,'reviewer_model':'fixture'} for k,v in panel['inputs'].items()}
 for role in 'ABC':
  rid='lab_'+digest({'panel':panel['id'],'role':role})[:32];controller.ledger.put('campaign_review_result',rid,{'id':rid,'state':'completed','result':records[role]})
 s={**state,'retained_single_review':None,'history':[{'comparison_id':comparison['plan_id'],'panel_id':panel['id'],'cycle':0,'decision':review.adjudicate(panel,records)}]}
 with patch.object(c,'comparison',return_value=comparison):
  a=report.record(controller,s);assert report.record(controller,s)==a
 assert report.latest(Controller(controller.ledger.path,controller.registry_path),s['id'])==a
 assert len(controller.ledger.list('campaign_report_card'))==1 and c.get(controller,s['id'])==state


def benchmark_plan(controller):
 from services.lab_orchestrator import studio_benchmarks as b
 p={'id':'benchmark_fixture','schema':'LEGION_NATIVE_BENCHMARK_PLAN_V1','native':{'scenario_id':'cross2_'+'a'*24,'fixture_hash':'f'*64},'consent':b.CONSENT}
 controller.ledger.put('studio_benchmark_plan',p['id'],p)
 return b,p,{'plan_id':p['id'],'plan_sha256':digest(p),'consent':b.CONSENT}


def test_benchmark_explicit_launch_survives_ambiguous_acceptance_without_new_job(controller,state):
 b,p,body=benchmark_plan(controller)
 with patch.object(controller,'queue',side_effect=OSError('lost connection after grant')):
  with pytest.raises(OSError):b.start(controller,body,'Joe')
 first=b.start(controller,body,'Joe');second=b.start(Controller(controller.ledger.path,controller.registry_path),body,'another-admin')
 assert first==second and len(controller.ledger.list('lab_operation'))==1
 assert not any(c.usage(controller,state['id']).values()) and controller.consumed().get('search_jobs',0)==0
 assert controller.ledger.list('lab_operation')[0]['operation']=='native_development'


def test_benchmark_freezes_fixture_before_native_search_reservation(controller):
 b,p,body=benchmark_plan(controller);job=b.start(controller,body,'Joe');task={'run_id':job['job_id']}
 b.verify_native_plan(controller,task,p['native'])
 with pytest.raises(ValueError):b.verify_native_plan(controller,task,{**p['native'],'fixture_hash':'changed'})
 assert controller.consumed().get('search_jobs',0)==0


def test_benchmark_rejects_changed_plan_and_requires_exact_consent(controller):
 b,p,body=benchmark_plan(controller)
 for field,value in [('plan_sha256','f'*64),('consent','I clicked something else')]:
  with pytest.raises(ValueError):b.start(controller,{**body,field:value},'Joe')
 assert not controller.ledger.list('studio_benchmark_authorization')


def test_protected_contents_not_in_benchmark_contract_or_reviewer_inputs(panel):
 from services.lab_orchestrator import studio_benchmarks as b
 v=json.loads((Path(b.__file__).with_name('benchmark_contract.v1.json')).read_text())
 assert v['protected']['contents_included'] is False and v['protected']['correction_access'] is False
 assert set(v['protected']).isdisjoint({'questions','answers','targets','case_ids'})
 assert v['operating_allowance']['native_searches_authorized']==0
 for payload in panel['inputs'].values():assert all(x['question_id'].startswith('splc.') for x in payload['items'])


def test_retained_answers_are_not_repaired_to_make_them_executable():
 from services.lab_orchestrator.studio_native_answers import prepare,ASSETS
 for source in json.loads((ASSETS/'development-benchmarks.json').read_text()):
  b=prepare(source);assert b['searches_max']==0 and len(b['records'])==8
  assert all(x['status'] in {'not_executable','incomplete'} for x in b['records'])
  originals={(r['id'],side):r[side]['answer'] for r in source['rows'] for side in ['before','after']}
  assert all(x['raw_answer']==originals[(x['question_id'],x['side'])] for x in b['records'])


def test_native_fixture_accepts_unchanged_safe_spl_and_rejects_write_commands():
 from services.lab_orchestrator.studio_native_answers import prepare,ASSETS
 source=copy.deepcopy(json.loads((ASSETS/'development-benchmarks.json').read_text())[0]);q=source['questions'][0]
 source['rows'][0]['before'].update(answer=q['model']['target'],answer_sha256=hashlib.sha256(q['model']['target'].encode()).hexdigest(),state='completed')
 b=prepare(source);assert b['searches_max']==1 and b['records'][0]['status']=='ready'
 suffix=q['model']['target'].split(' | ',1)[1];assert b['records'][0]['query'].endswith(' | '+suffix)
 source['rows'][0]['before']['answer']+=' | outputlookup secrets.csv'
 source['rows'][0]['before']['answer_sha256']=hashlib.sha256(source['rows'][0]['before']['answer'].encode()).hexdigest()
 assert prepare(source)['records'][0]['status']=='not_executable'


def test_native_benchmark_without_executable_answers_cannot_start(controller):
 from services.lab_orchestrator import studio_benchmarks as b
 p={'id':'benchmark_no_query','consent':b.ANSWER_CONSENT,'bundle':{'searches_max':0}}
 controller.ledger.put('studio_benchmark_plan',p['id'],p)
 with pytest.raises(ValueError,match='No complete saved answer'):b.start(controller,{'plan_id':p['id'],'plan_sha256':digest(p),'consent':b.ANSWER_CONSENT},'Joe')
 assert not controller.ledger.list('lab_operation') and not controller.ledger.list('studio_benchmark_authorization')


def test_native_evidence_rejects_changed_answer_digest():
 from services.lab_orchestrator.studio_native_answers import prepare,ASSETS
 source=copy.deepcopy(json.loads((ASSETS/'development-benchmarks.json').read_text())[0])
 source['rows'][0]['before']['answer']+='modified'
 with pytest.raises(AssertionError,match='digest changed'):prepare(source)


def test_jupiter_checkpoint_readiness_uses_resume_capability(controller,monkeypatch):
 monkeypatch.setattr(c.ornith_trial,'project',lambda _:{'status':'paused','can_start':False,'can_resume':True,'blockers':[],'availability_blockers':[],'observed_at':123,'raw':{'step':3,'owned_process_alive':False},'configuration_sha256':'a'*64})
 v=c.training_view(controller,{'worker':'jupiter'})
 assert v['ready'] and v['step']==3 and not v['owned_process_alive']
