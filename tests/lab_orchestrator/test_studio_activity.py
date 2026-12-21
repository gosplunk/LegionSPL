"""Real retained incident plus isolated liveness/read-model fixtures; no dispatch."""
import importlib.util,json,time,types,sys
from pathlib import Path
from unittest.mock import patch
import pytest
from services.lab_orchestrator.comparison_evidence import responses,coverage,failure
from services.lab_orchestrator.studio_activity import liveness,project
from services.lab_orchestrator.studio_operator import results
from services.lab_orchestrator.controller import Controller
ROOT=Path(__file__).resolve().parents[2]

def incident():
 v=json.loads((ROOT/'docs/training-control/studio/activity/incident-retained.json').read_text());cfg=v['config'];return cfg,v['native']

def test_actual_retained_comparison_is_not_eight_independent_failures():
 cfg,raw=incident();rows=responses(cfg,raw);assert [r['before']['state'] for r in rows]==['output_limit','output_limit','execution_failed','not_attempted'];assert all(r['after']['state']=='not_attempted' for r in rows)
 c=coverage(rows);assert c=={'planned':8,'attempted':3,'complete':0,'partial':2,'output_limit':2,'execution_failed':1,'not_attempted':5,'awaiting_grading':0}
 assert results(rows)['evaluated']==0;f=failure(cfg,raw);assert '180-second' in f['cause'] and f['details']['supervisor_receipt']['exit_code']==-15
 assert f['details']['supervisor_receipt']['resource_breach']=='WALL_LIMIT'
 assert f['details']['supervisor_receipt']['minimum_native_free_bytes']>2*1024**3

def test_timestamped_start_events_distinguish_unattempted_and_failed():
 cfg,raw=incident();raw={'state':'failed','events':[{'event':'response_started','question_id':cfg['questions'][0]['id'],'side':'after'}]};r=responses(cfg,raw)
 assert r[0]['before']['state']=='not_attempted' and r[0]['after']['state']=='execution_failed'
 assert coverage(r)['attempted']==1

def test_incomplete_answers_can_never_become_correct_pairs():
 cfg,raw=incident();rows=responses(cfg,raw)
 for r in rows:
  for a in ['before','after']:r[a]['correct']=True
 assert results(rows)['evaluated']==0

@pytest.mark.parametrize('state,obs,alive,want',[
 ('running',99,True,'running'),('running',99,False,'unknown'),('running',60,True,'unknown'),('loading',99,True,'loading'),('completed',1,False,'completed'),('failed',1,False,'failed'),('queued',None,None,'queued'),('prepared',None,None,'prepared')])
def test_job_freshness_requires_job_observation_not_worker_contact(state,obs,alive,want):
 assert liveness(state,obs,50,now=100,process_alive=alive)['state']==want

def test_responding_without_progress_is_not_failed():
 v=liveness('comparing',99,1,now=100,process_alive=True);assert v['confirmed_alive'] and v['progress_age_seconds']==99 and v['state']=='comparing'

def test_unmarked_prose_is_not_silently_stripped_into_a_correct_answer():
 path=ROOT/'private_workers/granite_comparison_v1_1/grader.py';spec=importlib.util.spec_from_file_location('new_grader_test',path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
 assert m.final_answer('<think>reasoning only')==('',False)
 assert m.final_answer('<think>internal</think>index=x')==('index=x',True)
 assert m.assess("I'll explain. index=x",'index=x')[0] is None

@pytest.fixture
def corrected_agent(tmp_path,monkeypatch):
 old=importlib.util.spec_from_file_location
 # Reuse the exact legacy protocol with only its root/import path isolated.
 def redirect(name,path,*args,**kwargs):
  p=str(path)
  if p.endswith('/comparison-packages/v1.0.0/agent.py'):path=ROOT/'private_workers/granite_comparison/agent.py'
  elif p.endswith('/managed-training/packages/v1.0.3/agent.py'):path=ROOT/'private_workers/granite/agent.py'
  return old(name,path,*args,**kwargs)
 spec=old('comparison11_test',ROOT/'private_workers/granite_comparison_v1_1/agent.py');a=importlib.util.module_from_spec(spec)
 with patch.object(importlib.util,'spec_from_file_location',side_effect=redirect):spec.loader.exec_module(a)
 a.ROOT=tmp_path;a.RUNS=tmp_path/'managed-training/comparisons';a.RUNS.mkdir(parents=True);a.legacy.RUNS=a.RUNS;a.base.RUNS=tmp_path/'managed-training/runs';a.base.RUNS.mkdir();a.base.live=lambda p:(p/'process.json').exists();a.PACKAGE=tmp_path/'package';a.PACKAGE.mkdir();(a.PACKAGE/'package.json').write_text('{}');a.integrity=lambda:None;(tmp_path/'smoke').mkdir();(tmp_path/'smoke/worker.lock').touch()
 cfg,raw=incident();rid='lab_'+'1'*32;source=a.RUNS/rid;source.mkdir();(source/'configuration.json').write_text(json.dumps(cfg));(source/'status.json').write_text(json.dumps(raw));(source/'run-artifacts').mkdir();(source/'run-artifacts/manifest.json').write_text('{}')
 a.source=lambda:(source/'run-artifacts',{});cp=root_cp=source/'run-artifacts'
 class Tokenizer:
  def apply_chat_template(self,messages,**kw):
   assert 'reference' not in messages[-1]['content'];assert messages[0]['content'].endswith(a.SUFFIX);assert kw['enable_thinking'] is False;return list(range(320))
 class Profile:
  def __init__(self,*args):self.tokenizer=Tokenizer();self.manifest={'model_config':{'template_kwargs':{'enable_thinking':False}}}
  def source_rows(self):return [{'messages':[{'role':'system','content':'Fixture original system'}]}]
 monkeypatch.setitem(sys.modules,'loader',types.SimpleNamespace(CurriculumProfile=Profile));monkeypatch.setitem(sys.modules,'preflight',types.SimpleNamespace(gpu_clients=lambda:[]));monkeypatch.setattr(a.shutil,'disk_usage',lambda p:types.SimpleNamespace(free=100*1024**3))
 args={'source_comparison':rid,'source_configuration_sha256':a.sha(source/'configuration.json'),'actor':'Fixture Joe'}
 return a,args,'lab_'+'2'*32,source

def test_corrected_prepare_preserves_source_and_never_spawns(corrected_agent):
 a,args,rid,source=corrected_agent;before={f.name:a.sha(f) for f in source.iterdir() if f.is_file()}
 with patch.object(a.subprocess,'Popen',side_effect=AssertionError('No GPU process during prepare')):
  one=a.command({'action':'prepare','run_id':rid,**args});two=a.command({'action':'prepare','run_id':rid,**args})
 assert one['config']==two['config'] and one['configuration_sha256']==two['configuration_sha256'] and one['state']==two['state']=='prepared';c=one['config'];assert c['limits']['wall_seconds']==900 and c['response_seconds']==100 and c['max_new_tokens']==160
 assert len(c['questions'])==4 and c['response_attempts_max']==8 and c['parent_sha256']==a.RECIPE['parent_sha256']
 assert all(len(q['prompt_ids'])+c['max_new_tokens']<=512 for q in c['questions']);assert before=={f.name:a.sha(f) for f in source.iterdir() if f.is_file()}
 assert sorted(f.name for f in a.directory(rid).iterdir())==['configuration.json','status.json']

def test_corrected_duplicate_start_is_single_native_attempt(corrected_agent):
 import os
 a,args,rid,source=corrected_agent;v=a.command({'action':'prepare','run_id':rid,**args});request={'action':'start','run_id':rid,'configuration_sha256':v['configuration_sha256']}
 with patch.object(a.subprocess,'Popen',return_value=types.SimpleNamespace(pid=os.getpid())) as spawn:
  a.command(request);a.command(request)
 assert spawn.call_count==1 and len(list(a.directory(rid).glob('attempt-[0-9].json')))==1

def test_corrected_cancellation_is_request_not_relaunch(corrected_agent):
 a,args,rid,source=corrected_agent;v=a.command({'action':'prepare','run_id':rid,**args})
 with patch.object(a.subprocess,'Popen',side_effect=AssertionError('Cancellation never dispatches')):
  r=a.command({'action':'cancel','run_id':rid,'configuration_sha256':v['configuration_sha256']})
 assert r['state']=='cancelled' and not (a.directory(rid)/'launch.json').exists()
 with pytest.raises(AssertionError):a.command({'action':'start','run_id':rid,'configuration_sha256':v['configuration_sha256']})

def test_activity_projection_has_real_sources_and_redacted_bounded_logs(tmp_path):
 c=Controller(tmp_path/'ledger.sqlite3');cfg,raw=incident();from services.lab_orchestrator import granite_comparison as gc
 task=c.queue('comparison_prepare',{},'Fixture Joe','fixture-comparison-prepare');rid=task['id'];cfg['run_id']=rid;raw['run_id']=rid
 from services.lab_orchestrator.worker import run_once
 run_once(c,execute=lambda *args:{'outcome':'completed'})
 c.ledger.put('granite_comparison_plan',rid,{'id':rid,'configuration_sha256':'x','config':cfg,'initial':raw});(c.state/'granite-comparisons.json').write_text(json.dumps({'observed_at':time.time(),'runs':[raw]}))
 workers=[{'id':'granite-amd','runtime_ready':True,'stale':False,'connectivity':'online','observed_at':time.time()},{'id':'jupiter','runtime_ready':False,'stale':False,'connectivity':'online','observed_at':time.time()}]
 comp=gc.current(c,workers);comp['process_observation']={'observed_at':time.time()+10,'owned_process_alive':False};comp['log_tail']='token=must_not_leak\nretained output';state={'workers':workers,'runs':[],'registry':c.registry(),'jupiter_qualification':None}
 comp['events']=[{'event':'response_started','at':100,'question_id':'first'},{'event':'response_started','at':200,'question_id':'second'}]
 v=project(c,state,[comp]);assert v['counts']['running']==0 and v['counts']['attention']==1
 events=[l for l in v['logs'] if ':event:' in l['id']];assert len(events)==2 and len({e['id'] for e in events})==2
 assert len({j['id'] for j in v['jobs']})==len(v['jobs'])
 assert {m['id'] for m in v['machines']}=={'legion','granite-amd','jupiter','nas','rpi3','spljudge'}
 assert 'must_not_leak' not in json.dumps(v) and 'REDACTED' in json.dumps(v)
 assert any(l['event_at'] is None and l['source'].startswith('Evaluation process') for l in v['logs'])
 assert next(j for j in v['jobs'] if j['id']==comp['plan_id'])['last_log_at']!=comp['process_observation']['observed_at']
 assert len(v['logs'])<=256 and v['job_fresh_seconds']==35 and v['poll_interval_seconds']==15


def test_monitoring_response_ordinal_and_collection_names_are_scoped(tmp_path):
 c=Controller(tmp_path/'ledger.sqlite3');cfg,raw=incident();rid='lab_'+'3'*32
 cfg['run_id']=rid;raw.update(run_id=rid,state='comparing',activity='Generating after-training answer 1 of 4',current_question_id=cfg['questions'][0]['id'],current_side='after',process_observation={'observed_at':time.time(),'owned_process_alive':True})
 c.ledger.put('granite_comparison_plan',rid,{'id':rid,'config':cfg,'initial':raw,'configuration_sha256':'x'})
 (c.state/'granite-comparisons.json').write_text(json.dumps({'observed_at':time.time(),'runs':[raw]}))
 task=c.queue('jupiter_qualification_collect',{'run_id':'lab_'+'4'*32},'Fixture Joe','fixture-collect-status')
 from services.lab_orchestrator.worker import run_once
 run_once(c,execute=lambda *args:{'outcome':'completed'})
 workers=[{'id':w,'runtime_ready':True,'stale':False,'connectivity':'online','observed_at':time.time()} for w in ['granite-amd','jupiter']]
 from services.lab_orchestrator.granite_comparison import current
 comp=current(c,workers);v=project(c,{'workers':workers,'runs':[],'registry':c.registry(),'jupiter_qualification':None},[comp]);j=next(j for j in v['jobs'] if j['id']==rid)
 assert j['current_response']==5 and j['response_total']==8
 collected=next(j for j in v['jobs'] if j['id']=='controller:'+task['id'])
 assert collected['title']=='Jupiter status check' and collected['kind']=='observation' and not collected['notify']
 assert 'Status collection completed' in collected['activity'] and 'GPU qualification is tracked separately' in collected['activity']
 assert all(l['job_id']=='controller:'+task['id'] for l in v['logs'] if l['source']=='Controller dispatch')
 assert v['counts']['running']==1 and v['counts']['unknown']==0


def test_unknown_status_retains_recorded_comparison_phase(tmp_path):
 c=Controller(tmp_path/'ledger.sqlite3');cfg,raw=incident();rid='lab_'+'5'*32;raw.update(run_id=rid,state='comparing',current_question_id=cfg['questions'][0]['id'],current_side='before',process_observation={'observed_at':time.time()-100,'owned_process_alive':True});cfg['run_id']=rid
 c.ledger.put('granite_comparison_plan',rid,{'id':rid,'config':cfg,'initial':raw,'configuration_sha256':'x'});(c.state/'granite-comparisons.json').write_text(json.dumps({'observed_at':time.time()-100,'runs':[raw]}))
 workers=[{'id':w,'runtime_ready':True,'stale':False,'connectivity':'online','observed_at':time.time()} for w in ['granite-amd','jupiter']]
 from services.lab_orchestrator.granite_comparison import current
 v=project(c,{'workers':workers,'runs':[],'registry':c.registry(),'jupiter_qualification':None},[current(c,workers)]);j=next(j for j in v['jobs'] if j['id']==rid)
 assert j['state']=='unknown' and j['last_confirmed_state']=='comparing' and j['current_response']==1
 assert v['counts']['running']==0 and v['counts']['unknown']==1


def test_waiting_jupiter_keeps_its_actual_saved_boundary(tmp_path):
 c=Controller(tmp_path/'ledger.sqlite3');workers=[{'id':w,'runtime_ready':False,'stale':False,'connectivity':'online','observed_at':time.time()} for w in ['granite-amd','jupiter']]
 state={'workers':workers,'runs':[],'registry':c.registry(),'jupiter_qualification':{'run_id':'lab_'+'6'*32,'run':{'state':'PAUSED','step':1,'owned_process_alive':False},'presentation':{'status':'waiting','detail':'First checkpoint saved; recovery waits for availability'}}}
 v=project(c,state,[]);job=next(j for j in v['jobs'] if j['kind']=='qualification')
 assert job['state']=='paused' and job['completed']==1 and job['total']==2 and not job['confirmed_alive']
 assert v['counts']['running']==0 and job['activity'].startswith('First checkpoint saved')


def test_late_ack_reconciliation_is_terminal_in_shared_activity_without_rewriting_receipt(tmp_path):
 c=Controller(tmp_path/'ledger.sqlite3');rid='lab_'+'8'*32
 task={'id':rid,'operation':'campaign_comparison_prepare','arguments':{'campaign_id':'fixture'},'state':'needs_reconciliation','receipts':[{'result':{'outcome':'needs_reconciliation'}}],'updated_at':100}
 c.ledger.put('lab_operation',rid,task)
 workers=[{'id':w,'stale':False,'connectivity':'online','observed_at':time.time()} for w in ['granite-amd','jupiter']]
 state={'workers':workers,'runs':[],'registry':c.registry(),'jupiter_qualification':None}
 with patch.object(c,'inspect',return_value=task):
  assert project(c,state,[])['counts']['unknown']==1
  c.ledger.put('campaign_operation_reconciliation',rid,{'id':rid,'worker_result':{'job_id':rid,'outcome':'completed'},'original_state':'needs_reconciliation'})
  v=project(c,state,[])
 assert v['counts']['unknown']==0
 assert next(j for j in v['jobs'] if j['id']=='controller:'+rid)['state']=='completed'
 assert c.ledger.get('lab_operation',rid)==task
 assert 'needs_reconciliation' in next(l['text'] for l in v['logs'] if l['source']=='Controller dispatch')


def test_completed_campaign_result_precedes_abandoned_prepared_plan(tmp_path):
 c=Controller(tmp_path/'ledger.sqlite3');cfg,raw=incident();rid='lab_'+'9'*32;cfg['run_id']=rid;raw.update(run_id=rid,state='completed',process_observation={'observed_at':time.time(),'owned_process_alive':False})
 c.ledger.put('granite_comparison_plan',rid,{'id':rid,'config':cfg,'initial':raw,'configuration_sha256':'x'});(c.state/'granite-comparisons.json').write_text(json.dumps({'observed_at':time.time(),'runs':[raw]}))
 workers=[{'id':w,'stale':False,'connectivity':'online','observed_at':time.time()} for w in ['granite-amd','jupiter']]
 from services.lab_orchestrator.granite_comparison import current
 comp=current(c,workers);prepared={**comp,'plan_id':'lab_'+'7'*32,'state':'prepared','activity':'Abandoned CPU-only plan','completed_answers':0}
 state={'workers':workers,'runs':[],'registry':c.registry(),'jupiter_qualification':None,'campaigns':[{'id':'fixture','model':'Granite','phase':'Completed','updated_at':200,'comparison_id':rid,'next_action':'Read the decision'}]}
 v=project(c,state,[prepared,comp]);assert v['primary_id']==rid and v['counts']['running']==0
 assert next(j for j in v['jobs'] if j['id']==prepared['plan_id'])['state']=='prepared'
