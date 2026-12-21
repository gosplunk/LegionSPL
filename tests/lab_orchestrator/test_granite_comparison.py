import importlib.util,json,hashlib,sys,types
from pathlib import Path
from unittest.mock import patch
import pytest
from services.lab_orchestrator.controller import Controller
from services.lab_orchestrator import granite_comparison as gc
from services.lab_orchestrator.studio_run_summary import summary
ROOT=Path(__file__).resolve().parents[2]

def test_real_retained_dates_durations_and_attempt_work():
 v=json.loads((ROOT/'docs/training-control/studio/recovery-closeout/controller-before.json').read_text())
 original=next(x for x in v['runs'] if x['run_id']=='lab_785e83352f2047c138c0fac3c8426632');recovery=next(x for x in v['runs'] if x['run_id']=='lab_d88a9b5027de7ab90ccbb511ea1ee832')
 a,b=summary(original),summary(recovery);assert a['trainer_elapsed_seconds']==pytest.approx(70.67000794410706);assert b['trainer_elapsed_seconds']==pytest.approx(40.875596046447754)
 assert a['updates_performed']==4 and b['updates_performed']==1 and b['restored_step']==3
 assert b['started_at']>a['started_at'];assert a['started_at']==original['attempts'][0]['started_at'];assert b['started_at_utc'].endswith('Z')
 assert summary({'state':'prepared','observed_at':123})['date_label']=='Prepared'
 assert summary({'historical':True,'state':'completed','observed_at':123,'qualification':{'issued_at':'today'}})['date_label']=='Start time not recorded'

def test_reference_grading_never_guesses_alternatives_wrong():
 spec=importlib.util.spec_from_file_location('compare_grader',ROOT/'private_workers/granite_comparison/grader.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
 assert m.assess('```spl\nindex=x | stats count\n```','index=x | stats count')[0] is True
 assert m.assess('index=x | stats count AS n','index=x | stats count')[0] is None
 assert m.assess('index=x | stats count','index=x | stats count',truncated=True)[0] is None
 assert m.assess('search foo="a b"','search foo="a  b"')[0] is None

@pytest.fixture
def agent(tmp_path,monkeypatch):
 old=importlib.util.spec_from_file_location
 def redirect(name,path,*args,**kw):
  if str(path).endswith('/managed-training/packages/v1.0.3/agent.py'):path=ROOT/'private_workers/granite/agent.py'
  return old(name,path,*args,**kw)
 spec=old('comparison_native_test',ROOT/'private_workers/granite_comparison/agent.py');a=importlib.util.module_from_spec(spec)
 with patch.object(importlib.util,'spec_from_file_location',side_effect=redirect):spec.loader.exec_module(a)
 a.ROOT=tmp_path;a.PACKAGE=tmp_path/'package';a.PACKAGE.mkdir();(a.PACKAGE/'package.json').write_text('{}');a.RUNS=tmp_path/'managed-training/comparisons';a.RUNS.mkdir(parents=True);a.base.RUNS=tmp_path/'managed-training/runs';a.base.RUNS.mkdir();(tmp_path/'smoke').mkdir();(tmp_path/'smoke/worker.lock').touch();a.integrity=lambda:None
 cp=tmp_path/'source-checkpoint';cp.mkdir();(cp/'manifest.json').write_text('{}');a.source=lambda:(cp,{})
 class Tokenizer:
  def apply_chat_template(self,*args,**kw):return [1,2,3]
  def encode(self,*args,**kw):return [4,5]
 class Profile:
  def __init__(self,*args):self.tokenizer=Tokenizer();self.manifest={'model_config':{'template_kwargs':{'enable_thinking':False}}}
  def source_rows(self):return [{'messages':[{'role':'system','content':'fixture system'}]}]
 monkeypatch.setitem(sys.modules,'loader',types.SimpleNamespace(CurriculumProfile=Profile));monkeypatch.setitem(sys.modules,'preflight',types.SimpleNamespace(gpu_clients=lambda:[]))
 records=[]
 for i in range(62):
  r={'id':'fixture.dev.'+str(i),'input':{'request':'Fixture question'},'target':'index=x | stats count'};h=hashlib.sha256(json.dumps(r,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest();records.append({'record':r,'model_sha256':h,'split':'development','subject':'fixture'})
 payload={'release':'curriculum-0.3.2-20261026','release_sha256':'60c64edb215ab8f1de5db5b011656800dc2a3826f6557ed6d210c119e8b6d47c','development_total':62,'records':records};rid='lab_'+'c'*32
 return a,payload,rid

def test_real_native_prepare_never_spawns_and_freezes_dev_selection(agent):
 a,payload,rid=agent
 with patch.object(a.subprocess,'Popen',side_effect=AssertionError('No process during prepare')):
  first=a.command({'action':'prepare','run_id':rid,'actor':'Joe','development':payload});second=a.command({'action':'prepare','run_id':rid,'actor':'Joe','development':payload})
 assert first==second and first['state']=='prepared';assert len(first['config']['questions'])==4
 assert all(q['split']=='development' for q in first['config']['questions']);assert first['total_answers']==8
 assert sorted(p.name for p in a.directory(rid).iterdir())==['configuration.json','status.json']

def test_changed_or_duplicate_start_cannot_launch(agent):
 a,payload,rid=agent;r=a.command({'action':'prepare','run_id':rid,'actor':'Joe','development':payload});p=a.directory(rid)
 with patch.object(a.subprocess,'Popen',side_effect=AssertionError('No dispatch')):
  with pytest.raises(AssertionError,match='Reviewed'):a.command({'action':'start','run_id':rid,'configuration_sha256':'0'*64})
  a.atomic(p/'launch.json',{'attempt':1});assert a.command({'action':'start','run_id':rid,'configuration_sha256':r['configuration_sha256']})['state']=='unknown'

def test_gpu_busy_preflight_stops_before_model_load(agent,monkeypatch):
 a,payload,rid=agent;r=a.command({'action':'prepare','run_id':rid,'actor':'Joe','development':payload});monkeypatch.setitem(sys.modules,'preflight',types.SimpleNamespace(gpu_clients=lambda:[{'devices':['/dev/kfd']}]))
 with patch.object(a.subprocess,'Popen',side_effect=AssertionError('No dispatch')):
  with pytest.raises(AssertionError,match='Another workload'):a.command({'action':'start','run_id':rid,'configuration_sha256':r['configuration_sha256']})
 assert not (a.directory(rid)/'launch.json').exists()

def test_native_dispatch_retries_never_create_second_process(agent,monkeypatch):
 import os
 a,payload,rid=agent;r=a.command({'action':'prepare','run_id':rid,'actor':'Joe','development':payload})
 monkeypatch.setattr(a.base,'live',lambda p:(p/'process.json').exists())
 monkeypatch.setattr(a.shutil,'disk_usage',lambda p:types.SimpleNamespace(free=100*1024**3))
 with patch.object(a.subprocess,'Popen',return_value=types.SimpleNamespace(pid=os.getpid())) as spawn:
  one=a.command({'action':'start','run_id':rid,'configuration_sha256':r['configuration_sha256']})
  two=a.command({'action':'start','run_id':rid,'configuration_sha256':r['configuration_sha256']})
 assert spawn.call_count==1 and one['state']==two['state']=='starting'
 assert len(list(a.directory(rid).glob('attempt-[0-9].json')))==1

def test_invalid_dev_digest_or_training_split_rejected(agent):
 a,payload,rid=agent;payload['records'][0]['split']='train'
 with pytest.raises(AssertionError):a.command({'action':'prepare','run_id':rid,'actor':'Joe','development':payload})
 assert not a.directory(rid).exists()

def test_start_requires_exact_existing_plan(tmp_path):
 c=Controller(tmp_path/'ledger.sqlite3')
 with pytest.raises((KeyError,ValueError)):gc.start(c,{'plan_id':'missing','configuration_sha256':'x','request_id':'x'},'Joe')
 assert not c.jobs()

@pytest.mark.parametrize('launch_marker,expected',[(False,'blocked'),(True,'unknown')])
def test_protocol_error_classification_respects_durable_launch(tmp_path,monkeypatch,launch_marker,expected):
 import contextlib,io
 if launch_marker:(tmp_path/'launch.json').touch()
 def error(_):raise OSError('Isolated simulated acknowledgement failure')
 monkeypatch.setitem(sys.modules,'agent',types.SimpleNamespace(command=error,directory=lambda _:tmp_path))
 def execute(worker,args,*,input_data,timeout):
  output=io.StringIO()
  with patch.object(sys,'stdin',io.StringIO(input_data.decode())),contextlib.redirect_stdout(output):exec(args[-1],{})
  return output.getvalue()
 monkeypatch.setattr(gc.transport,'execute',execute)
 assert gc.call('start',run_id='lab_'+'a'*32,configuration_sha256='b'*64)['state']==expected

@pytest.fixture
def prepared_controller(tmp_path):
 c=Controller(tmp_path/'ledger.sqlite3');rid='lab_'+'a'*32
 config={'questions':[{'id':'fixture.dev','input':{'request':'Isolated development question'},'target':'index=x'}]}
 c.ledger.put('granite_comparison_plan',rid,{'id':rid,'configuration_sha256':'b'*64,'config':config,'initial':{'run_id':rid,'state':'prepared','total_answers':2}})
 worker={'id':'granite-amd','runtime_ready':True,'stale':False,'connectivity':'online'}
 body={'plan_id':rid,'configuration_sha256':'b'*64,'request_id':'granite-compare-'+rid}
 return c,rid,worker,body

def test_controller_explicit_start_and_double_click_share_one_job(prepared_controller):
 c,rid,worker,body=prepared_controller
 (c.state/'granite-comparisons.json').write_text(json.dumps({'observed_at':__import__('time').time(),'runs':[]}))
 assert gc.current(c,[worker])['ready']
 with patch('services.lab_orchestrator.training.status',return_value={'workers':[worker]}),patch.object(gc,'call',side_effect=AssertionError('HTTP review only queues existing worker task')):
  a=gc.start(c,body,'Joe');b=gc.start(c,body,'Joe')
 assert a['id']==b['id'] and len(c.jobs())==1
 assert c.jobs()[0]['operation']=='comparison_start' and c.jobs()[0]['arguments']['run_id']==rid
 assert gc.current(c,[worker])['state']=='checking'

def test_unready_or_changed_review_cannot_queue(prepared_controller):
 c,rid,worker,body=prepared_controller;worker['stale']=True
 with patch('services.lab_orchestrator.training.status',return_value={'workers':[worker]}):
  with pytest.raises(ValueError,match='readiness'):gc.start(c,body,'Joe')
  with pytest.raises(ValueError,match='changed'):gc.start(c,{**body,'configuration_sha256':'c'*64},'Joe')
 assert not c.jobs()

def test_lost_connection_retains_partial_answers_and_human_grades(prepared_controller):
 import time
 c,rid,worker,body=prepared_controller
 answer={'question_id':'fixture.dev','side':'before','state':'completed','answer':'alternative SPL','correct':None}
 cache={'observed_at':time.time()-60,'runs':[{'run_id':rid,'state':'running','completed_answers':1,'answers':[answer]}]}
 (c.state/'granite-comparisons.json').write_text(json.dumps(cache));v=gc.current(c,[worker]);assert v['state']=='unknown' and 'Connection lost' in v['activity'];assert v['rows'][0]['before']['answer']=='alternative SPL'
 cache['runs'][0]['state']='failed';(c.state/'granite-comparisons.json').write_text(json.dumps(cache));v=gc.current(c,[worker]);assert v['result']['counts']['failed']==0 and v['result']['evaluated']==0 and v['rows'][0]['after']['state']=='not_attempted'
 args={'run_id':rid,'question_id':'fixture.dev','side':'before','grade':'correct','answer_sha256':v['rows'][0]['before']['answer_sha256']}
 with patch('services.lab_orchestrator.training.status',return_value={'workers':[worker]}):
  gc.grade(c,{'run_id':'lab_'+'d'*32},{'arguments':args,'actor':'Joe'})
  with pytest.raises(AssertionError,match='changed'):gc.grade(c,{'run_id':'lab_'+'e'*32},{'arguments':{**args,'answer_sha256':'f'*64},'actor':'Joe'})
 assert gc.current(c,[worker])['rows'][0]['before']['correct'] is True
 assert c.ledger.list('comparison_human_grade')[0]['actor']=='Joe'
