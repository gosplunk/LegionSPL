"""Incident regression and shared presentation semantics; no worker/model execution."""
import copy,json,subprocess,time
from pathlib import Path
from unittest.mock import patch,Mock
from urllib.parse import urlparse
import pytest
from services.lab_orchestrator.controller import Controller
from services.lab_orchestrator.studio_activity import project
from services.lab_orchestrator.ornith_trial import status_input
from tests.lab_orchestrator.test_api import Authorization
ROOT=Path(__file__).resolve().parents[2]

def trial():
 return {'plan_id':'lab_'+'a'*32,'status':'prepared','connected':True,'observed_at':100,'can_start':True,'can_prepare':False,'blockers':[],'availability_blockers':[],'raw':{'state':'PREPARED','owned_process_alive':False,'training_started':False,'step':0,'events':[],'metrics_history':[],'log_tail':'\n','publication':None,'result':None,'qualification_error':None},'preparation':{'updated_at':90,'state':'completed'}}

def test_actual_prepared_shape_does_not_break_studio_or_create_fake_output(tmp_path):
 c=Controller(tmp_path/'ledger.sqlite3');t=trial();state={'registry':c.registry(),'workers':[{'id':'jupiter','observed_at':100,'connectivity':'online','stale':False}],'ornith_trial':t,'runs':[]}
 with patch.object(c,'status',return_value={'worker':{'state':'available','at':100}}):v=project(c,state,[])
 j=next(j for j in v['jobs'] if j['id']==t['plan_id']);assert j['trial_status_input']==status_input(t)
 assert not [l for l in v['logs'] if l['job_id']==t['plan_id']];assert not c.jobs()
 t['raw']['publication']={'status':'VERIFIED','manifest_sha256':'b'*64,'files':[]}
 with patch.object(c,'status',return_value={'worker':{'state':'available','at':100}}):project(c,state,[])

def test_studio_projection_exception_is_bounded_and_read_only_then_recovers():
 h=Authorization().handler('/api/lab/studio');h.log_error=Mock()
 with patch('services.lab_orchestrator.controller.Controller') as c,patch('services.lab_orchestrator.studio.workspace',side_effect=[AttributeError('PRIVATE_SENTINEL'),{'ok':True}]):
  h._api_lab(urlparse(h.path));assert h._json.call_args.args[0]==503;assert 'PRIVATE_SENTINEL' not in str(h._json.call_args);assert 'PRIVATE_SENTINEL' not in str(h.log_error.call_args)
  h._api_lab(urlparse(h.path));assert h._json.call_args.args==(200,{'ok':True});c.return_value.queue.assert_not_called()

@pytest.mark.parametrize('phase,raw,connection,expected',[
 ('prepared',{}, {},'prepared'),
 ('preparing',{'state':None},{},'preparing'),
 ('checking',{}, {},'checking'),
 ('starting',{'state':'STARTING','owned_process_alive':True},{},'loading'),
 ('running',{'state':'RUNNING','owned_process_alive':True,'training_started':True,'step':1,'metrics_history':[{'step':1,'at':97}]},{},'running'),
 ('running',{'state':'RUNNING','owned_process_alive':True,'training_started':True,'step':0,'metrics_history':[{'step':1,'at':97}]},{},'saving'),
 ('saving',{'state':'SAVING','owned_process_alive':True},{},'saving'),
 ('running',{'state':'RUNNING','owned_process_alive':False,'training_started':True},{},'unknown'),
 ('running',{'state':'RUNNING','owned_process_alive':True,'training_started':False},{},'unknown'),
 ('running',{'state':'RUNNING','owned_process_alive':True,'training_started':True},{'connected':False},'unknown'),
 ('prepared',{}, {'authRequired':True,'connected':False},'unknown'),
 ('prepared',{}, {'lastRead':1000},'unknown'),
 ('completed',{'state':'COMPLETED','owned_process_alive':True,'step':4},{},'saving'),
 ('completed',{'state':'COMPLETED','owned_process_alive':False,'step':4},{'connected':False},'completed'),
 ('failed',{'state':'FAILED','owned_process_alive':False,'code':'CHILD_FAILED'},{'connected':False},'failed'),
 ('paused',{'state':'PAUSED','owned_process_alive':False},{},'paused'),
])
def test_shared_page_rail_state(phase,raw,connection,expected):
 t=trial();t['status']=phase;t['raw'].update(raw);con={'connected':True,'lastRead':100000,**connection}
 v=js(t,con);assert v['state']==expected
 if not con['connected']:assert not v['confirmedAlive']
 if expected=='unknown':assert v['title']=='Connection lost' and not v['confirmedAlive']
 if con.get('authRequired'):assert v['action']=='signin'

def js(t,con=None):
 script="const s=require('./assets/legion/ornith-status.js');let v=JSON.parse(require('fs').readFileSync(0,'utf8'));console.log(JSON.stringify(s.interpret(v[0],v[1],100)));"
 return json.loads(subprocess.check_output(['node','-e',script],cwd=ROOT,input=json.dumps([t,con or {'connected':True,'lastRead':100000}]).encode()))

def test_worker_heartbeat_is_not_training_and_blockers_are_honest():
 t=trial();t['availability_blockers']=['OTHER_GPU_WORKLOAD_PRESENT'];v=js(t);assert v['state']=='blocked' and 'Another GPU workload' in v['detail']
 t=trial();t['observed_at']=1;v=js(t);assert v['state']=='unknown' and v['enabled'] # Check connection stays enabled.
 t=trial();v=js(t);assert not v['confirmedAlive'] and v['elapsed'] is None and v['lastProgressAt'] is None

def test_trial_projection_copies_only_bounded_status_evidence():
 t=trial();t['raw']['secret']='never';v=status_input(t);assert 'secret' not in json.dumps(v);assert v['raw']['result']=={'trial_complete':False}


def test_response_progress_uses_recorded_events_not_collection_time():
 from services.lab_orchestrator.ornith_comparison import progress_at
 assert progress_at({'updated_at':999,'events':[]}) is None
 assert progress_at({'updated_at':999,'events':[{'at':17,'event':'response_started'},{'at':23,'event':'model_loaded'},{'event':'response_completed'}]})==17
 assert progress_at({'updated_at':999,'events':[{'at':17,'event':'response_started'},{'at':22,'event':'response_completed'}]})==22
