"""Isolated presentation fixtures; never native qualification evidence."""
import copy
from services.lab_orchestrator.jupiter_status import hook_status,presentation
from services.lab_orchestrator.studio_entry import models
from tests.lab_orchestrator.test_jupiter_qualification import live,prepare
from tests.lab_orchestrator.test_jupiter_managed_dispatch import env
from unittest.mock import patch


def view(**kw):
 return {'run_id':'lab_'+'a'*32,'run':None,'launch_request':None,'authorization_recorded':False,'blockers':['GPU_EXECUTION_NOT_AUTHORIZED'],**kw}

def test_accepted_hook_is_retained_independently_of_connection():
 w=live();assert hook_status(w)['currently_usable']
 w.update(connectivity='offline',stale=True)
 h=hook_status(w);assert h['installed'] and h['native_cpu_boundary_verified'] and not h['currently_usable']
 w.update(connectivity='online',stale=False,agent_version='1.1.1')
 assert hook_status(w)['installed'] and not hook_status(w)['live_identity_matches']


def test_authorized_but_busy_is_waiting_not_running_or_install_needed():
 q=view(authorization_request={'id':'auth','state':'blocked'},blockers=['GPU_BUSY_RECHECK_PERSONAL_AVAILABILITY','GPU_EXECUTION_NOT_AUTHORIZED'])
 v=presentation(q,live());assert v['status']=='waiting' and v['authorization_received']
 assert '5%' in v['next_action'] and 'no model' in v['detail'] and v['hook']['installed']
 assert all(x['status']=='not_started' for x in v['milestones'])
 for state in ['queued','running','completed','blocked','failed']:
  v=presentation(view(launch_request={'id':'launch','state':state}),live())
  assert v['status']=='waiting'


def test_only_fresh_owned_process_means_running():
 for state in ['STARTING','RUNNING','PAUSED','COMPLETED']:
  q=view(run={'state':state,'owned_process_alive':True,'step':1},blockers=['OWNED_PROCESS_ACTIVE'])
  assert presentation(q,live())['status']=='running'
  stale=live();stale.update(connectivity='offline',stale=True)
  v=presentation(q,stale);assert v['status']=='waiting' and 'unconfirmed' in v['detail']


def test_failed_is_final_and_never_retried_by_presentation():
 q=view(run={'state':'FAILED','owned_process_alive':False,'code':'TEST_NATIVE_LOAD_FAILED'},blockers=[])
 v=presentation(q,live());assert v['status']=='failed' and v['error']=='TEST_NATIVE_LOAD_FAILED'
 assert 'do not relaunch' in v['next_action'] and v['quality_status']=='Not evaluated'
 assert all(x['status']=='not_verified' for x in v['milestones'])


def test_first_boundary_waiting_second_boundary_complete_and_quality_separate():
 first={'state':'PAUSED','owned_process_alive':False,'step':1,'result':{'loads':1,'attempts':[{'attempt':1}]}}
 q=view(run=first,authorization_recorded=True,blockers=[]);v=presentation(q,live())
 assert v['status']=='waiting' and [x['status'] for x in v['milestones']]==['passed']*3+['not_verified']*3
 final={'state':'COMPLETED','owned_process_alive':False,'step':2,'result':{'loads':2,'attempts':[{'attempt':1},{'attempt':2}],'verdict':'PASS_TWO_BOUNDARY_NATIVE_GPU_QUALIFICATION'},'publication':{'status':'VERIFIED'}}
 q=view(run=final,blockers=[]);v=presentation(q,live());assert v['status']=='complete' and all(x['status']=='passed' for x in v['milestones'])
 assert v['quality_status']=='Not evaluated' and 'not been measured' in v['next_action']
 final['publication']['status']='COPYING';assert presentation(q,live())['status']=='waiting'
 final['qualification_error']={'code':'NAS_FAILED'};assert presentation(q,live())['status']=='failed'


def test_model_card_uses_same_presentation_as_setup_and_advanced():
 w=live();w.update(id='jupiter',model='Ornith1.5 9B',runtime_ready=False,managed_hook=hook_status(w),retained_qualification={'model_files_verified':True,'curriculum_cpu_verified':True,'managed_cpu_passed':True,'dispatch_integration_deployed':True})
 q=view(authorization_request={'id':'auth'},blockers=['GPU_BUSY_RECHECK_PERSONAL_AVAILABILITY']);q['presentation']=presentation(q,w);w['qualification_status']=q['presentation'];w['remedy']=q['presentation']['next_action']
 state={'workers':[w],'runs':[],'jupiter_qualification':q};m=models(state)[0]
 assert m['status']==q['presentation']['label']=='Waiting' and m['run_id']==q['run_id']
 assert w['remedy'] in m['explanation'] and 'install' not in m['explanation'].lower()
 assert [x['complete'] for x in m['prerequisites']]==[True]*5+[False]


def test_authorization_request_retained_while_availability_blocks(env):
 from services.lab_orchestrator import jupiter_qualification as q
 c,t,op,p=prepare(env)
 a=c.queue('jupiter_qualification_authorize',{'run_id':p['run_id'],'configuration_sha256':p['configuration_sha256'],'scope':'two-loads-two-updates','availability':'available-60-minutes'},'test-admin','auth-status-test')
 busy=live();busy['gpus'][0]['utilization_percent']=20;busy['runtime']['managed_qualification']['availability'].update(status='blocked',code='SUSTAINED_GPU_ACTIVITY')
 with patch.object(q.outbound_worker,'observation',return_value=busy):
  v=q.project(c)
 assert v['authorization_request']['id']==a['id'] and v['presentation']['authorization_received']
 assert v['presentation']['status']=='waiting' and not v['can_launch']
 assert v['blockers'][0]=='SUSTAINED_GPU_ACTIVITY'
 assert not c.ledger.list('lab_worker_dispatch') and not c.ledger.list(q.KIND)


def test_available_authorized_idle_plan_is_ready_to_start_not_busy():
 v=presentation(view(authorization_recorded=True,blockers=[]),live());assert v['status']=='waiting' and 'checks passed' in v['detail'] and v['next_action'].startswith('Start the reviewed')
