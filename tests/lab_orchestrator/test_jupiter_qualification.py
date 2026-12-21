import time,copy
from unittest.mock import patch
import pytest
from tests.lab_orchestrator.test_jupiter_managed_dispatch import env
from services.lab_orchestrator import jupiter_qualification as q,adapters
from private_workers.jupiter.qualification_v1 import contract

def prepare(env):
 c,_,_=env;j=c.queue('jupiter_qualification_prepare',{},'test-admin','qualification-prepare-001');task=c.ledger.claim('qual-owner',operations=True);op=c.ledger.get('lab_operation',j['id']);v=adapters.run(c,task,op);return c,task,op,v

def live():return {'connectivity':'online','stale':False,'agent_version':'1.3.1','gpus':[{'uuid':contract.GPU_UUID,'vram_bytes':24*2**30,'used_bytes':2**30,'utilization_percent':0}],'runtime':{'managed_qualification':{'source_sha256':contract.source_identity(),'runs':[],'availability':{'policy':'WINDOWS_DESKTOP_V1_0_0','observed_at':time.time(),'status':'pass','code':'DESKTOP_ACTIVITY_COMPATIBLE','reason':'Desktop-only observation'}}}}

def test_prepare_readonly_no_grant_no_intent(env):
 c,t,op,v=prepare(env);assert v['outcome']=='completed';assert q.prepare(c,t,op)==v
 assert not c.ledger.list('lab_worker_dispatch') and not c.ledger.list(q.KIND)
 p=q.managed.plan_for(c,v['run_id']);assert p['spec']['recipe']['max_updates']==2
 with patch.object(q.outbound_worker,'observation',return_value=live()):
  view=q.project(c);assert view['blockers']==['GPU_EXECUTION_NOT_AUTHORIZED'] and not view['can_launch']
  command={'operation':'training_launch','arguments':{'run_id':v['run_id'],'configuration_sha256':v['configuration_sha256']}}
  assert q.dispatch(c,{'run_id':'lab_'+'c'*32},command)['code']=='GPU_EXECUTION_NOT_AUTHORIZED'
 assert not c.ledger.list('lab_worker_dispatch')

def test_explicit_grant_bound_scope_and_busy_rejected(env):
 c,t,op,v=prepare(env);a={'operation':'jupiter_qualification_authorize','actor':'test-admin','arguments':{'run_id':v['run_id'],'configuration_sha256':v['configuration_sha256'],'scope':'two-loads-two-updates','availability':'available-60-minutes'}}
 with patch.object(q.outbound_worker,'observation',return_value=live()):
  assert q.authorize(c,{'run_id':'lab_'+'d'*32},a)['outcome']=='completed';assert q.project(c)['can_launch']
  bad=copy.deepcopy(a);bad['arguments']['scope']='full-training'
  with pytest.raises(q.Refused):q.authorize(c,{'run_id':'lab_'+'e'*32},bad)
 busy=live();busy['gpus'][0]['utilization_percent']=60;busy['runtime']['managed_qualification']['availability'].update(status='blocked',code='SUSTAINED_GPU_ACTIVITY')
 with patch.object(q.outbound_worker,'observation',return_value=busy):
  assert not q.project(c)['can_launch']
 assert not c.ledger.list('lab_worker_dispatch')

def test_accepted_agent_is_observer_not_managed_hook(env):
 c,t,op,v=prepare(env);w=live();w['agent_version']='1.1.1'
 with patch.object(q.outbound_worker,'observation',return_value=w):
  view=q.project(c);assert 'MANAGED_QUALIFICATION_HOOK_NOT_INSTALLED' in view['blockers'];assert view['training_ready'] is False

def test_actual_enrolled_poll_preserves_extension_without_qualification_collision(env):
 from services.lab_orchestrator import outbound_worker
 c,t,op,v=prepare(env);credential=env[2];w=live()
 obs={'hostname':'JUPITER','platform':'Windows','agent_version':'1.3.1','gpus':w['gpus'],'runtime':w['runtime'],'logs':[],'owned_processes':[]}
 outbound_worker.poll(c,credential,{'installation_id':credential['installation_id'],'sequence':1,'observation':obs,'results':[]})
 actual=outbound_worker.observation(c)
 assert actual['runtime']['qualification']=='NOT_RUN'
 assert actual['runtime']['managed_qualification']['source_sha256']==contract.source_identity()
 assert q.project(c)['blockers']==['GPU_EXECUTION_NOT_AUTHORIZED']

def test_original_agent_status_string_does_not_break_studio(env):
 c,t,op,v=prepare(env);w=live();w['agent_version']='1.1.1';w['runtime']={'qualification':'NOT_RUN'}
 with patch.object(q.outbound_worker,'observation',return_value=w):
  assert 'MANAGED_QUALIFICATION_HOOK_NOT_INSTALLED' in q.project(c)['blockers']


def test_desktop_spike_does_not_override_native_process_window(env):
 c,t,op,v=prepare(env);w=live();w['gpus'][0]['utilization_percent']=95
 with patch.object(q.outbound_worker,'observation',return_value=w):
  assert q.project(c)['blockers']==['GPU_EXECUTION_NOT_AUTHORIZED']
 w['runtime']['managed_qualification']['availability'].update(status='blocked',code='OTHER_COMPUTE_PROCESS_PRESENT',reason='Unknown GPU PID99 python')
 with patch.object(q.outbound_worker,'observation',return_value=w):
  result=q.project(c);assert result['blockers'][0]=='OTHER_COMPUTE_PROCESS_PRESENT' and not result['can_launch']
  assert 'PID99' in result['presentation']['next_action']
 w['runtime']['managed_qualification']['availability']['observed_at']-=60
 with patch.object(q.outbound_worker,'observation',return_value=w):assert q.project(c)['blockers'][0]=='DESKTOP_OBSERVATION_STALE'

def test_allocation_and_free_memory_are_still_required(env):
 c,t,op,v=prepare(env);w=live();w['gpus'][0]['used_bytes']=6*1024**3
 with patch.object(q.outbound_worker,'observation',return_value=w):assert q.project(c)['blockers'][0]=='INSUFFICIENT_GPU_HEADROOM'
 w=live();c.ledger.put('lab_inference_allocation','other',{'worker':'jupiter','expires_at':time.time()+120})
 with patch.object(q.outbound_worker,'observation',return_value=w):assert q.project(c)['blockers'][0]=='CONFLICTING_INFERENCE_ALLOCATION'
