"""Real ledger/queue recovery for the retained pre-outbound school contract failure."""
import copy,time
from unittest.mock import patch
import pytest
from services.lab_orchestrator import school,school_native,worker,outbound_worker,jupiter_managed
from test_school import system,start
from private_workers.jupiter.managed_v1.controller import envelope
BROKEN='7f4c81953217bac290e6e4828d839c7aad03f76c'

def rejected(c,ss,e):
 s=ss[1];start(c,s);op=c.ledger.list('school_operation')[0];spec={'id':op['id'],'program_id':s['id'],'authority':op['authorization_sha256']}
 def execute(c,t,o):
  c.reserve(t);c.ledger.put('school_native_spec',op['id'],{'id':op['id'],'spec':spec});envelope(t['run_id'],'fixture','school_execute',{'spec':spec})
 with patch.dict('os.environ',{'AGTSMITH_SOURCE_REVISION':BROKEN}):worker.run_once(c,execute=execute)
 return s,op,spec

def observation(c):return {'connectivity':'online','stale':False,'observed_at':time.time(),'runtime':{'school':{'installed':True,'runs':[]}}}

def test_school_outbound_uses_existing_typed_dispatch_not_qualification_contract(system):
 c,ss,e=system;s,op,spec=rejected(c,ss,e)
 with patch.object(jupiter_managed,'settings',return_value={'installation_id':'fixture-enrollment'}),patch.object(jupiter_managed,'wait_for_result',return_value={'outcome':'completed'}):
  school_native.outbound(c,{'run_id':op['job_id']},'school_execute',{'spec':spec})
  assert c.ledger.get('lab_worker_dispatch',op['job_id'])['operation']=='school_execute'
  with pytest.raises(ValueError):school_native.outbound(c,{'run_id':op['job_id']},'arbitrary_shell',{})
  with pytest.raises(Exception,match='identity'):school_native.outbound(c,{'run_id':op['job_id']},'school_execute',{'spec':{'changed':True}})

def test_reconcile_once_same_reservation_then_normal_executor(system):
 c,ss,e=system;s,op,spec=rejected(c,ss,e);before=school.usage(c,s['id']);old=c.inspect(op['job_id'])['completion_digest']
 with patch.object(school_native,'spec_for',return_value=spec),patch.object(outbound_worker,'observation',observation):
  for _ in range(3):school.tick(c)
  delivery=c.ledger.get('school_delivery_reconciliation',op['id']);assert delivery['original_job_id']==op['job_id']
  assert school.operation(c,op['id'])['state']=='queued' and school.operation(c,op['id'])['job_id']==delivery['job_id']
  assert len(c.ledger.list('school_operation'))==1 and len(c.ledger.list('lab_operation'))==2
  assert school.usage(c,s['id'])==before and c.inspect(op['job_id'])['completion_digest']==old
  worker.run_once(c,execute=e.execute);assert school.operation(c,op['id'])['process_alive']
  school.tick(c);assert len(c.ledger.list('lab_operation'))==2
  assert c.ledger.get('school_operation',op['id'])==op

@pytest.mark.parametrize('present',['dispatch','result','native_run','changed_spec','foreign_source'])
def test_never_retry_uncertain_or_changed_execution(system,present):
 c,ss,e=system;s,op,spec=rejected(c,ss,e);w=observation(c)
 if present=='dispatch':c.ledger.put('lab_worker_dispatch',op['job_id'],{'job_id':op['job_id'],'operation':'school_execute','arguments':{}})
 if present=='result':c.ledger.put('lab_worker_result',op['job_id'],{'job_id':op['job_id']})
 if present=='native_run':w['runtime']['school']['runs']=[{'id':op['id'],'state':'unknown'}]
 with patch.object(school_native,'spec_for',return_value={'changed':1} if present=='changed_spec' else spec),patch.object(outbound_worker,'observation',return_value=w):
  if present=='foreign_source':
   with patch.object(c,'inspect',return_value={**c.inspect(op['job_id']),'receipts':[{**c.inspect(op['job_id'])['receipts'][0],'source_revision':'unknown'}]}):school.tick(c)
  else:school.tick(c)
 assert not c.ledger.list('school_delivery_reconciliation')
 assert len(c.ledger.list('school_operation'))==1

@pytest.mark.parametrize('intent',['pause','stop'])
def test_user_intent_prevents_predelivery_repair(system,intent):
 c,ss,e=system;s,op,spec=rejected(c,ss,e);school.save(c,school.get(c,s['id']),intent=intent)
 with patch.object(school_native,'spec_for',return_value=spec),patch.object(outbound_worker,'observation',observation):school.tick(c)
 assert not c.ledger.list('school_delivery_reconciliation') and sum(o['operation']=='school_execute' for o in c.ledger.list('lab_operation'))==1


def test_pause_resume_targets_reconciled_delivery_command(system):
 c,ss,e=system;s,op,spec=rejected(c,ss,e)
 with patch.object(school_native,'spec_for',return_value=spec),patch.object(outbound_worker,'observation',observation):
  school.tick(c);delivery=c.ledger.get('school_delivery_reconciliation',op['id']);used=school.usage(c,s['id'])
  school.control(c,{'program_id':s['id'],'action':'pause'},'fixture-operator');school.tick(c)
  assert c.inspect(delivery['job_id'])['state']=='paused'
  school.control(c,{'program_id':s['id'],'action':'resume'},'fixture-operator')
  assert c.inspect(delivery['job_id'])['state']=='queued'
  worker.run_once(c,execute=e.execute)
  assert school.operation(c,op['id'])['process_alive'] and school.usage(c,s['id'])==used

def test_fresh_enrolled_job_observation_overrides_slow_collector_not_terminal_result(system):
 c,ss,e=system;s,op,spec=rejected(c,ss,e);now=time.time();row={'id':op['id'],'state':'loading','process_alive':True,'observed_at':now,'sequence':10,'activity':'Loading the qualified model','resources':[]}
 w=observation(c);w['runtime']['school']['runs']=[row]
 with patch.object(outbound_worker,'observation',return_value=w):
  current=school.operation(c,op['id']);assert current['state']=='loading' and current['process_alive']
  school.record(c,op['id'],{'state':'completed','finished_at':now,'responses':12,'sequence':11})
  assert school.operation(c,op['id'])['state']=='completed'
