"""Successor preparation/authorization fixtures; no model, provider or native search."""
import copy
from unittest.mock import patch
import pytest
from services.lab_orchestrator import campaigns as c, campaign_next as n
from services.lab_orchestrator.studio_activity import bounded_logs
from test_campaigns import controller, state, comparison

def arrange(controller,state,comparison,worker='granite-amd'):
 s={**state,'phase':'Paused' if worker=='granite-amd' else 'Completed','worker':worker,'cycle':1 if worker=='granite-amd' else 2,'comparison_id':comparison['plan_id'],'artifact_audit':'audit','panel_id':'panel','decision':{'invalid_comparison':False,'unresolved_validity':True},'history':[{'comparison_id':comparison['plan_id']}],'candidate':{'system_instruction':'previous abstract policy'},'blocker':'different hypothesis required'}
 c.save(controller,state,**{k:v for k,v in s.items() if k!='id'})
 with controller.ledger.transaction() as db:controller.ledger._event(db,s['id'],'CAMPAIGN_RESERVED',{'key':'prior','job_id':'prior','operation':'fixture','arguments':{},'cost':{'cycles':s['cycle']},'actor':'Joe','request_id':'prior'})
 controller.ledger.put('campaign_evidence_check','audit',{'id':'audit','comparison_id':comparison['plan_id'],'configuration_sha256':comparison['configuration_sha256'],'response_records':8,'adapter_readback_verified_event':1,'prompt_records':[{'candidate_instruction_present':True,'expected_answer_present':False}]*4,'verified':True,'same_checkpoint_both_arms':True,'recorded_prompts_preserve_full_context':True})
 return c.get(controller,s['id'])

def prepared(controller,s,comparison):
 with patch.object(c,'comparison',return_value=comparison),patch.object(n.campaign_candidates,'validate_provenance',return_value={'verified':True}):return n.action(controller,{'action':'prepare','campaign_id':s['id']},'Joe')

def complete(controller,p):
 old=controller.inspect
 return patch.object(controller,'inspect',side_effect=lambda jid:{**old(jid),'state':'completed'} if jid==p['preparation_id'] else old(jid))

def test_prepare_is_idempotent_non_executing_and_preserves_rejected_state(controller,state,comparison):
 s=arrange(controller,state,comparison);p=prepared(controller,s,comparison);q=prepared(controller,s,comparison)
 assert p['id']==q['id'] and c.get(controller,s['id'])==s
 assert [x['operation'] for x in controller.ledger.list('lab_operation')]==['campaign_next_prepare']
 assert c.usage(controller,s['id'])['cycles']==1 and c.usage(controller,s['id'])['loads']==0
 with pytest.raises(ValueError,match='preparation is not execution'):controller.queue('comparison_start',{'run_id':p['preparation_id'],'configuration_sha256':'a'*64},'Joe','bypass-attempt')
 with pytest.raises(ValueError,match='preparation must finish'):n.action(controller,{'action':'start','campaign_id':s['id'],'plan_id':p['id'],'plan_sha256':p['plan_sha256']},'Joe')

def test_existing_authority_activates_once_then_continues_backend(controller,state,comparison):
 s=arrange(controller,state,comparison);p=prepared(controller,s,comparison);body={'action':'start','campaign_id':s['id'],'plan_id':p['id'],'plan_sha256':p['plan_sha256']}
 with complete(controller,p):a=n.action(controller,body,'Joe');b=n.action(controller,body,'Joe')
 assert a==b and c.usage(controller,s['id'])['cycles']==2
 active=c.get(controller,s['id']);assert active['phase']=='Comparing' and active['comparison_id']==p['preparation_id'] and active['comparison_job'] is None
 assert active['history']==s['history'] and active['allowance']==s['allowance']
 assert len(controller.ledger.list('lab_operation'))==1  # Start transitions; worker owns dispatch.
 n.guard_launch(controller,p['preparation_id'])

def test_exhausted_parent_stays_closed_new_authority_is_explicit(controller,state,comparison):
 s=arrange(controller,state,comparison,'jupiter');p=prepared(controller,s,comparison);body={'action':'start','campaign_id':s['id'],'plan_id':p['id'],'plan_sha256':p['plan_sha256']}
 with complete(controller,p):
  with pytest.raises(ValueError,match='Explicit authorization'):n.action(controller,body,'Joe')
  a=n.action(controller,{**body,'consent':n.CONSENT},'Joe');b=n.action(controller,{**body,'consent':n.CONSENT},'Joe')
 assert a==b and a['campaign_id']!=s['id'] and c.get(controller,s['id'])==s
 child=c.get(controller,a['campaign_id']);assert child['allowance']==n.ALLOWANCE and child['parent_campaign']==s['id']
 assert c.usage(controller,s['id'])['cycles']==2 and c.usage(controller,child['id'])['cycles']==1
 assert c.usage(controller,child['id'])['loads']==0

def test_changed_evidence_or_missing_audit_cannot_prepare(controller,state,comparison):
 s=arrange(controller,state,comparison)
 changed=copy.deepcopy(comparison);changed['configuration_sha256']='b'*64
 with patch.object(c,'comparison',return_value=changed):
  with pytest.raises(ValueError,match='does not match'):n.prepare(controller,s)
 assert not controller.ledger.list('lab_operation')

def test_fair_log_buffer_keeps_old_trainer_tail_and_recent_events():
 logs=[{'id':'old','job_id':'training','source':'Trainer output · retained tail','text':'loading'}]+[{'id':str(i),'job_id':'review','source':'Review events','text':str(i)} for i in range(400)]
 result=bounded_logs(logs)
 assert len(result)==256 and result[0]['id']=='old' and result[-1]['id']=='399'

def test_protected_replacement_is_separate_sealed_and_cpu_only(controller):
 from services.lab_orchestrator import protected_exam, studio_benchmarks
 a=protected_exam.prepare(controller,'Joe');b=protected_exam.prepare(controller,'Joe')
 assert a==b and a['questions']==8 and not controller.ledger.list('lab_operation')
 p=next(x for x in studio_benchmarks.project(controller)['plans'] if x['id']==a['plan_id'])
 assert p['bundle']['protected_exam'] and 'records' not in p['bundle'] and p['can_start']
 assert 'reference_spl' not in str(studio_benchmarks.project(controller))
 sealed=controller.ledger.get('protected_exam_candidate',a['id'])
 assert all(q['exposure_to_correction']==0 and q['split']=='protected_candidate' for q in sealed['questions'])

def test_started_plan_rejects_standalone_bypass_and_stopped_dispatch(controller,state,comparison):
 s=arrange(controller,state,comparison);p=prepared(controller,s,comparison)
 with complete(controller,p):n.action(controller,{'action':'start','campaign_id':s['id'],'plan_id':p['id'],'plan_sha256':p['plan_sha256']},'Joe')
 with pytest.raises(ValueError,match='allowance reservation'):controller.queue('comparison_start',{'run_id':p['preparation_id'],'configuration_sha256':'a'*64},'Joe','standalone-bypass')
 c.save(controller,c.get(controller,s['id']),intent='stop')
 with pytest.raises(ValueError,match='not requesting'):n.guard_launch(controller,p['preparation_id'])
