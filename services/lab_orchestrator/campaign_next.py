"""Reviewable, non-executing successor plans in the existing campaign ledger.

Preparation reuses saved evidence and native tokenizer checks. Activation is a
separate idempotent web action; it never reopens a rejected/completed campaign.
"""
import fcntl, time
from spl_qlora_model_lab.store import digest, Conflict
from . import campaigns, campaign_candidates
VERSION='worked-format-v1'
INSTRUCTION=('Use the supplied scope and schema to write classic SPL. Return only the search. '
 'Unrelated format example: Request: make one event with demo=1. Answer: '
 '| makeresults | eval demo=1 | table demo. '
 'Now answer the supplied request. No JSON, Markdown or commentary. '
 'Clarify only genuinely missing essential information.')
CONSENT='Authorize one separate prompt experiment: one model load, at most eight responses to four frozen development questions, three Codex reviews, zero training updates and zero correction-planner calls. No automatic retries or promotion.'
ALLOWANCE={'cycles':1,'loads':1,'updates':0,'records':0,'responses':8,'reviews':3,'diagnoses':0}

def plans(c,cid):return [p for p in c.ledger.list('campaign_next_plan') if p['parent_campaign']==cid]

def view(c,p):
 j=campaigns.operation_state(c,c.inspect(p['preparation_id'])) if any(o['id']==p['preparation_id'] for o in c.ledger.list('lab_operation')) else None
 try:a=c.ledger.get('campaign_next_activation',p['id'])
 except KeyError:a=None
 parent=campaigns.get(c,p['parent_campaign'])
 stopped=parent['intent']=='stop' and not p['new_allowance']
 status='started' if a else 'stopped' if stopped else 'ready' if j and j['state']=='completed' else j['state'] if j else 'preparing'
 receipt=(j.get('receipts') or [{}])[0] if j else {};result=receipt.get('result') or {}
 issue=result.get('diagnostic') or result.get('reason') or result.get('code') or receipt.get('outcome')
 return {**p,'preparation_issue':issue,'plan_sha256':digest(p),'state':status,'preparation':j,'activation':a,'can_start':status=='ready','preparation_cost':'No model load, generated answer, native search or Codex call. Local validation and worker tokenizer checks only.','consent':CONSENT if p['new_allowance'] else None}

def project(c,cid):
 current=campaigns.get(c,cid)
 ps=[p for p in plans(c,cid) if p['source_comparison']==current.get('comparison_id') and p['source_decision_sha256']==digest(current.get('decision'))]
 return view(c,ps[-1]) if ps else None

def prepare(c,s):
 old=[p for p in plans(c,s['id']) if p['source_comparison']==s.get('comparison_id') and p['source_decision_sha256']==digest(s.get('decision'))]
 if old:
  p=old[-1]
  campaigns.dispatch(c,s,'next-'+p['id'],'campaign_next_prepare',{'plan_id':p['id']})
  return view(c,p)
 if s['phase'] not in {'Paused','Completed'}:raise ValueError('Finish or pause the current operation before preparing another experiment.')
 used=campaigns.usage(c,s['id']);new=used['cycles']>=s['allowance']['cycles']
 if not new and s['phase']!='Paused':raise ValueError('This campaign is not paused for a different experiment.')
 if not s.get('artifact_audit') or not s.get('decision'):raise ValueError('The retained experiment needs its evidence audit before a successor can be prepared.')
 cmp=campaigns.comparison(c,s);audit=c.ledger.get('campaign_evidence_check',s['artifact_audit'])
 if audit['comparison_id']!=cmp['plan_id'] or audit['configuration_sha256']!=cmp['configuration_sha256']:raise ValueError('The saved prompt audit does not match this experiment.')
 if s['decision']['invalid_comparison']:raise ValueError('Resolve the invalid comparison before planning another experiment.')
 proof=campaign_candidates.validate_provenance(c,s,cmp)
 if s['worker']=='granite-amd':
  if not (audit.get('response_records')==8 and audit.get('adapter_readback_verified_event')==1 and len(audit.get('prompt_records',[]))==4 and all(x['candidate_instruction_present'] and not x['expected_answer_present'] for x in audit['prompt_records'])):raise ValueError('Prompt and adapter attribution remain unresolved.')
  source=cmp
 else:
  if not (audit.get('verified') and audit.get('same_checkpoint_both_arms') and audit.get('recorded_prompts_preserve_full_context')):raise ValueError('The saved prompt-arm attribution remains unresolved.')
  source=campaigns.comparison(c,{**s,'comparison_id':s['history'][0]['comparison_id']})
 for question in cmp['advanced']['config']['questions']:
  for text in [question['target'],question['input']['request']]:
   if any(text[i:i+48] in INSTRUCTION for i in range(max(0,len(text)-47))):raise ValueError('Evaluation-specific text cannot enter the instruction.')
 previous=[x.get('candidate',{}).get('system_instruction','') for x in [s]]+[cmp['advanced']['config'].get('system_instruction',''),cmp['advanced']['config'].get('system_suffix','')]
 if INSTRUCTION in previous:raise ValueError('Equivalent prompt experiment rejected.')
 criteria={'success_criteria':'All eight responses complete; at least one incorrect-to-correct comparable pair; no regression or unresolved material objection. Advisory findings remain separate from native correctness.','regression_criteria':'Any correct-to-incorrect pair rejects the candidate. Incomplete or uncertain answers are never counted as correct.','selected_training_ids':[]}
 candidate={'valid':True,'kind':'prompt_contract','hypothesis':'A short unrelated worked SPL example may teach the output shape more clearly than the rejected abstract instruction.','system_instruction':INSTRUCTION,'criteria':criteria,'source_comparison':source['plan_id'],'source_configuration_sha256':source['configuration_sha256'],'source_run':source['advanced']['config']['source_run'],'source_checkpoint_manifest_sha256':source['advanced']['config']['source_checkpoint_manifest_sha256'],'comparison_kind':'same_checkpoint_prompt_ab' if s['worker']=='jupiter' else 'matched_parent_adapter','diagnostic_only':True,'promotion_authorized':False,'candidate_sha256':digest({'version':VERSION,'instruction':INSTRUCTION,'source':source['configuration_sha256'],'criteria':criteria})}
 core={'version':VERSION,'parent_campaign':s['id'],'worker':s['worker'],'source_comparison':cmp['plan_id'],'source_audit':s['artifact_audit'],'proof':proof,'candidate':candidate,'new_allowance':new,'limits':ALLOWANCE,'source_decision_sha256':digest(s['decision'])}
 pid='next_'+digest(core)[:32];target='lab_'+digest({'parent':s['id'],'plan':pid})[:32] if new else s['id'];request='campaign-'+s['id']+'-next-'+pid
 import hashlib
 jid='lab_'+hashlib.sha256((s['actor']+'\0'+request).encode()).hexdigest()[:32]
 p={'id':pid,**core,'target_campaign':target,'preparation_id':jid,'created_at':time.time(),'what_happened':'The last prompt experiment did not demonstrate improvement.','proposed_change':'Replace the abstract format instruction with one short, unrelated worked SPL example.','why':'Saved responses still used wrappers, unsupported fields or incomplete searches. The audit confirmed the previous instruction and checkpoint were applied. This tests output format; it does not assume more training will help.','fixed':'Same four development questions, full environment, expected answers, tokenizer, model/checkpoint identities, greedy 160-token generation and qualified resource guards. No curriculum changes.','comparison_design':'Same saved checkpoint on both prompt arms; original instruction versus worked example.' if s['worker']=='jupiter' else 'Original parent1121 versus saved checkpoint 4, with the same new instruction on both versions. This is a new comparison series, not isolated proof of a prompt effect.','after':'Save eight attempted responses, run three independent reviews, record a decision, then stop at this plan’s one-cycle boundary. No further automatic GPU attempt.','limitations':'A worked example is untested. It may not fix semantic errors or truncation. Four development questions do not measure general SPL ability.'}
 c.ledger.put('campaign_next_plan',pid,p);campaigns.dispatch(c,s,'next-'+pid,'campaign_next_prepare',{'plan_id':pid})
 return view(c,p)

def native_prepare(c,task,op):
 p=c.ledger.get('campaign_next_plan',op['arguments']['plan_id']);s=campaigns.get(c,p['parent_campaign'])
 if task['run_id']!=p['preparation_id'] or not campaigns.reserved_operation(c,task['run_id']):raise ValueError('Prepared plan identity mismatch')
 shadow={**s,'id':p['target_campaign'],'candidate':p['candidate']}
 return campaign_candidates.prepare_candidate(c,task,op,shadow)

def start(c,s,p,actor,body):
 if body.get('plan_sha256')!=digest(p):raise ValueError('Review the current plan before starting.')
 try:return c.ledger.get('campaign_next_activation',p['id'])
 except KeyError:pass
 if not p['new_allowance'] and s['intent']=='stop':raise ValueError('This campaign was stopped. Its saved plan is retained; no automatic or indirect restart is permitted.')
 if p['new_allowance'] and body.get('consent')!=CONSENT:raise ValueError('Explicit authorization of the new bounded campaign is required.')
 if not view(c,p)['can_start']:raise ValueError('Worker preparation must finish successfully before this experiment can start.')
 if digest(s['decision'])!=p['source_decision_sha256'] or s['phase'] not in {'Paused','Completed'}:raise ValueError('The source campaign changed; reconcile its current work first.')
 if p['new_allowance']:
  grant={'id':p['target_campaign'],'parent_campaign':s['id'],'plan_sha256':digest(p),'actor':actor,'consent':CONSENT,'allowance':p['limits'],'at':time.time()}
  try:grant=c.ledger.get('campaign_authorization',p['target_campaign'])
  except KeyError:c.ledger.put('campaign_authorization',p['target_campaign'],grant)
  target={**s,'id':p['target_campaign'],'parent_campaign':s['id'],'pending_next_plan':p['id'],'actor':actor,'phase':'Prepared','cycle':0,'allowance':p['limits'],'authorization':'Explicit Studio authorization: '+CONSENT,'authorization_sha256':digest(grant),'created_at':grant['at'],'updated_at':grant['at'],'baseline_comparison_id':s.get('baseline_comparison_id') or s['history'][0]['comparison_id']}
  try:target=campaigns.get(c,target['id'])
  except KeyError:c.ledger.put('training_campaign',target['id'],target)
 else:target=s
 u=campaigns.usage(c,target['id'])
 if any(u[k]+p['limits'][k]>target['allowance'][k] for k in ['cycles','loads','responses','reviews']):raise ValueError('The remaining allowance cannot cover this plan. No execution was accepted.')
 n=target['cycle']+1;experiment={'observed_problem':p['what_happened'],'hypothesis':p['candidate']['hypothesis'],'primary_change':p['proposed_change'],'success_criteria':p['candidate']['criteria']['success_criteria'],'regression_criteria':p['candidate']['criteria']['regression_criteria'],'baseline_source':p['candidate']['source_comparison'],'candidate_sha256':p['candidate']['candidate_sha256'],'possible_results':s['experiment']['possible_results']}
 activation={'id':p['id'],'campaign_id':target['id'],'plan_sha256':digest(p),'actor':actor,'at':time.time()}
 next_state={**target,'phase':'Comparing','intent':'run','cycle':n,'candidate':p['candidate'],'experiment':experiment,'comparison_id':p['preparation_id'],'comparison_prepare':p['preparation_id'],'comparison_job':None,'active_review':None,'stop_job':None,'blocker':None,'direction':p['candidate']['hypothesis'],'next_action':'Fresh worker preflight, then eight responses and three reviews','active_next_plan':p['id'],'updated_at':time.time()}
 # One atomic activation/reservation/state boundary. A lost HTTP response cannot
 # replay the experiment or reset its accounting.
 with c.ledger.transaction() as db:
  c.ledger._event(db,target['id'],'CAMPAIGN_RESERVED',{'key':'activate-'+p['id'],'job_id':p['preparation_id'],'operation':'campaign_next_activation','arguments':{'plan_id':p['id']},'cost':{'cycles':1},'request_id':p['id'],'actor':actor})
  c.ledger._event(db,target['id'],'CAMPAIGN_STATE',next_state)
  c.ledger._event(db,target['id'],'CAMPAIGN_NEXT_ACCEPTED',activation)
 c.ledger.put('campaign_next_activation',p['id'],activation)
 return activation

def action(c,body,actor):
 if not isinstance(body,dict) or body.get('action') not in {'prepare','start'}:raise ValueError('Choose prepare or start for this saved plan.')
 with (c.state/'campaign-advance.lock').open('a') as lock:
  fcntl.flock(lock,fcntl.LOCK_EX)
  s=campaigns.get(c,body['campaign_id'])
  if body['action']=='prepare':return prepare(c,s)
  p=c.ledger.get('campaign_next_plan',body['plan_id'])
  if p['parent_campaign']!=s['id']:raise ValueError('Plan belongs to a different campaign.')
  # Recover an accepted state after interruption before the immutable receipt.
  with c.ledger._connect() as db:
   row=db.execute("SELECT body FROM events WHERE event='CAMPAIGN_NEXT_ACCEPTED' AND json_extract(body,'$.id')=?",(p['id'],)).fetchone()
  if row:
   import json
   value=json.loads(row[0]);c.ledger.put('campaign_next_activation',p['id'],value);return value
  return start(c,s,p,actor,body)

def guard_launch(c,run_id,job_id=None):
 for p in c.ledger.list('campaign_next_plan'):
  if p['preparation_id']==run_id:
   with c.ledger._connect() as db:accepted=db.execute("SELECT 1 FROM events WHERE event='CAMPAIGN_NEXT_ACCEPTED' AND json_extract(body,'$.id')=?",(p['id'],)).fetchone()
   if not accepted:raise ValueError('Review and start this successor plan from its campaign; preparation is not execution authorization.')
   s=campaigns.get(c,p['target_campaign'])
   if s['intent']!='run' or s['phase']!='Comparing' or s['comparison_id']!=run_id:raise ValueError('This campaign is not requesting answer generation. Its pause/stop or saved decision is preserved.')
   if job_id and not campaigns.reserved_operation(c,job_id):raise ValueError('This prepared comparison must launch through its campaign allowance reservation.')
