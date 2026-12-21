"""Durable bounded advancement inside the existing ledger/worker, never a second scheduler."""
import fcntl,hashlib,json,time
from . import training,ornith_trial,ornith_comparison,campaign_review,codex_review
from spl_qlora_model_lab.store import canonical,digest,Conflict
VERSION='LEGION_TRAINING_CAMPAIGN_V1'
GRANITE='lab_785e83352f2047c138c0fac3c8426632'
COMPARISON='lab_8398e7219e197d8b0c817b850565b827'
ORNITH='lab_1a37f09892c86a961ca16cdb134ecb62'
TERMINAL={'completed','failed','cancelled','stopped','blocked','needs_reconciliation'}

def get(c,cid):
 initial=c.ledger.get('training_campaign',cid)
 with c.ledger._connect() as db:row=db.execute("SELECT body FROM events WHERE run_id=? AND event='CAMPAIGN_STATE' ORDER BY seq DESC LIMIT 1",(cid,)).fetchone()
 return json.loads(row[0]) if row else initial

def save(c,state,**patch):
 value={**state,**patch};value.pop('updated_at',None)
 if {k:v for k,v in state.items() if k!='updated_at'}==value:return state
 value['updated_at']=time.time()
 with c.ledger.transaction() as db:c.ledger._event(db,state['id'],'CAMPAIGN_STATE',value)
 return value

def usage(c,cid):
 with c.ledger._connect() as db:rows=[json.loads(r[0]) for r in db.execute("SELECT body FROM events WHERE run_id=? AND event='CAMPAIGN_RESERVED'",(cid,))]
 totals={k:0 for k in ('cycles','loads','updates','records','responses','reviews','diagnoses')}
 for r in rows:
  for k,v in r['cost'].items():totals[k]+=v
 return totals

def reserved_operation(c,job_id):
 with c.ledger._connect() as db:return bool(db.execute("SELECT 1 FROM events WHERE event='CAMPAIGN_RESERVED' AND json_extract(body,'$.job_id')=?",(job_id,)).fetchone())

def dispatch(c,s,key,op,args,cost=None):
 cost=cost or {};request='campaign-'+s['id']+'-'+key;actor=s['actor'];jid='lab_'+hashlib.sha256((actor+'\0'+request).encode()).hexdigest()[:32]
 reservation={'key':key,'job_id':jid,'operation':op,'arguments':args,'cost':cost,'request_id':request,'actor':actor}
 with c.ledger.transaction() as db:
  rows=[json.loads(r[0]) for r in db.execute("SELECT body FROM events WHERE run_id=? AND event='CAMPAIGN_RESERVED'",(s['id'],))];prior=next((r for r in rows if r['key']==key),None)
  if prior:
   if prior!=reservation:raise Conflict('Reserved campaign intent differs; reconcile before dispatch')
  else:
   for k,v in cost.items():
    if k not in s['allowance'] or type(v) is not int or v<0 or sum(r['cost'].get(k,0) for r in rows)+v>s['allowance'][k]:raise Conflict('Campaign allowance exhausted: '+k)
   c.ledger._event(db,s['id'],'CAMPAIGN_RESERVED',reservation)
 # An interruption here leaves a durable intent; the exact same request id resumes queueing, never a new job.
 return c.queue(op,args,actor,request)

def create(c,worker,actor):
 grant=c.ledger.get('campaign_authorization',VERSION+':'+worker)
 if grant['worker']!=worker or grant['authorization']!='Joe 2026-11-02 bounded autonomous campaign':raise ValueError('Scoped campaign authorization missing')
 cid='lab_'+digest({'authorization':grant,'worker':worker})[:32]
 try:return get(c,cid)
 except KeyError:pass
 granite=worker=='granite-amd';state={'id':cid,'schema':VERSION,'canonical_campaign':'MAPPING_PENDING','worker':worker,'model':'Granite' if granite else 'Ornith','actor':actor,'authorization_sha256':digest(grant),'authorization':grant['authorization'],'allowance':grant['allowance'],'phase':'Prepared','cycle':0 if granite else 1,'run_id':GRANITE if granite else ORNITH,'comparison_id':COMPARISON if granite else None,'baseline_run_id':GRANITE if granite else ORNITH,'baseline_comparison_id':COMPARISON if granite else None,'intent':'run','next_action':'Review saved Granite evidence' if granite else 'Check Jupiter availability','direction':'Diagnose saved answers before choosing more training.' if granite else 'Run the saved 16-lesson trial, then compare answers.','experiment':{'observed_problem':'Three comparable pairs remained incorrect and one incomplete' if granite else 'No measured before/after answer quality for the saved Ornith trial','hypothesis':'Diagnose saved execution and prompts before selecting another experiment' if granite else 'The admitted16-lesson mixed-skills trial may improve the four frozen development answers','primary_change':'No new model work; initial diagnostic panel' if granite else 'Four optimizer updates on the saved16-lesson trial configuration','success_criteria':'At least one improved comparable pair, no regression, valid matched conditions, no unresolved material correctness objection','regression_criteria':'Any previously correct answer becoming incorrect rejects the candidate; incomplete or uncertain answers do not count as correct','evaluation_scope':'Four frozen development questions, eight responses maximum; no protected-set or general-quality claim','possible_results':{'improved':'Retain candidate for this development scope; do not promote live','unchanged_or_mixed':'One evidence-based correction or justified pause','invalid_or_failed':'Retain baseline and reconcile; never automatically retry GPU work'}},'history':[],'retained_single_review':'lab_818d2fb27d0b076ef436537527a9c09d' if granite else None,'created_at':time.time(),'updated_at':time.time(),'blocker':None,'protected_evaluation':'No protected final-test set; no general model promotion authorized.'}
 c.ledger.put('training_campaign',cid,state);return state

def capabilities(s):
 terminal=s['phase'] in {'Completed','Failed'}
 active=s['phase'] not in {'Prepared','Paused','Completed','Failed'}
 return {'start':{'enabled':s['phase']=='Prepared','reason':'This campaign already started; its identity and allowance are preserved.'},
         'pause':{'enabled':active and s['intent']=='run','reason':'Pause applies after the current operation; no active campaign step to pause.'},
         'resume':{'enabled':s['phase']=='Paused' and not s.get('blocker'),'reason':s.get('blocker') or 'Only an eligible paused campaign can resume.'},
         'stop':{'enabled':not terminal and s['intent']!='stop','reason':'This campaign has stopped or reached its decision.'}}

def control(c,body,actor):
 if not isinstance(body,dict) or set(body)!={'campaign_id','action'} or body['action'] not in {'start','pause','stop','resume'}:raise ValueError('Choose a supported campaign action')
 with (c.state/'campaign-advance.lock').open('a') as lock:
  fcntl.flock(lock,fcntl.LOCK_EX);s=get(c,body['campaign_id']);action=body['action']
  if action=='start' and s.get('pending_next_plan'):raise ValueError('Finish the saved successor-plan authorization; do not restart the prior campaign.')
  if action=='start' and s['phase']!='Prepared':return project_one(c,s)
  if not capabilities(s)[action]['enabled']:
   if action in {'pause','stop'}:return project_one(c,s)
   raise ValueError(capabilities(s)[action]['reason'])
  if action=='resume' and s.get('resume_checkpoint'):
   t=training_view(c,s)
   if not t['ready']:raise ValueError('A fresh worker preflight is required before restoring this checkpoint.')
   j=dispatch(c,s,'cycle-'+str(s['cycle'])+'-resume-'+s['resume_checkpoint'],'training_resume_exact',{'run_id':s['run_id'],'configuration_sha256':t['configuration_sha256'],'checkpoint':s['resume_checkpoint']},{'loads':1})
   s=save(c,s,training_job=j['id'],resume_checkpoint=None,resuming_from_checkpoint=True,resume_requested_at=time.time(),stop_job=None,intent='run',phase='Training',blocker=None)
  elif action in {'start','resume'}:s=save(c,s,intent='run',phase=s.get('resume_phase') or ('Reviewing' if s['worker']=='granite-amd' else 'Checking'),blocker=None)
  elif action=='stop' and s['phase'] in {'Prepared','Paused'}:s=save(c,s,intent='stop',phase='Completed',direction='Campaign stopped. Saved work and remaining allowance are retained.',next_action='Review saved results; no new work will start.')
  else:s=save(c,s,intent='pause' if action=='pause' else 'stop',direction='Pause requested after this operation.' if action=='pause' else 'Stop requested; owned execution must reach its supported safe boundary.')
  with c.ledger.transaction() as db:c.ledger._event(db,s['id'],'CAMPAIGN_CONTROL',{'actor':actor,'action':action,'at':time.time()})
 return project_one(c,s)

def comparison(c,s):return ornith_comparison.resolve(c,training.status(c)['workers'],s['comparison_id'])

def training_view(c,s):
 if s['worker']=='jupiter':
  t=ornith_trial.project(c);r=t.get('raw') or {};return {'state':t['status'],'ready':t['can_start'] or t.get('can_resume',False),'blockers':t['blockers']+t['availability_blockers'],'observed_at':t['observed_at'],'step':r.get('step',0),'owned_process_alive':r.get('owned_process_alive'),'publication':r.get('publication'),'result':r.get('result'),'raw':r,'configuration_sha256':t['configuration_sha256']}
 st=training.status(c);w=next(w for w in st['workers'] if w['id']=='granite-amd');r=next((r for r in w.get('managed',{}).get('runs',[]) if r['run_id']==s['run_id']),{})
 p=c.ledger.get('granite_training_plan',s['run_id']);return {'state':r.get('state','unknown'),'ready':w['runtime_ready'] and not w['stale'],'blockers':[] if w['runtime_ready'] and not w['stale'] else ['Granite needs a current worker readiness check'],'observed_at':w.get('observed_at'),'step':r.get('step',0),'owned_process_alive':(r.get('process_observation') or {}).get('owned_process_alive'),'publication':r.get('checkpoints',[]),'raw':r,'configuration_sha256':p['configuration_sha256']}

def diagnostics(c,s):
 try:return c.ledger.get('campaign_diagnostic_evidence',s['worker'])
 except KeyError:
  if s['worker']=='jupiter':
   p=ornith_trial.plan(c,s['run_id']);return {'selected_training_ids':[q['id'] for q in p['lessons']],'configuration_sha256':p['configuration_sha256'],'recipe':p['spec'],'training_split':'train only; frozen accepted118 compatible IDs; development excluded','template':'Native comparison enable_thinking=False, full question/environment; original model then saved adapter, matched greedy160-token generation','native_execution':'Current trial results and publication are required before comparison preparation'}
  raise ValueError('Granite rendered-prompt/adapter evidence must be imported before diagnosis')

def reviewer_available(c,rid):
 for plan in c.ledger.list('campaign_review_plan'):
  if plan['id']!=rid and campaign_review.current(c,plan['id'])['state'] in {'queued','launching','reviewing','unknown'}:return False
 # Standalone reviews share the same authenticated executor, but never this campaign's budget.
 path=c.state/'codex-reviews.json'
 if path.exists():
  for r in json.loads(path.read_text()).get('runs',[]):
   if r.get('state') in {'launching','reviewing','saving','unknown'}:return False
 return True

def start_reviewer(c,s,panel,role):
 rid='lab_'+digest({'panel':panel['id'],'role':role})[:32];payload=panel['inputs'][role];p={'id':rid,'panel_id':panel['id'],'campaign_id':s['id'],'role':role,'input':payload,'input_sha256':codex_review.sha(payload)}
 c.ledger.put('campaign_review_plan',rid,p)
 job=dispatch(c,s,'panel-'+str(s['cycle'])+'-'+role,'campaign_review_run',{'review_id':rid,'input_sha256':p['input_sha256']},{'reviews':1} if role!='D' else {'diagnoses':1})
 return rid,job

def operation_failure(c,s,key):
 job=operation_state(c,c.inspect(s[key]));return job if job['state'] in {'failed','blocked','needs_reconciliation','canceled'} else None

def operation_state(c,job):
 # A retained late acknowledgement reconciles the same command. It never queues
 # another command or rewrites the original controller timeout receipt.
 if job['state']!='needs_reconciliation':return job
 try:
  result=c.ledger.get('lab_worker_result',job['id']);dispatch=c.ledger.get('lab_worker_dispatch',job['id'])
 except KeyError:return job
 if result['job_id']!=job['id'] or result['operation']!=dispatch['operation'] or result['outcome']!='completed':return job
 c.ledger.put('campaign_operation_reconciliation',job['id'],{'id':job['id'],'original_state':job['state'],'worker_result':result,'scope':'Late acknowledgement of the same owned command; original receipt retained; no redispatch'})
 return {**job,'state':'completed'}

def pause_failure(c,s,message):return save(c,s,phase='Paused',blocker=message,next_action='Reconcile the retained attempt; no automatic retry',resume_phase=s['phase'])

def boundary(c,s,resume_phase):
 stopped=s['intent']=='stop'
 return save(c,s,phase='Completed' if stopped else 'Paused',resume_phase=resume_phase,active_review=None,blocker=None,next_action='Review saved evidence; no further work will start.' if stopped else 'Resume the remaining authorized campaign',direction='Campaign stopped at a supported boundary.' if stopped else 'Campaign paused at a supported boundary.')

def advance_one(c,s):
 if s['phase']=='Paused' and s['intent']=='run' and s.get('resume_phase')=='Comparing' and s.get('blocker')=='Comparison preparation: needs_reconciliation' and s.get('comparison_prepare'):
  job=c.inspect(s['comparison_prepare'])
  if job['state']=='needs_reconciliation' and operation_state(c,job)['state']=='completed':return save(c,s,phase='Comparing',blocker=None,next_action='Continue the same prepared comparison after its confirmed acknowledgement')
 if s['phase'] in {'Prepared','Completed','Paused','Failed'}:return s
 if s.get('intent') in {'pause','stop'} and s['phase'] in {'Checking','Reviewing','Diagnosing','Validating correction','Next experiment','Waiting'} and not s.get('active_review'):
  return boundary(c,s,s['phase'])
 if s['intent']=='stop':
  for key in ['training_job','comparison_job','comparison_prepare']:
   if not s.get(key):continue
   job=c.inspect(s[key])
   if job['state']=='queued':
    stopped=c.control(job['id'],'cancel',s['actor'])
    if all(t.get('attempt',0)==0 for t in stopped['tasks']):return boundary(c,s,s['phase'])
 if s['intent']=='stop' and s.get('active_review'):
  r=campaign_review.current(c,s['active_review'])
  if r['state'] in {'completed','failed'}:return boundary(c,s,s['phase'])
  if not s.get('stop_job'):
   j=dispatch(c,s,'cancel-'+s['active_review'],'campaign_review_cancel',{'review_id':s['active_review']});return save(c,s,stop_job=j['id'],next_action='Wait for the owned Codex process to exit')
  stop=c.inspect(s['stop_job'])
  if stop['state']=='completed' and any(x.get('result',{}).get('no_native_record') for x in stop.get('receipts',[])):return boundary(c,s,s['phase'])
  return s
 phase=s['phase'];cycle=s['cycle']
 if phase=='Waiting':
  if time.time()<s.get('recheck_after',0):return s
  return save(c,s,phase=s['resume_phase'],blocker=None)
 if phase=='Checking':
  t=training_view(c,s)
  if not t['ready']:return save(c,s,phase='Waiting',resume_phase='Checking',blocker='; '.join(t['blockers']) or 'Worker unavailable',next_action='Recheck worker readiness automatically',recheck_after=time.time()+60)
  # Freeze hypothesis and success/regression conditions before resource reservation.
  c.ledger.put('campaign_experiment',s['id']+':'+str(cycle),{'id':s['id']+':'+str(cycle),'campaign_id':s['id'],'cycle':cycle,'run_id':s['run_id'],'configuration_sha256':t['configuration_sha256'],'experiment':s['experiment'],'expected':{'loads':2,'updates':4,'records':16,'responses':8,'review_calls':3}})
  # The original saved Ornith plan is cycle1, never an extra cycle.
  j=dispatch(c,s,'cycle-'+str(cycle)+'-training','training_launch',{'run_id':s['run_id'],'configuration_sha256':t['configuration_sha256']},{'cycles':1,'loads':1,'updates':4,'records':16})
  return save(c,s,phase='Training',training_job=j['id'],next_action='Save checkpoints and publish the completed trial')
 if phase=='Training':
  t=training_view(c,s);failed=operation_failure(c,s,'training_job')
  if s.get('resuming_from_checkpoint') and t['state'] in {'paused','stopped'}:
   j=c.inspect(s['training_job'])
   if j['state'] in {'queued','running'} or t.get('observed_at',0)<=s.get('resume_requested_at',0):return s
  if t['state']=='completed':return save(c,s,phase='Saving',next_action='Verify checkpoint publication before comparison')
  if s['intent'] in {'pause','stop'} and t['state'] in {'paused','stopped'} and t.get('owned_process_alive') is False:
   checkpoints=t['raw'].get('checkpoints',[]);checkpoint=t['raw'].get('latest_checkpoint') or next((x['id'] for x in reversed(checkpoints) if x['id'].startswith('checkpoint-') and x.get('local_retained') is not False),None)
   if s['intent']=='stop':return boundary(c,s,'Training')
   if not checkpoint:return pause_failure(c,s,'Trainer stopped, but no recovery checkpoint has been reported.')
   return save(c,s,phase='Paused',resume_phase='Training',resume_checkpoint=checkpoint,blocker=None,next_action='Resume from the saved checkpoint; completed updates will not repeat.')
  if failed or t['state'] in {'failed','blocked','stopped','paused','needs_reconciliation'}:return pause_failure(c,s,'Training requires reconciliation: '+(failed['state'] if failed else t['state']))
  if s['intent'] in {'pause','stop'} and t.get('owned_process_alive') and not s.get('stop_job'):
   j=dispatch(c,s,'cycle-'+str(cycle)+'-'+s['intent'],'training_pause' if s['intent']=='pause' else 'training_stop',{'run_id':s['run_id']});return save(c,s,stop_job=j['id'],next_action='Wait for the owned trainer to save and exit')
  return s
 if phase=='Saving':
  t=training_view(c,s);pub=t['publication'];published=bool(pub and (pub.get('status')=='VERIFIED' if isinstance(pub,dict) else all(p.get('nas') for p in pub) and len(pub)>=5))
  if not published:return s
  if s['intent']!='run':return boundary(c,s,'Saving')
  op='ornith_comparison_prepare' if s['worker']=='jupiter' else 'campaign_comparison_prepare';args={'run_id':s['run_id']} if s['worker']=='jupiter' else {'campaign_id':s['id']}
  j=dispatch(c,s,'cycle-'+str(cycle)+'-compare-prepare',op,args)
  return save(c,s,phase='Comparing',comparison_prepare=j['id'],comparison_id=j['id'],next_action='Generate eight matched development answers')
 if phase=='Comparing':
  if s.get('comparison_prepare'):
   j=operation_state(c,c.inspect(s['comparison_prepare']))
   if j['state'] in {'queued','running'}:return s
   if j['state']!='completed':return pause_failure(c,s,'Comparison preparation: '+j['state'])
  cmp=comparison(c,s)
  if not s.get('comparison_job'):
   if s['intent']!='run':return boundary(c,s,'Comparing')
   if not cmp['ready']:return save(c,s,blocker=cmp['requirement'],next_action='Wait for current worker availability; no inference dispatched')
   j=dispatch(c,s,'cycle-'+str(cycle)+'-comparison','comparison_start',{'run_id':cmp['plan_id'],'configuration_sha256':cmp['configuration_sha256']},{'loads':1,'responses':8})
   return save(c,s,comparison_job=j['id'],blocker=None,next_action='Save answers, then run three independent reviews')
  failed=operation_failure(c,s,'comparison_job')
  if cmp['state'] in {'completed','failed','cancelled','stopped'}:
   if s['worker']=='jupiter':
    # Native completion precedes supervisor exit and verified publication. Its
    # lightweight heartbeat has counts, not the answer payload. Wait for import.
    if not cmp['publication'] or (cmp.get('process_observation') or {}).get('owned_process_alive') is not False:return save(c,s,next_action='Wait for saved answers and their verified archive')
    if cmp.get('can_collect'):
     j=dispatch(c,s,'cycle-'+str(cycle)+'-collect','ornith_comparison_collect',{'run_id':cmp['plan_id']})
     if j['state'] in {'blocked','failed','needs_reconciliation'}:return pause_failure(c,s,'Saved answer import needs reconciliation: '+j['state'])
     if j['state']!='completed':return s
     cmp=comparison(c,s)
   if not any(r[side].get('answer') for r in cmp['rows'] for side in ['before','after']):return pause_failure(c,s,'No saved responses. Inspect the failed comparison; no automatic model retry.')
   if not cmp['publication'] or not all(p.get('nas') for p in cmp['publication']):return s
   if s['intent']!='run':return boundary(c,s,'Reviewing')
   return save(c,s,phase='Reviewing',next_action='Three independent Codex reviewers assess saved evidence',comparison_execution_state=cmp['state'])
  if failed:return pause_failure(c,s,'Comparison dispatch requires reconciliation: '+failed['state'])
  if s['intent']=='stop' and cmp.get('can_cancel') and not s.get('stop_job'):
   j=dispatch(c,s,'cycle-'+str(cycle)+'-cancel','comparison_cancel',{'run_id':cmp['plan_id'],'configuration_sha256':cmp['configuration_sha256']});return save(c,s,stop_job=j['id'])
  return s
 if phase=='Reviewing':
  cmp=comparison(c,s);panel=campaign_review.prepare_panel(c,cmp,s,cycle,diagnostics(c,s));records={}
  if s.get('panel_id')!=panel['id']:s=save(c,s,panel_id=panel['id'],active_review=None)
  for role in 'ABC':
   rid='lab_'+digest({'panel':panel['id'],'role':role})[:32]
   try:r=campaign_review.effective_result(c,rid)
   except KeyError:r=None
   if r:
    if r['state']!='completed':return pause_failure(c,s,'Reviewer '+role+' failed. Saved output retained; no automatic repeat.')
    records[role]=r['result'];continue
   if s.get('active_review')==rid:
    jobs=[x for x in c.ledger.list('lab_operation') if x['operation']=='campaign_review_run' and x['arguments']['review_id']==rid]
    if jobs and c.inspect(jobs[-1]['id'])['state'] in {'failed','blocked','needs_reconciliation'}:return pause_failure(c,s,'Reviewer dispatch requires reconciliation; accepted invocation is never replayed')
    return s
   if s['intent']!='run':return boundary(c,s,'Reviewing')
   if not reviewer_available(c,rid):return save(c,s,next_action='Wait for the existing Codex reviewer to finish; no duplicate invocation')
   rid,j=start_reviewer(c,s,panel,role);return save(c,s,panel_id=panel['id'],active_review=rid,next_action='Complete the three independent reviews')
  decision=campaign_review.correction_outcome(c,s,panel,records,campaign_review.adjudicate(panel,records),cmp);c.ledger.put('campaign_decision',panel['id'],{'id':panel['id'],'campaign_id':s['id'],'cycle':cycle,'decision':decision,'input_hashes':{k:records[k]['input_sha256'] for k in records}})
  h={'cycle':cycle,'run_id':s['run_id'],'experiment':s.get('experiment'),'evaluation_revision':cmp['configuration_sha256'],'comparison_id':s['comparison_id'],'panel_id':panel['id'],'decision':decision,'at':time.time()};history=s['history'] if any(x['panel_id']==panel['id'] for x in s['history']) else s['history']+[h]
  if usage(c,s['id'])['cycles']>=s['allowance']['cycles']:
   return save(c,s,phase='Completed',history=history,decision=decision,active_review=None,next_action='Review the final decision; no more cycles are authorized',direction=decision['reason'],blocker=None)
  if decision['candidate_accepted']:return save(c,s,phase='Completed',history=history,decision=decision,active_review=None,next_action='Retain this candidate; broader quality remains unmeasured',direction=decision['reason'],blocker=None)
  return save(c,s,phase='Diagnosing',history=history,decision=decision,active_review=None,next_action='Check one evidence-based correction proposal',direction=decision['reason'])
 if phase=='Diagnosing':
  panel=c.ledger.get('campaign_panel',s['panel_id']);rid='lab_'+digest({'panel':panel['id'],'role':'D'})[:32]
  try:r=campaign_review.effective_result(c,rid)
  except KeyError:r=None
  if r:
   if s['intent']!='run':return boundary(c,s,'Diagnosing')
   if r['state']!='completed':return pause_failure(c,s,'Correction proposal failed; original evidence and allowance retained')
   return save(c,s,phase='Validating correction',proposal=r['result']['assessment'],active_review=None,next_action='Validate the proposed change before any model work')
  if s.get('active_review')==rid:
   jobs=[x for x in c.ledger.list('lab_operation') if x['operation']=='campaign_review_run' and x['arguments']['review_id']==rid]
   if jobs and c.inspect(jobs[-1]['id'])['state'] in {'failed','blocked','needs_reconciliation'}:return pause_failure(c,s,'Diagnosis dispatch needs reconciliation; no automatic invocation retry')
   return s
  if not reviewer_available(c,rid):return save(c,s,next_action='Wait for the current reviewer before the bounded diagnosis')
  proposal={**panel['inputs']['C'],'role':'D','panel_findings':{role:campaign_review.effective_result(c,'lab_'+digest({'panel':panel['id'],'role':role})[:32])['result']['assessment'] for role in 'ABC'},'decision':s['decision'],'allowed_corrections':{'prompt_contract':'Evaluation system instruction only, all frozen question/context/targets unchanged, same greedy generation bounds on both versions','training_selection':'At most16 already admitted, compatible training records, numerical training recipe unchanged','no_other_changes':True}}
  panel={**panel,'inputs':{**panel['inputs'],'D':proposal}};rid,j=start_reviewer(c,s,panel,'D');return save(c,s,active_review=rid)
 if phase=='Validating correction':
  from .campaign_candidates import validate_candidate
  result=validate_candidate(c,s)
  validation_version='prompt-arms-v3' if s['worker']=='jupiter' else 'provenance-v2'
  validation_id=s['panel_id']+':'+validation_version
  c.ledger.put('campaign_candidate_validation',validation_id,{'id':validation_id,'campaign_id':s['id'],'cycle':cycle,'validation_version':validation_version,**result})
  if not result['valid']:return pause_failure(c,s,result['reason'])
  if usage(c,s['id'])['cycles']>=s['allowance']['cycles']:return save(c,s,phase='Completed',next_action='Campaign allowance used; review the recorded decision',blocker='No further cycles authorized')
  return save(c,s,phase='Next experiment',candidate=result,next_action='Execute the validated, bounded next experiment')
 if phase=='Next experiment':
  candidate=s['candidate'];n=cycle+1
  if candidate['kind']=='prompt_contract':
   experiment={'observed_problem':s['decision']['reason'],'hypothesis':candidate['hypothesis'],'primary_change':'Same saved checkpoint; current versus candidate evaluation instruction' if candidate.get('comparison_kind')=='same_checkpoint_prompt_ab' else 'Evaluation system instruction only; frozen questions/context and generation settings retained','success_criteria':candidate['criteria']['success_criteria'],'regression_criteria':candidate['criteria']['regression_criteria'],'baseline_source':s['comparison_id'],'candidate_sha256':candidate['candidate_sha256'],'possible_results':s['experiment']['possible_results']}
   c.ledger.put('campaign_experiment',s['id']+':'+str(n),{'id':s['id']+':'+str(n),'campaign_id':s['id'],'cycle':n,'experiment':experiment,'expected':{'loads':1,'updates':0,'records':0,'responses':8,'review_calls':3}})
   j=dispatch(c,s,'cycle-'+str(n)+'-candidate-prepare','campaign_comparison_prepare',{'campaign_id':s['id']},{'cycles':1})
   return save(c,s,cycle=n,experiment=experiment,phase='Comparing',comparison_prepare=j['id'],comparison_id=j['id'],comparison_job=None,active_review=None,stop_job=None,direction=candidate['hypothesis'],blocker=None)
  return pause_failure(c,s,'The proposed correction requires an unsupported native configuration; no model work was dispatched')
 return s

def tick(c):
 with (c.state/'campaign-advance.lock').open('a') as lock:
  try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BlockingIOError:return
  for initial in c.ledger.list('training_campaign'):
   s=get(c,initial['id'])
   try:
    advance_one(c,s)
    try:
     from .campaign_reporting import record
     record(c,get(c,s['id']))
     from .studio_benchmarks import ensure
     ensure(c)
    except Exception as exc:
     (c.state/'campaign-report-error.json').write_text(canonical({'at':time.time(),'campaign_id':s['id'],'source':'report-card projection','error':type(exc).__name__}))
   except Exception as e:
    # Preserve the exact stage and dispatch identity; one host must not stop the other.
    code=str(e)[:220] if isinstance(e,(ValueError,AssertionError,Conflict)) else type(e).__name__
    pause_failure(c,s,'Campaign advancement needs reconciliation: '+code)

def actual_usage(c,s):
 """Observed execution, separate from conservative pre-dispatch reservations."""
 total={'loads_confirmed':0,'updates':0,'responses_attempted':0,'responses_saved':0,'review_invocations':0,'diagnosis_invocations':0,'unresolved_operations':0}
 with c.ledger._connect() as db:rows=[json.loads(r[0]) for r in db.execute("SELECT body FROM events WHERE run_id=? AND event='CAMPAIGN_RESERVED'",(s['id'],))]
 for row in rows:
  op=row['operation'];args=row['arguments']
  try:
   if op=='training_launch':
    v=training_view(c,{**s,'run_id':args['run_id']});raw=v['raw'];steps=v['step'];total['updates']+=steps
    if steps>0:total['loads_confirmed']+=1
    elif v['state'] not in {'prepared','blocked','review'}:total['unresolved_operations']+=1
   elif op=='training_resume_exact':
    job=c.inspect(row['job_id']);t=training_view(c,{**s,'run_id':args['run_id']});events=t['raw'].get('events',[])
    loaded=any(e.get('event') in {'model_loaded','model_load_completed'} and e.get('at',0)>=job['created_at'] for e in events)
    total['loads_confirmed']+=int(loaded)
    if not loaded and job['state'] not in {'blocked','failed','canceled'}:total['unresolved_operations']+=1
   elif op=='comparison_start':
    v=comparison(c,{**s,'comparison_id':args['run_id']});raw=v['advanced']['native'];events=raw.get('events',[])
    answers=[r[side] for r in v['rows'] for side in ['before','after']]
    total['responses_saved']+=sum(bool(a.get('answer')) for a in answers)
    total['responses_attempted']+=sum(a.get('state') not in {'not_attempted','pending','waiting'} and bool(a.get('started_at') or a.get('at') or a.get('answer')) for a in answers)
    if any(a.get('answer') for a in answers) or any(e.get('event') in {'model_load_completed','adapter_loaded'} for e in events):total['loads_confirmed']+=1
    elif v['state'] not in {'prepared','blocked'}:total['unresolved_operations']+=1
   elif op=='campaign_review_run':
    v=campaign_review.current(c,args['review_id']);p=c.ledger.get('campaign_review_plan',args['review_id']);finished=v.get('finished')
    count=finished['invocations'] if finished else 1 if any(e.get('event')=='review_started' for e in v.get('events',[])) else 0
    total['diagnosis_invocations' if p['role']=='D' else 'review_invocations']+=count
    if v['state']=='unknown':total['unresolved_operations']+=1
  except (KeyError,ValueError,TypeError):total['unresolved_operations']+=1
 return total

def project_one(c,s):
 from .campaign_reporting import latest as report_card
 u=usage(c,s['id']);out={**s,'actual':actual_usage(c,s),'reserved':u,'remaining':{k:v-u[k] for k,v in s['allowance'].items()},'observation':'unknown','progress':None,'your_action':'None','activity':s['direction'],'reviewers':[],'controls':capabilities(s),'report_card':report_card(c,s['id'])}
 activities={'Prepared':'Ready to start the approved campaign','Checking':'Checking worker availability','Saving':'Verifying saved results','Reviewing':'Reviewing saved answers','Diagnosing':'Choosing the smallest useful correction','Validating correction':'Checking the proposed correction','Next experiment':'Preparing the next comparison'}
 if s['phase'] in activities:out['activity']=activities[s['phase']]
 if s['intent']=='run' and s['direction'].startswith(('Pause requested','Stop requested')):out['direction']='Continuing the approved campaign from its saved progress.'
 try:
  if not s.get('decision') and s.get('retained_single_review'):
   previous=codex_review.current(c,comparison(c,{**s,'comparison_id':s['baseline_comparison_id']}))
   if previous.get('id')==s['retained_single_review'] and previous.get('codex_summary'):
    out['prior_quality']={**previous['codex_summary'],'review_id':previous['id'],'label':'Retained single review; new panel pending'}
 except (KeyError,ValueError,TypeError,AssertionError):pass
 try:
  if s['phase'] in {'Checking','Training','Saving','Waiting'}:
   t=training_view(c,s);activity=s['next_action']
   if s['phase']=='Training':
    activity=t['raw'].get('activity') or {'checking':'Checking worker availability','prepared':'Starting the owned trainer' if t['owned_process_alive'] else 'Waiting for launch acknowledgement','starting':'Starting the owned trainer','loading':'Loading the model','running':'Training update '+str(t['step'])+' of 4','saving':'Saving checkpoint','unknown':'Execution status unknown; reconciling the accepted launch','completed':'Training complete; checking saved results'}.get(t['state'],'Last recorded state: '+t['state'])
   out.update(observed_at=t['observed_at'],progress={'completed':t['step'],'total':4,'unit':'optimizer updates'},activity=activity,execution_state=t['state'],process_alive=t['owned_process_alive'])
  elif s['phase']=='Comparing':
   cmp=comparison(c,s);out.update(observed_at=cmp.get('observed_at'),progress={'completed':cmp['completed_answers'],'total':8,'unit':'saved responses'},activity=cmp['activity'],execution_state=cmp['state'],process_alive=(cmp.get('process_observation') or {}).get('owned_process_alive'))
  if s.get('panel_id'):
   for role in 'ABC':
    r=campaign_review.current(c,'lab_'+digest({'panel':s['panel_id'],'role':role})[:32]);out['reviewers'].append({'role':role,**r})
   if s['phase']=='Reviewing':out['progress']={'completed':sum(r['state']=='completed' for r in out['reviewers']),'total':3,'unit':'reviewers'}
  if s.get('active_review'):
   r=campaign_review.current(c,s['active_review']);out.update(activity=r['activity'],observed_at=r.get('observed_at'),execution_state=r['state'],process_alive=(r.get('process_observation') or {}).get('owned_process_alive'))
 except (KeyError,ValueError,TypeError,AssertionError):out['observation_error']='Current stage observation unavailable; retained campaign is unchanged'
 if s['phase']=='Paused':out['your_action']='Read the diagnostic findings' if s.get('artifact_audit') else s['blocker'] or 'Resume when ready';out['activity']='Campaign paused'
 if s['phase']=='Waiting':out['activity']='Waiting for GPU';out['your_action']='None; readiness is checked automatically'
 if s['phase']=='Completed':out['activity']='Campaign complete';out['your_action']='Read the recorded conclusion'
 if s['phase']=='Next experiment':out['direction']='The correction passed its required checks. The next bounded experiment is being prepared.'
 from .campaign_next import project as next_plan
 out['next_plan']=next_plan(c,s['id'])
 out['decision_required']=s['phase']=='Paused' or (s['phase']=='Completed' and out['remaining']['cycles']==0)
 out['display_phase']='Stopping' if s['intent']=='stop' and s['phase'] not in {'Completed','Paused','Prepared'} else 'Pausing' if s['intent']=='pause' and s['phase'] not in {'Completed','Paused','Prepared'} else 'Stopped' if s['phase']=='Completed' and s['intent']=='stop' else s['phase']
 out['activity_type']={'Training':'GPU training','Comparing':'Generating answers','Reviewing':'Codex review','Diagnosing':'Correction planning','Validating correction':'Preparing','Next experiment':'Preparing'}.get(s['phase'],out['display_phase'])
 out['observation']='fresh' if out.get('observed_at') and time.time()-out['observed_at']<=35 else 'not_current'
 return out

def project(c):
 states=[get(c,p['id']) for p in c.ledger.list('training_campaign')]
 states=[s for s in states if not s.get('pending_next_plan') or s.get('active_next_plan')]
 parents={s.get('parent_campaign') for s in states}
 return [project_one(c,s) for s in states if s['id'] not in parents]
