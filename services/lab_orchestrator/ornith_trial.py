"""Ornith trial review/preparation in the existing ledger and outbound worker."""
import json,time,hashlib
from pathlib import Path
from private_workers.jupiter.trial_v1 import contract
from private_workers.jupiter.trial_v1.common import require,Refused,digest
from . import jupiter_managed as managed,outbound_worker,jupiter_qualification as qualification
ROOT=Path(__file__).resolve().parents[2]/'private_workers/jupiter'
ACCEPTANCE_SHA='e95c13cc4fe1756220477df8f9190d0fca49828639939fd030b9527032ff05aa'
CURRICULUM_SHA='c0a96ed011237d139c36c44857b0466bc88a3bde91168e82791470082dbe61f2'

def pinned(name,sha):
 raw=(ROOT/name).read_bytes();require(hashlib.sha256(raw).hexdigest()==sha,'TRIAL_EVIDENCE_IDENTITY_CHANGED');return json.loads(raw)
def acceptance(c):
 proof=pinned('training_acceptance.json',ACCEPTANCE_SHA)
 rows=[x for x in c.ledger.list('jupiter_qualification_result') if x['run_id']==contract.QUALIFICATION_RUN and x['result']==proof['result'] and x['publication']['manifest_sha256']==proof['manifest_sha256']]
 return {'verified':bool(rows),'label':'Training and recovery verified' if rows else 'Qualification evidence needs reconciliation','qualification_run':contract.QUALIFICATION_RUN,'publication_sha256':proof['manifest_sha256'],'scope':'Two model loads, two updates and complete-state recovery passed. Answer quality and longer-run capacity remain unmeasured.'}
def curriculum():return pinned('trial-curriculum.json',CURRICULUM_SHA)
def plan(c,rid=None):
 rows=[p for p in c.ledger.list(managed.PLAN_KIND) if p.get('trial')]
 return next((p for p in rows if p['id']==rid),None) if rid else max(rows,key=lambda p:c.ledger.run(p['id'])['created']) if rows else None

def review(c,task,op):
 require(acceptance(c)['verified'],'RECONCILE_PUBLISHED_QUALIFICATION')
 cfg=managed.settings(c);spec=contract.build_spec(task['run_id'],'ornith_nf4',cfg);sha=contract.validate(spec,cfg,dispatch=False)
 from private_workers.jupiter.trial_v1.engine import next_order
 lessons=curriculum()['lessons'];require([x['id'] for x in lessons]==next_order(contract.pins()['selected_ids'],1729,0)[:16],'TRIAL_LESSON_ORDER_CHANGED')
 p={'id':task['run_id'],'worker':'jupiter','actor':op['actor'],'installation_id':cfg['installation_id'],'settings':cfg,'trial':True,'spec':spec,'configuration_sha256':sha,'lessons':lessons,'curriculum_sha256':CURRICULUM_SHA,'qualification':False}
 c.ledger.put(managed.PLAN_KIND,p['id'],p)
 return {'outcome':'completed','code':'ORNITH_TRIAL_REVIEW_SAVED_NO_EXECUTION','run_id':p['id'],'configuration_sha256':sha,'training_started':False,'inference_started':False}

def live(c,p):
 require(acceptance(c)['verified'],'RECONCILE_PUBLISHED_QUALIFICATION');cfg=managed.settings(c);require(cfg==p['settings'],'REVIEWED_SETTINGS_CHANGED');contract.validate(p['spec'],cfg,dispatch=False)
 w=outbound_worker.observation(c);require(w.get('connectivity')=='online' and not w.get('stale'),'JUPITER_AGENT_OFFLINE')
 t=w.get('runtime',{}).get('managed_trial',{});require(t.get('source_sha256')==contract.source_identity(),'ORNITH_TRIAL_HOOK_NOT_INSTALLED')
 require(not any(r.get('state')=='UNKNOWN' for r in t.get('runs',[])),'AMBIGUOUS_OWNED_PROCESS_RECONCILE');return cfg,w,t

def dispatch(c,task,op):
 try:
  args=op['arguments'];p=plan(c,args['run_id']);require(p is not None,'TRIAL_REVIEW_REQUIRED');require(args.get('configuration_sha256',p['configuration_sha256'])==p['configuration_sha256'],'REVIEWED_CONFIGURATION_MISMATCH')
  cfg,w,t=live(c,p);operation=op['operation'];rows=[r for r in t.get('runs',[]) if r.get('job_id')==p['id']];raw=rows[0] if rows else None
  if operation=='ornith_trial_prepare':
   require(not raw or raw['state']=='PREPARED','TRIAL_ALREADY_ATTEMPTED');remote={'spec':p['spec'],'configuration_sha256':p['configuration_sha256']}
  elif operation in {'training_launch','training_resume_exact'}:
   qualification.availability(c,w)
   require(not any(r.get('owned_process_alive') for key in ['managed_trial','managed_qualification'] for r in w.get('runtime',{}).get(key,{}).get('runs',[])),'OWNED_ALLOCATION_BUSY')
   require(raw and raw['state']==('PREPARED' if operation=='training_launch' else 'PAUSED') and raw.get('owned_process_alive') is False,'TRIAL_PREPARE_OR_CONFIRMED_PAUSE_REQUIRED')
   prior=[d for d in c.ledger.list('lab_worker_dispatch') if d['operation']==operation and (d['arguments'].get('run_id')==p['id'] or d['arguments'].get('spec',{}).get('job_id')==p['id'])]
   require(not prior or all(d['job_id']==task['run_id'] for d in prior),'PRIOR_DISPATCH_RECONCILE_NO_RETRY')
   now=time.time();grant={'schema':'LEGION_ORNITH_TRIAL_GRANT_V1','job_id':p['id'],'configuration_sha256':p['configuration_sha256'],'installation_id':cfg['installation_id'],'actor':op['actor'],'authorized_at':now,'expires_at':now+3600,'available':True,'gpu_uuid':contract.GPU_UUID,'loads_max':2,'updates_max':4,'records_max':16}
   contract.validate_grant(grant,p['spec'],cfg)
   remote={'spec':p['spec'],'configuration_sha256':p['configuration_sha256'],'authorization':grant} if operation=='training_launch' else {**args,'authorization':grant}
  else:remote=args
  expected={'job_id':task['run_id'],'operation':operation,'arguments':remote,'installation_id':cfg['installation_id']}
  try:old=c.ledger.get('lab_worker_dispatch',task['run_id'])
  except KeyError:old=None
  if old:
   # The first durable grant owns retries; do not mint a differing launch intent.
   require(old['operation']==operation and old['installation_id']==cfg['installation_id'],'DISPATCH_IDENTITY_CONFLICT')
  else:c.reserve(task);c.ledger.put('lab_worker_dispatch',task['run_id'],expected)
  return managed.wait_for_result(c,task['run_id'],operation,timeout_seconds=60)
 except (FileNotFoundError,Refused) as e:return managed.blocked(str(e) if isinstance(e,Refused) else 'TRIAL_SETTINGS_UNAVAILABLE')

def project(c):
 accepted=acceptance(c);p=plan(c);w=outbound_worker.observation(c);t=w.get('runtime',{}).get('managed_trial',{});rows=t.get('runs',[]);raw=next((r for r in rows if p and r.get('job_id')==p['id']),None)
 status=raw.get('state','REVIEW').lower() if raw else 'review';blockers=[]
 if p:
  try:live(c,p)
  except (FileNotFoundError,Refused) as e:blockers.append(str(e) if isinstance(e,Refused) else 'TRIAL_SETTINGS_UNAVAILABLE')
 else:blockers.append('TRIAL_REVIEW_NOT_SAVED')
 jobs=[c.inspect(o['id']) for o in c.ledger.list('lab_operation') if o['operation']=='ornith_trial_prepare' and p and o['arguments'].get('run_id')==p['id']];prep=jobs[-1] if jobs else None
 if status=='review' and prep:
  status='preparing' if prep['state'] in {'queued','running'} else 'blocked' if prep['state'] in {'failed','blocked','needs_reconciliation'} else status
  if status=='blocked':blockers.append(prep['receipts'][0]['result'].get('code','PREPARATION_NEEDS_RECONCILIATION') if prep['receipts'] else 'PREPARATION_NEEDS_RECONCILIATION')
 launches=[c.inspect(o['id']) for o in c.ledger.list('lab_operation') if o['operation'] in {'training_launch','training_resume_exact'} and p and o['arguments'].get('run_id')==p['id']];launch=max(launches,key=lambda j:j['updated_at']) if launches else None
 if status in {'prepared','paused'} and launch and not raw.get('owned_process_alive'):
  if launch['state'] in {'queued','running'}:status='checking'
  elif launch['state'] in {'blocked','failed','needs_reconciliation'}:
   status='blocked' if launch['state']!='needs_reconciliation' else 'unknown'
   blockers.append(launch['receipts'][0]['result'].get('code','LAUNCH_NEEDS_RECONCILIATION') if launch['receipts'] else 'LAUNCH_NEEDS_RECONCILIATION')
 if raw and raw.get('owned_process_alive') and (w.get('stale') or w.get('connectivity')!='online'):status='unknown'
 availability=[]
 try:qualification.availability(c,w)
 except (Refused,KeyError) as e:availability.append(str(e))
 return {'acceptance':accepted,'plan_id':p['id'] if p else None,'configuration_sha256':p['configuration_sha256'] if p else None,'status':status,'observed_at':w.get('observed_at'),'raw':raw,'preparation':prep,'launch':launch,'blockers':blockers,'availability_blockers':availability,'connected':w.get('connectivity')=='online' and not w.get('stale'),'hook_installed':t.get('source_sha256')==contract.source_identity(),'can_prepare':bool(p and accepted['verified'] and not blockers and status=='review' and not prep),'can_start':bool(not blockers and not availability and status=='prepared'),'can_resume':bool(not blockers and not availability and status=='paused' and raw and raw.get('owned_process_alive') is False and raw.get('latest_checkpoint') and not any(o['operation']=='training_resume_exact' and o['arguments'].get('run_id')==p['id'] for o in c.ledger.list('lab_operation'))),'lessons':p['lessons'] if p else curriculum()['lessons'],'spec':p['spec'] if p else None,'limits':{'updates':4,'records':16,'sequence_length':512,'batch_size':1,'gradient_accumulation':4,'minimum_free_vram_gib':19,'minimum_free_local_disk_gib':8,'load_seconds':600,'update_seconds':180,'checkpoint_seconds':120,'automatic_retries':0},'outputs':['A separate LoRA adapter; original model weights stay unchanged.','Four complete checkpoints, including optimizer, scheduler, RNG and data position.','Recorded training loss, timings, bounded logs and resource observations.','Hash-verified completed artifacts on the existing NAS.'],'comparison':{'state':'waiting_for_trial','questions':curriculum()['development_questions'],'question_count':4,'response_count':8,'training_updates':0,'automatic':False,'review_with_codex':'Separate review of saved before/after answers using the existing Codex workflow; no answers are sent during preparation.'},'review_href':'/training#ornith-trial','qualification_href':'/training#setup?worker=jupiter','preparation_starts_training':False,'quality_status':'Not evaluated'}


def status_input(trial):
 """Bounded presentation evidence shared by the page and activity rail. No liveness invention."""
 keys=('status','observed_at','connected','can_start','can_prepare','blockers','availability_blockers','plan_id')
 v={k:trial.get(k) for k in keys};raw=trial.get('raw') or {}
 v['raw']={k:raw.get(k) for k in ('state','owned_process_alive','training_started','step','elapsed_seconds','latest_checkpoint','code','attempt','updated_at')}
 v['raw']['metrics_history']=[{k:m.get(k) for k in ('step','at')} for m in raw.get('metrics_history',[])][-4:]
 v['raw']['events']=[{k:e.get(k) for k in ('at','code','step')} for e in raw.get('events',[])][-12:]
 v['raw']['result']={'trial_complete':bool((raw.get('result') or {}).get('trial_complete'))}
 for key in ('preparation','launch'):
  row=trial.get(key) or {};v[key]={k:row.get(k) for k in ('state','updated_at','id')}
 return v
