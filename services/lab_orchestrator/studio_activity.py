"""Bounded read model over existing Studio/ledger evidence. No scheduling or remote shell."""
import hashlib,json,time
from .studio_execution import redact
from .ornith_trial import status_input
ACTIVE={'loading','running','comparing','saving','starting','launching','checking','stopping','reviewing'}
TERMINAL={'completed','failed','cancelled','stopped','paused','blocked'}
JOB_FRESH_SECONDS=35  # Existing10s collection +15s UI polling; no expiry extension for old running state.

def liveness(state,observation,progress,*,now=None,process_alive=None,fresh_seconds=JOB_FRESH_SECONDS):
 now=time.time() if now is None else now
 if state in TERMINAL:return {'state':state,'confirmed_alive':False,'observation_fresh':bool(observation and now-observation<=fresh_seconds),'last_confirmed_state':state,'progress_age_seconds':max(0,now-progress) if progress else None}
 fresh=bool(observation and now-observation<=fresh_seconds)
 return {'state':'unknown' if state in (ACTIVE-{'checking'}) and (not fresh or process_alive is not True) else state,'confirmed_alive':fresh and process_alive is True,'observation_fresh':fresh,'last_confirmed_state':state,'progress_age_seconds':max(0,now-progress) if progress else None}

def bounded_logs(logs, maximum=256):
 # Fair per-session selection: a busy newer reviewer must not evict every log
 # from an older training session. Retain actual output tails first, then recent
 # structured events, with an explicit response-level omission notice.
 groups={}
 for item in logs:groups.setdefault(item['job_id'],[]).append(item)
 queues=[]
 for items in groups.values():
  tails=[x for x in items if 'output' in x['source'].lower() or 'tail' in x['source'].lower()]
  rest=[x for x in reversed(items) if x not in tails]
  queues.append(tails+rest)
 chosen=[]
 while len(chosen)<maximum and any(queues):
  for queue in queues:
   if queue and len(chosen)<maximum:chosen.append(queue.pop(0))
 ids={x['id'] for x in chosen}
 return [x for x in logs if x['id'] in ids]

def project(c,state,comparisons):
 now=time.time();runner=c.status()['worker'];workers={w['id']:w for w in state['workers']};registry={h['id']:h for h in state['registry']['hosts']};jobs=[];logs=[]
 def log(job,machine,channel,source,text,at=None,received=None,key=None,notice=None):
  if not text or not str(text).strip():return
  original_length=len(str(text));text=redact(text)
  if original_length>24000:notice=(notice or '')+' Source block truncated to the last24000characters.'
  key=key or hashlib.sha256((job+'\0'+source+'\0'+str(at)+'\0'+text).encode()).hexdigest()[:24]
  logs.append({'id':key,'job_id':job,'machine':machine,'channel':channel,'source':source,'event_at':at,'received_at':received,'timestamp_scope':'recorded event' if at else 'Event time not recorded','text':text,'notice':notice})
 def add_job(id,machine,kind,title,phase,activity,observed=None,progress=None,alive=None,attempt=None,completed=None,total=None,href='#overview',next_action='Review activity',**extra):
  threshold=extra.pop('fresh_seconds',JOB_FRESH_SECONDS);live=liveness(phase,observed,progress,now=now,process_alive=alive,fresh_seconds=threshold)
  job={'id':id,'machine':machine,'kind':kind,'title':title,'activity':activity,'state':live['state'],'last_confirmed_state':live['last_confirmed_state'],'confirmed_alive':live['confirmed_alive'],'observation_fresh':live['observation_fresh'],'fresh_seconds':threshold,'process_observed_at':observed,'last_progress_at':progress,'attempt':attempt,'completed':completed,'total':total,'href':href,'next_action':next_action,**extra}
  jobs.append(job);return job
 def publications(run,machine,parent):
  parent_title=next(j['title'] for j in jobs if j['id']==parent);parent_href=next(j['href'] for j in jobs if j['id']==parent)
  for cp in run.get('checkpoints',[]) or run.get('publication',[]):
   if cp['id']!='run':
    add_job(parent+'/'+cp['id']+'/checkpoint',machine,'checkpoint',parent_title+' · '+cp['id']+' saved','completed','Checkpoint save recorded; publication is tracked separately',progress=cp.get('saved_at'),href=parent_href,next_action='View checkpoint',parent_id=parent,primary=False)
    log(parent+'/'+cp['id']+'/checkpoint',machine,'worker','Checkpoint manifest',cp['id']+' · saved · '+str(cp.get('manifest_sha256','identity not reported')),cp.get('saved_at'),None,key=parent+':'+cp['id']+':saved')
   nas=cp.get('nas');id=parent+'/'+cp['id']+'/publication';phase='completed' if nas else 'queued';progress=nas.get('verified_at') if nas else None
   p=c.state/(parent+'-'+cp['id']+'-nas.json');transfer=json.loads(p.read_text()) if p.exists() else {}
   if not nas and transfer.get('status'):phase='blocked'
   add_job(id,'nas','publication',parent_title+' · '+('Run archive' if cp['id']=='run' else cp['id']+' archive'),phase,'Verified on NAS' if nas else 'Publication needs attention' if phase=='blocked' else 'Awaiting verified NAS publication',progress=progress,href=parent_href,next_action='View artifacts',parent_id=parent,primary=False)
   if nas:log(id,'nas','transfers','Verified NAS publication',f"{cp['id']} · manifest verified · {nas.get('manifest_sha256','hash not recorded')}",nas.get('verified_at'),None,key=id)
   elif transfer:log(id,'nas','transfers','Artifact publisher','Pending transfer\n'+json.dumps(transfer,indent=2),received=p.stat().st_mtime,key=id)
 for run in state['runs']:
  if run.get('historical'):continue
  worker=workers[run.get('worker','granite-amd')];ex=run['execution'];phase=ex['phase'];obs=run.get('observed_at');progress=max((m['at'] for m in run.get('metrics',[]) if m.get('at')),default=None)
  # Training1.0 never emitted an owned PID observation. Online telemetry is not process liveness.
  proc=run.get('process_observation') or ex.get('process_observation',{});alive=proc.get('owned_process_alive');observed=proc.get('observed_at') if proc else None
  updates=run.get('summary',{}).get('updates_performed');total=1 if run.get('recovery') else run.get('recipe',{}).get('steps_max')
  add_job(run['run_id'],worker['id'],'training',run.get('summary',{}).get('run_type','Training run'),phase,ex['activity'],observed,progress,alive,run.get('attempt'),updates,total,href='#review?run='+run['run_id'],next_action='View results' if phase=='completed' else 'View run',primary=True,last_recorded_at=run.get('updated_at'),last_confirmed_alive_at=run.get('last_confirmed_alive_at') or (observed if alive else None),process_note='Owned-process observation was not captured by this historical trainer' if not proc else '')
  for block in ex.get('console',[]):
   channel='controller' if block['source'].startswith('Controller') else 'trainer'
   at=block['at'] if block.get('timestamp_kind')=='recorded' else None
   log(run['run_id'],worker['id'] if channel=='trainer' else 'legion',channel,block['source'],block['text'],at,obs,key=run['run_id']+':'+block['id'],notice=block.get('timestamp_kind'))
  publications(run,worker['id'],run['run_id'])
 for cmp in comparisons:
  machine=cmp.get('worker','granite-amd');raw=cmp['advanced']['native'];proc=cmp.get('process_observation',{});phase=cmp['state'];obs=cmp.get('observed_at');jobobs=proc.get('observed_at');alive=proc.get('owned_process_alive')
  # Process observations are consumed only as recently as controller collection.
  if jobobs and obs:jobobs=min(jobobs,obs)
  title='Ornith answer comparison' if machine=='jupiter' else 'Corrected Granite comparison' if cmp.get('corrected') else 'Granite answer comparison';fail=cmp.get('failure');activity=fail['cause'] if fail else cmp.get('activity') or 'Review before launching'
  current=add_job(cmp['plan_id'],machine,'evaluation',title,phase,activity,jobobs,cmp.get('last_progress_at'),alive,(raw.get('attempts') or [{}])[-1].get('attempt'),cmp.get('completed_answers'),cmp.get('total_answers'),href='#evaluation?comparison='+cmp['plan_id'],next_action='Review corrected comparison' if phase=='prepared' and cmp.get('corrected') else 'View error' if fail else 'View comparison',primary=True,can_cancel=cmp.get('can_cancel',False),configuration_sha256=cmp['configuration_sha256'],supersedes=cmp.get('supersedes'),last_recorded_at=raw.get('updated_at'),last_confirmed_alive_at=proc.get('last_confirmed_alive_at'),last_confirmed_state=raw.get('state',phase),superseded_by=cmp.get('successor'))
  index=next((i for i,q in enumerate(cmp['advanced']['config']['questions']) if q['id']==raw.get('current_question_id')),None)
  if index is not None and raw.get('current_side') in {'before','after'}:
   current['current_response']=index+1+(len(cmp['advanced']['config']['questions']) if raw['current_side']=='after' else 0)
   current['response_total']=cmp['total_answers']
  current['last_confirmed_activity']=raw.get('activity') or activity
  for index,e in enumerate(cmp.get('events',[])):log(cmp['plan_id'],machine,'trainer',e.get('source','Evaluation events'),e.get('event','Event').replace('_',' ')+' · '+json.dumps({k:v for k,v in e.items() if k not in {'event','at','source','sequence'}}),e.get('at'),obs,key=cmp['plan_id']+':event:'+str(e.get('sequence',index)))
  info=raw.get('log_info',{});notice='Retained tail, up to12000bytes; line emission timestamps were not captured.'
  if info.get('tail_offset',0)>0:notice+=' Earlier bytes omitted by the bounded tail.'
  log(cmp['plan_id'],machine,'trainer','Evaluation process · retained output',cmp.get('log_tail'),None,obs,key=cmp['plan_id']+':trainer-tail',notice=notice)
  if logs and logs[-1]['id']==cmp['plan_id']+':trainer-tail':logs[-1]['file_identity']=info
  if fail:log(cmp['plan_id'],machine,'trainer','Supervisor',fail['cause']+'\n'+json.dumps(fail['details'],indent=2),next((a['receipt'].get('finished_at') for a in reversed(raw.get('attempts',[])) if a.get('receipt')),None),obs,key=cmp['plan_id']+':failure')
  if proc:log(cmp['plan_id'],machine,'worker','Worker process observation',json.dumps(proc,indent=2),proc.get('observed_at'),obs,key=cmp['plan_id']+':process',notice='Owned PID observation, not a progress event')
  publications(cmp,machine,cmp['plan_id'])
 trial=state.get('ornith_trial',{});raw=trial.get('raw') or {}
 if trial.get('plan_id'):
  rid=trial['plan_id'];obs=workers['jupiter'].get('observed_at');phase=trial['status'];phase='prepared' if phase=='review' else 'checking' if phase=='preparing' else phase
  add_job(rid,'jupiter','training','Ornith 16-lesson trial',phase,'Review before preparation' if trial['status']=='review' else 'Files prepared; training not started' if phase=='prepared' else 'Recorded trial state: '+phase,obs,max((m.get('at',0) for m in raw.get('metrics_history',[])),default=None),raw.get('owned_process_alive'),attempt=raw.get('attempt'),trial_status_input=status_input(trial),completed=raw.get('step',0),total=4,href='#ornith-trial',next_action='Prepare training trial' if trial['status']=='review' else 'View trial',primary=True)
  for event in raw.get('events',[]):
   log(rid,'jupiter','trainer','Ornith trial event',event.get('code','Event')+' · '+json.dumps({k:v for k,v in event.items() if k not in {'at','code'}}),event.get('at'),obs,key=rid+':event:'+str(event.get('at')))
  log(rid,'jupiter','trainer','Ornith retained output',raw.get('log_tail'),received=obs,key=rid+':output')
  if (raw.get('publication') or {}).get('status')=='VERIFIED':publications({'publication':[{'id':'run','nas':raw['publication']}]},'jupiter',rid)
 q=state.get('jupiter_qualification')
 if q:
  raw=q.get('run') or {};phase={'RUNNING':'running','STARTING':'starting','PAUSED':'paused','COMPLETED':'completed','FAILED':'failed','UNKNOWN':'unknown','CANCELLED':'cancelled'}.get(raw.get('state'),'prepared');obs=workers['jupiter'].get('observed_at');progress=raw.get('last_progress_at') or max((m.get('at',0) for m in raw.get('metrics_history',[])),default=None)
  process_at=raw.get('process_observed_at') or (obs if type(raw.get('owned_process_alive')) is bool else None)
  view=q.get('presentation',{});phase={'waiting':phase if phase in {'paused','completed','failed','cancelled','unknown'} else 'prepared','running':'running','failed':'failed','complete':'completed'}.get(view.get('status'),phase)
  add_job(q['run_id'],'jupiter','qualification','Ornith qualification test',phase,view.get('detail','Waiting for qualification checks'),process_at,progress,raw.get('owned_process_alive'),completed=raw.get('step'),total=2,href='#setup?worker=jupiter',next_action=view.get('next_action','View qualification'),primary=True,blockers=q.get('blockers',[]))
  for event in raw.get('events',[]):log(q['run_id'],'jupiter','trainer','Native qualification event',event.get('code','Event')+' · '+json.dumps({k:v for k,v in event.items() if k not in {'at','code'}}),event.get('at'),obs)
  if raw.get('logs'):log(q['run_id'],'jupiter','trainer','Jupiter retained output',str(raw['logs']),received=obs,key=q['run_id']+':trainer-tail')
  if raw:log(q['run_id'],'jupiter','worker','Native agent · owned journal',json.dumps(raw,indent=2),raw.get('updated_at'),obs,key=q['run_id']+':journal')
 # Codex reviews run on the existing Legion host executor, separately from GPU generation.
 for review in state.get('codex_reviews',[]):
  proc=review.get('process_observation',{});rid=review['id'];related=next(v['plan_id'] for v in comparisons if v.get('codex_review',{}).get('id')==rid);phase=review['state'];last_progress=max((e['at'] for e in review['events'] if e['event']=='response_review_validated'),default=None)
  add_job(rid,'legion','codex_review','Codex answer review',phase,review.get('activity') or 'Ready to review saved responses',observed=proc.get('observed_at'),progress=last_progress,alive=proc.get('owned_process_alive'),completed=review['completed'],total=review['total'],href='#evaluation?comparison='+related,next_action='View Codex review',primary=True,last_recorded_at=last_progress or review.get('prepared_at'),last_confirmed_state=review.get('last_confirmed_state',phase),last_confirmed_alive_at=proc.get('last_confirmed_alive_at'))
  for e in review.get('events',[]):log(rid,'legion','trainer','Codex review executor',e['event'].replace('_',' ')+' · '+json.dumps({k:v for k,v in e.items() if k not in {'at','sequence','event','source'}}),e['at'],review.get('observed_at'),key=rid+':review-event:'+str(e['sequence']))
  if review['dispatch']:
   j=review['dispatch'];log(rid,'legion','controller','Codex review dispatch',j['state']+' · request '+j['id'],j['updated_at'],review.get('observed_at'),key=rid+':dispatch')
  if review.get('publication'):publications({'publication':review['publication']},'legion',rid)
 # Existing controller tasks are distinct from GPU execution and native results.
 controller_jobs=[c.inspect(o['id']) for o in c.ledger.list('lab_operation')[-64:]][::-1]
 for task in controller_jobs:
  op=task['operation']
  if op in {'codex_review_run','campaign_review_run'}:continue  # Its dispatch receipt is already attached to the single review activity.
  args=task['arguments'];machine='jupiter' if op.startswith('jupiter_') else 'rpi3' if op in {'synthetic_canary','native_development','studio_answer_benchmark'} else 'legion';native=args.get('run_id') or (task['id'] if 'prepare' in op else None);title=('Native saved-answer check' if op=='studio_answer_benchmark' else 'Jupiter status check' if op=='jupiter_qualification_collect' else 'Prepare Codex review bundle' if op=='codex_review_prepare' else op.replace('_',' ').capitalize());href='#evaluation?comparison='+native if native and (op.startswith('comparison') or op=='codex_review_prepare') else '#review?run='+native if native and op.startswith('training') else '#setup?worker=jupiter' if machine=='jupiter' else '#resources'
  if op in {'native_development','studio_answer_benchmark'}:href='#benchmarks'
  phase=task['state'];reconciled=None
  if phase=='needs_reconciliation':
   try:reconciled=c.ledger.get('campaign_operation_reconciliation',task['id'])
   except KeyError:pass
   if reconciled and reconciled['worker_result']['job_id']==task['id'] and reconciled['worker_result']['outcome']=='completed':phase='completed'
  phase='unknown' if phase=='needs_reconciliation' else 'cancelled' if phase=='canceled' else phase
  if op in {'inventory','training_catalog','studio_evidence','jupiter_telemetry','training_observe'} and phase in TERMINAL:continue
  kind='native_validation' if op in {'native_development','studio_answer_benchmark'} else 'observation' if op=='jupiter_qualification_collect' else 'preparation' if 'prepare' in op else 'dispatch' if op in {'training_launch','comparison_start'} else 'controller'
  add_job('controller:'+task['id'],machine,kind,title,phase,'Controller request '+phase+'; native execution is tracked separately' if kind=='dispatch' else 'Status collection completed; GPU qualification is tracked separately.' if kind=='observation' and phase=='completed' else title+' · '+phase,observed=runner.get('at') if machine=='legion' and runner.get('job_id')==task['id'] else None,alive=runner['state']=='available' and machine=='legion' and runner.get('job_id')==task['id'],fresh_seconds=20,href=href,next_action='View retained request',primary=False,parent_id=native,last_recorded_at=task['updated_at'])
  log('controller:'+task['id'],'legion','controller','Controller dispatch',title+' · '+phase+'\n'+json.dumps({'id':task['id'],'arguments':args,'receipts':task['receipts'],'reconciliation':reconciled},indent=2),task['updated_at'],now,key=task['id']+':controller')
  if logs and logs[-1]['id']==task['id']+':controller':logs[-1]['target_machine']=next((j['machine'] for j in jobs if j['id']==native),machine);logs[-1]['related_job_id']=native
 # Campaign execution reuses the same native jobs and observations, never a duplicate GPU spinner.
 for campaign in state.get('campaigns',[]):
  for p in c.ledger.list('campaign_review_plan'):
   if p['campaign_id']!=campaign['id']:continue
   from .campaign_review import current
   r=current(c,p['id']);proc=r.get('process_observation') or {};at=proc.get('observed_at')
   add_job(p['id'],'legion','correction_planning' if p['role']=='D' else 'codex_review',campaign['model']+(' · correction planning' if p['role']=='D' else ' · reviewer '+p['role']),r['state'],('Planning correction' if p['role']=='D' and r['state'] not in {'completed','failed','unknown'} else 'Correction planning '+r['state'] if p['role']=='D' else r['activity']),at,max((e['at'] for e in r.get('events',[])),default=None),proc.get('owned_process_alive'),completed=1 if r['state']=='completed' else 0,total=1,href='#overview',next_action=campaign['next_action'],primary=campaign.get('active_review')==p['id'],last_recorded_at=r.get('updated_at'))
   for e in r.get('events',[]):log(p['id'],'legion','review','Correction planning' if p['role']=='D' else 'Campaign reviewer '+p['role'],json.dumps(e),e.get('at'),at,key=p['id']+':'+str(e.get('sequence')))
   recovery=(r.get('result') or {}).get('validation_recovery')
   if recovery:log(p['id'],'legion','controller','Saved review validation recovered','The exact saved assessment was revalidated. Original failure retained; no new Codex invocation.',recovery.get('at'),at,key=p['id']+':validation-recovered')
   try:decision=c.ledger.get('campaign_decision',p['panel_id'])
   except KeyError:decision=None
   if decision:log(p['id'],'legion','controller','Recorded campaign decision',json.dumps(decision['decision'],indent=2),received=at,key=p['id']+':decision')
   for cp in r.get('checkpoints',[]):
    if cp.get('nas'):log(p['id'],'nas','publication','Verified reviewer archive',json.dumps(cp['nas']),cp['nas'].get('verified_at'),at,key=p['id']+':nas')
 # Machine contact and process liveness are deliberately independent.
 machines=[]
 for id,label,host in [('granite-amd','Granite · AMD','granite-amd'),('jupiter','Jupiter · RTX3090','jupiter'),('nas','NAS','curriculum'),('legion','Legion controller','legion'),('rpi3','Synthetic lab','rpi3'),('spljudge','SPLJudge','curriculum')]:
  worker=workers.get(id);at=worker.get('observed_at') if worker else None;connected=bool(worker and worker.get('connectivity')=='online' and not worker.get('stale'))
  machine={'id':id,'label':label,'address':registry.get(host,{}).get('ip'),'contact_at':at,'contact_fresh_seconds':45 if id=='jupiter' else 120,'connected':connected,'status':'Online' if connected else 'Contact unavailable' if worker else 'No live observation source','source':'Existing worker observation' if worker else 'Existing publication receipts' if id=='nas' else 'Existing controller records','logs_available':any(l['machine']==id or l.get('target_machine')==id for l in logs)}
  if id=='legion':
   machine.update(connected=True,contact_at=now,status='Controller reachable',runner_observed_at=runner.get('at'),runner_state=runner['state'],source='This authenticated controller response; worker heartbeat separate')
  if id=='jupiter':machine['readiness']='Qualification: '+(q or {}).get('presentation',{}).get('label','Waiting');machine['hook_status']=worker.get('managed_hook',{}).get('status','Not observed')
  if id=='nas':machine['status']='Publication receipts available · transfer liveness not reported'
  if id in {'rpi3','spljudge'}:machine['status']='No current job-process feed; retained records only' if machine['logs_available'] else 'Observation source unavailable'
  machines.append(machine)
 for item in logs:
  native=next((j for j in jobs if j['id']==item['job_id']),None)
  if native and native.get('parent_id') and native['kind'] in {'publication','checkpoint'}:item['related_job_id']=native['parent_id']
  item['scope']='Related controller request' if item['channel']=='controller' and item.get('related_job_id') else 'Job output'
  item['attempt']=native.get('attempt') if native and item['channel']!='controller' else None
 for job in jobs:
  job['notify']=job['kind'] in {'training','evaluation','qualification','checkpoint','publication','codex_review','correction_planning'}
  job['last_log_at']=max((l['event_at'] for l in logs if (l['job_id']==job['id'] or l.get('related_job_id')==job['id']) and l['event_at'] and l['source']!='Worker process observation'),default=None)
  job['last_log_received_at']=max((l['received_at'] for l in logs if l['job_id']==job['id'] and l['received_at']),default=None)
 active=[j for j in jobs if (j.get('primary') and not j.get('superseded_by')) or j['confirmed_alive'] or j['state']=='queued']
 priorities={'loading':0,'running':0,'comparing':0,'reviewing':0,'saving':0,'starting':0,'checking':0,'queued':0,'unknown':1,'prepared':2,'failed':4,'blocked':4,'completed':4,'cancelled':4,'paused':4}
 active.sort(key=lambda j:(5 if j['kind']=='qualification' and j['state']=='prepared' else priorities.get(j['state'],5),-(j.get('last_recorded_at') or 0)))
 primary=active[0] if active else None
 # A superseded, unstarted plan must not displace a campaign's final result.
 if state.get('campaigns') and not any(j['state'] in ACTIVE|{'unknown','queued'} for j in jobs):
  latest=max(state['campaigns'],key=lambda s:s.get('updated_at',0));rid=latest.get('active_review') or latest.get('comparison_id') or latest.get('run_id')
  primary=next((j for j in jobs if j['id']==rid),primary)
 counts={'running':sum(j['confirmed_alive'] and j['state'] in ACTIVE for j in jobs),'queued':sum(j['state']=='queued' for j in jobs),'unknown':sum(j['state']=='unknown' for j in jobs),'attention':sum(bool(s.get('decision_required')) for s in state.get('campaigns',[])) or sum(j['state'] in {'failed','unknown','blocked'} and j.get('primary',False) and not j.get('superseded_by') for j in jobs)}
 return {'campaigns':[{k:s.get(k) for k in ['id','model','worker','phase','activity','execution_state','observed_at','next_action','your_action','run_id','comparison_id','active_review']} for s in state.get('campaigns',[])],'generated_at':now,'poll_interval_seconds':15,'collection_interval_seconds':10,'collection_backoff_max_seconds':60,'job_fresh_seconds':JOB_FRESH_SECONDS,'controller_heartbeat_fresh_seconds':20,'machines':machines,'jobs':jobs[-128:],'logs':bounded_logs(logs),'counts':counts,'primary_id':primary['id'] if primary else None,'log_blocks_truncated':len(logs)>256,'retention':'Latest128activity rows and256redacted source blocks shared across sessions; output tails and recent events retained first. Earlier blocks may be omitted. Existing native/controller stores remain authoritative','sources_notice':'Worker online does not establish job liveness. Untimestamped tails replace the source block on each poll; no invented line times.'}
