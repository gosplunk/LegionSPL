"""Ornith development comparison over the existing outbound journal and review contracts."""
import hashlib,json,time
from pathlib import PureWindowsPath
from . import ornith_trial, jupiter_managed, outbound_worker, jupiter_qualification,transport
from private_workers.jupiter.trial_v1 import comparison as native,contract
from private_workers.jupiter.trial_v1.common import require,digest,Refused
KIND='ornith_comparison_plan'
NAS='/srv/ai-storage/data/legionspl/curriculum/reports/legion-orchestrator-20261027/training-control-20261028/jupiter-readiness-20261029/training-trials/'
def plan(c,rid):return next((p for p in c.ledger.list(KIND) if p['id']==rid),None)
def raw(c,p):
 cached=next((x for x in c.ledger.list('ornith_comparison_result') if x['id']==p['id']),None)
 if cached:return cached['native']
 w=outbound_worker.observation(c);return next((r for r in w.get('runtime',{}).get('ornith_comparisons',[]) if r['run_id']==p['id']),p['initial'])
def prepare(c,task,op):
 t=ornith_trial.plan(c,op['arguments']['run_id']);require(t is not None,'TRIAL_NOT_FOUND');cfg,w,_=ornith_trial.live(c,t)
 run=next((x for x in w['runtime']['managed_trial']['runs'] if x.get('job_id')==t['id']),{})
 require(run.get('state')=='COMPLETED' and run.get('owned_process_alive') is False and run.get('result',{}).get('trial_complete') and (run.get('publication') or {}).get('status')=='VERIFIED','COMPLETED_PUBLISHED_TRIAL_REQUIRED')
 cp=run['result']['attempts'][-1]['checkpoint_manifest_sha256'];spec=native.build_spec(task['run_id'],t['spec'],cp)
 p={'id':task['run_id'],'trial_id':t['id'],'config':spec,'configuration_sha256':digest(spec),'initial':{'run_id':task['run_id'],'state':'prepared','activity':'Prepared comparison; no inference has run.','completed_answers':0}}
 c.ledger.put(KIND,p['id'],p);return send(c,task,'ornith_comparison_prepare',{'spec':spec,'configuration_sha256':p['configuration_sha256']},cfg)
def send(c,task,op,args,cfg):
 expected={'job_id':task['run_id'],'operation':op,'arguments':args,'installation_id':cfg['installation_id']}
 try:old=c.ledger.get('lab_worker_dispatch',task['run_id'])
 except KeyError:old=None
 if old:require(old==expected,'DISPATCH_IDENTITY_CONFLICT')
 else:c.reserve(task);c.ledger.put('lab_worker_dispatch',task['run_id'],expected)
 return jupiter_managed.wait_for_result(c,task['run_id'],op,timeout_seconds=60)
def dispatch(c,task,op):
 p=plan(c,op['arguments']['run_id']);require(p and p['configuration_sha256']==op['arguments']['configuration_sha256'],'COMPARISON_REVIEW_CHANGED');cfg,w,_=ornith_trial.live(c,ornith_trial.plan(c,p['trial_id']));jupiter_qualification.availability(c,w)
 prior=[x for x in c.ledger.list('lab_worker_dispatch') if x['operation']=='comparison_start' and x['arguments'].get('run_id')==p['id']]
 require(not prior or all(x['job_id']==task['run_id'] for x in prior),'PRIOR_DISPATCH_RECONCILE_NO_RETRY')
 if prior:return jupiter_managed.wait_for_result(c,task['run_id'],op['operation'],timeout_seconds=60)
 require(raw(c,p)['state']=='prepared','COMPARISON_ALREADY_ATTEMPTED');now=time.time()
 grant={'schema':'ORNITH_COMPARISON_GRANT_V1','run_id':p['id'],'configuration_sha256':p['configuration_sha256'],'installation_id':cfg['installation_id'],'actor':op['actor'],'authorized_at':now,'expires_at':now+3600,'available':True,'gpu_uuid':contract.GPU_UUID,'responses_max':8,'updates_max':0}
 return send(c,task,op['operation'],{**op['arguments'],'authorization':grant},cfg)
def collect(c,task,op):
 p=plan(c,op['arguments']['run_id']);require(p is not None,'COMPARISON_NOT_FOUND');r=raw(c,p);pub=r.get('publication',{});require(pub and pub.get('status')=='VERIFIED' and r.get('owned_process_alive') is False,'CONFIRMED_EXIT_AND_PUBLICATION_REQUIRED')
 relative=p['trial_id']+'/comparisons/'+p['id'];expected=str(PureWindowsPath(contract.NAS_ROOT)/'training-trials'/p['trial_id']/'comparisons'/p['id']);require(pub['path']==expected,'PUBLICATION_PATH_MISMATCH')
 code="""import json,hashlib,sys,os
from pathlib import Path
p=Path(sys.argv[1]);assert os.path.ismount('/srv/ai-storage');sha=lambda b:hashlib.sha256(b).hexdigest();b=(p/'complete.json').read_bytes();assert sha(b)==sys.argv[2];m=json.loads(b);out={}
assert set(m['files'])=={'configuration.json','status.json','answers.json','events.json','exit.json','process-result.json'}
for n,v in m['files'].items():
 b=(p/n).read_bytes();assert len(b)<=262144 and len(b)==v['bytes'] and sha(b)==v['sha256'];out[n]=json.loads(b)
print(json.dumps(out))"""
 files=json.loads(transport.execute('curriculum',['python3','-c',code,NAS+relative,pub['manifest_sha256']],timeout=30,max_bytes=1400000))
 require(files['configuration.json']==p['config'] and files['exit.json']['completed'] is True,'COMPARISON_PUBLICATION_IDENTITY_MISMATCH')
 merged={**files['status.json'],'answers':files['answers.json'],'events':files['events.json'],'exit_code':files['exit.json']['exit_code'],'publication':pub,'owned_process_alive':False,'retained_process_output':files['process-result.json']}
 c.ledger.put('ornith_comparison_result',p['id'],{'id':p['id'],'native':merged,'manifest_sha256':pub['manifest_sha256']});return {'outcome':'completed','code':'SAVED_ANSWERS_IMPORTED_NO_INFERENCE','training_started':False,'inference_started':False}
def current(c,workers,rid):
 p=plan(c,rid)
 if not p:return None
 r=raw(c,p);w=outbound_worker.observation(c);fresh=w.get('connectivity')=='online' and not w.get('stale');state=r['state'];jobs=[c.inspect(x['id']) for x in c.ledger.list('lab_operation') if x['operation']=='comparison_start' and x['arguments']['run_id']==rid];job=jobs[-1] if jobs else None
 if state=='prepared' and job:state='checking' if job['state'] in {'queued','running'} else 'blocked' if job['state']=='blocked' else 'unknown'
 if state not in {'prepared','completed','failed','blocked'} and not fresh:state='unknown'
 reason=r.get('activity','');ready=False
 if state=='prepared' and not job:
  try:ornith_trial.live(c,ornith_trial.plan(c,p['trial_id']));jupiter_qualification.availability(c,w);ready=True
  except (Refused,FileNotFoundError) as e:reason=str(e)
 from .comparison_evidence import responses,coverage,failure
 from .studio_operator import results
 rows=responses(p['config'],{**r,'state':state})
 for row in rows:
  for side in ['before','after']:
   a=row[side];a['answer_sha256']=hashlib.sha256(a.get('answer','').encode()).hexdigest()
   for g in c.ledger.list('comparison_human_grade'):
    if g['run_id']==rid and g['question_id']==row['id'] and g['side']==side and g['answer_sha256']==a['answer_sha256'] and a['state']=='completed':a.update(correct={'correct':True,'incorrect':False,'ungraded':None}[g['grade']],grading_reason='Reviewed by '+g['actor'])
 return {'worker':'jupiter','state':state,'ready':ready,'plan_id':rid,'configuration_sha256':p['configuration_sha256'],'request_id':'ornith-compare-'+rid,'question_count':4,'before':'Ornith saved checkpoint · current prompt' if p['config'].get('comparison_kind')=='same_checkpoint_prompt_ab' else 'Ornith original parent','after':'Ornith saved checkpoint · candidate prompt' if p['config'].get('comparison_kind')=='same_checkpoint_prompt_ab' else 'Ornith after the 16-lesson trial','requirement':reason,'activity':reason,'completed_answers':r.get('completed_answers',0),'total_answers':8,'rows':rows,'coverage':coverage(rows),'failure':failure(p['config'],{**r,'state':state}),'can_cancel':False,'metrics':[],'log_tail':__import__('services.lab_orchestrator.studio_execution',fromlist=['redact']).redact('\n'.join((r.get('retained_process_output') or {}).get(k,{}).get('text','')[-6000:] for k in ['stdout','stderr'])),'events':r.get('events',[]),'last_progress_at':progress_at(r),'progress_scope':'Last recorded response-start/completion event; token progress is not reported','observed_at':w.get('observed_at'),'process_observation':{'owned_process_alive':r.get('owned_process_alive'),'observed_at':w.get('observed_at')},'result':results(rows) if state in {'completed','failed'} else None,'grading_note':'Exact reference matches only; other complete answers need review. No native searches or automatic promotion.','publication':[{'id':'run','nas':{'path':r['publication']['path'],'manifest_sha256':r['publication']['manifest_sha256']}}] if r.get('publication') else [],'can_collect':bool(r.get('publication') and not c.ledger.list('ornith_comparison_result') or r.get('publication') and not any(x['id']==rid for x in c.ledger.list('ornith_comparison_result'))),'advanced':{'config':p['config'],'native':r,'launch':job,'fresh':fresh,'generation':{'model_loads_max':1,'output_tokens':160,'wall_seconds':1800,'response_seconds':120,'training_updates':0,'same_settings_for_both_versions':True}}}
def resolve(c,workers,rid=None):
 if rid and plan(c,rid):return current(c,workers,rid)
 from .granite_comparison import current as granite
 return granite(c,workers,rid)
def start(c,body,actor):
 require(set(body)=={'plan_id','configuration_sha256','request_id'},'EXACT_REVIEW_REQUIRED');p=plan(c,body['plan_id']);require(p and body['configuration_sha256']==p['configuration_sha256'] and body['request_id']=='ornith-compare-'+p['id'],'REVIEWED_COMPARISON_CHANGED')
 v=current(c,[],p['id']);require(v['ready'] or v['advanced']['launch'],'FRESH_AVAILABILITY_REQUIRED');return c.queue('comparison_start',{'run_id':p['id'],'configuration_sha256':p['configuration_sha256']},actor,body['request_id'])
def grade(c,task,op):
 a=op['arguments'];v=current(c,[],a['run_id']);require(v and v['state'] in {'completed','failed'},'SAVED_COMPARISON_REQUIRED');row=next(r for r in v['rows'] if r['id']==a['question_id']);require(a['side'] in {'before','after'} and a['grade'] in {'correct','incorrect','ungraded'},'INVALID_GRADE');answer=row[a['side']];require(answer['state']=='completed' and answer['answer'] and answer['answer_sha256']==a['answer_sha256'],'ANSWER_CHANGED')
 c.ledger.put('comparison_human_grade',task['run_id'],{**a,'actor':op['actor'],'at':time.time()});return {'outcome':'completed','training_started':False,'inference_started':False}


def progress_at(raw):
 # Retained Windows receipts contain response starts, not per-token samples.
 return max((e['at'] for e in raw.get('events',[]) if e.get('event') in {'response_started','response_completed'} and isinstance(e.get('at'),(int,float))),default=None)
