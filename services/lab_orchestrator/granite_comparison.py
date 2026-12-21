"""Paired generation on the existing Granite control/receipt/publication machinery."""
import hashlib,json,time
from pathlib import Path
from . import transport,granite_managed
from spl_qlora_model_lab.store import canonical,Conflict
SOURCE=Path(__file__).resolve().parents[2]/'private_workers/granite_comparison_v1_1'
PACKAGE='/home/operator/legionspl-amd-worker/managed-training/comparison-packages/v1.1.1'

def call(action,**args):
 code="import sys,json;sys.path.insert(0,"+repr(PACKAGE)+");import agent\na=json.load(sys.stdin)\ntry:r=agent.command(a)\nexcept (ValueError,AssertionError,BlockingIOError,OSError) as e:\n attempted=a.get('action')=='start' and (agent.directory(a['run_id'])/'launch.json').exists()\n r={'state':'unknown' if attempted else 'blocked','activity':('Launch acknowledgement is uncertain; inspect this existing comparison before any further action.' if attempted else ('Required comparison files are unavailable.' if isinstance(e,OSError) else str(e)[:500]) or 'Comparison preflight did not pass; inspect Advanced details.'),'diagnostic':str(e)[:500]}\nprint(json.dumps(r,allow_nan=False))"
 return json.loads(transport.execute('granite-amd',['/home/operator/legionspl-amd-worker/venv/bin/python','-c',code],input_data=canonical({'action':action,**args}).encode(),timeout=35 if action!='prepare' else 90))

def install():
 files={n:(SOURCE/n).read_text() for n in ['agent.py','trainer.py','supervisor.py','grader.py']};files['package.json']=canonical({n:hashlib.sha256(s.encode()).hexdigest() for n,s in files.items()})
 code="""import json,hashlib
from pathlib import Path
v=json.load(__import__('sys').stdin);p=Path('/home/operator/legionspl-amd-worker/managed-training/comparison-packages/v1.1.1');p.mkdir(parents=True,exist_ok=True)
for n,s in v.items():
 assert n in {'agent.py','trainer.py','supervisor.py','grader.py','package.json'};f=p/n
 if f.exists():assert f.read_text()==s,'Installed comparison package differs; use a new version'
 else:f.write_text(s)
print(json.dumps({'installed':str(p)}))"""
 return transport.python('granite-amd',code,payload=files,timeout=25)

# The exact frozen development members are fetched, hash-checked, and never admitted to training.
DEVELOPMENT_READ="import json,hashlib\nfrom pathlib import Path\nr=Path('/srv/ai-storage/data/legionspl/curriculum/releases/curriculum-0.3.2-20261026');sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest();assert sha(r/'release.json')=='60c64edb215ab8f1de5db5b011656800dc2a3826f6557ed6d210c119e8b6d47c';m=json.loads((r/'release.json').read_text())\nfor n in ['records/catalog.jsonl','records/model.jsonl']:assert sha(r/n)==m['files'][n]\ncatalog=[json.loads(x) for x in (r/'records/catalog.jsonl').read_text().splitlines()];models={x['id']:x for x in [json.loads(l) for l in (r/'records/model.jsonl').read_text().splitlines()]};rows=[]\nfor c in catalog:\n if c['split']=='development':\n  v=models[c['id']];assert hashlib.sha256(json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()==c['model_sha256'];rows.append({'record':v,'split':'development','model_sha256':c['model_sha256'],'subject':c['pack']})\nprint(json.dumps({'release':'curriculum-0.3.2-20261026','release_sha256':sha(r/'release.json'),'development_total':len(rows),'records':rows}))"

def prepare(c,task,spec):
 raise ValueError('Use the linked corrected-comparison preparation; original selection is retained')

def prepare_corrected(c,task,spec):
 old=c.ledger.get('granite_comparison_plan',spec['arguments']['source_comparison'])
 install()
 r=call('prepare',run_id=task['run_id'],actor=spec['actor'],source_comparison=old['id'],source_configuration_sha256=old['configuration_sha256'])
 if r['state']!='prepared':return {'outcome':'blocked','comparison':r,'training_started':False,'model_loaded':False}
 c.ledger.put('granite_comparison_plan',task['run_id'],{'id':task['run_id'],'configuration_sha256':r['configuration_sha256'],'config':r['config'],'initial':r})
 return {'outcome':'completed','comparison':r,'training_started':False,'model_loaded':False,'inference_started':False}


def dispatch(c,task,spec):
 a=spec['arguments'];p=c.ledger.get('granite_comparison_plan',a['run_id']);assert p['configuration_sha256']==a['configuration_sha256'],'Reviewed comparison changed'
 invoke=call
 if p['config'].get('package_version')=='1.2.0':
  from .campaign_candidates import call as invoke
 try:r=invoke('start',**a)
 except transport.AccessBlocked as e:return {'outcome':'needs_reconciliation','code':e.code,'training_started':False,'scope':'Acknowledgement unknown; inspect existing comparison, never replay blindly'}
 return {'outcome':'blocked' if r['state']=='blocked' else 'needs_reconciliation' if r['state']=='unknown' else 'completed','comparison':r,'training_started':False,'scope':'Dispatch acknowledgement only; native process owns execution'}

def observe(c):
 try:
  v=call('observe');granite_managed.publish(c,v,call_adapter=call)
  p=c.state/'granite-comparisons.json';t=p.with_suffix('.tmp');t.write_text(canonical({'observed_at':time.time(),**v}));t.replace(p)
 except (transport.AccessBlocked,ValueError,OSError):
  # Retain observations and their timestamp. UI explicitly reports stale status.
  return

def current(c,workers,plan_id=None):
 plans=c.ledger.list('granite_comparison_plan')
 if not plans:return None
 plan=next((p for p in plans if p['id']==plan_id),None) if plan_id else plans[-1]
 if plan is None:raise ValueError('Comparison plan not found')
 config=plan['config'];p=c.state/'granite-comparisons.json';cache=json.loads(p.read_text()) if p.exists() else {};raw=next((r for r in cache.get('runs',[]) if r['run_id']==plan['id']),plan['initial']);state={'starting':'checking'}.get(raw['state'],raw['state']);observed=cache.get('observed_at');fresh=observed is not None and time.time()-observed<=35
 jobs=[c.inspect(x['id']) for x in c.ledger.list('lab_operation') if x['operation']=='comparison_start' and x['arguments']['run_id']==plan['id']];job=jobs[-1] if jobs else None
 if job and state=='prepared':state='checking' if job['state'] in {'queued','running'} else 'blocked' if job['state']=='blocked' else 'unknown'
 if state not in {'prepared','completed','failed','blocked','cancelled'} and not fresh:state='unknown'
 proc=raw.get('process_observation',{})
 if state in {'loading','running','comparing','saving'} and proc and (proc.get('owned_process_alive') is not True or not proc.get('observed_at') or time.time()-proc['observed_at']>35):state='unknown'
 from .comparison_evidence import responses,coverage,failure
 rows=responses(config,raw);grades=c.ledger.list('comparison_human_grade')
 for row in rows:
  for side in ['before','after']:
   x=row[side];answer_hash=hashlib.sha256(x.get('answer','').encode()).hexdigest();x['answer_sha256']=answer_hash
   for grade in grades:
    if x['state']=='completed' and grade['run_id']==plan['id'] and grade['question_id']==row['id'] and grade['side']==side and grade['answer_sha256']==answer_hash:x.update(correct={'correct':True,'incorrect':False,'ungraded':None}[grade['grade']],grading_reason='Reviewed by '+grade['actor'])
 from .studio_operator import results
 from .studio_execution import redact
 worker=next(w for w in workers if w['id']=='granite-amd');ready=state=='prepared' and not job and worker['runtime_ready'] and not worker['stale'] and worker['connectivity']=='online'
 reason='' if ready else 'Granite needs a current readiness check before this reviewed comparison can start.' if state=='prepared' else raw.get('activity','')
 if state=='blocked' and job:reason=job.get('receipts',[{}])[0].get('result',{}).get('comparison',{}).get('activity','Worker preflight blocked this comparison; inspect Advanced details.')
 return {'state':state,'ready':ready,'plan_id':plan['id'],'configuration_sha256':plan['configuration_sha256'],'request_id':'granite-compare-'+plan['id'],'question_count':len(config['questions']),'before':'Granite before the trial · original saved parent','after':'Granite after the 16-lesson trial','requirement':reason,'activity':('Connection lost; execution status unknown' if state=='unknown' and not fresh else 'Owned process status unknown; inspect the last recorded activity' if state=='unknown' else reason if state=='blocked' else 'Launch request queued; waiting for worker preflight' if state=='checking' and job and job['state']=='queued' else 'Checking worker preflight' if state=='checking' else raw.get('activity')),'completed_answers':raw.get('completed_answers',0),'total_answers':2*len(config['questions']),'metrics':raw.get('metrics',[]),'log_tail':redact(raw.get('log_tail','')),'rows':rows,'coverage':coverage(rows),'failure':failure(config,{**raw,'state':state}),'corrected':bool(config.get('supersedes')),'supersedes':config.get('supersedes'),'successor':next((p['id'] for p in plans if p['config'].get('supersedes',{}).get('run_id')==plan['id']),None),'can_cancel':config.get('package_version') in {'1.1.1','1.2.0'} and state not in {'prepared','completed','failed','cancelled','blocked'},'process_observation':raw.get('process_observation',{}),'events':raw.get('events',[]),'observed_at':observed,'last_progress_at':raw.get('last_progress_at') or max((x['at'] for x in raw.get('metrics',[]) if x.get('at')),default=None),'result':results(rows) if state in {'completed','failed','cancelled'} else None,'grading_note':'Exact reference matches are marked correct. Different answers need your review; no native searches or model judge are run.','publication':raw.get('checkpoints',[]),'advanced':{'config':config,'native':raw,'launch':job,'observed_at':observed,'fresh':fresh,'generation':{'model_loads_max':1,'output_tokens':config.get('max_new_tokens'),'wall_seconds':config.get('limits',{}).get('wall_seconds'),'response_seconds':config.get('response_seconds'),'training_updates':0,'same_settings_for_both_versions':True}}}

def start(c,body,actor):
 if not isinstance(body,dict) or set(body)!={'plan_id','configuration_sha256','request_id'}:raise ValueError('Exact reviewed comparison required')
 plan=c.ledger.get('granite_comparison_plan',body['plan_id'])
 if plan['configuration_sha256']!=body['configuration_sha256']:raise ValueError('Reviewed plan changed')
 if body['request_id']!='granite-compare-'+plan['id']:raise ValueError('Stable comparison request required')
 from .training import status
 workers=status(c)['workers'];review=current(c,workers)
 # Reopening/retrying an existing request cannot create another native process.
 if review['plan_id']!=plan['id']:raise ValueError('Review the current comparison plan')
 if not review['ready']:
  jobs=[j for j in c.ledger.list('lab_operation') if j['operation']=='comparison_start' and j['arguments']['run_id']==plan['id']]
  if not jobs:raise ValueError(review['requirement'])
 return c.queue('comparison_start',{'run_id':plan['id'],'configuration_sha256':plan['configuration_sha256']},actor,body['request_id'])

def grade(c,task,spec):
 a=spec['arguments'];assert a['side'] in {'before','after'} and a['grade'] in {'correct','incorrect','ungraded'}
 from .training import status
 review=current(c,status(c)['workers'],a['run_id']);assert review['plan_id']==a['run_id'] and review['state'] in {'completed','failed','cancelled'}
 row=next(r for r in review['rows'] if r['id']==a['question_id']);answer=row[a['side']];assert answer['state']=='completed' and answer['answer'] and answer['answer_sha256']==a['answer_sha256'],'Answer changed or is unavailable'
 c.ledger.put('comparison_human_grade',task['run_id'],{**a,'actor':spec['actor'],'at':time.time()})
 return {'outcome':'completed','grade':a,'training_started':False,'inference_started':False}


def cancel(c,task,spec):
 a=spec['arguments'];p=c.ledger.get('granite_comparison_plan',a['run_id'])
 assert p['config'].get('package_version') in {'1.1.1','1.2.0'} and p['configuration_sha256']==a['configuration_sha256']
 invoke=call
 if p['config'].get('package_version')=='1.2.0':
  from .campaign_candidates import call as invoke
 r=invoke('cancel',**a);return {'outcome':'completed','comparison':r,'training_started':False,'scope':'Cancellation requested; wait for the owned process observation'}
