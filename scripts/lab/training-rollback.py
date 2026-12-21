#!/usr/bin/env python3
"""Revert only private Training Control UI/worker; preserve live volumes and receipts."""
import fcntl,json,os,subprocess,sys
from pathlib import Path
R=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(R/'scripts'));import docker_deploy as d
report=json.loads((R/'docs/training-control/deployment.json').read_text())
with open('/tmp/legion-ui-deploy.lock','r') as lock,d.deployment_lock():
 fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
 for n in ['agtsmith-ui-deploy','agtsmith-lab-worker']:
  assert d._inspect('container',n)['Image']==report['image'],'Deployment owner changed'
 subprocess.run(['docker','exec','agtsmith-lab-worker','python','-c',"from services.lab_orchestrator.controller import Controller;assert not any(j['state'] in ['queued','running'] for j in Controller().jobs())"],check=True)
 subprocess.run(['docker','exec','agtsmith-lab-worker','python','-c',"from services.lab_orchestrator.granite_managed import observe;from services.lab_orchestrator.controller import Controller;v=observe();c=Controller();never_launched=not any(j.get('operation')=='training_launch' for j in c.ledger.list('lab_operation'));assert (v.get('qualified') and not any(r['state'] in ['starting','running','needs_reconciliation'] for r in v.get('runs',[]))) or never_launched, 'Managed execution must be idle or never launched for rollback'"],check=True)
 subprocess.run(['docker','exec','agtsmith-lab-worker','python','-c',"from services.lab_orchestrator.granite_comparison import call;v=call('observe');assert not any(r['state'] in ['starting','running','loading','comparing','saving','unknown'] for r in v.get('runs',[])), 'Comparison must be idle and reconciled before rollback'"],check=True)
 subprocess.run(['docker','exec','agtsmith-lab-worker','python','-c',"from services.lab_orchestrator.controller import Controller;from services.lab_orchestrator.outbound_worker import observation;c=Controller();v=observation(c);sent=any(d['operation']=='training_launch' and d['arguments'].get('spec',{}).get('schema')=='LEGION_JUPITER_QUALIFICATION_V1' for d in c.ledger.list('lab_worker_dispatch'));assert not sent or (v.get('connectivity')=='online' and not v.get('stale') and not any(r.get('owned_process_alive') or r.get('state') in ['UNKNOWN','STARTING','RUNNING'] for r in v.get('runtime',{}).get('managed_qualification',{}).get('runs',[]))), 'Jupiter qualification must be idle and reconciled before rollback'"],check=True)
 subprocess.run(['docker','exec','agtsmith-lab-worker','python','-c',"from services.lab_orchestrator.controller import Controller;c=Controller();p=c.ledger.list('codex_review_plan');from services.lab_orchestrator.codex_review import call;v=call('observe') if p else {'runs':[]};assert not any(r['state'] in ['launching','reviewing','saving','unknown'] for r in v['runs']), 'Codex review must be idle and reconciled before rollback'"],check=True)
 # Campaigns can be between native operations while their controller queue is idle.
 guard="""from services.lab_orchestrator.controller import Controller
from services.lab_orchestrator import campaigns,campaign_review,outbound_worker,ornith_trial
c=Controller()
assert all(campaigns.get(c,s['id'])['phase'] in {'Prepared','Paused','Completed','Failed'} for s in c.ledger.list('training_campaign')), 'Pause active campaigns before rollback'
if c.ledger.list('campaign_review_plan'):
 assert all(r['state'] in {'prepared','completed','failed'} and not r.get('process_observation',{}).get('owned_process_alive') for r in campaign_review.call('observe')['runs']), 'Campaign reviewers must be terminal and idle'
w=outbound_worker.observation(c);runtime=w.get('runtime') or {}
if ornith_trial.plan(c) or c.ledger.list('ornith_comparison_plan'):
 assert w.get('connectivity')=='online' and not w.get('stale'), 'Current Jupiter observation required'
 for r in runtime.get('ornith_comparisons',[]):
  assert r.get('owned_process_alive') is False and r.get('state') in {'prepared','completed','failed','cancelled','stopped'}, 'Ornith comparison must be idle'
 trials=(runtime.get('managed_trial') or {}).get('runs',[])
 assert not ornith_trial.plan(c) or trials, 'Original trial observation required'
 assert all(t.get('owned_process_alive') is False and t.get('state') in {'PREPARED','COMPLETED','FAILED','CANCELLED','STOPPED'} for t in trials), 'Ornith trial must be idle'
# A quiet dispatcher does not imply an autonomous program is stopped.
if c.ledger.list('training_program'):
 from services.lab_orchestrator import school,school_native,school_review_executor
 programs=[school.get(c,s['id']) for s in c.ledger.list('training_program')]
 assert all(s['phase'] in {'Prepared','Paused','Stopped','Completed','Failed','Blocked'} for s in programs), 'Pause the whole training program before rollback'
 operations=c.ledger.list('school_operation')
 assert all(school.operation(c,o['id'])['state'] in school.TERMINAL|{'canceled','queue_paused'} and not school.operation(c,o['id']).get('process_alive') for o in operations), 'Reconcile every school operation before rollback'
 if any(o['worker']=='granite-amd' and o['kind'] in {'train','baseline','assess'} for o in operations):
  assert all(not r.get('process_alive') and r['state'] in school.TERMINAL for r in school_native.call(c,'granite-amd','observe')['runs']), 'Granite school process must be terminal'
 if any(o['worker']=='jupiter' and o['kind'] in {'train','baseline','assess'} for o in operations):
  assert w.get('connectivity')=='online' and not w.get('stale'), 'Fresh Jupiter school observation required'
  assert all(not r.get('process_alive') and r['state'] in school.TERMINAL for r in runtime['school']['runs']), 'Jupiter school process must be terminal'
 if any(o['kind'] in {'review','plan'} for o in operations):
  assert all(r['state'] in {'completed','failed','prepared'} and not (r.get('process_observation') or {}).get('owned_process_alive') for r in school_review_executor.call('observe')['runs']), 'School reviewers must be idle'
"""
 subprocess.run(['docker','exec','agtsmith-lab-worker','python','-c',guard],check=True)
 q="SELECT count(*) FROM investigation_request_checkpoints WHERE status='running' AND updated_at>extract(epoch from now())-3600;SELECT count(*) FROM case_operations WHERE status IN ('queued','running');"
 assert subprocess.check_output(['docker','exec','agtsmith-case-db','psql','-U','agtsmith','-d','agtsmith','-Atc',q],text=True).split()==['0','0']
 if '--check' in sys.argv:
  for key in ['rollback_ui','rollback_worker']:
   rev=report[key].split(':')[-1];d.verify_image(d.SourceIdentity(rev,rev))
  print('Rollback ownership, idle guards and retained images verified; no changes made.');sys.exit(0)
 old=dict(x.split('=',1) for x in json.loads(subprocess.check_output(['docker','inspect','agtsmith-ui-deploy'],text=True))[0]['Config']['Env']);keys=['MODEL_LAB_URL','AGTSMITH_CASE_DB_HOST','AGTSMITH_CASE_DB_PORT','AGTSMITH_CASE_DB_NAME','AGTSMITH_CASE_DB_USER','AGTSMITH_CASE_DB_PASSWORD']
 for service,key in [('agtsmith-ui-deploy','rollback_ui'),('agtsmith-lab-worker','rollback_worker')]:
  rev=report[key].split(':')[-1];identity=d.SourceIdentity(rev,rev);d.verify_image(identity)
  env=identity.environment();env.update({k:old[k] for k in keys if k in old})
  subprocess.run(d.compose_command('up','-d','--no-build','--no-deps',service),cwd=R,env=env,check=True)
 print('Previous UI and lab worker restored; databases and receipts preserved.')
