import json,time,subprocess,urllib.request,urllib.parse,http.cookiejar,fcntl
from pathlib import Path
P=Path('/home/operator/.local/state/legion-orchestrator/training-private');R=Path('/home/operator/LegionSPL-training-private/docs/training-control');cred=json.loads((P/'login.json').read_text());jar=http.cookiejar.CookieJar();op=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar));op.open(urllib.request.Request('http://127.0.0.1:8787/login',data=urllib.parse.urlencode(cred).encode())).read();assert list(jar)
def api(path,body=None):
 r=urllib.request.Request('http://127.0.0.1:8787/api/lab/'+path,data=json.dumps(body).encode() if body is not None else None,headers={'Content-Type':'application/json','Origin':'http://127.0.0.1:8787'})
 try:
  with op.open(r,timeout=10) as f:return f.status,json.load(f)
 except urllib.error.HTTPError as e:return e.code,json.load(e)
report={}
with open('/tmp/legion-ui-deploy.lock','r') as lock:
 fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
 code="from services.lab_orchestrator.controller import Controller;assert not any(j['state'] in ['queued','running'] for j in Controller().jobs())"
 subprocess.run(['docker','exec','agtsmith-lab-worker','python','-c',code],check=True)
 subprocess.run(['docker','stop','agtsmith-lab-worker'],check=True,stdout=subprocess.DEVNULL)
 try:
  body={'operation':'training_observe','arguments':{},'request_id':'training-acceptance-cancel-20261028'}
  a=api('queue',body)[1];b=api('queue',body)[1];assert a['id']==b['id'];report['duplicate_idempotent']=True
  assert api('cancel',{'job_id':a['id']})[1]['state']=='canceled';report['queued_cancel']=True
 finally:subprocess.run(['docker','start','agtsmith-lab-worker'],check=True,stdout=subprocess.DEVNULL)
 assert api('jobs/'+a['id'])[1]['state']=='canceled';report['worker_restart_persistence']=True
 assert api('training-start',{})[0]==409;report['direct_start_blocked']=True
 report['status']=api('training')[1]['workers']
 before=json.loads((P/'receipts-before.json').read_text())
 now=json.loads(subprocess.check_output(['docker','exec','agtsmith-lab-worker','python','-c',"import sqlite3,json;d=sqlite3.connect('/app/artifacts/model_lab/ledger.sqlite3');print(json.dumps(dict(d.execute('select run_id,digest from receipts'))))"]))
 assert all(now.get(k)==v for k,v in before.items());report['prior_receipts_unchanged']=len(before)
 try:urllib.request.urlopen('http://127.0.0.1:8787/api/lab/training');raise AssertionError('Unauthenticated access')
 except urllib.error.HTTPError as e:report['unauthenticated_rejected']=e.code in [401,403]
 assert report['unauthenticated_rejected']
(R/'live-verification.json').write_text(json.dumps(report,indent=2));print(json.dumps({k:v for k,v in report.items() if k!='status'}))
