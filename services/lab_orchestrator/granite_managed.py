"""Typed Granite adapter. Existing operation ledger dispatches; worker owns execution."""
import base64,hashlib,json,time
from pathlib import Path
from . import transport
from spl_qlora_model_lab.store import canonical,Conflict
SOURCE=Path(__file__).resolve().parents[2]/'private_workers/granite'
PACKAGE='/home/operator/legionspl-amd-worker/managed-training/packages/v1.0.3'
NAS='/srv/ai-storage/data/legionspl/curriculum/reports/legion-orchestrator-20261027/granite-training'

def recipe():return json.loads((SOURCE/'recipe.json').read_text())
def call(action,**args):
 # Compiled allowlist, fixed interpreter and package path. No shell from request.
 loader=("import sys,json;sys.path.insert(0,"+repr(PACKAGE)+");import agent\n"
         "try: result=agent.command(json.load(sys.stdin))\n"
         "except (ValueError,AssertionError,BlockingIOError) as e: result={'state':'blocked','qualified':False,'code':'GRANITE_PREFLIGHT_REJECTED','reason':str(e)[:240]}\n"
         "if "+repr(action)+"=='observe':\n"
         " from pathlib import Path\n"
         " import re\n"
         " for run in result.get('runs',[]):\n"
         "  rid=run['run_id'];assert re.fullmatch(r'lab_[a-f0-9]{32}',rid)\n"
         "  p=agent.RUNS/rid;run['attempts']=[]\n"
         "  import time\n"
         "  owner=json.loads((p/'process.json').read_text()) if (p/'process.json').exists() else {}\n"
         "  run['process_observation']={'observed_at':time.time(),'owned_process_alive':bool(agent.live(p)),'pid':owner.get('pid'),'scope':'Existing owned supervisor PID and process-start identity; not an optimizer progress event'}\n"
         "  for f in sorted(p.glob('attempt-*.json')):\n"
         "   if not re.fullmatch(r'attempt-[0-9]+.json',f.name):continue\n"
         "   a=json.loads(f.read_text());receipt=f.with_name(f.stem+'-receipt.json')\n"
         "   run['attempts'].append({'attempt':int(f.stem.split('-')[1]),'started_at':a.get('at'),'action':a.get('action'),'receipt':json.loads(receipt.read_text()) if receipt.exists() else None})\n"
         "  for f in sorted(p.glob('checkpoint-*-archived.json')):\n"
         "   if not re.fullmatch(r'checkpoint-[0-9]{6}-archived.json',f.name):continue\n"
         "   a=json.loads(f.read_text());run['checkpoints'].append({'id':f.name.removesuffix('-archived.json'),'manifest_sha256':a['manifest_sha256'],'nas':a,'local_retained':False})\n"
         "print(json.dumps(result,allow_nan=False))")
 raw=transport.execute('granite-amd',['python3','-c',loader],input_data=canonical({'action':action,**args}).encode(),timeout=25)
 return json.loads(raw)
def install():
 files={n:(SOURCE/n).read_text() for n in ['agent.py','trainer.py','supervisor.py','recipe.json','qualification.json']}
 files['package.json']=canonical({n:hashlib.sha256(v.encode()).hexdigest() for n,v in files.items()})
 code='''import json,hashlib
from pathlib import Path
p=json.load(__import__('sys').stdin);root=Path('/home/operator/legionspl-amd-worker/managed-training/packages/v1.0.3');root.mkdir(parents=True,exist_ok=True)
for n,s in p.items():
 assert n in {'agent.py','trainer.py','supervisor.py','recipe.json','qualification.json','package.json'}
 f=root/n
 if f.exists():assert f.read_text()==s,'Installed version differs; use a new package version'
 else:
  with f.open('x') as stream:stream.write(s)
print(json.dumps({'installed':str(root),'manifest_sha256':hashlib.sha256((root/'package.json').read_bytes()).hexdigest()}))'''
 return transport.python('granite-amd',code,payload=files,timeout=30)
def prepare(controller,task,spec):
 install();r=call('prepare_recovery' if spec.get('operation')=='training_prepare_recovery' else 'prepare',run_id=task['run_id'],actor=spec['actor'])
 if r.get('state')=='blocked':return {'outcome':'blocked','managed_run':r,'training_started':False}
 controller.ledger.put('granite_training_plan',task['run_id'],{**({'recovery':r['recovery'],'title':'Granite checkpoint recovery · update 4'} if r.get('recovery') else {}),'id':task['run_id'],'configuration_sha256':r['configuration_sha256'],'recipe':recipe(),'worker':'granite-amd','actor':spec['actor']})
 return {'outcome':'completed','managed_run':r,'recipe':recipe(),'training_started':False}
def dispatch(controller,task,spec):
 args=spec['arguments'];rid=args['run_id'];plan=controller.ledger.get('granite_training_plan',rid)
 op=spec['operation'];mapping={'training_launch':'start','training_stop':'stop','training_pause':'pause','training_checkpoint':'checkpoint','training_resume_exact':'resume'}
 if args.get('configuration_sha256',plan['configuration_sha256'])!=plan['configuration_sha256']:raise Conflict('Configuration changed')
 payload={'run_id':rid}
 if op in {'training_launch','training_resume_exact'}:payload['configuration_sha256']=plan['configuration_sha256']
 if op=='training_resume_exact':payload['checkpoint']=args['checkpoint']
 try:r=call(mapping[op],**payload)
 except transport.AccessBlocked as exc:
  return {'outcome':'needs_reconciliation','code':exc.code,'execution_state':'unknown','training_started':False,'execution_started':None,'diagnostic':'Connection lost during control dispatch. Inspect the owned run; do not replay the request.'}
 return {'outcome':r['state'] if r['state'] in {'needs_reconciliation','blocked'} else 'completed','managed_run':r,'scope':'Worker is execution authority; operation receipt acknowledges control, not optimizer completion','training_started':False,'execution_started':True if r.get('step',0)>0 else None,'execution_state':r['state']}
def observe():
 try:return call('observe')
 except transport.AccessBlocked as e:return {'qualified':False,'state':e.state,'code':e.code,'runs':[]}

NAS_WRITE=r'''
import base64,hashlib,json,os
from pathlib import Path
p=json.load(__import__('sys').stdin);root=Path('/srv/ai-storage/data/legionspl/curriculum/reports/legion-orchestrator-20261027/granite-training')
assert Path('/srv/ai-storage').is_mount() and Path('/srv/ai-storage/data').is_dir(),'NAS mount unavailable'
import re
assert re.fullmatch(r'lab_[a-f0-9]{32}',p['run_id']) and (p['checkpoint'] in {'run','review-reconciliation-v1'} or re.fullmatch(r'checkpoint-[0-9]{6}',p['checkpoint']))
assert p['name'] in {'manifest.json','adapter.safetensors','optimizer.pt','rng.pt','state.json','evidence.json'}
r=root/p['run_id']/p['checkpoint'];r.mkdir(parents=True,exist_ok=True);target=r/p['name'];part=r/(p['name']+'.partial')
def sha(f):
 with f.open('rb') as s:return hashlib.file_digest(s,'sha256').hexdigest()
if target.exists():
 assert sha(target)==p['sha256'];print(json.dumps({'verified':True,'sha256':p['sha256']}))
else:
 data=base64.b64decode(p['data'],validate=True);assert len(data)<=512*1024
 if not part.exists():part.touch()
 size=part.stat().st_size
 if size==p['offset']:
  with part.open('ab') as f:f.write(data);f.flush();os.fsync(f.fileno())
 elif size>=p['offset']+len(data):
  with part.open('rb') as f:f.seek(p['offset']);assert f.read(len(data))==data
 else:raise ValueError('NAS partial offset requires reconciliation')
 complete=part.stat().st_size==p['size']
 if complete:assert sha(part)==p['sha256'];os.replace(part,target)
 print(json.dumps({'verified':complete,'offset':part.stat().st_size if part.exists() else p['size']}))
'''
def publish(controller,observation,*,call_adapter=None):
 """Bounded resumable copying; no local deletion before complete verified manifest."""
 budget=12;done=[];errors=[];invoke=call_adapter or call
 for run in observation.get('runs',[]):
  for cp in run.get('checkpoints',[]):
   if cp['nas']:continue
   rid=run['run_id'];cid=cp['id'];key=rid+'-'+cid;progress=controller.state/(key+'-nas.json')
   state=json.loads(progress.read_text()) if progress.exists() else {'offsets':{}}
   if time.time()<state.get('retry_after',0):continue
   try:
    item=invoke('file',run_id=rid,checkpoint=cid,name='manifest.json',offset=0);manifest=json.loads(base64.b64decode(item['data']))
    names=list(manifest['files'])+['manifest.json']
    for name in names:
     off=state['offsets'].get(name,0)
     if off=='verified':continue
     while budget>0:
      part=invoke('file',run_id=rid,checkpoint=cid,name=name,offset=off)
      result=transport.python('curriculum',NAS_WRITE,payload={**part,'run_id':rid,'checkpoint':cid,'name':name,'offset':off},timeout=20);budget-=1
      off='verified' if result['verified'] else result['offset'];state['offsets'][name]=off
      progress.write_text(canonical(state))
      from .worker import heartbeat
      heartbeat(controller)
      if off=='verified':break
     if budget==0:break
    if all(state['offsets'].get(n)=='verified' for n in names):
     invoke('ack',run_id=rid,checkpoint=cid,manifest_sha256=cp['manifest_sha256']);done.append(key)
   except (transport.AccessBlocked,ValueError,OSError):
    state['retry_after']=time.time()+120;state['status']='NAS_UNAVAILABLE_OR_TRANSFER_INCOMPLETE';progress.write_text(canonical(state));errors.append(key)
   if budget==0:return {'published':done,'pending':True,'blocked':errors}
 return {'published':done,'blocked':errors}
