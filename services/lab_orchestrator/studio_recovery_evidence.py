"""Read-only acceptance of the retained, explicitly launched single-boundary GPU test."""
import hashlib
import json
from pathlib import Path
from . import transport

SOURCE='lab_785e83352f2047c138c0fac3c8426632'
RECOVERY='lab_d88a9b5027de7ab90ccbb511ea1ee832'
READ=r'''
import json,hashlib,sys
from pathlib import Path
root=Path('/home/operator/legionspl-amd-worker/managed-training');sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest();out={}
for rid in ['lab_785e83352f2047c138c0fac3c8426632','lab_d88a9b5027de7ab90ccbb511ea1ee832']:
 p=root/'runs'/rid;out[rid]={'files':{str(f.relative_to(p)):sha(f) for f in p.rglob('*') if f.is_file()},'texts':{str(f.relative_to(p)):f.read_text() for f in p.rglob('*') if f.is_file() and f.suffix in ['.json','.jsonl','.log'] and f.stat().st_size<100000}}
package=root/'packages/v1.0.3';sys.path.insert(0,str(package));import agent
manifest=json.loads((package/'package.json').read_text());assert all(sha(package/n)==h for n,h in manifest.items());assert not agent.live(root/'runs/lab_d88a9b5027de7ab90ccbb511ea1ee832')
out['package']={'manifest_sha256':sha(package/'package.json'),'files':manifest};print(json.dumps(out))
'''
NAS_READ=r'''
import json,hashlib
from pathlib import Path
v=json.load(__import__('sys').stdin);root=Path('/srv/ai-storage/data/legionspl/curriculum/reports/legion-orchestrator-20261027/granite-training');assert Path('/srv/ai-storage').is_mount();sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest();result=[]
for cid,expected in v.items():
 p=root/'lab_d88a9b5027de7ab90ccbb511ea1ee832'/cid;assert sha(p/'manifest.json')==expected;m=json.loads((p/'manifest.json').read_text());assert all(sha(p/n)==h for n,h in m['files'].items());result.append({'id':cid,'manifest_sha256':expected,'files':m['files'],'path':str(p)})
print(json.dumps({'verified':True,'actual_nas_mount':True,'artifacts':result}))
'''

def verify(native,baseline):
    o,r=native[SOURCE],native[RECOVERY]
    obj=lambda v,n:json.loads(v['texts'][n])
    assert o['files']==baseline,'Original artifacts changed'
    source_config=obj(o,'configuration.json');config=obj(r,'configuration.json');lineage=config['recovery']
    assert config['run_id']==RECOVERY and lineage['source_run']==SOURCE and lineage['checkpoint']=='checkpoint-000003'
    assert r['files']['configuration.json']=='136f5523a1584db20f80b89748982fc058433f009d358967e7ca1074bd9a5c4e'
    assert config['recipe']==source_config['recipe'] and lineage['updates_max']==1
    assert o['files']['checkpoint-000003/manifest.json']==lineage['manifest_sha256']
    source_state=obj(o,'checkpoint-000003/state.json');assert source_state['step']==3 and source_state['cursor']==12 and source_state['optimizer_boundary'] and source_state['gradients_cleared']
    attempt=obj(r,'attempt-1.json');launch=obj(r,'launch.json');status=obj(r,'status.json');receipt=obj(r,'attempt-1-receipt.json')
    assert attempt['resume']=='checkpoint-000003' and launch=={'attempt':1,'resume':'checkpoint-000003'}
    assert sorted(k for k in r['texts'] if k.startswith('attempt-'))==['attempt-1-receipt.json','attempt-1.json']
    assert receipt['exit_code']==0 and receipt['resource_breach'] is None
    assert status['state']=='completed' and status['step']==4 and status['cursor']==16 and status['backbone_identity']=='PASS'
    metrics=[json.loads(x) for x in r['texts']['metrics.jsonl'].splitlines() if x.strip()]
    assert len(metrics)==1 and metrics[0]['step']==4 and metrics[0]['examples_seen']==16
    original=next(json.loads(x) for x in o['texts']['metrics.jsonl'].splitlines() if json.loads(x)['step']==4)
    assert metrics[0]['training_loss']==original['training_loss'] and metrics[0]['gradient_norm']==original['gradient_norm']
    equal={n:r['files']['checkpoint-000004/'+n]==o['files']['checkpoint-000004/'+n] for n in ['adapter.safetensors','optimizer.pt','rng.pt']};assert all(equal.values())
    state=obj(r,'checkpoint-000004/state.json');orig_state=obj(o,'checkpoint-000004/state.json')
    assert {k:v for k,v in state.items() if k!='configuration_sha256'}=={k:v for k,v in orig_state.items() if k!='configuration_sha256'}
    manifest=obj(r,'checkpoint-000004/manifest.json');assert manifest['step']==4 and manifest['cursor']==16 and manifest['configuration_sha256']==r['files']['configuration.json']
    assert all(r['files']['checkpoint-000004/'+n]==h for n,h in manifest['files'].items())
    archived=obj(r,'run-artifacts/evidence.json')
    for n in ['configuration.json','status.json','metrics.jsonl','trainer.log','attempt-1-receipt.json']:assert archived[n]==r['texts'][n]
    assert native['package']['manifest_sha256']=='bb5e885842cf6fadf9f1020ca1671d8bff93311feba704a9d0bffdca649c473d'
    return {'verdict':'PASS_SINGLE_BOUNDARY_GPU_RECOVERY','run_id':RECOVERY,'source_run':SOURCE,'source_checkpoint':'checkpoint-000003','source_manifest_sha256':lineage['manifest_sha256'],'configuration_sha256':r['files']['configuration.json'],'package_manifest_sha256':native['package']['manifest_sha256'],'attempt':1,'restored_step':3,'restored_cursor':12,'final_step':4,'final_cursor':16,'optimizer_updates':1,'microbatches':4,'loss':metrics[0]['training_loss'],'gradient_norm':metrics[0]['gradient_norm'],'loss_difference':0.0,'gradient_norm_difference':0.0,'checkpoint_payloads_byte_identical':equal,'normalized_state_equal':True,'original_artifacts_preserved':True,'elapsed_seconds':status['elapsed_seconds'],'supervisor':receipt,'observed_at':status['updated_at'],'scope':'Observed fresh-process GPU checkpoint-3 restoration and one-update continuation, same pinned recipe, worker and software; not a general determinism guarantee.','limitations':['Other checkpoints, recipes, workers and software versions untested','Repeated recovery cycles and abrupt power/process failure untested','In-place managed resume control and restoration after NAS retrieval untested','No independent post-restore optimizer/RNG snapshot was emitted; setter completion is established by the pinned successful code path and identical final payloads','No held-out evaluation or SPL quality improvement established'],'nas_expected':{cid:obj(r,local+'/nas.json')['manifest_sha256'] for cid,local in [('checkpoint-000004','checkpoint-000004'),('run','run-artifacts')]}}


def collect(c):
    base=Path(__file__).resolve().parents[2]
    baseline=json.loads((base/'docs/training-control/studio/recovery/source-checkpoint.json').read_text())['all_original_files']
    native=transport.python('granite-amd',READ,timeout=30)
    result=verify(native,baseline)
    launches=[c.inspect(j['id']) for j in c.ledger.list('lab_operation') if j['operation']=='training_launch' and j['arguments']['run_id']==RECOVERY]
    assert len(launches)==1 and launches[0]['state']=='completed'
    result['launch_receipt_id']=launches[0]['id'];result['launch_completion_digest']=launches[0]['completion_digest']
    result['nas']=transport.python('curriculum',NAS_READ,payload=result['nas_expected'],timeout=40)
    return {'outcome':'completed','training_started':False,**result}


def latest(c):
    with c.ledger._connect() as db:
        row=db.execute("SELECT body FROM receipts WHERE json_extract(body,'$.operation')='training_recovery_verify' AND json_extract(body,'$.outcome')='completed' ORDER BY created DESC LIMIT 1").fetchone()
    if not row:return {}
    receipt=json.loads(row[0]);return {**receipt['result'],'receipt_id':receipt['job_id']}
