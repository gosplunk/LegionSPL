"""Private Training Control: observations and reviewed preflights, existing ledger authority.
No GPU launch adapter is qualified. Unknown or changed identity always blocks.
"""
import hashlib
import json
import time
from . import transport
from .contracts import RELEASE
from spl_qlora_model_lab.store import Conflict, canonical

AMD = r'''
import json,hashlib,shutil,time
from pathlib import Path
root=Path('/home/operator/legionspl-amd-worker')
def number(p,scale=1):
 try:return int(p.read_text().strip())/scale
 except (OSError,ValueError):return None
cards=[]
for d in Path('/sys/class/drm').glob('card[0-9]*/device'):
 if not d.parent.name[4:].isdigit():continue
 if (d/'vendor').read_text().strip()!='0x1002':continue
 h=next(iter((d/'hwmon').glob('hwmon*')),d/'missing')
 cards.append({'model':'AMD Radeon RX 7600S' if (d/'device').read_text().strip()=='0x7480' else 'Unverified AMD device','vram_bytes':number(d/'mem_info_vram_total'),'used_bytes':number(d/'mem_info_vram_used'),'utilization_percent':number(d/'gpu_busy_percent'),'temperature_c':number(h/'temp1_input',1000),'power_w':number(h/'power1_average',1000000)})
p=root/'evidence/WORKER_RESULT.json';r=json.loads(p.read_text())
checkpoints=[{'path':str(x),'bytes':x.stat().st_size,'modified':x.stat().st_mtime,'kind':'unqualified worker artifact'} for x in (root/'checkpoints').glob('*') if x.is_file()][:30]
print(json.dumps({'observed_at':time.time(),'connectivity':'online','gpus':cards,'disk_free_bytes':shutil.disk_usage(root).free,'runtime':{k:r.get(k) for k in ['result','status','phase','eligible_for_training','base_revision','parent_sha256','checkpoint_save_reload']},'runtime_receipt_sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'root':str(root),'artifacts':checkpoints,'current_run':None,'run_discovery':'No qualified managed trainer; unrelated processes are never controlled'}))
'''

WORKERS = {
 'granite-amd': {'name':'Granite / AMD .141','model':'Granite 4.2 3B','host':'192.0.2.141','data':'PASS: legion-granite42-short512-v1.0.1; 118 examples, 15 batches, 27 negative controls','receipt':'lab_7bfac4ac92a751e6eca0bf6356ee3755','remedy':'Runtime owner must publish full frozen identity and repeatability acceptance, then capacity/save-reload qualification. Do not bypass retained STOP.'},
 'jupiter': {'name':'Ornith / RTX 3090 .173','model':'Ornith 1.5 9B','host':'192.0.2.173','data':'UNVERIFIED: native trainer and profile not registered','remedy':'Install the private native Windows outbound agent locally on Jupiter. No SSH or WSL. Discovery does not qualify the native Ornith trainer; personal GPU allocation remains required before any future training.'}}


def observe(controller):
    path=controller.state/'training-observation.json'
    try: previous=json.loads(path.read_text()).get('granite-amd',{})
    except (OSError,ValueError): previous={}
    observations={}
    for worker in WORKERS:
        if worker=='jupiter':
            from .outbound_worker import observation
            observations[worker]=observation(controller)
            continue
        try: observations[worker]=transport.python(worker,AMD,timeout=18)
        except transport.AccessBlocked as e: observations[worker]={'observed_at':time.time(),'connectivity':e.state,'code':e.code,'gpus':[]}
    from . import granite_managed
    managed=granite_managed.observe()
    observations['granite-amd']['managed']=managed
    if managed.get('qualified'):
        observations['granite-amd']['nas_publication']=granite_managed.publish(controller,managed)
    sample=observations['granite-amd']
    if sample.get('connectivity')=='online':
        sample['last_success']={'observed_at':sample['observed_at'],'gpus':sample.get('gpus',[])}
    elif previous.get('last_success'):
        sample['last_success']=previous['last_success']
    elif previous.get('connectivity')=='online':
        sample['last_success']={'observed_at':previous.get('observed_at'),'gpus':previous.get('gpus',[])}
    # Last-known telemetry is display evidence only. Current gpus/managed state
    # and the existing freshness checks remain the sole readiness inputs.
    from .studio import retain_runs
    retain_runs(controller, managed, observations['granite-amd'].get('observed_at'), observations['granite-amd'].get('gpus'))
    path=controller.state/'training-observation.json';tmp=path.with_suffix('.tmp')
    tmp.write_text(canonical(observations));tmp.replace(path)
    from .granite_comparison import observe as observe_comparisons
    observe_comparisons(controller)
    return {'outcome':'completed','observations':observations,'model_loaded':False}


def status(controller,offset=0):
    if type(offset)!=int or not 0<=offset<=100000:raise ValueError('Invalid offset')
    p=controller.state/'training-observation.json'
    observations=json.loads(p.read_text()) if p.exists() else {}
    from .outbound_worker import observation
    observations['jupiter']=observation(controller)
    workers=[]
    for key,definition in WORKERS.items():
        live=observations.get(key,{'connectivity':'unknown','gpus':[]})
        stale=live.get('stale',time.time()-live.get('observed_at',0)>120)
        workers.append({**definition,**live,'id':key,'stale':stale,'state':'blocked','runtime_ready':False,
          'blocker':live.get('runtime',{}).get('phase') or live.get('code') or 'OBSERVATION_REQUIRED',
          'capabilities':{a:False for a in ['start','stop','checkpoint','pause','resume']}})
    for w in workers:
        if w['id']=='jupiter':
            from .jupiter_managed import retained_capabilities
            from .jupiter_status import hook_status
            hook=hook_status(w)
            w.update(state='blocked', retained_qualification=retained_capabilities(),
                     managed_hook=hook,
                     discovery_phase=w['blocker'], blocker='NATIVE_GPU_QUALIFICATION_REQUIRED',
                     remedy='The managed hook is installed and its native CPU boundary is verified. Review the bounded GPU qualification and current availability checks; general training remains gated.')
            from .ornith_trial import acceptance
            if acceptance(controller)['verified']:
                w['retained_qualification']['native_gpu_qualified']=True
                w.update(state='qualified',blocker=None,execution_gate='explicit_reviewed_trial_only',remedy='Training and recovery verified. Prepare a bounded training trial; connectivity and fresh allocation checks remain separate.')
            continue
        managed=w.get('managed',{});ready=managed.get('qualified',False) and not w['stale'] and w.get('connectivity')=='online'
        w.update(state='ready' if ready else 'blocked',runtime_ready=ready,blocker='PINNED_V2_QUALIFIED' if ready else managed.get('code','OBSERVATION_REQUIRED'),remedy='Prepare the bounded Granite run; explicit Start is required.',capabilities={k:ready for k in ['start','stop','checkpoint','pause','resume']})
    with controller.ledger._connect() as db:
        rows=db.execute("SELECT r.id FROM runs r JOIN entities e ON e.id=r.id AND e.kind='lab_operation' ORDER BY r.created DESC LIMIT 11 OFFSET ?",(offset,)).fetchall()
    jobs=[controller.inspect(r[0]) for r in rows[:10]]
    return {'workers':workers,'jobs':jobs,'offset':offset,'has_more':len(rows)>10,'training_enabled':any(w['runtime_ready'] for w in workers),
        'scope':'Granite pinned v2 identity and one-update qualification retained. Managed checkpoint continuation is separate from adapter-only restart. Loss is not SPL correctness.',
        'resources':resources(controller)}


def resources(controller):
    p=controller.state/'inventory.json';v=json.loads(p.read_text()) if p.exists() else {}
    return {'observed_at':v.get('observed_at'),'services':v.get('services',{}),
      'curriculum':latest_curriculum(controller),'selected_training_preview':latest_preview(controller),'environments':v.get('original_environments',[])[:100],
      'scenarios':v.get('native_scenarios',[])[:100],
      'locations':{'curriculum':'operator@192.0.2.49:/srv/ai-storage/data/legionspl/curriculum',
       'handoff':'/srv/ai-storage/data/legionspl/curriculum/handoff/handoff.md',
       'releases':'/srv/ai-storage/data/legionspl/curriculum/releases/',
       'exports':'/srv/ai-storage/data/legionspl/curriculum/exports/',
       'synthetic':'root@192.0.2.135:/root/synthetic_splunk_lab_v1',
       'SPLJudge':'192.0.2.49:8796 engine / :8797 repository; .246 is retired',
       'SMB':'smb://192.0.2.49/ai_storage','Windows':r'\\192.0.2.49\ai_storage',
       'server_local':'/srv/ai-storage/data','controller_mount':'UNMOUNTED: use existing SSH transport; do not create a substitute directory'},
      'authority':'SPLJudge publication is not admission. Candidate intake remains explicit. Protected final evaluation is excluded.'}


def preflight(controller,args):
    if args['worker']=='granite-amd':
        observe(controller)
        from .granite_managed import recipe
        w=next(w for w in status(controller)['workers'] if w['id']=='granite-amd')
        return {'outcome':'completed' if w['runtime_ready'] else 'blocked','worker':w,'reviewed_configuration':recipe(),'configuration_sha256':hashlib.sha256(canonical(recipe()).encode()).hexdigest(),'next':'Prepare bounded Granite run; preparation does not launch'}
    worker=next(w for w in status(controller)['workers'] if w['id']==args['worker'])
    config={**args,'recipe':'UNQUALIFIED','model':worker['model'],'training_enabled':False}
    return {'outcome':'blocked','code':worker['blocker'],'remedy':worker['remedy'],
      'reviewed_configuration':config,'configuration_sha256':hashlib.sha256(canonical(config).encode()).hexdigest(),
      'worker':worker,'staging':'Use curriculum_compatibility for the existing verified transfer and CPU loader contract; no training is dispatched.',
      'unsupported_settings':'No qualified recipe accepts overrides; epochs, batch size, LR, LoRA and compute settings are intentionally not accepted.'}


def start(controller,body,actor):
    if not isinstance(body,dict) or set(body)!={'run_id','configuration_sha256','request_id'}:raise ValueError('Exact reviewed run and stable request required')
    plan=controller.ledger.get('granite_training_plan',body['run_id'])
    if body['configuration_sha256']!=plan['configuration_sha256']:raise Conflict('Configuration changed')
    return controller.queue('training_launch',{k:body[k] for k in ['run_id','configuration_sha256']},actor,body['request_id'])


def latest_curriculum(controller):
    with controller.ledger._connect() as db:
        row=db.execute("SELECT body FROM receipts WHERE json_extract(body,'$.operation')='curriculum_verify' ORDER BY created DESC LIMIT 1").fetchone()
    return json.loads(row[0]).get('result',{}) if row else {'state':'not verified','next':'Queue curriculum_verify'}


def catalog(controller,args):
    """Read only the selected train export; never open a development/final file."""
    import base64
    from .curriculum_worker import FETCH, validate_packet
    from .adapters import PIN
    packet=transport.python('curriculum',FETCH,payload={'release':RELEASE,'export':args['export'],'pin':PIN},timeout=35)
    raw=base64.b64decode(packet['manifest'],validate=True);data=base64.b64decode(packet['data'],validate=True)
    if hashlib.sha256(raw).hexdigest()!=packet['manifest_sha256'] or hashlib.sha256(data).hexdigest()!=packet['data_sha256']:
        raise ValueError('Transfer identity differs')
    manifest=json.loads(raw);checks=validate_packet(manifest,data)
    rows=[json.loads(line) for line in data.splitlines() if line]
    examples=[{'id':r['id'],'complete_tokens':len(r['input_ids']),
       'prompt_excerpt':r['messages'][1]['content'],
       'answer_excerpt':r['messages'][2]['content'], 'messages':r['messages'],
       'split':'train', 'rationale':None, 'completion_start':r['completion_start']} for r in rows]
    selection=manifest.get('selection',{})
    return {'outcome':'completed','release':RELEASE,'export':args['export'],
       'manifest_sha256':packet['manifest_sha256'],'train_sha256':packet['data_sha256'],
       'checks':checks,'model':manifest['model_config'],
       'selection_summary':{k:v for k,v in selection.items() if k not in {'selected_ids','splits'}},
       'training_records':len(rows),'development_records_in_export':0,'protected_final_records_in_export':0,
       'examples':examples,'preview_scope':'Complete selected training export; frozen source bytes remain unchanged. Rationale is not supplied by this export.',
       'admission_scope':'Existing frozen export, not a new admission or worker qualification',
       'canonical_path':'192.0.2.49:/srv/ai-storage/data/legionspl/curriculum/exports/'+RELEASE+'/'+args['export']}


def latest_preview(controller):
    with controller.ledger._connect() as db:
        row=db.execute("SELECT body FROM receipts WHERE json_extract(body,'$.operation')='training_catalog' AND json_extract(body,'$.outcome')='completed' ORDER BY created DESC LIMIT 1").fetchone()
    return json.loads(row[0]).get('result',{}) if row else {'state':'Choose an export under Prepare and request a training preview'}
