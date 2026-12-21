"""School operations reuse native adapters, enrolled outbound commands and NAS routes."""
import base64
import hashlib
import json
from pathlib import Path
import time
from spl_qlora_model_lab.store import canonical, digest, Conflict
from . import school, transport

NAS = '/srv/ai-storage/data/legionspl/curriculum/reports/legion-orchestrator-20261027/training-control-20261028/studio/school'


def worker_config(c, worker):
    return json.loads((c.state / ('school-worker-' + worker + '.json')).read_text())


def call(c, worker, action, **arguments):
    if worker != 'granite-amd':
        raise ValueError('Jupiter uses its existing outbound worker; no SSH fallback')
    cfg = worker_config(c, worker)
    raw = transport.execute(worker, [cfg['python'], '-I', '-B', '-X', 'utf8', cfg['entry']],
                            input_data=canonical({'action': action, **arguments}).encode(), timeout=35)
    return json.loads(raw)


def readiness(c, s):
    from .training import status
    workers = status(c)['workers']; w = next(x for x in workers if x['id'] == s['worker'])
    ready = not w.get('stale', True) and w.get('connectivity') == 'online'
    reason = None if ready else 'Waiting for a current connection to ' + s['model']
    try:
        cfg = worker_config(c, s['worker'])
    except FileNotFoundError:
        return {'ready': False, 'reason': 'School adapter has not been installed by the Studio owner', 'observed_at': time.time()}
    if ready and s['worker'] == 'jupiter':
        from .jupiter_qualification import availability
        try:
            desktop=((w.get('runtime') or {}).get('school') or {}).get('availability')
            if desktop is None:
                availability(c,w)  # Retained workers retain their conservative policy.
            else:
                school_availability(c,w,desktop)
        except (ValueError, RuntimeError, KeyError) as exc:
            ready = False; reason = str(exc)
            desktop = ((w.get('runtime') or {}).get('school') or {}).get('availability') or ((w.get('runtime') or {}).get('managed_qualification') or {}).get('availability') or {}
            if isinstance(desktop,dict) and desktop.get('code')==reason and desktop.get('reason'):
                reason=desktop['reason']
            else:
                reason={
                    'CONFLICTING_INFERENCE_ALLOCATION':'Another Legion inference allocation is using Jupiter.',
                    'INSUFFICIENT_GPU_HEADROOM':'Jupiter needs at least 19 GiB of free GPU memory; other workloads are left alone.',
                    'DESKTOP_OBSERVATION_STALE':'Waiting for current Windows GPU and process observations.',
                    'DESKTOP_OBSERVATION_REQUIRED':'Waiting for the existing six-sample Windows availability check.',
                    'ASSIGNED_GPU_IDENTITY_MISMATCH':'The observed GPU does not match the assigned RTX 3090.'
                }.get(reason,reason)
        installed = (w.get('runtime') or {}).get('school', {}).get('installed')
        if not installed:
            ready = False; reason = 'Waiting for the installed school adapter heartbeat'
    elif ready:
        ready = w.get('runtime_ready') is True
        reason = None if ready else w.get('blocker') or 'Waiting for the retained Granite runtime observation'
    desktop=((w.get('runtime') or {}).get('school') or {}).get('availability') or ((w.get('runtime') or {}).get('managed_qualification') or {}).get('availability') or {}
    if not isinstance(desktop,dict):desktop={}
    technical_reason=reason
    if not ready and reason and 'remoting_desktop' in reason:
        reason='Remote-desktop process needs classification. Remote access is left running.'
    return {'ready': ready, 'reason': reason, 'observed_at': desktop.get('observed_at') if s['worker']=='jupiter' else w.get('observed_at'),
            'checked_at':time.time(),'technical_reason':technical_reason,'code':desktop.get('code') if s['worker']=='jupiter' else None,
            'policy':desktop.get('policy') if s['worker']=='jupiter' else None,
            'remote_desktop_recognized':bool(ready and desktop.get('remote_desktop_recognized')),
            'automatic_recheck_seconds': 15,
            'scope': 'Connection and retained readiness only. Native launch rechecks allocation and current GPU guards.'}


def school_availability(c,w,a):
    """School-only policy evolution; frozen qualification contracts stay unchanged."""
    if worker_config(c,'jupiter').get('native_package_version')=='school-1.3.1':
        from private_workers.jupiter_school_1_3_1.desktop_availability import POLICY,MAX_AGE,source_identity
    elif worker_config(c,'jupiter').get('native_package_version')=='school-1.3.0':
        from private_workers.jupiter_school_1_3.desktop_availability import POLICY,MAX_AGE,source_identity
    else:
        from private_workers.school_v1.desktop_availability import POLICY,MAX_AGE,source_identity
    from private_workers.jupiter.qualification_v1.contract import GPU_UUID
    from private_workers.jupiter.qualification_v1.common import require
    require(not any(x['worker']=='jupiter' and x['expires_at']>time.time() for x in c.ledger.list('lab_inference_allocation')),'CONFLICTING_INFERENCE_ALLOCATION')
    g=w.get('gpus',[])
    require(len(g)==1 and g[0].get('uuid')==GPU_UUID,'ASSIGNED_GPU_IDENTITY_MISMATCH')
    require(type(g[0].get('vram_bytes')) in (int,float) and type(g[0].get('used_bytes')) in (int,float) and g[0]['vram_bytes']-g[0]['used_bytes']>=19*1024**3,'INSUFFICIENT_GPU_HEADROOM')
    require(isinstance(a,dict) and a.get('policy')==POLICY and a.get('source_sha256')==source_identity(),'DESKTOP_OBSERVATION_REQUIRED')
    require(type(a.get('observed_at')) in (int,float) and 0<=time.time()-a['observed_at']<=MAX_AGE,'DESKTOP_OBSERVATION_STALE')
    require(a.get('status')=='pass',a.get('code','DESKTOP_OBSERVATION_REQUIRED'))


def record_readiness(c,s,ready):
    # Record meaningful policy/outcome changes, not every scheduled poll. The
    # waiting snapshot retains the true latest sample/check times separately.
    fields=('ready','reason','code','policy','remote_desktop_recognized')
    with c.ledger.transaction() as db:
        row=db.execute("SELECT body FROM events WHERE run_id=? AND event='PROGRAM_READINESS' ORDER BY seq DESC LIMIT 1",(s['id'],)).fetchone()
        old=json.loads(row[0]) if row else {}
        if any(old.get(k)!=ready.get(k) for k in fields):
            c.ledger._event(db,s['id'],'PROGRAM_READINESS',{'at':ready.get('checked_at',time.time()),**ready})


def spec_for(c, op):
    s = school.get(c, op['program_id']); plan = school.syllabus(c, s); cfg = worker_config(c, op['worker'])
    value = {k: cfg[k] for k in ('worker', 'runs_root', 'allocation_lock', 'qualified_recipe', 'model_config', 'settings', 'limits', 'checkpoint_bytes', 'runtime_identity')}
    value.update(id=op['id'], program_id=s['id'], kind=op['kind'], authorization_sha256=op['authorization_sha256'],
                 syllabus_sha256=s['syllabus_sha256'], lineage=op['payload']['lineage'], response_seconds=180)
    if s.get('campaign_selection_policy_sha256'):
        value['selection_policy_sha256']=s['campaign_selection_policy_sha256']
    if op['kind'] == 'train':
        value.update(record_ids=op['payload']['module']['record_ids'], wall_seconds=plan['limits']['training_operation_seconds'])
        if s.get('campaign_course_sha256'):
            from .school_campaign_course import native_parameters
            value.update(native_parameters(c,s,op))
    else:
        pool = {q['id']: q for q in school.curriculum()['assessment_pool']}
        if plan.get('assessment_contract_sha256'):
            from .school_amendments import contract
            pool.update({q['id']:{'model':q} for q in contract()['questions']})
        value['questions'] = [{'id': qid, 'model': {k: v for k, v in pool[qid]['model'].items() if k != 'target'},
                               'profile': plan['assessment_profile'][qid]} for qid in op['payload']['question_ids']]
        value['wall_seconds'] = plan['assessment_settings']['baseline_operation_seconds' if op['kind'] == 'baseline' else 'module_assessment_seconds']
    return value


def outbound(c, task, name, arguments):
    from .jupiter_managed import settings, wait_for_result
    from .outbound_worker import OPS
    cfg = settings(c)
    if name not in {'school_execute','school_control','school_resume'} or name not in OPS:
        raise ValueError('Unregistered school outbound operation')
    value={'job_id':task['run_id'],'installation_id':cfg['installation_id'],'operation':name,'arguments':arguments}
    try:old=c.ledger.get('lab_worker_dispatch',task['run_id'])
    except KeyError:old=None
    if old is not None and old!=value:raise Conflict('School dispatch identity differs')
    if old is None:c.ledger.put('lab_worker_dispatch',task['run_id'],value)

    return wait_for_result(c, task['run_id'], name)


def ensure_delivery_queue(c,s):
    """Restore only a saved pre-delivery reconciliation, without another reservation."""
    if s['intent']!='run':return
    for oid in s['active']:
        try:r=c.ledger.get('school_delivery_reconciliation',oid)
        except KeyError:continue
        if r['program_id']!=s['id'] or r['authorization_sha256']!=s['authorization']:
            raise Conflict('Delivery reconciliation authority differs')
        job=c.queue('school_execute',{'operation_id':oid},s['actor'],r['request_id'])
        if job['id']!=r['job_id']:raise Conflict('Delivery command identity differs')


def reconcile_predispatch(c,s,active):
    """One local-delivery repair, never an execution retry or ambiguous resubmission.

    Eligibility proves the original task ended BEFORE any outbound command was
    persisted. The same immutable school reservation/spec/operation is retained.
    """
    from .outbound_worker import observation
    if s['intent']!='run':return None
    for projected in active:
        if projected['state']!='unknown' or projected['worker']!='jupiter':continue
        op=c.ledger.get('school_operation',projected['id'])
        if op['kind'] not in {'train','baseline','assess'}:continue
        try:c.ledger.get('school_delivery_reconciliation',op['id']);continue
        except KeyError:pass
        job=c.inspect(op['job_id']);receipts=job.get('receipts',[])
        if job['ledger_state']!='COMPLETED' or len(receipts)!=1 or receipts[0].get('result',{}).get('code')!='OPERATION_CONTRACT_FAILED' or receipts[0].get('source_revision')!='7f4c81953217bac290e6e4828d839c7aad03f76c':continue
        # No persisted dispatch means the enrolled poll endpoint could never have
        # delivered this command. Do not use missing logs as proof of no execution.
        if any(x['job_id']==op['job_id'] for x in c.ledger.list('lab_worker_dispatch')):continue
        if any(x['job_id']==op['job_id'] for x in c.ledger.list('lab_worker_result')):continue
        try:saved=c.ledger.get('school_native_spec',op['id'])
        except KeyError:continue
        if saved['spec']!=spec_for(c,op):raise Conflict('Pre-delivery saved specification changed')
        w=observation(c);native=(w.get('runtime') or {}).get('school') or {}
        if w.get('stale') or w.get('connectivity')!='online' or not native.get('installed') or not isinstance(native.get('runs'),list):continue
        if any(r.get('id')==op['id'] for r in native['runs']):continue
        ready=readiness(c,s)
        if not ready['ready']:return school.save(c,s,waiting=ready,next_action='Rechecking readiness before delivering the same reserved baseline; no model attempt has started')
        request='school-predispatch-repair-'+op['id'][4:]
        jid='lab_'+hashlib.sha256((s['actor']+'\0'+request).encode()).hexdigest()[:32]
        record={'id':op['id'],'program_id':s['id'],'original_job_id':op['job_id'],'job_id':jid,'request_id':request,
                'authorization_sha256':s['authorization'],'configuration_sha256':digest(saved['spec']),
                'original_receipt_sha256':job['completion_digest'],'at':time.time(),
                'reason':'Legacy managed envelope rejected school_execute before any outbound delivery',
                'proof':'Original task terminal; saved spec unchanged; no dispatch/result exists; fresh school inventory has no matching run; readiness passed',
                'accounting':'Existing school reservation retained; zero additional model-load or answer allowance'}
        c.ledger.put('school_delivery_reconciliation',op['id'],record)
        ensure_delivery_queue(c,s)
        with c.ledger.transaction() as db:c.ledger._event(db,s['id'],'PROGRAM_DELIVERY_RECONCILED',record)
        return school.save(c,s,waiting=None,next_action='Deliver the original reserved baseline through the repaired typed worker route')
    return None


def execute(c, task, operation):
    oid = operation['arguments']['operation_id']
    with school.locked(c):
        op = school.assert_dispatch(c, oid, task['run_id'])
        # Same operation identity is delivered once; transport uncertainty is
        # retained by the existing reservation fence, never retried as execution.
        c.reserve(task)
    if op['kind'] in {'review', 'plan'}:
        from .school_review_executor import dispatch
        return dispatch(c, task, op)
    if op['kind'] == 'native':
        return execute_native(c, task, op)
    spec = spec_for(c, op)
    c.ledger.put('school_native_spec', oid, {'id': oid, 'spec': spec})
    if op['worker'] == 'jupiter':
        return outbound(c, task, 'school_execute', {'spec': spec})
    r = call(c, op['worker'], 'prepare', spec=spec)
    if r.get('error'):
        school.record(c,oid,{**r,'id':oid});return {'outcome':'blocked' if r.get('before_launch') else 'needs_reconciliation','code':'SCHOOL_PREPARATION_REJECTED'}
    r = call(c, op['worker'], 'start', run_id=oid, request_id=task['run_id'])
    school.record(c, oid, r)
    return {'outcome': ('blocked' if r.get('before_launch') else 'needs_reconciliation') if r.get('error') else 'completed', 'code': 'SCHOOL_LAUNCH_BLOCKED' if r.get('error') else 'SCHOOL_OWNED_REQUEST_ACCEPTED', 'operation_id': oid, 'dispatch_only': True}


def control(c, task, operation):
    args = operation['arguments']; op = c.ledger.get('school_operation', args['operation_id']); s = school.get(c, op['program_id'])
    if s['intent'] != args['action'] or op['id'] not in s['active']:
        return {'outcome': 'completed', 'code': 'CONTROL_SUPERSEDED_NO_ACTION'}
    c.reserve(task)
    if op['kind'] in {'review', 'plan'}:
        from .school_review_executor import call as review_call
        review_call('cancel', run_id=op['id'])
    elif op['kind'] == 'native':
        from .synthetic import cancel_remote
        cancel_remote(c, {'run_id': op['job_id']})
    elif op['worker'] == 'jupiter':
        return outbound(c, task, 'school_control', {'run_id': op['id'], 'control': args['action']})
    else:
        call(c, op['worker'], 'control', run_id=op['id'], control=args['action'])
    return {'outcome': 'completed', 'code': 'OWNED_CONTROL_REQUESTED_NOT_EXIT_CONFIRMATION'}


def resume_operation(c, s, op):
    """Charge one fresh load/recovery, preserve original stage/update reservation."""
    if op['kind'] != 'train' or not op.get('checkpoint') or not (op.get('publication') or {}).get('verified'):
        return school.save(c, s, phase='Blocked', blocker='A verified optimizer-boundary checkpoint and publication are required for module recovery')
    plan = school.syllabus(c, s); checkpoint = op['checkpoint']['checkpoint']; key = op['id'] + '-resume-' + checkpoint + '-' + str(op.get('attempt',1))
    rid = 'lab_' + digest(key)[:32]
    prior = next((x for x in c.ledger.list('school_recovery') if x['id'] == rid), None)
    if not prior:
        used = school.usage(c, s['id'])
        if used['loads'] >= plan['envelope']['loads'] or used['recoveries'] >= plan['envelope']['recoveries']:
            return school.save(c, s, phase='Paused', blocker='Recovery allowance exhausted; saved checkpoint retained', resume_phase=s['phase'])
        value = {'id': rid, 'cost': {'loads': 1, 'recoveries': 1}, 'operation_id': op['id'], 'checkpoint': checkpoint}
        with c.ledger.transaction() as db:
            old = db.execute("SELECT body FROM events WHERE run_id=? AND event='PROGRAM_RESERVED' AND json_extract(body,'$.id')=?", (s['id'], rid)).fetchone()
            if old:
                if json.loads(old[0]) != value: raise Conflict('Recovery reservation differs')
            else: c.ledger._event(db, s['id'], 'PROGRAM_RESERVED', value)
        c.ledger.put('school_recovery', rid, value)
    job = c.queue('school_resume', {'operation_id': op['id'], 'recovery_id': rid}, s['actor'], key)
    if c.inspect(job['id'])['state'] in {'failed', 'blocked', 'needs_reconciliation'}:
        return school.save(c, s, next_action='Reconcile the same recovery request; it will not be replayed')
    return school.save(c, s, next_action='Restore the saved optimizer, RNG and cursor within this module')


def resume(c, task, operation):
    args = operation['arguments']; op = c.ledger.get('school_operation', args['operation_id']); s = school.get(c, op['program_id'])
    saved = c.ledger.get('school_recovery', args['recovery_id'])
    if saved['operation_id'] != op['id'] or s['intent'] != 'run' or op['id'] not in s['active']:
        raise Conflict('Recovery ownership differs')
    c.reserve(task)
    if op['worker'] == 'jupiter':
        return outbound(c, task, 'school_resume', {'run_id': op['id'], 'checkpoint': saved['checkpoint']})
    r = call(c, op['worker'], 'start', run_id=op['id'], checkpoint=saved['checkpoint'], request_id=task['run_id'])
    school.record(c, op['id'], r)
    return {'outcome': 'completed', 'code': 'OWNED_RECOVERY_REQUEST_ACCEPTED'}


def execute_native(c, task, op):
    if op['program_id']=='lab_95e16491cfffb8e82ff8ab09381a7002' and len(op['payload']['records'])==24:
        from .school_campaign_native import execute
        return execute(c,task,op)
    from . import studio_native_answers as native
    payload = {'job_id': task['run_id'], 'pins': json.loads((native.ROOT / 'config/lab-original-synthetic-source.v1.json').read_text())['files'],
               'bundle': op['payload'], 'bundle_sha256': digest(op['payload'])}
    school.record(c,op['id'],{'state':'checking','activity':'Native answer check requested; awaiting scoped lab execution evidence','observed_at':time.time(),'sequence':time.time_ns(),'process_alive':False,'started_at':time.time()})
    r = transport.python('rpi3', (native.ASSETS / 'safety.py').read_text() + '\n' + native.REMOTE, payload=payload, timeout=150)
    mapping = {(x['question_id'], x['side']): x['cache_id'] for x in op['payload']['records']}
    for row in r.get('records', []):
        if row['status'] in {'correct', 'incorrect'}:
            c.ledger.put('school_native_answer', mapping[(row['question_id'], row['side'])], row)
    value = {'id': op['id'], 'state': r['state'], 'result': r, 'finished_at': r.get('finished_at'), 'activity': 'Saved answers checked on the scoped lab fixtures'}
    school.record(c, op['id'], value)
    return {'outcome': 'completed', 'operation_id': op['id'], 'native_result': r}


NAS_WRITE = r'''
import json,sys,hashlib,base64,os,re
from pathlib import Path
v=json.load(sys.stdin);assert re.fullmatch('lab_[a-f0-9]{32}',v['run_id']);assert type(v['attempt']) is int and 1<=v['attempt']<=3
base=Path("NAS_ROOT");assert Path('/srv/ai-storage').is_mount()
n=Path(v['name']);assert not n.is_absolute() and '..' not in n.parts and len(n.parts)<=4
p=base/v['run_id']/('attempt-'+str(v['attempt']))/n;p.parent.mkdir(parents=True,exist_ok=True)
def sha(f):
 with f.open('rb') as s:return hashlib.file_digest(s,'sha256').hexdigest()
if p.exists():assert sha(p)==v['sha256'];print(json.dumps({'verified':True,'offset':v['size']}))
else:
 temp=p.with_name(p.name+'.partial');data=base64.b64decode(v['data'],validate=True);assert len(data)<=256*1024
 if not temp.exists():temp.touch()
 size=temp.stat().st_size
 if size==v['offset']:
  with temp.open('ab') as f:f.write(data);f.flush();os.fsync(f.fileno())
 elif size>=v['offset']+len(data):
  with temp.open('rb') as f:f.seek(v['offset']);assert f.read(len(data))==data
 else:raise ValueError('Archive partial offset differs')
 complete=temp.stat().st_size==v['size']
 if complete:assert sha(temp)==v['sha256'];os.replace(temp,p)
 print(json.dumps({'verified':complete,'offset':p.stat().st_size if complete else temp.stat().st_size}))
'''.replace('NAS_ROOT', NAS)


def publish(c, r):
    if (r.get('publication') or {}).get('verified') or not r.get('artifact_manifest'):
        return r
    manifest = r['artifact_manifest']; path = c.state / (r['id'] + '-school-nas-' + str(manifest['attempt']) + '.json')
    state = json.loads(path.read_text()) if path.exists() else {}
    names = list(manifest['files']) + ['artifacts.json']; budget = 24
    for name in names:
        offset = state.get(name, 0)
        if offset == 'verified':
            continue
        while budget and offset != 'verified':
            if name == 'artifacts.json':
                raw = canonical(manifest).encode(); part = {'data': base64.b64encode(raw).decode(), 'sha256': hashlib.sha256(raw).hexdigest(), 'size': len(raw), 'offset': 0}
            else:
                part = call(c, 'granite-amd', 'file', run_id=r['id'], name=name, offset=offset)
            out = transport.python('curriculum', NAS_WRITE, payload={**part, 'run_id': r['id'], 'attempt': manifest['attempt'], 'name': name}, timeout=25)
            offset = 'verified' if out['verified'] else out['offset']; state[name] = offset; path.write_text(canonical(state)); budget -= 1
        if not budget:
            break
    if all(state.get(n) == 'verified' for n in names):
        pub = {'verified': True, 'path': NAS + '/' + r['id'] + '/attempt-' + str(manifest['attempt']), 'manifest_sha256': digest(manifest), 'files': len(manifest['files']), 'attempt': manifest['attempt']}
        call(c, 'granite-amd', 'ack', run_id=r['id'], manifest_sha256=digest(manifest), publication=pub)
        return {**r, 'publication': pub}
    return {**r, 'publication': {'verified': False, 'files_verified': sum(v == 'verified' for v in state.values()), 'files_total': len(names)}}


def observe(c):
    from .school_campaign_fixed_reservation import pending_delivery
    operations = [op for op in c.ledger.list('school_operation') if not pending_delivery(c, op)]
    if not operations:
        return
    from .school_review_executor import observe as reviews
    reviews(c)
    for worker in ('granite-amd', 'jupiter'):
        if not any(x['worker'] == worker and x['kind'] in {'train', 'baseline', 'assess'} and (school.operation(c, x['id'])['state'] not in {'completed', 'failed', 'stopped'} or not (school.operation(c,x['id']).get('publication') or {}).get('verified')) for x in operations):
            continue
        try:
            if worker == 'granite-amd':
                rows = call(c, worker, 'observe')['runs']
            else:
                from .outbound_worker import observation
                v = observation(c)
                if v.get('stale') or v.get('connectivity') != 'online':
                    continue
                from .school_campaign_execute import select_observed_runs
                rows = select_observed_runs(c,v)
            for row in rows:
                if not any(x['id'] == row['id'] for x in operations):
                    continue
                if worker == 'granite-amd':
                    row = publish(c, row)
                elif (row.get('publication') or {}).get('verified'):
                    row = load_jupiter_archive(row)
                if worker=='jupiter' and row['state'] in school.TERMINAL and not (row.get('publication') or {}).get('verified'):
                    row = {**row, 'evidence_pending': True, 'activity': 'Execution ended; verifying retained evidence publication'}
                school.record(c, row['id'], row)
        except (transport.AccessBlocked, ValueError, KeyError, OSError, Conflict):
            continue  # Keep last observation and its time, never idle on collection failure.


def load_jupiter_archive(row):
    # Exact archive namespace, fixed files and readback checks; never read arbitrary UI paths.
    code = '''import json,sys,hashlib,re
from pathlib import Path
v=json.load(sys.stdin);assert re.fullmatch('lab_[a-f0-9]{32}',v['id']);p=Path(''' + repr(NAS) + ''')/v['id']/('attempt-'+str(v['publication']['attempt']))
m=json.loads((p/'artifacts.json').read_text());canonical=lambda x:json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True)
assert hashlib.sha256(canonical(m).encode()).hexdigest()==v['publication']['manifest_sha256']
out={}
for name in ['status.json','answers.jsonl','metrics.jsonl','resources.jsonl','events.jsonl','trainer.log']:
 f=p/name
 if name not in m['files']:continue
 assert f.stat().st_size<=4*1024**2 and hashlib.sha256(f.read_bytes()).hexdigest()==m['files'][name]
 out[name]=f.read_text()
print(json.dumps(out))'''
    parts = transport.python('curriculum', code, payload=row, timeout=25)
    status=json.loads(parts['status.json'])
    selected=row.get('checkpoint')
    if isinstance(selected,dict):
        if status.get('checkpoint')!=selected.get('checkpoint'):
            raise Conflict('Published optimizer checkpoint and native identity differ')
        status['checkpoint']=selected
    out = {**row, **status, 'evidence_pending':False}
    for name in ('answers', 'metrics', 'resources', 'events'):
        out[name] = [json.loads(x) for x in parts.get(name + '.jsonl', '').splitlines()]
    out['logs'] = [{'source': 'Native ' + row['kind'], 'text': parts.get('trainer.log', '')[-65536:], 'event_at': None, 'historical': True, 'received_at': row['observed_at']}]
    return out
