"""Private outbound Jupiter transport. Existing Model Lab tasks/receipts remain authority."""
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import time
import uuid
from spl_qlora_model_lab.store import Conflict, canonical
from .contracts import JOB_ID

OPS = {'school_campaign_execute','school_campaign_preflight','school_execute','school_control','school_resume','ornith_comparison_prepare','ornith_comparison_collect','comparison_start','ornith_trial_prepare','ornith_trial_collect','jupiter_qualification_collect', 'jupiter_discover', 'jupiter_telemetry', 'jupiter_logs',
       'training_launch', 'training_pause', 'training_stop',
       'training_checkpoint', 'training_resume_exact'}
CAPABILITIES = {k: False for k in ('start','stop','checkpoint','pause','resume')}


def setup(c):
    with c.ledger.transaction() as db:
        db.execute('CREATE TABLE IF NOT EXISTS lab_worker_observations (worker TEXT PRIMARY KEY, installation TEXT NOT NULL, sequence INTEGER NOT NULL, received REAL NOT NULL, digest TEXT NOT NULL, body TEXT NOT NULL)')


def enroll(c, body, actor):
    if not isinstance(body,dict) or set(body)!={'installation_id','hostname'}:raise ValueError('Invalid enrollment')
    if not re.fullmatch('[a-f0-9]{32}',body['installation_id']) or not re.fullmatch('[A-Za-z0-9_.-]{1,64}',body['hostname']):raise ValueError('Invalid identity')
    token=secrets.token_urlsafe(48)
    record={**body,'worker':'jupiter','token_sha256':hashlib.sha256(token.encode()).hexdigest(),'actor':actor,'created':time.time()}
    # Exclusive enrollment: never silently replace a connected worker credential.
    p=c.state/'jupiter-credential.json'
    try:fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    except FileExistsError:raise Conflict('JUPITER_ALREADY_ENROLLED: revoke explicitly before reinstalling')
    with os.fdopen(fd,'w') as f:json.dump(record,f);f.flush();os.fsync(f.fileno())
    setup(c)
    return {'worker':'jupiter','installation_id':body['installation_id'],'credential':token,'endpoint':'https://192.0.2.247:9443/api/worker/jupiter/poll','poll_seconds':10}


def authenticate(c, authorization):
    try:r=json.loads((c.state/'jupiter-credential.json').read_text())
    except (OSError,ValueError):raise PermissionError('Worker not enrolled') from None
    if not isinstance(authorization,str) or not authorization.startswith('Bearer ') or len(authorization)>256:raise PermissionError('Worker authentication required')
    if not hmac.compare_digest(hashlib.sha256(authorization[7:].encode()).hexdigest(),r['token_sha256']):raise PermissionError('Worker authentication rejected')
    return r


def revoke(c,actor):
    p=c.state/'jupiter-credential.json'
    if p.exists():p.unlink()
    with c.ledger.transaction() as db:c.ledger._event(db,None,'JUPITER_CREDENTIAL_REVOKED',{'actor':actor})
    return {'revoked':True,'worker':'jupiter'}


def clean_observation(value):
    if not isinstance(value,dict) or set(value)-{'hostname','platform','agent_version','gpus','runtime','logs','owned_processes','disk_free_bytes'}:raise ValueError('Invalid observation')
    if value.get('platform')!='Windows' or not re.fullmatch('[A-Za-z0-9_.-]{1,64}',value.get('hostname','')):raise ValueError('Native Windows identity required')
    if len(canonical(value).encode())>48000:raise ValueError('Observation exceeds bound')
    gpus=value.get('gpus',[])
    if not isinstance(gpus,list) or len(gpus)>8:raise ValueError('GPU bound')
    for g in gpus:
        if not isinstance(g,dict) or set(g)-{'model','uuid','driver','vram_bytes','used_bytes','utilization_percent','temperature_c','power_w'}:raise ValueError('GPU contract')
        for k in ('vram_bytes','used_bytes','utilization_percent','temperature_c','power_w'):
            n=g.get(k)
            if n is not None and (type(n) not in (int,float) or not math.isfinite(n) or n<0):raise ValueError('GPU measurement')
    logs=value.get('logs',[])
    if not isinstance(logs,list) or len(logs)>40 or any(not isinstance(x,dict) or set(x)!={'at','code'} or not re.fullmatch('[A-Z0-9_]{1,80}',str(x['code'])) for x in logs):raise ValueError('Logs must be bounded structured event codes')
    runtime=value.get('runtime',{})
    if not isinstance(runtime,dict):raise ValueError('Runtime contract')
    # Discovery never grants model/training readiness; no supported native trainer is assumed.
    runtime={**runtime,'eligible_for_training':False,'capabilities':CAPABILITIES,'qualification':'NOT_RUN','model_loaded':False}
    return {**value,'runtime':runtime}


def poll(c,credential,body):
    if not isinstance(body,dict) or set(body)!={'installation_id','sequence','observation','results'}:raise ValueError('Invalid poll')
    if body['installation_id']!=credential['installation_id']:raise PermissionError('Installation differs')
    seq=body['sequence']
    if type(seq)!=int or not 1<=seq<=2**53:raise ValueError('Invalid sequence')
    observation=clean_observation(body['observation'])
    if observation['hostname']!=credential['hostname']:raise PermissionError('Host differs')
    results=body['results']
    if not isinstance(results,list) or len(results)>4:raise ValueError('Result bound')
    setup(c);sha=hashlib.sha256(canonical(body).encode()).hexdigest();now=time.time()
    with c.ledger.transaction() as db:
        prior=db.execute('SELECT * FROM lab_worker_observations WHERE worker=?',('jupiter',)).fetchone()
        if prior and prior['installation']==body['installation_id'] and (seq<prior['sequence'] or (seq==prior['sequence'] and sha!=prior['digest'])):raise Conflict('STALE_WORKER_SEQUENCE')
        db.execute('INSERT OR REPLACE INTO lab_worker_observations VALUES(?,?,?,?,?,?)',('jupiter',body['installation_id'],seq,now,sha,canonical(observation)))
    acknowledged=[]
    for result in results:
        if not isinstance(result,dict) or set(result)!={'job_id','operation','outcome','code'} or not JOB_ID.fullmatch(result.get('job_id','')) or result.get('operation') not in OPS or result.get('outcome') not in {'completed','blocked','failed'} or not re.fullmatch('[A-Z0-9_]{1,80}',result.get('code','')):raise ValueError('Result contract')
        spec=c.ledger.get('lab_operation',result['job_id'])
        dispatch=c.ledger.get('lab_worker_dispatch',result['job_id'])
        mapped=False
        if spec['operation'] in {'campaign_comparison_prepare','campaign_next_prepare'} and result['operation']=='ornith_comparison_prepare':
            from .campaigns import reserved_operation
            plan=c.ledger.get('ornith_comparison_plan',result['job_id'])
            campaign_id=spec['arguments'].get('campaign_id')
            if spec['operation']=='campaign_next_prepare':
                successor=c.ledger.get('campaign_next_plan',spec['arguments']['plan_id'])
                if successor['preparation_id']!=result['job_id']:raise Conflict('Successor preparation identity differs')
                campaign_id=successor['target_campaign']
            mapped=(reserved_operation(c,result['job_id']) and plan['config'].get('campaign_id')==campaign_id and dispatch['arguments']=={'spec':plan['config'],'configuration_sha256':plan['configuration_sha256']})
        if (spec['operation']!=result['operation'] and not mapped) or dispatch['operation']!=result['operation'] or dispatch['installation_id']!=body['installation_id']:raise Conflict('Result ownership differs')
        c.ledger.put('lab_worker_result',result['job_id'],result)
        acknowledged.append(result['job_id'])
    with c.ledger._connect() as db:
        rows=db.execute("SELECT e.body FROM entities e JOIN runs r ON r.id=e.id JOIN tasks t ON t.run_id=r.id WHERE e.kind='lab_worker_dispatch' AND r.state='RUNNING' AND t.state='RUNNING' AND t.lease_until>? ORDER BY r.created LIMIT 4",(now,)).fetchall()
    jobs=[]
    for row in rows:
        d=json.loads(row[0])
        if d['installation_id']==body['installation_id'] and d['operation'] in OPS:
            try:c.ledger.get('lab_worker_result',d['job_id'])
            except KeyError:jobs.append(d)
    return {'acknowledged':acknowledged,'jobs':jobs,'poll_seconds':10,'training_enabled':False}


def observation(c):
    setup(c)
    with c.ledger._connect() as db:r=db.execute("SELECT * FROM lab_worker_observations WHERE worker='jupiter'").fetchone()
    if not r:return {'connectivity':'not_enrolled' if not (c.state/'jupiter-credential.json').exists() else 'awaiting_heartbeat','gpus':[],'code':'NATIVE_AGENT_BOOTSTRAP_REQUIRED','runtime':{'phase':'NATIVE_AGENT_BOOTSTRAP_REQUIRED','capabilities':CAPABILITIES}}
    value=json.loads(r['body']);errors=[]
    if not isinstance(value,dict):value={};errors.append('Worker observation is not an object')
    if not isinstance(value.get('runtime'),dict):value['runtime']={};errors.append('Runtime observation unavailable')
    for key in ('managed_trial','managed_qualification'):
        raw=value['runtime'].get(key)
        if raw is None:continue
        if not isinstance(raw,dict):value['runtime'].pop(key);errors.append(key+' observation malformed');continue
        if not isinstance(raw.get('runs',[]),list):raw['runs']=[];errors.append(key+' run list malformed')
        raw['runs']=[x for x in raw.get('runs',[]) if isinstance(x,dict)]
        for run in raw['runs']:
            if run.get('publication') is not None and not isinstance(run['publication'],dict):run['publication']=None;errors.append(key+' publication malformed')
    if not isinstance(value.get('gpus',[]),list):value['gpus']=[];errors.append('GPU readings malformed')
    value['observation_errors']=errors
    age=time.time()-r['received'];connected=age<=45 and (c.state/'jupiter-credential.json').exists()
    return {**value,'observed_at':r['received'],'heartbeat_age_seconds':round(age,1),'connectivity':'online' if connected else 'offline','code':value['runtime'].get('phase','NATIVE_TRAINER_UNQUALIFIED'),'current_run':None,'stale':not connected,'capabilities':CAPABILITIES,'run_discovery':'Owned-process journal only; unknown processes are never controlled'}


def dispatch(c,task,spec):
    live=observation(c)
    if live['connectivity']!='online':return {'outcome':'blocked','code':'JUPITER_AGENT_OFFLINE','remedy':'Run the native outbound bootstrap or restore its existing scheduled task; no SSH required.'}
    credential=json.loads((c.state/'jupiter-credential.json').read_text())
    d={'job_id':task['run_id'],'operation':spec['operation'],'arguments':{},'installation_id':credential['installation_id']}
    c.ledger.put('lab_worker_dispatch',task['run_id'],d)
    deadline=time.monotonic()+35
    while time.monotonic()<deadline:
        try:
            r=c.ledger.get('lab_worker_result',task['run_id'])
            return {'outcome':r['outcome'],'code':r['code'],'worker':'jupiter','observation':observation(c),'training_started':False}
        except KeyError:pass
        time.sleep(.5)
    return {'outcome':'blocked','code':'JUPITER_ACK_NOT_OBSERVED','remedy':'Inspect agent heartbeat and retained job ID. No training was launched; retry is a new linked attempt.'}
