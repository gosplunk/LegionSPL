"""Authenticated browser diagnostic using exactly the production root route."""
import time,uuid
from . import root_codex,school

def check(c,actor):
    value={'id':'connection_'+uuid.uuid4().hex,'at':time.time(),'actor':actor,'provider_calls':0,
           'scope':'Local service-to-launcher check only; no provider job.',
           'route':'Studio backend → pinned SSH operator@Legion → sudo -n -k -- /usr/local/sbin/legionspl-codex-worker health'}
    try:
        health=root_codex.request('health')
        if health.get('auth_owner')!='root' or health.get('effective_uid')!=0 or health.get('codex_home')!='/root/.codex':raise ValueError('Launcher identity differs from the fixed root context')
        value.update(ready=health.get('ready') is True,health=health,
                     message='Root Codex launcher ready — no sudo password required.' if health.get('ready') else health.get('setup_action'))
    except Exception as exc:
        value.update(ready=False,message='Local root launcher check failed: '+str(exc)[:250],next_action='Restore the dedicated Legion launcher/sudo route. No operator fallback is permitted.')
    proofs=[]
    for op in c.ledger.list('school_operation'):
        if op['kind'] not in {'review','plan'}:continue
        r=school.operation(c,op['id']);executor=r.get('executor') or {}
        if r['state']=='completed' and executor.get('auth_owner')=='root' and r.get('sessions') and r.get('result'):
            proofs.append({'operation_id':op['id'],'controller_job_id':op['job_id'],'program_id':op['program_id'],'finished_at':r.get('finished_at'),'input_sha256':executor['input_sha256'],'session_id':r['sessions'][0]['session_id']})
    value['retained_live_completion']=max(proofs,key=lambda r:r.get('finished_at') or 0) if proofs else None
    c.ledger.put('codex_connection_check',value['id'],value)
    return value

def queue(c,actor):
    requests=c.ledger.list('codex_connection_request')
    for r in requests:
        job=c.inspect(r['id'])
        if job['state'] in {'queued','running'}:return {'id':r['id'],'message':'Checking the local root launcher through the controller worker.'}
    job=c.queue('codex_connection_check',{},actor,'codex-local-check-'+str(int(time.time()//30)))
    try:c.ledger.get('codex_connection_request',job['id'])
    except KeyError:c.ledger.put('codex_connection_request',job['id'],{'id':job['id'],'created_at':time.time(),'actor':actor})
    return {'id':job['id'],'message':'Checking the local root launcher through the controller worker.'}

def execute(c,task,spec):
    c.reserve(task)
    value=check(c,spec['actor'])
    c.ledger.put('codex_connection_result',task['run_id'],value)
    return {'outcome':'completed' if value['ready'] else 'blocked','check_id':value['id'],'provider_calls':0,'message':value['message']}

def status(c):
    requests=c.ledger.list('codex_connection_request')
    if not requests:return None
    r=max(requests,key=lambda r:r['created_at']);job=c.inspect(r['id'])
    try:return {**c.ledger.get('codex_connection_result',r['id']),'job_id':r['id'],'job_state':job['state']}
    except KeyError:return {'job_id':r['id'],'job_state':job['state'],'message':'Checking root Codex launcher' if job['state'] in {'queued','running'} else 'Local launcher check did not complete; inspect this controller job.'}
