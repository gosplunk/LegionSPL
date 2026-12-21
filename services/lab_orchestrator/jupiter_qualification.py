"""One reviewed Jupiter qualification using existing plan, receipt and dispatch contracts."""
import time
from private_workers.jupiter.qualification_v1 import contract
from private_workers.jupiter.qualification_v1.common import require,Refused,digest
from . import jupiter_managed as managed,outbound_worker

KIND='jupiter_qualification_authorization'
def prepare(c,task,operation):
    cfg=managed.settings(c);spec=contract.build_spec(task['run_id'],'ornith_nf4',cfg);sha=contract.validate(spec,cfg,dispatch=False)
    plan={'id':task['run_id'],'worker':'jupiter','actor':operation['actor'],'installation_id':cfg['installation_id'],'settings':cfg,'configuration_sha256':sha,'spec':spec,'qualification':True}
    c.ledger.put(managed.PLAN_KIND,plan['id'],plan)
    return {'outcome':'completed','code':'JUPITER_QUALIFICATION_PREPARED_NOT_AUTHORIZED','run_id':plan['id'],'configuration_sha256':sha,'training_started':False,'scope':'Two loads, two updates, eight exact training records; pause/exit after update1; separately rechecked resume to update2'}

def current_grant(c,plan):
    values=[x['grant'] for x in c.ledger.list(KIND) if x['grant']['job_id']==plan['id']]
    return max(values,key=lambda x:x['authorized_at']) if values else None

def live_check(c,plan):
    cfg=managed.settings(c);require(cfg==plan['settings'],'REVIEWED_SETTINGS_CHANGED')
    contract.validate(plan['spec'],cfg,dispatch=False)
    w=outbound_worker.observation(c);require(w.get('connectivity')=='online' and not w.get('stale'),'JUPITER_AGENT_OFFLINE')
    q=w.get('runtime',{}).get('managed_qualification',{});q=q if isinstance(q,dict) else {}
    require(w.get('agent_version')=='1.3.1' and q.get('source_sha256')==contract.source_identity(),'MANAGED_QUALIFICATION_HOOK_NOT_INSTALLED')
    require(not any(x.get('state')=='UNKNOWN' for x in q.get('runs',[])),'AMBIGUOUS_OWNED_PROCESS_RECONCILE')
    return cfg,w,q

def availability(c,w):
    require(not any(a['worker']=='jupiter' and a['expires_at']>time.time() for a in c.ledger.list('lab_inference_allocation')),'CONFLICTING_INFERENCE_ALLOCATION')
    g=w.get('gpus',[]);require(len(g)==1 and g[0]['uuid']==contract.GPU_UUID,'ASSIGNED_GPU_IDENTITY_MISMATCH');g=g[0]
    require(g.get('vram_bytes') is not None and g.get('used_bytes') is not None and g['vram_bytes']-g['used_bytes']>=19*1024**3,'INSUFFICIENT_GPU_HEADROOM')
    from private_workers.jupiter.qualification_v1.availability_v1 import POLICY,MAX_AGE
    a=w.get('runtime',{}).get('managed_qualification',{}).get('availability',{})
    require(a.get('policy')==POLICY,'DESKTOP_OBSERVATION_REQUIRED')
    require(type(a.get('observed_at')) in (int,float) and 0<=time.time()-a['observed_at']<=MAX_AGE,'DESKTOP_OBSERVATION_STALE')
    require(a.get('status')=='pass',a.get('code','DESKTOP_OBSERVATION_REQUIRED'))

def authorize(c,task,operation):
    args=operation['arguments'];p=managed.plan_for(c,args['run_id']);require(p and p.get('qualification'),'QUALIFICATION_PLAN_REQUIRED')
    require(args['configuration_sha256']==p['configuration_sha256'] and args['scope']=='two-loads-two-updates' and args['availability']=='available-60-minutes','EXPLICIT_BOUNDED_AUTHORIZATION_REQUIRED')
    cfg,w,q=live_check(c,p);availability(c,w);require(not any(r.get('owned_process_alive') for r in q.get('runs',[])),'OWNED_ALLOCATION_BUSY')
    now=time.time();grant={'job_id':p['id'],'configuration_sha256':p['configuration_sha256'],'installation_id':cfg['installation_id'],'actor':operation['actor'],'authorized_at':now,'expires_at':now+3600,'available':True,'gpu_uuid':contract.GPU_UUID,'loads_max':2,'updates_max':2}
    contract.validate_grant(grant,p['spec'],cfg);c.ledger.put(KIND,task['run_id'],{'id':task['run_id'],'grant':grant})
    return {'outcome':'completed','code':'BOUNDED_GPU_AUTHORIZATION_RECORDED_NO_LAUNCH','run_id':p['id'],'expires_at':grant['expires_at'],'training_started':False}

def dispatch(c,task,operation):
    try:
        args=operation['arguments'];p=managed.plan_for(c,args['run_id']);require(p and p.get('qualification'),'QUALIFICATION_PLAN_REQUIRED')
        cfg,w,q=live_check(c,p);op=operation['operation'];grant=current_grant(c,p)
        if op in {'training_launch','training_resume_exact'}:
            require(args['configuration_sha256']==p['configuration_sha256'],'REVIEWED_CONFIGURATION_MISMATCH')
            require(grant is not None,'GPU_EXECUTION_NOT_AUTHORIZED');contract.validate_grant(grant,p['spec'],cfg);availability(c,w)
            require(not any(r.get('owned_process_alive') for r in q.get('runs',[])),'OWNED_ALLOCATION_BUSY')
            runs=[r for r in q.get('runs',[]) if r['job_id']==p['id']]
            if op=='training_launch':
                require(not runs,'RUN_ALREADY_ATTEMPTED_NO_RELAUNCH')
                for d in c.ledger.list('lab_worker_dispatch'):
                    if d['operation']=='training_launch' and d['arguments'].get('spec',{}).get('job_id')==p['id']:
                        require(d['job_id']==task['run_id'],'PRIOR_LAUNCH_INTENT_RECONCILE')
                remote={'spec':p['spec'],'configuration_sha256':p['configuration_sha256'],'authorization':grant}
            else:
                require(len(runs)==1 and runs[0]['state']=='PAUSED' and runs[0].get('result',{}).get('loads')==1,'CONFIRMED_FIRST_BOUNDARY_REQUIRED')
                require(args['checkpoint']=='checkpoint-000001','EXACT_FIRST_CHECKPOINT_REQUIRED');remote={**args,'authorization':grant}
        else:remote=args
        try:existing=c.ledger.get('lab_worker_dispatch',task['run_id'])
        except KeyError:existing=None
        expected={'job_id':task['run_id'],'operation':op,'arguments':remote,'installation_id':cfg['installation_id']}
        if existing:require(existing==expected,'DISPATCH_IDENTITY_CONFLICT')
        else:
            c.reserve(task);c.ledger.put('lab_worker_dispatch',task['run_id'],expected)
        receipt=managed.wait_for_result(c,task['run_id'],op,timeout_seconds=60 if op in {'training_launch','training_resume_exact'} else 35)
        if op=='jupiter_qualification_collect' and receipt['outcome']=='completed':
            observed=outbound_worker.observation(c).get('runtime',{}).get('managed_qualification',{})
            rows=[r for r in observed.get('runs',[]) if r['job_id']==p['id']]
            require(len(rows)==1 and rows[0].get('publication',{}).get('status')=='VERIFIED','RESULT_PUBLICATION_NOT_OBSERVED')
            c.ledger.put('jupiter_qualification_result',task['run_id'],{'id':task['run_id'],'run_id':p['id'],'result':rows[0]['result'],'publication':rows[0]['publication']})
            receipt.update(result=rows[0]['result'],publication=rows[0]['publication'])
        return receipt
    except Refused as e:return managed.blocked(str(e))

def project(c):
    plans=[p for p in c.ledger.list(managed.PLAN_KIND) if p.get('qualification')]
    if not plans:return None
    p=max(plans,key=lambda x:c.ledger.run(x['id'])['created']);blockers=[];w=outbound_worker.observation(c);q=w.get('runtime',{}).get('managed_qualification',{});q=q if isinstance(q,dict) else {};rows=[r for r in q.get('runs',[]) if r.get('job_id')==p['id']];run=rows[0] if rows else None
    try:cfg,w,q=live_check(c,p)
    except Refused as e:blockers.append(str(e));cfg=p['settings']
    grant=current_grant(c,p)
    try:
        availability(c,w)
    except Refused as e:blockers.append(str(e))
    try:
        require(grant is not None,'GPU_EXECUTION_NOT_AUTHORIZED');contract.validate_grant(grant,p['spec'],cfg)
    except Refused as e:blockers.append(str(e))
    launches=[x for x in c.ledger.list('lab_operation') if x['operation']=='training_launch' and x['arguments'].get('run_id')==p['id']]
    launch=c.inspect(launches[-1]['id']) if launches else None
    if launch and not run and launch['state'] not in {'blocked','failed','canceled'}:blockers.append('LAUNCH_REQUEST_RETAINED_WAIT_FOR_OWNED_PROCESS')
    if run and run.get('owned_process_alive'):blockers.append('OWNED_PROCESS_ACTIVE')
    resume=bool(run and run['state']=='PAUSED' and (run.get('result') or {}).get('loads')==1)
    if run and not resume:blockers.append('RUN_EXISTS_INSPECT_RETAINED_EVIDENCE')
    requests=[x for x in c.ledger.list('lab_operation') if x['operation']=='jupiter_qualification_authorize' and x['arguments'].get('run_id')==p['id'] and x['arguments'].get('configuration_sha256')==p['configuration_sha256'] and x['arguments'].get('scope')=='two-loads-two-updates' and x['arguments'].get('availability')=='available-60-minutes']
    request=max(requests,key=lambda x:c.ledger.run(x['id'])['created']) if requests else None
    view={'run_id':p['id'],'configuration_sha256':p['configuration_sha256'],'spec':p['spec'],'blockers':blockers,'can_launch':not blockers and not run,'can_resume':not blockers and resume,'run':run,'launch_request':{'id':launch['id'],'state':launch['state']} if launch else None,'authorization_request':{'id':request['id'],'state':c.inspect(request['id'])['state']} if request else None,'authorization_at':grant['authorized_at'] if grant else None,'authorization_recorded':grant is not None,'training_ready':False,'availability':q.get('availability',{}),'record_ids':__import__('private_workers.jupiter.qualification_v1.engine',fromlist=['next_order']).next_order(contract.pins()['selected_ids'],1729,0)[:8],'scope':{'loads':2,'updates':2,'records':8,'sequence_length':512,'first_boundary':'update1 / cursor4 / checkpoint1 / confirmed exit','second_boundary':'fresh process restore / update2 / cursor8 / checkpoint2','no_automatic_retry':True}}
    from .jupiter_status import presentation
    view['presentation']=presentation(view,w)
    return view
