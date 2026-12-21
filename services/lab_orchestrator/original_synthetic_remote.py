"""Controller-authored bounded entrypoint for the original qualified .135 lab.

Only this compiled adapter is sent through SSH. Source modules are independently
pinned to the previously migrated qualified source; no share scripts are run.
"""
import hashlib
import json
from pathlib import Path
import re
import sys
import time

ROOT=Path('/root/synthetic_splunk_lab_v1')


def entry(p):
    if set(p)-{'action','job_id','environment_id','pins','anchor','definition_hash','fixture_hash','search_limit','scenario_id'}:
        raise ValueError('Unregistered remote fields')
    action=p['action'];job=p['job_id']
    if not re.fullmatch(r'lab_[a-f0-9]{32}',job):raise ValueError('Invalid controller identity')
    if action not in {'plan','run','cancel','list','native_plan','native_run'}:raise ValueError('Unregistered remote operation')
    for name,pin in p['pins'].items():
        path=ROOT/name
        if path.is_symlink() or not path.resolve().is_relative_to(ROOT.resolve()) or hashlib.sha256(path.read_bytes()).hexdigest()!=pin:
            raise ValueError('Qualified source revision differs')
    state=ROOT/'state';owned=state/'controller-legion'/job
    if action=='cancel':
        if owned.exists():(owned/'cancel-requested').touch(exist_ok=True)
        return {'status':'CANCEL_REQUEST_RECORDED','job_id':job}
    sys.path.insert(0,str(ROOT))
    from legionlab.safety import load_config
    from legionlab.factory.service import Consumer
    from legionlab.factory.engine import Definition,realize
    config=load_config(ROOT/'config/lab.v1.json');consumer=Consumer(state,config,'consumer')
    if action=='list':
        return catalog(consumer,state)
    if action in {'native_plan','native_run'}:return native_entry(p,consumer,config,state)
    eid=p['environment_id']
    if not re.fullmatch(r'factory2_[a-f0-9]{24}',eid):raise ValueError('Original factory definition required')
    definition=consumer._definition(eid)
    if definition['use_class']!='DEVELOPMENT' or definition['generator_version']!='environment-factory/2.2':
        raise ValueError('Current development definition required')
    anchor=p.get('anchor',int(time.time())-5000)
    if type(anchor) is not int or not time.time()-7200<anchor<time.time()-60:raise ValueError('Fresh bounded absolute anchor required')
    env=realize(Definition(**definition['parameters']),anchor,version=definition['generator_version'])
    events=sum(len(s['fixture']['events']) for s in env['sources'])
    if not 1<=events<=100:raise ValueError('Environment exceeds authorized100-event canary bound')
    plan={'environment_id':eid,'definition_hash':definition['definition_hash'],'fixture_hash':env['fixture_hash'],
          'environment_hash':env['environment_hash'],'anchor':anchor,'event_count':events,
          'task_count':len(env['tasks']),'generator_version':definition['generator_version'],
          'source_pins_sha256':hashlib.sha256(json.dumps(p['pins'],sort_keys=True).encode()).hexdigest(),
          'canonical_execution_state':str(state),'source_revision_scope':'byte-pinned qualified source modules'}
    if action=='plan':return plan
    if definition['definition_hash']!=p['definition_hash'] or env['fixture_hash']!=p['fixture_hash']:
        raise ValueError('Frozen dispatch plan differs')
    limit=p['search_limit']
    if type(limit) is not int or not 1<=limit<=40:raise ValueError('Search budget out of bound')
    owned.mkdir(mode=0o700,parents=True,exist_ok=True)
    retained=owned/'receipt.json';started=owned/'dispatch-started'
    if retained.exists():return json.loads(retained.read_text())
    try:
        with started.open('x') as f:f.write(json.dumps(plan,sort_keys=True))
    except FileExistsError:
        return {'status':'NEEDS_RECONCILIATION','reason':'Prior remote dispatch retained; never replay','plan':plan,'receipt_directory':str(owned)}
    from legionlab.native import NativeClient
    from legionlab.composition import qualification
    from legionlab.models import GateError
    counters={'search_jobs':0,'events':0};sids=[]
    earliest=min(e['time'] for s in env['sources'] for e in s['fixture']['events'])-1
    latest=max(e['time'] for s in env['sources'] for e in s['fixture']['events'])+1
    def control():
        if (owned/'cancel-requested').exists():raise GateError('CONTROLLER_CANCEL_REQUESTED')
    original_call=NativeClient.call
    def bounded_call(self,path,method='GET',data=None):
        if not (method=='POST' and path.endswith('/control')):
            control()  # Owned search retirement remains allowed after cancellation.
        if method=='POST' and path.endswith('/search/jobs'):
            if counters['search_jobs']>=limit:raise GateError('CONTROLLER_SEARCH_BUDGET_EXHAUSTED')
            query=data.get('search','')
            if not re.match(r'^search index=legionbench_dev source="legionlab/environment-[0-9]+/',query):
                raise GateError('CONTROLLER_DEVELOPMENT_SOURCE_SCOPE_REQUIRED')
            counters['search_jobs']+=1
            data=dict(data,earliest_time=str(earliest),latest_time=str(latest),max_time=min(self.timeout,20),max_count=1000)
            self.timeout=min(self.timeout,20)
        result=original_call(self,path,method,data)
        if method=='POST' and path.endswith('/search/jobs') and isinstance(result,dict) and result.get('sid'):sids.append(result['sid'])
        return result
    NativeClient.call=bounded_call
    original_ingest=qualification.ingest
    allowed={s['fixture']['fixture_hash'] for s in env['sources']}
    def bounded_ingest(config,ledger,observe,manifest,run,*args,**kwargs):
        control();n=len(manifest['events'])
        if manifest['fixture_hash'] not in allowed or counters['events']+n>events:raise GateError('CONTROLLER_EVENT_BUDGET_OR_FIXTURE_REJECTED')
        counters['events']+=n
        return original_ingest(config,ledger,observe,manifest,run,*args,**kwargs)
    qualification.ingest=bounded_ingest
    try:
        result=qualification.qualify(env,config,state)
        source_path=state/'environments/receipts'/(result['run']+'.json')
        response={'status':result['status'],'plan':plan,'actual_counts':counters,'owned_search_ids':sids,
                  'original_run_id':result['run'],'canonical_receipt':str(source_path),
                  'canonical_receipt_sha256':hashlib.sha256(source_path.read_bytes()).hexdigest(),
                  'source_checks':[{'role':s['role'],'checks':s['checks']} for s in result['source_checks']],
                  'scenarios':[{'scenario_id':s['scenario_id'],'status':s['status'],'agreement':s['agreement'],
                                'oracle_hash':s['oracle_hash'],'mutations':[{'id':m['id'],'status':m['status']} for m in s['mutations']]} for s in result['scenarios']],
                  'execution':'REAL_NATIVE_INDEXED','training_started':False,'judging_authority':'UNCHANGED',
                  'absolute_time':{'earliest':earliest,'latest':latest},'controller_job_id':job}
    except BaseException:
        response={'status':'NEEDS_RECONCILIATION','actual_counts':counters,'owned_search_ids':sids,
                  'plan':plan,'receipt_directory':str(owned),
                  'reason':'Original lab owns any ambiguous ingestion/search outcome; inspect its retained ledger before any retry'}
    temporary=owned/'receipt.tmp';temporary.write_text(json.dumps(response,sort_keys=True));temporary.replace(retained)
    return response


def catalog(consumer,state):
    # Single receipt traversal. Calling qualified() per definition repeatedly
    # reads large native receipts and exceeds this small host's preflight bound.
    admitted={}
    for path in sorted((state/'environments/receipts').glob('*.json')):
        receipt=json.loads(path.read_text())
        if receipt.get('status')!='ADMITTED':continue
        manifest=state/'environments/manifests'/(receipt['environment_id']+'.json')
        if not manifest.is_file():continue
        env=json.loads(manifest.read_text())
        if env.get('generator_version')!='environment-factory/2.2' or env.get('use_class')!='DEVELOPMENT':continue
        eid=env.get('definition_id')
        if not eid:continue
        admitted.setdefault(eid,set()).update(t['scenario_id'] for t in receipt['scenarios'] if t['status']=='ADMITTED')
    ids=sorted(admitted)[:100]
    return {'api_version':'legionlab.consumer/1','environments':[consumer.metadata(eid) for eid in ids],
            'native_scenarios':[{'id':sid,'environment_id':eid,'split':'development','evidence_tier':'original_native_admitted'}
                                for eid in ids for sid in sorted(admitted[eid])],
            'total':len(admitted),'next_offset':100 if len(admitted)>100 else None}


def native_entry(p,consumer,config,state):
    from legionlab.composition.qualification import validate_environment,compute
    from legionlab.factory.semantics import pipeline,mutations
    from legionlab.composition.compiler import normalize
    from legionlab.sources.qualification import rows_equal
    from legionlab.canonical import digest
    from legionlab.models import GateError
    scenario=p['scenario_id'];eid=p['environment_id']
    if not re.fullmatch(r'cross2_[a-f0-9]{24}',scenario):raise ValueError('Unknown original development scenario')
    consumer._definition(eid)
    choices=[x for x in consumer._receipts(eid) if x[0]['status']=='ADMITTED' and x[1]['generator_version']=='environment-factory/2.2' and any(t['scenario_id']==scenario for t in x[1]['tasks'])]
    if not choices:return {'status':'BLOCKED','code':'QUALIFIED_SCENARIO_NOT_FOUND'}
    receipt,env,original_path=choices[-1]
    validate_environment(env,config)
    if env['use_class']!='DEVELOPMENT':raise ValueError('Development-only execution')
    status=consumer.fixture(eid,verify=False)
    if status.get('status')!='ELIGIBLE':return {'status':'BLOCKED','code':'ORIGINAL_DEVELOPMENT_FIXTURE_EXPIRED_OR_UNPREPARED'}
    task=next(t for t in env['tasks'] if t['scenario_id']==scenario)
    expected=compute(env,task['operation'])
    if digest(expected)!=task['oracle_hash']:raise ValueError('Independent oracle drift')
    prefix='legionlab/'+receipt['run']+'/'+env['environment_id']+'_*'
    plan={'environment_id':eid,'scenario_id':scenario,'fixture_hash':env['fixture_hash'],
          'environment_hash':env['environment_hash'],'oracle_hash':task['oracle_hash'],
          'original_receipt':str(original_path),'original_receipt_sha256':hashlib.sha256(original_path.read_bytes()).hexdigest(),
          'source_prefix':prefix,'original_run_id':receipt['run'],'search_limit':2}
    if p['action']=='native_plan':return plan
    if p['fixture_hash']!=plan['fixture_hash']:raise ValueError('Frozen native fixture differs')
    owned=state/'controller-legion'/p['job_id'];owned.mkdir(parents=True,mode=0o700,exist_ok=True)
    out=owned/'native-receipt.json'
    if out.exists():
        return {**json.loads(out.read_text()),'canonical_receipt':str(out),
                'canonical_receipt_sha256':hashlib.sha256(out.read_bytes()).hexdigest()}
    try:(owned/'native-started').open('x').close()
    except FileExistsError:return {'status':'NEEDS_RECONCILIATION','code':'NATIVE_DISPATCH_RETAINED_NOT_REPLAYED'}
    from legionlab.factory.calibration import fingerprint
    from legionlab.observer import observe
    from legionlab.safety import live_gate
    if fingerprint()!=receipt.get('deployment_fingerprint'):return {'status':'BLOCKED','code':'QUALIFIED_SOURCE_CALIBRATION_CHANGED'}
    live_gate(config,observe(config,fresh=True))
    from legionlab.ledger import Ledger
    from legionlab.campaign import client
    from legionlab.composition.sources import APP
    ledger=Ledger(state);run='controller-native-'+p['job_id'][4:]
    ledger.create_run(run,config['retention']['run_ttl_seconds'],config['limits']['active_runs'])
    native=client(config,ledger,run);native.app_context=APP;native.timeout=min(native.timeout,20)
    low=min(e['time'] for s in env['sources'] for e in s['fixture']['events'])-1
    high=max(e['time'] for s in env['sources'] for e in s['fixture']['events'])+1
    call=native.call;count=0;sids=[]
    base='search index=legionbench_dev source='+json.dumps(prefix)
    def bounded(path,method='GET',data=None):
        nonlocal count
        if not(method=='POST' and path.endswith('/control')) and (owned/'cancel-requested').exists():raise GateError('CONTROLLER_CANCEL_REQUESTED')
        if method=='POST' and path.endswith('/search/jobs'):
            if count>=2 or not data.get('search','').startswith(base+' | '):raise GateError('CONTROLLER_NATIVE_SCOPE_OR_BUDGET_REJECTED')
            count+=1;data=dict(data,earliest_time=str(low),latest_time=str(high),max_time=20,max_count=1000)
        result=call(path,method,data)
        if method=='POST' and path.endswith('/search/jobs') and result.get('sid'):sids.append(result['sid'])
        return result
    native.call=bounded
    try:
        query=base+' | '+normalize(env['sources'])+' | '+pipeline(task['operation'])
        actual=native.execute(query);correct=rows_equal(expected,actual,task['operation']['output'],True)
        mutation=mutations(task['operation'])[0]
        wrong=native.execute(base+' | '+normalize(env['sources'])+' | '+mutation['pipeline'])
        killed=not rows_equal(expected,wrong,task['operation']['output'],True)
        result={'status':'PASS' if correct and killed else 'FAIL','execution':'REAL_NATIVE_INDEXED',
                'plan':plan,'oracle_agreement':correct,'mutation':{'id':mutation['id'],'status':'KILLED' if killed else 'SURVIVED'},
                'query_sha256':hashlib.sha256(query.encode()).hexdigest(),'result_sha256':digest(actual),
                'mutant_result_sha256':digest(wrong),'actual_counts':{'search_jobs':count,'events':0,'model_calls':0},
                'owned_search_ids':sids,'original_execution_run':run,'absolute_time':{'earliest':low,'latest':high},
                'scope':'bounded development query and mutation over retained qualified original fixture; no new ingestion, model inference, or certification'}
        ledger.receipt(run,'controller_native_development',result);ledger.complete(run)
    except BaseException:
        result={'status':'NEEDS_RECONCILIATION','actual_counts':{'search_jobs':count},'owned_search_ids':sids,'original_execution_run':run,'plan':plan}
        ledger.receipt(run,'controller_native_development',result);ledger.stop(run)
    finally:ledger.db.close()
    out.write_text(json.dumps(result,sort_keys=True));result['canonical_receipt']=str(out);result['canonical_receipt_sha256']=hashlib.sha256(out.read_bytes()).hexdigest()
    return result


if __name__=='__main__':
    try:print(json.dumps(entry(json.load(sys.stdin)),sort_keys=True))
    except Exception:print(json.dumps({'status':'BLOCKED','code':'ORIGINAL_SOURCE_CONTRACT_OR_ACCESS_REJECTED'}))
