"""Owned multi-source ingestion, native extraction and semantic admission."""
import collections,json,time
from decimal import Decimal
from pathlib import Path
from .models import TASKS
from .compiler import normalize,pipeline,mutations
from .oracle import reference
from .sources import APP
from ..canonical import digest,write_json
from ..ledger import Ledger
from ..models import GateError
from ..safety import live_gate
from ..observer import observe
from ..campaign import client
from ..sources.transport import ingest,validate_window
from ..sources.qualification import field,rows_equal,fields_match_events
from ..native import NativeError

def persist(path,value):
    if path.exists():
        if json.loads(path.read_text())!=value:raise GateError('Immutable environment artifact already exists with different content')
        return
    write_json(path,value)

def validate_environment(env,config):
    from .models import VERSION,EnvironmentSpec
    from .generator import generate
    if env['generator_version'].startswith('environment-factory/2.'):
        from ..factory.engine import Definition,realize
        if env['use_class']!='DEVELOPMENT':raise GateError('Native factory qualification is development-only')
        spec=dict(env['spec']);anchor=spec.pop('anchor')
        rebuilt=realize(Definition(**spec),anchor,version=env['generator_version'])
    else:rebuilt=generate(EnvironmentSpec(**env['spec']),env['generator_version'])
    if rebuilt!=env:raise GateError('Environment differs from deterministic trusted compilation')
    if env['generator_version']=='environment-factory/2.2':
        from ..factory.integrity import validate_graph
        validate_graph(env)
    body={k:v for k,v in env.items() if k!='environment_hash'}
    if digest(body)!=env['environment_hash']:raise GateError('Environment definition changed')
    if not 2<=len(env['sources'])<=10 or len({s['sourcetype'] for s in env['sources']})!=len(env['sources']):raise GateError('Distinct source contracts required, quota 2..10')
    if sum(s['expected_count'] for s in env['sources'])>config['limits']['events_per_run']:raise GateError('Aggregate environment event quota')
    if sum(len(e['raw'].encode()) for s in env['sources'] for e in s['fixture']['events'])>config['limits']['raw_bytes_per_run']:raise GateError('Aggregate environment byte quota')
    for s in env['sources']:
        validate_window(s['fixture'],config)
        if s['sourcetype'].startswith('mscs:azure:eventhub:defender'):
            for event in s['fixture']['events']:
                payload=json.loads(event['raw'])
                if type(payload['properties']['ReportId'])is not int:raise GateError('Defender ReportId must be a native integer')
    for task in env['tasks']:
        expected=compute(env,task['operation'])
        if digest(expected)!=task['oracle_hash'] or expected!=task['oracle']:raise GateError('Cross-source independent oracle mismatch')

def compute(env,operation):
    if env['generator_version'].startswith('environment-factory/2.'):
        from ..factory.semantics import reference as factory_reference
        return factory_reference(env['observations'],operation)
    return reference(env['observations'],operation['name'])

def qualify(env,config,state:Path):
    calibration=None
    if env['generator_version'].startswith('environment-factory/2.'):
        from ..factory.calibration import fingerprint
        calibration=fingerprint()
    validate_environment(env,config);snapshot=observe(config,fresh=True);live_gate(config,snapshot)
    persist(state/'environments/manifests'/(env['environment_id']+'.json'),env)
    ledger=Ledger(state);run='environment-'+str(time.time_ns());ledger.create_run(run,config['retention']['run_ttl_seconds'],config['limits']['active_runs']);native=client(config,ledger,run);native.app_context=APP
    start=time.monotonic();receipt={'schema_version':'legionlab.environment-verification/1','run':run,'environment_id':env['environment_id'],'environment_hash':env['environment_hash'],'fixture_hash':env['fixture_hash'],'status':'REJECTED','source_checks':[],'scenarios':[],'started_at':time.time(),'backend':{'endpoint':config['topology']['search_url'],'peers':{k:p['backend_version'] for k,p in snapshot['peers'].items()}},'manual_raw_parsing':False}
    if env['generator_version']=='environment-factory/2.2':
        from ..factory.integrity import validate_graph
        receipt['graph_integrity']=validate_graph(env)
    try:
        deliveries={}
        if env['generator_version'].startswith('environment-factory/2.'):
            prefix='legionlab/'+run+'/'+env['environment_id']+'_*'
            prior=native.execute('search index=legionbench_dev source='+json.dumps(prefix)+' | stats count AS n')
            if len(prior)!=1 or int(prior[0]['n']):raise GateError('Owned environment is not initially empty')
            # Deliver all bounded streams before waiting for the indexing flush.
            for source in env['sources']:
                deliveries[source['role']]=ingest(config,ledger,lambda:observe(config),source['fixture'],run)
        prepared_rows=None;group_seconds=0
        if env['generator_version']=='environment-factory/2.2':
            union_fields=sorted({f for s in env['sources'] for f in s['fixture']['fields']})
            began=time.monotonic();deadline=began+config['limits']['search_seconds'];expected_total=sum(s['expected_count']for s in env['sources'])
            while time.monotonic()<deadline:
                prepared_rows=native.execute('search index=legionbench_dev source='+json.dumps(prefix)+' | eval legionlab_epoch=_time | table _raw legionlab_epoch index source sourcetype host splunk_server '+' '.join(field(f)for f in union_fields))
                if len(prepared_rows)>=expected_total:break
                time.sleep(.25)
            group_seconds=time.monotonic()-began;receipt['group_extraction_validation_seconds']=group_seconds
        for source in env['sources']:
            m=source['fixture'];owned='legionlab/'+run+'/'+m['scenario_id'];base='search index=legionbench_dev source='+json.dumps(owned)
            if source['role'] in deliveries:delivery=deliveries[source['role']]
            else:
                prior=native.execute(base+' | stats count AS n')
                if len(prior)!=1 or int(prior[0]['n']):raise GateError('Owned source is not initially empty')
                delivery=ingest(config,ledger,lambda:observe(config),m,run)
            began=time.monotonic();deadline=began+config['limits']['search_seconds'];rows=[r for r in prepared_rows if r.get('source')==owned] if prepared_rows is not None else []
            while prepared_rows is None and time.monotonic()<deadline:
                rows=native.execute(base+' | eval legionlab_epoch=_time | table _raw legionlab_epoch index source sourcetype host splunk_server '+' '.join(field(f) for f in m['fields']))
                if len(rows)>=len(m['events']):break
                time.sleep(.25)
            byraw={e['raw']:e for e in m['events']};raw_ok=collections.Counter(r.get('_raw') for r in rows)==collections.Counter(e['raw'] for e in m['events'])
            checks={'exact_raw':raw_ok,'event_boundaries':len(rows)==len(m['events']),'metadata':bool(rows) and all(r.get('index')=='legionbench_dev' and r.get('sourcetype')==m['sourcetype'] and r.get('source')==owned and r.get('host')==m['host'] and r.get('splunk_server')in config['topology']['peers'] for r in rows),'event_time':raw_ok and all(Decimal(str(r['legionlab_epoch']))==Decimal(str(byraw[r['_raw']]['time'])) for r in rows),'extraction':fields_match_events(m['events'],rows,m['fields'])}
            receipt['source_checks'].append({'role':source['role'],'sourcetype':source['sourcetype'],'attribution':source['attribution'],'checks':checks,'native_events':rows,'delivery':delivery,'validation_seconds':time.monotonic()-began})
        sources_ok=all(all(s['checks'].values()) for s in receipt['source_checks'])
        if sources_ok:
            base='search index=legionbench_dev source='+json.dumps('legionlab/'+run+'/'+env['environment_id']+'_*')+' | '+normalize(env['sources'])
            for task in env['tasks']:
                live_gate(config,observe(config));op=task['operation']['name'];oracle_start=time.perf_counter();expected=compute(env,task['operation']);oracle_seconds=time.perf_counter()-oracle_start
                if env['generator_version'].startswith('environment-factory/2.'):
                    from ..factory.semantics import pipeline as factory_pipeline,mutations as factory_mutations
                    trusted_pipeline=factory_pipeline(task['operation']);wrong_queries=factory_mutations(task['operation'])
                else:trusted_pipeline=pipeline(op);wrong_queries=mutations(op)
                q=base+' | '+trusted_pipeline;began=time.monotonic();actual=native.execute(q)
                result={'scenario_id':task['scenario_id'],'operation':task['operation'],'oracle_hash':task['oracle_hash'],'oracle':expected,'oracle_seconds':oracle_seconds,'reference_spl':q,'native_result':actual,'reference_seconds':time.monotonic()-began,'agreement':rows_equal(expected,actual,task['operation']['output'],True),'mutations':[]}
                if result['agreement']:
                    for mutation in wrong_queries:
                        m=dict(mutation,status='INCONCLUSIVE')
                        try:
                            actual_wrong=native.execute(base+' | '+mutation['pipeline']);m.update(native_result=actual_wrong,status='SURVIVED' if rows_equal(expected,actual_wrong,task['operation']['output'],True) else 'KILLED')
                        except NativeError as error:m.update(status='INVALID',reason=str(error))
                        result['mutations'].append(m)
                result['status']='ADMITTED' if result['agreement'] and len(result['mutations'])==2 and all(m['status']=='KILLED' for m in result['mutations']) else 'REJECTED'
                receipt['scenarios'].append(result)
        if calibration is not None:
            receipt['deployment_fingerprint']=calibration
            if fingerprint()!=calibration:raise GateError('Knowledge configuration changed during qualification')
        receipt['status']='ADMITTED' if sources_ok and len(receipt['scenarios'])==len(env['tasks']) and all(s['status']=='ADMITTED' for s in receipt['scenarios']) else 'REJECTED'
        live_gate(config,observe(config))
    except BaseException as error:
        receipt.update(status='ERROR',error_type=type(error).__name__,reason=str(error)[:1000]);ledger.stop(run);raise
    finally:
        receipt.update(finished_at=time.time(),elapsed_seconds=time.monotonic()-start,native_searches=native.queries,search_latencies_seconds=native.latencies)
        try:
            persist(state/'environments/receipts'/(run+'.json'),receipt);ledger.receipt(run,'environment_verification',receipt)
            if receipt['status']!='ERROR':ledger.complete(run)
        except BaseException:
            ledger.stop(run);raise
        finally:ledger.db.close()
    return receipt
