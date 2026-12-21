"""legionlab CLI; JSON stdout, structured error stderr, scoped indexed execution."""
import argparse
import json
import sys
import time
import subprocess
import resource
import hashlib
from pathlib import Path
from .canonical import canonical, digest, write_json
from .contracts import validate, shared_status
from .families import FAMILIES, LAYOUTS
from .generator import generate
from .models import Pool, LabError, GateError
from .operations import OPERATIONS
from .ledger import Ledger
from .safety import load_config, live_gate
from .transport import HEC
from .qualification import Qualification, training_export
from .native import HomelabCalibration
from .lifecycle import Cleanup, audit_retention
from .observer import observe
from .reporting import coverage

ROOT=Path(__file__).resolve().parents[1]


def emit(value):print(canonical(value).decode(),flush=True)


def parser() -> argparse.ArgumentParser:
    p=argparse.ArgumentParser(prog='legionlab',description=__doc__)
    p.add_argument('--config',type=Path,default=ROOT/'config'/'lab.v1.json')
    p.add_argument('--state',type=Path,default=ROOT/'state')
    sub=p.add_subparsers(dest='command',required=True)
    from .sources.cli import add_commands
    add_commands(sub)
    from .composition.cli import add_commands as add_environment_commands
    add_environment_commands(sub)
    from .factory.cli import add_commands as add_factory_commands
    add_factory_commands(sub)
    sub.add_parser('discover',help='Run read-only SSH/REST discovery, refresh protected evidence')
    sub.add_parser('plan',help='Inspect deployed persistent laboratory storage')
    d=sub.add_parser('deploy',help='Inspect effective deployed lab-only configuration')
    d.add_argument('--dry-run',action='store_true')
    sub.add_parser('status',help='Show durable runs and benchmark state')
    g=sub.add_parser('generate',help='Compile deterministic local scenario manifests')
    g.add_argument('--count',type=int,default=100,help='Number of scenarios, not number of events')
    g.add_argument('--events',type=int,default=52,help='Events per scenario, 50..5000')
    g.add_argument('--seed',type=int,help='Explicit first seed; otherwise allocate a fresh recorded seed range')
    g.add_argument('--anchor',type=int,help='Explicit epoch of first event; saved in manifest; default now-120s')
    g.add_argument('--family',choices=FAMILIES)
    g.add_argument('--operation',choices=OPERATIONS)
    g.add_argument('--layout',choices=LAYOUTS)
    g.add_argument('--index',help='Exact lab namespace; defaults to the selected pool index')
    g.add_argument('--profile',help='Source profile ID/name, or legacy JSON schema override path')
    g.add_argument('--mode',choices=['legacy','source','fictional','custom-ta'],default='legacy')
    g.add_argument('--pool',choices=[p.value for p in Pool],default=Pool.DEVELOPMENT.value)
    g.add_argument('--scenario-id',help='Recreate one existing scenario from its recorded parameters')
    i=sub.add_parser('ingest',help='Bounded HEC dry-run; live path requires all safety gates')
    i.add_argument('--scenario',type=Path,required=True);i.add_argument('--run',required=True);i.add_argument('--dry-run',action='store_true')
    q=sub.add_parser('qualify',help='Validate scenarios inline or through native indexed admission')
    q.add_argument('--native-indexed',action='store_true');q.add_argument('--native-inline',action='store_true');q.add_argument('--limit',type=int,default=1)
    q.add_argument('--source-profile',help='Raw source profile ID/name for native indexed qualification');q.add_argument('--scenario',type=Path);q.add_argument('--pool',choices=[p.value for p in Pool],default=Pool.DEVELOPMENT.value)
    b=sub.add_parser('benchmark',help='Measure generation or native indexed admission throughput')
    b.add_argument('--mode',choices=['indexed','generation','candidate'],default='indexed');b.add_argument('--count',type=int,default=100)
    b.add_argument('--reference-key',help='Immutable admitted reference cache key for candidate mode')
    b.add_argument('--pipeline-file',type=Path,help='Read-only candidate processing pipeline for candidate mode')
    b.add_argument('--workers',type=int,default=1,choices=[1,2])
    canary=sub.add_parser('indexed-canary',help='Full native indexed qualification of a small fixture')
    canary.add_argument('--count',type=int,default=1)
    b.add_argument('--anchor',type=int,default=None)
    sub.add_parser('coverage',help='Report generated/calibrated/admitted coverage separately')
    sub.add_parser('retention-audit',help='Audit effective native retention, oldest events and replicated storage')
    c=sub.add_parser('cleanup',help='Plan or stop an owned run and clean exact local staging files')
    c.add_argument('--run')
    c.add_argument('--expired',action='store_true',help='Sweep expired owned runs with durable bounded retries');c.add_argument('--dry-run',action='store_true')
    c.add_argument('--execute',action='store_true',help='Clean owned local artifacts/searches; persistent indexes are never removed')
    v=sub.add_parser('verify-cleanup',help='Independent fresh storage proof; never infers deletion from search absence')
    v.add_argument('--run',required=True)
    e=sub.add_parser('export-training',help='Export only TRAINING_GENERATION scenarios')
    e.add_argument('--scenario',type=Path,required=True)
    return p


def manifests(state: Path,pool: str) -> list[Path]:return sorted((state/'scenarios'/pool).glob('*.json'))


def dispatch(a) -> tuple[dict,int]:
    config=load_config(a.config);state=a.state.resolve();command=a.command
    if command=='factory':
        from .factory.cli import dispatch as factory_dispatch
        return factory_dispatch(a,ROOT,state,config)
    if command in ('sourcetypes','ta'):
        from .sources.cli import dispatch as source_dispatch
        return source_dispatch(a,ROOT,state,config)
    if command in ('environments','raw-semantics','snapshots'):
        from .composition.cli import dispatch as environment_dispatch
        return environment_dispatch(a,ROOT,state,config)
    if command=='discover':
        from .campaign import backend
        snapshot=observe(config,fresh=True)
        result={'status':'DISCOVERED','backend':backend(config),'snapshot':snapshot,'report':str(ROOT/'TOPOLOGY.md')}
        output=state/'discoveries'/(str(time.time_ns())+'.json');write_json(output,result)
        result['evidence']=str(output);return result,0
    if command in ('plan','deploy'):
        snapshot=observe(config,fresh=True)
        report={'status':'DEPLOYED','mode':config['mode'],'strategy':config.get('storage_mode'),'indexes':config.get('indexes'),
          'changes_applied_by_this_command':0,'snapshot':snapshot,'retention_seconds':config['retention']['seconds'],'hard_ceiling_seconds':604800,
          'deployment_evidence':str(ROOT/'evidence/indexed-milestone'),'proposed_artifacts':[{ 'path':str(p.relative_to(ROOT)), 'sha256':hashlib.sha256(p.read_bytes()).hexdigest()} for p in sorted((ROOT/'deployment').rglob('*.conf'))]}
        if command=='deploy':
            if not a.dry_run:raise GateError('Deployment is already applied. Use --dry-run to inspect effective configuration; reviewed bundle tools are in tools/live.')
            report['dry_run']=True
        return report,0
    if command=='generate':
        if a.mode!='legacy' or (a.profile and not Path(a.profile).is_file()):
            from .sources.cli import generate_source
            return generate_source(ROOT,state,a.profile,a.mode,a.count,a.seed if a.seed is not None else time.time_ns()%(2**63-10000),a.anchor if a.anchor is not None else int(time.time())-180),0
        if not 1<=a.count<=10000:raise LabError('Scenario count must be 1..10000')
        if a.family and a.family not in config['families']:raise GateError('Family disabled by configuration')
        if a.seed is None:a.seed=time.time_ns()%(2**63-10000)
        ledger=Ledger(state);anchor=a.anchor if a.anchor is not None else int(time.time())-120
        profile=json.loads(Path(a.profile).read_text()) if a.profile else None
        output=[];started=time.perf_counter();events=0;size=0
        if a.scenario_id:
            found=[p for p in state.glob('scenarios/*/*.json') if p.stem==a.scenario_id]
            if len(found)!=1:raise LabError('Selective scenario identity absent or ambiguous')
            from .generator import regenerate
            old=json.loads(found[0].read_text());s=regenerate(old)
            return {'status':'REGENERATED_VERIFIED','scenario_id':s['scenario_id'],'fixture_hash':s['fixture_hash'],'path':str(found[0])},0
        families=[f for f in FAMILIES if f in config['families']]
        for n in range(a.count):
            fam=a.family or families[n%len(families)]
            op=a.operation or list(OPERATIONS)[n%len(OPERATIONS)]
            layout=a.layout or LAYOUTS[(n//len(families))%len(LAYOUTS)]
            s=generate(fam,op,a.seed+n,anchor,Pool(a.pool),layout,a.events,profile,a.index or config['pool_indexes'][a.pool]).to_dict();validate(s)
            ledger.claim_seed(s['seed'],s['benchmark_use_class'],s['scenario_id'])
            path=state/'scenarios'/a.pool/(s['scenario_id']+'.json')
            if path.exists() and json.loads(path.read_text())!=s:raise GateError('Immutable scenario conflict')
            if not path.exists():write_json(path,s)
            output.append(str(path));events+=len(s['events']);size+=s['provenance']['raw_bytes']
        elapsed=time.perf_counter()-started
        result={'status':'GENERATED_OFFLINE','scenarios':len(output),'events':events,'raw_bytes':size,'anchor':anchor,'first_seed':a.seed,'elapsed_seconds':elapsed,'events_per_second':events/elapsed,'paths':output,'admitted':0,'shared_contract':shared_status(Path(config['shared_contract']))}
        write_json(state/'generation_receipt.json',result);return result,0
    if command=='indexed-canary':
        from .campaign import execute
        r=execute(config,state,a.count);return r,0 if r['admitted']>=a.count else 4
    if command=='status':
        ledger=Ledger(state)
        return {'mode':config['mode'],'runs':[dict(r) for r in ledger.db.execute('SELECT * FROM runs')],'coverage':coverage(ROOT,state),'live':observe(config),'live_provisioned_objects':ledger.db.execute("SELECT count(*) FROM objects WHERE kind='index'").fetchone()[0]},0
    if command=='ingest':
        s=json.loads(a.scenario.read_text());validate(s);ledger=Ledger(state)
        if not a.dry_run:live_gate(config,observe(config))
        return HEC(config,ledger,lambda:observe(config)).ingest(s,a.run,a.dry_run),0
    if command=='qualify':
        if a.source_profile:
            if not a.native_indexed:raise LabError('Raw source qualification requires --native-indexed')
            from .sources.cli import qualify_profile
            r=qualify_profile(ROOT,state,config,a.source_profile);return r,0 if r['status']=='READY' else 4
        if a.native_indexed:
            if a.native_inline:raise LabError('Choose indexed or inline qualification')
            from .campaign import execute
            paths=[a.scenario] if a.scenario else [p for p in manifests(state,a.pool) if json.loads(p.read_text())['environment']['index']==config['pool_indexes'][a.pool]][:a.limit]
            if not paths:raise LabError('Generate recent scenarios in the allocated pool index first')
            r=execute(config,state,len(paths),paths=paths);return r,0 if r['admitted']==len(paths) else 4
        if not 1<=a.limit<=100:raise LabError('Qualification limit must be 1..100')
        paths=[a.scenario] if a.scenario else manifests(state,a.pool)[:a.limit]
        if not paths:raise LabError('No scenarios generated for this pool')
        ledger=Ledger(state);results=[];started=time.perf_counter()
        if a.native_inline:
            client=HomelabCalibration(config['limits']['search_seconds']);backend=client.identity()
            qualifier=Qualification(client,state/'cache',backend)
            with ledger.worker_lock('calibration-'+str(time.time_ns()),seconds=min(43200,120*len(paths))):
                for p in paths:
                    s=json.loads(p.read_text());receipt=qualifier.calibrate(s)
                    ledger.receipt(None,'native_inline_calibration',receipt);results.append(receipt)
                    print(canonical({'event':'scenario_calibration','scenario_id':s['scenario_id'],'status':receipt['status'],'reason':receipt.get('reason')}).decode(),file=sys.stderr,flush=True)
            elapsed=time.perf_counter()-started
            result={'execution':'INLINE_CALIBRATION','results':results,'elapsed_seconds':elapsed,'native_queries':client.queries,'searches_per_minute':client.queries*60/elapsed,'calibrated':sum(r['status']=='CALIBRATED' for r in results),'admitted':0}
            write_json(state/'native_calibration_receipt.json',result)
            return result,0 if all(r['status']=='CALIBRATED' for r in results) else 4
        for p in paths:
            s=json.loads(p.read_text());validate(s)
            from .oracle import reference
            if digest(reference(s['events'],s['environment'],s['operation']))!=s['oracle_hash']:raise GateError('Oracle hash disagreement')
            results.append({'scenario_id':s['scenario_id'],'status':'OFFLINE_VALIDATED','admitted':False})
        return {'results':results,'admitted':0},0
    if command=='benchmark':
        if a.mode=='indexed':
            from .campaign import execute
            r=execute(config,state,a.count,workers=a.workers);return r,0 if r['admitted']>=a.count else 4
        if a.mode=='candidate':
            raise GateError('Model/candidate evaluation is deferred to LEGIONSPL_MODEL_LAB_SIDECAR; this project qualifies synthetic data')
        if not 1<=a.count<=10000:raise LabError('Benchmark count must be 1..10000')
        started=time.perf_counter();cpu_started=time.process_time();total=0;raw=0;anchor=a.anchor or int(time.time())-120
        for n in range(a.count):
            s=generate(list(FAMILIES)[n%19],list(OPERATIONS)[n%16],n+1000000,anchor,Pool.DISPOSABLE_QUALIFICATION,LAYOUTS[n%4]).to_dict();validate(s)
            total+=len(s['events']);raw+=s['provenance']['raw_bytes']
        elapsed=time.perf_counter()-started
        result={'mode':'generation_only_no_indexing','scenarios':a.count,'events':total,'raw_bytes':raw,'elapsed_seconds':elapsed,'scenarios_per_second':a.count/elapsed,'events_per_second':total/elapsed,'projected_10000_generation_seconds':elapsed*10000/a.count,'cpu_seconds':time.process_time()-cpu_started,'peak_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'ingestion_throughput':None,'physical_cleanup_latency':None}
        write_json(state/'performance_receipt.json',result);return result,0
    if command=='coverage':return coverage(ROOT,state),0
    if command=='retention-audit':
        snapshot=observe(config,fresh=True);result=audit_retention(config,snapshot['peers']);result['peers']=snapshot['peers']
        from .campaign import client
        ledger=Ledger(state);run='audit-'+str(time.time_ns());ledger.create_run(run,7200,max_active=2)
        try:
            native=client(config,ledger,run,slot=1 if config['limits']['concurrent_searches']>1 else 0)
            selection=' OR '.join('index='+i for i in config['indexes'])
            result['oldest_indexed_events']=native.execute('search ('+selection+') | stats count min(_time) AS oldest max(_time) AS newest by index splunk_server')
            for row in result['oldest_indexed_events']:
                row['oldest_age_seconds']=time.time()-float(row['oldest'])
                if row['oldest_age_seconds']>=max(config['retention']['seconds'],604800-config['retention']['alert_margin_seconds']):
                    result['issues'].append('Searchable laboratory data approaches seven days');result['ingestion_suspended']=True;result['status']='BLOCKED'
                elif row['oldest_age_seconds']>=604800-config['retention']['alert_margin_seconds']:
                    result['warnings'].append('Searchable laboratory data approaches seven days')
        except LabError as e:
            ledger.stop(run);result['issues'].append(str(e));result['ingestion_suspended']=True;result['status']='BLOCKED'
        from .factory.retirement import record,freeze_logs
        freeze_records=[]
        if snapshot['all_peers_up']:
            try:freeze_records=freeze_logs(config['topology']['peers'])
            except (OSError,RuntimeError):result['warnings'].append('Native freeze-log corroboration unavailable')
        result['retirement_monitor']=record(state,result,snapshot['all_peers_up'],freeze_records,config['topology']['peers'],retention_seconds=config['retention']['seconds'])
        if not result['ingestion_suspended']:ledger.complete(run)
        if result['retirement_monitor']['status']=='NATIVE_RETIREMENT_OBSERVED':result['physical_expiration_verification']='NATIVE_RETIREMENT_OBSERVED'
        write_json(state/'retention_receipt.json',result)
        ledger.db.close()
        return result,3 if result['ingestion_suspended'] else 0
    if command in ('cleanup','verify-cleanup'):
        ledger=Ledger(state)
        def cancel_owned(run,sid):
            from .campaign import client
            from .native import NativeError
            try:client(config,ledger,run).call('/services/search/jobs/'+sid+'/control','POST',{'action':'cancel'})
            except NativeError as e:
                if 'HTTP 404:' not in str(e):raise
        cleanup=Cleanup(ledger,config['topology']['peers'],cancel_owned)
        if command=='verify-cleanup':
            result=cleanup.verify(a.run,lambda index:observe(config,index)['peers'])
            return result,0 if result.get('local_cleanup_verified') else 3
        if a.execute and a.dry_run:raise LabError('Choose --dry-run or --execute')
        if bool(a.run)==bool(a.expired):raise LabError('Choose exactly one of --run or --expired')
        result=cleanup.sweep(dry_run=not a.execute) if a.expired else cleanup.execute(a.run,dry_run=not a.execute)
        return result,3 if result.get('status')=='OPERATOR_REQUIRED' else 0
    if command=='export-training':
        s=json.loads(a.scenario.read_text());validate(s);return training_export(s),0
    raise LabError('Unknown command')


def main() -> int:
    try:
        result,code=dispatch(parser().parse_args());emit(result);return code
    except (LabError,ValueError,KeyError,OSError,subprocess.TimeoutExpired) as e:
        print(canonical({'status':'BLOCKED' if isinstance(e,GateError) else 'ERROR','error_type':type(e).__name__,'message':str(e)}).decode(),file=sys.stderr)
        return 3 if isinstance(e,GateError) else 2
    except KeyboardInterrupt:
        print('{"status":"INTERRUPTED","recovery":"Inspect durable batch ledger; never replay ambiguous HEC delivery"}',file=sys.stderr);return 130
