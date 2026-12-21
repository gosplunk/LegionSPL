"""Persistent-index canaries and campaigns, using the existing compiler/fixtures."""
import json
import sys
import time
import statistics
from pathlib import Path
from .admission import Admission
from .canonical import write_json,canonical
from .contracts import validate
from .generator import generate,recent_realization
from .ledger import Ledger
from .models import Pool,GateError,LabError
from .native import NativeClient,NativeError
from .observer import observe,api
from .safety import live_gate
from .transport import HEC

def client(config,ledger,run,slot=0):
    return NativeClient(config['topology']['search_url'],ledger=ledger,run=run,timeout=config['limits']['search_seconds'],slot=slot,**config['native'])

def backend(config):
    r=api('searchhead','/services/server/info')
    if not r['ok']:raise GateError('Cannot identify native backend')
    c=r['data']['entry'][0]['content'];identity={k:c.get(k) for k in ('serverName','guid','version','build','cpu_arch')}
    snapshot=observe(config)
    identity.update(peer_versions={p:v.get('backend_version',{}) for p,v in snapshot['peers'].items()},effective_lab_policy={p:{i:v['indexes'][i]['settings'] for i in config['indexes']} for p,v in snapshot['peers'].items()},extraction_version='v1-explicit-spath')
    return identity

def execute(config,state,count=1,paths=None,workers=1):
    if not 1<=count<=100:raise LabError('Indexed campaign count must be 1..100')
    if workers not in (1,2) or workers>config['limits']['concurrent_searches']:raise GateError('Worker count exceeds configured limit')
    before=observe(config,fresh=True);live_gate(config,before)
    ledger=Ledger(state);run='indexed-'+str(time.time_ns());ledger.create_run(run,config['retention']['run_ttl_seconds'],config['limits']['active_runs'])
    identity=backend(config);started=time.monotonic();anchor=int(time.time())-120
    natives=[];results=[];errors=[];generated=[];max_attempts=count if paths else min(125,count+25)
    templates=[]
    if paths is None:
        for path in sorted((state/'scenarios'/'DEVELOPMENT').glob('*.json')):
            template=json.loads(path.read_text())
            if template['environment']['index']=='legionbench_campaign_a':templates.append(template)
        if not templates:raise GateError('No original validated scenario registry available')
    def prepare(n):
        if paths:return json.loads(paths[n].read_text())
        # Existing manifests supply family, operation, layout and physical profile.
        old=templates[n%len(templates)]
        # The original 52-event 4/9 precision rejection remains immutable.
        # A new 60-event ratio realization explicitly has a different fixture.
        events=60 if old['operation']['name']=='ratio_by' else old['provenance']['event_count']
        s=recent_realization(old,int(run.split('-')[1])%10**12+n,anchor,'legionbench_dev',events)
        validate(s);ledger.claim_seed(s['seed'],s['benchmark_use_class'],s['scenario_id'])
        path=state/'scenarios'/s['benchmark_use_class']/(s['scenario_id']+'.json');write_json(path,s);generated.append(str(path));return s
    scenarios=[prepare(n) for n in range(max_attempts if paths is None else min(count,len(paths)))]
    def qualify(s,slot):
        local=Ledger(state);native=client(config,local,run,slot);natives.append(native)
        engine=Admission(config,local,HEC(config,local,lambda:observe(config)),native,lambda:observe(config),identity,state/'cache')
        try:r=engine.qualify(s,run)
        except (GateError,NativeError) as e:
            # A gate is not a semantic rejection. Suspend the whole campaign.
            local.receipt(run,'campaign_suspended',{'scenario_id':s['scenario_id'],'error':str(e)});raise
        finally:local.db.close()
        return r
    try:
        if workers==1:
            for s in scenarios:
                r=qualify(s,0);results.append(r)
                print(canonical({'event':'indexed_qualification','run':run,'scenario_id':s['scenario_id'],'family':s['data_family_id'],'operation':s['operation']['name'],'status':r['status'],'reason':r.get('reason'),'admitted_so_far':sum(x['admitted'] for x in results)}).decode(),file=sys.stderr,flush=True)
                if sum(x['admitted'] for x in results)>=count:break
        else:
            from concurrent.futures import ThreadPoolExecutor
            # Slot assignment is stable; each worker executes one complete fixture.
            with ThreadPoolExecutor(max_workers=workers) as pool:
                for offset in range(0,len(scenarios),workers):
                    futures=[pool.submit(qualify,s,slot) for slot,s in enumerate(scenarios[offset:offset+workers])]
                    for f in futures:
                        r=f.result();results.append(r)
                        print(canonical({'event':'indexed_qualification','run':run,'scenario_id':r['scenario_id'],'status':r['status'],'admitted_so_far':sum(x['admitted'] for x in results)}).decode(),file=sys.stderr,flush=True)
                    if sum(x['admitted'] for x in results)>=count:break
        ledger.complete(run)
    except BaseException:
        ledger.db.execute("UPDATE runs SET stopped=1,state='SUSPENDED' WHERE id=?",(run,));raise
    elapsed=time.monotonic()-started;after=observe(config,fresh=True);live_gate(config,after)
    latencies=[x for n in natives for x in n.latencies];queries=sum(n.queries for n in natives)
    ingestions=[json.loads(r[0]) for r in ledger.db.execute("SELECT body FROM receipts WHERE run=? AND kind='ingestion'",(run,))]
    kills=[m for r in results for m in r['mutations']]
    result={'execution':'NATIVE_INDEXED','run':run,'state':'COMPLETE','workers':workers,'requested_admissions':count,'attempted':len(results),'admitted':sum(r['admitted'] for r in results),'rejected':sum(not r['admitted'] for r in results),'results':results,'elapsed_seconds':elapsed,'native_searches':queries,'searches_per_minute':queries*60/elapsed,'admissions_per_minute':sum(r['admitted'] for r in results)*60/elapsed,'mutation_statuses':{k:sum(m['status']==k for m in kills) for k in ['KILLED','SURVIVED','INVALID','INCONCLUSIVE']},'search_latencies_seconds':latencies,'search_latency_seconds':{'median':statistics.median(latencies) if latencies else None,'p95':sorted(latencies)[int(.95*(len(latencies)-1))] if latencies else None},'ingested_events':sum(i['sent_events'] for i in ingestions),'raw_fixture_bytes':sum(r['provenance']['raw_bytes'] for r in scenarios[:len(results)]),'wire_bytes':sum(i['wire_bytes'] for i in ingestions),'ingestion_events_per_second':sum(i['sent_events'] for i in ingestions)/max(.0001,sum(i['elapsed_seconds'] for i in ingestions)),'resources_before':before,'resources_after':after,'physical_expiration_verification':'PENDING_OBSERVATION','generated_paths':generated}
    write_json(state/'campaigns'/(run+'.json'),result);ledger.receipt(run,'campaign_complete',{k:v for k,v in result.items() if k not in ['results','resources_before','resources_after','generated_paths']});ledger.db.close();return result


def evaluate_cached(config,state,key,pipeline_text):
    """Execute a candidate against a prepared immutable indexed reference."""
    import re
    from .compiler import search_source,extract
    from .qualification import cache_key,equal
    from .safety import fixture_limits
    if not re.fullmatch(r'[0-9a-f]{64}',key):raise GateError('Invalid reference key')
    cached=json.loads((state/'cache'/'admitted'/(key+'.json')).read_text());s=cached['scenario'];receipt=cached['receipt']
    validate(s);fixture_limits(s,config);live_gate(config,observe(config,fresh=True))
    if cache_key(s,backend(config),extract(s['environment']))!=key:raise GateError('Reference invalidated by backend/extraction/policy change; requalify')
    if not receipt['admitted'] or not receipt['oracle_agrees']:raise GateError('Reference has no indexed admission')
    # Candidate interface accepts a read-only processing pipeline over its fixed
    # fixture, never a new base search, subsearch, macro or writing command.
    if any(x in pipeline_text for x in ['[',']','`','\n','\r']):raise GateError('Candidate must be a single read-only pipeline without subsearches or macros')
    allowed={'where','stats','sort','eval','table','fields','streamstats','eventstats','mvexpand','dedup','head','tail','rename','rex','bin','fillnull','reverse'}
    if any(not part.strip() or part.strip().split()[0].lower() not in allowed for part in pipeline_text.split('|')):raise GateError('Candidate command outside read-only pipeline allowlist')
    ledger=Ledger(state);run='candidate-'+str(time.time_ns());ledger.create_run(run,config['retention']['run_ttl_seconds'],config['limits']['active_runs'])
    native=client(config,ledger,run);source=search_source(s['environment']['index'],receipt['run'],s['scenario_id'])
    try:
        rows=native.execute(source+' | stats count AS count')
        if len(rows)!=1 or int(rows[0]['count'])!=len(s['events']):raise GateError('Prepared fixture incomplete or expired; regenerate and requalify a recent realization')
        actual=native.execute(source+' | '+extract(s['environment'])+' | '+pipeline_text)
        result={'execution':'NATIVE_INDEXED_CANDIDATE','run':run,'scenario_id':s['scenario_id'],'reference_key':key,'reference_reexecuted':False,'mutations_reexecuted':False,'candidate_result':actual,'correct':equal(cached['oracle'],actual,s['required_output'],s['operation']['ordered']),'native_searches':native.queries,'search_latencies_seconds':native.latencies}
        ledger.receipt(run,'candidate_evaluation',result);write_json(state/'candidates'/(run+'.json'),result);ledger.complete(run);return result
    except BaseException:
        ledger.stop(run);raise
    finally:ledger.db.close()
