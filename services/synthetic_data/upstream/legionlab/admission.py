"""Native indexed admission with independent oracle and mutation qualification."""
import time
from pathlib import Path
from .canonical import digest,write_json
from .compiler import search_source,extract,pipeline
from .contracts import validate
from .families import get
from .models import GateError
from .oracle import reference
from .qualification import equal,cache_key
from .native import NativeClient,NativeError
from .safety import live_gate,fixture_limits


class Admission:
    def __init__(self,config: dict,ledger,transport,client: NativeClient,observer,backend: dict,cache: Path):
        if not isinstance(client,NativeClient):raise GateError('Indexed admission requires a verified-TLS owned-job native client')
        self.config=config;self.ledger=ledger;self.transport=transport;self.client=client;self.observe=observer;self.backend=backend;self.cache=cache

    def qualify(self,s: dict,run: str) -> dict:
        started=time.monotonic()
        validate(s);fixture_limits(s,self.config);live_gate(self.config,self.observe())
        run_info=self.ledger.run(run)
        if run_info['stopped'] or run_info['expires']<=time.time():raise GateError('Run ineligible')
        index=s['environment']['index']
        approved=self.config.get('pool_indexes',{}).get(s['benchmark_use_class'])
        if index!=approved or index not in self.config.get('indexes',[]):raise GateError('Scenario index is not allocated to its benchmark pool')
        source=search_source(index,run,s['scenario_id'])
        # No duplicate-then-dedup workaround: the fixture count must be exact.
        before=self.client.execute(source+' | stats count AS count')
        count=int(before[0]['count']) if len(before)==1 else -1
        if count not in (0,len(s['events'])):raise GateError('Preexisting partial/duplicate fixture; reconcile rather than append')
        if count==0:self.transport.ingest(s,run)
        end=time.monotonic()+self.config['limits']['search_seconds']
        while True:
            count_rows=self.client.execute(source+' | stats count AS count')
            count=int(count_rows[0]['count']) if len(count_rows)==1 else -1
            if count==len(s['events']):break
            if count>len(s['events']) or time.monotonic()>=end:raise GateError('Indexed event count mismatch or visibility deadline')
            time.sleep(.25)
        metadata=self.client.execute(source+' | stats count by index source sourcetype splunk_server')
        if not metadata or sum(int(r['count']) for r in metadata)!=len(s['events']) or any(r.get('index')!=index or r.get('source')!=f'legionlab/{run}/{s["scenario_id"]}' or r.get('sourcetype')!=s['environment']['sourcetype'] or r.get('splunk_server') not in self.config['topology']['peers'] for r in metadata):
            raise GateError('Incorrect indexed metadata or data stored outside approved peers')
        prefix=source+' | '+extract(s['environment'])+' | '
        rows=self.client.execute(prefix+'sort 0 +num(seq) | table seq entity amount status partition epoch')
        fields=s['environment']['fields'];expected=[]
        for e in s['events']:
            r={k:get(e['event'],fields[k]['path']) for k in ('seq','entity','amount','status','partition')};r['epoch']=e['time'];expected.append(r)
        expected.sort(key=lambda r:r['seq'])
        contract={'seq':'integer','entity':'string','amount':'decimal','status':'string','partition':'string','epoch':'integer'}
        if not equal(expected,rows,contract):raise GateError('Indexed extraction disagreement')
        oracle=reference(s['events'],s['environment'],s['operation'])
        if digest(oracle)!=s['oracle_hash']:raise GateError('Oracle identity disagreement')
        actual=self.client.execute(prefix+pipeline(s['operation'],s['environment']))
        agrees=equal(oracle,actual,s['required_output'],s['operation']['ordered'])
        mutations=[]
        if agrees:
            for mutation in s['mutations']:
                live_gate(self.config,self.observe())
                m={'id':mutation['id'],'status':'INCONCLUSIVE'}
                try:
                    wrong=self.client.execute(prefix+mutation['pipeline']);m['actual_result']=wrong
                    m['status']='SURVIVED' if equal(oracle,wrong,s['required_output'],s['operation']['ordered']) else 'KILLED'
                except NativeError as e:m.update(status='INVALID',error=str(e))
                mutations.append(m)
        admitted=agrees and len(mutations)==len(s['mutations']) and all(m['status']=='KILLED' for m in mutations)
        live_gate(self.config,self.observe())
        key=cache_key(s,self.backend,extract(s['environment']))
        result={'status':'ADMITTED' if admitted else 'REJECTED','admitted':admitted,'scenario_id':s['scenario_id'],
          'run':run,'index':index,'family':s['data_family_id'],'operation':s['operation']['name'],'pool':s['benchmark_use_class'],'layout':s['environment']['layout'],'fixture_hash':s['fixture_hash'],'oracle_hash':s['oracle_hash'],'indexed_event_count':count,'metadata':metadata,'extraction_hash':digest(rows),'oracle_agrees':agrees,
          'native_result':actual,'mutations':mutations,'backend':self.backend,'cache_key':key,
          'expires_at':run_info['expires'],'data_retention_eligible_at':min(e['time'] for e in s['events'])+self.config['retention']['seconds'],'physical_cleanup_verified':False,'cleanup_scheduled_in_ledger':True,'retention_mode':'persistent_native_retention','elapsed_seconds':time.monotonic()-started}
        if not admitted:result['reason']='oracle/native disagreement' if not agrees else 'mutation qualification failed'
        if admitted:
            payload={'scenario':s,'receipt':result,'oracle':oracle,'extraction':extract(s['environment'])}
            file=self.cache/'admitted'/(key+'.json')
            if file.exists():
                import json
                existing=json.loads(file.read_text())
                if existing['scenario']!=s or existing['receipt']['backend']!=self.backend:raise GateError('Immutable reference collision')
                # Run preparation identity is held in append-only receipts; immutable reference is reused.
            else:write_json(file,payload)
        write_json(self.cache/'indexed_receipts'/(run+'_'+s['scenario_id']+'.json'),result)
        self.ledger.receipt(run,'indexed_admission',result)
        return result
