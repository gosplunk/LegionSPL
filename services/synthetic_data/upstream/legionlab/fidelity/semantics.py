"""Reuse the sixteen typed operation contracts over real native raw extraction."""
import json,time
from pathlib import Path
from ..generator import generate
from ..models import Pool,GateError
from .adapters import stamp
from ..operations import operation,OPERATIONS
from ..oracle import reference
from ..compiler import pipeline,mutations
from ..families import get
from ..canonical import digest
from ..composition.sources import source_spec,render,APP
from ..composition.qualification import persist
from ..sources.qualification import rows_equal,field,fields_match_events
from ..sources.transport import ingest,validate_window
from ..ledger import Ledger
from ..campaign import client
from ..observer import observe
from ..safety import live_gate

def fixture(name,seed,anchor,version="raw-semantic-bridge/1.1"):
    if version not in ["raw-semantic-bridge/1","raw-semantic-bridge/1.1"]:raise GateError("Unsupported raw semantic fixture version")
    legacy=generate('json_application',name,seed,anchor,Pool.DEVELOPMENT,'flat',index='legionbench_dev').to_dict()
    vendor=name not in ['mv_counts','null_counts']
    source=source_spec('access','fictional','nested');paths={k:v['path'] for k,v in legacy['environment']['fields'].items()};events=[];oracle_events=[]
    for entry in legacy['events']:
        values={k:get(entry['event'],p) for k,p in paths.items()}
        if name=='ratio_by' and values['entity'].endswith('-c'):
            # Explicit new exact-rational fixture, not a repair of the old 4/9 rejection.
            values['status']='ok' if values['seq']//4<8 else 'fail';entry['event'][paths['status']]=values['status']
        if vendor:
            values['amount']=str(int(values['amount'])*1024)
            if version=='raw-semantic-bridge/1.1' and name=='filter_after' and values['entity'].endswith('-a'):values['amount']='0'
            values['item']=digest(values['item']);entry['event'][paths['amount']]=values['amount'];entry['event'][paths['item']]=values['item']
        observation={'principal':values['entity'],'endpoint':'customer-node','src':'192.0.2.40','process_id':1000,'event_id':'request-'+str(values['seq']),'decision':values['status'],'time':values['time'],'amount':values['amount'],'partition':values['partition'],'seq':values['seq'],'item':values['item'],'tags':values['tags'],'schema_version':1,'session':'s','transaction':'t'}
        if values['seq']%4!=0:observation['nullable']=values['nullable']
        raw,expected=render(source,observation);expected.update(bytes=int(values['amount']),zone=values['partition'],ordinal=values['seq'],object_id=values['item']);expected['labels{}']=values['tags']
        if vendor:
            data={'Timestamp':stamp(values['time']),'DeviceName':'customer-node','DeviceId':'0'*32,'ActionType':'ProcessCreated','FileName':'inventory.exe','FolderPath':r'C:\SyntheticLab\inventory.exe','AccountName':values['entity'],'AccountDomain':values['partition'],'ProcessId':4000+values['seq'],'FileSize':int(values['amount']),'ProcessTokenElevation':'TokenElevationTypeFull' if values['status']=='fail' else 'TokenElevationTypeDefault','ReportId':values['seq'],'SHA256':values['item']}
            raw=json.dumps({'time':stamp(values['time']),'category':'AdvancedHunting-DeviceProcessEvents','operationName':'Publish','tenantId':'00000000-0000-4000-8000-000000000000','properties':data},separators=(', ',': '));expected={'dest':'customer-node','process_name':'inventory.exe',**{'properties.'+k:v for k,v in data.items() if k in ['AccountName','AccountDomain','FileSize','ProcessTokenElevation','ReportId','SHA256']}}
        events.append({'raw':raw,'time':values['time'],'fields':expected});oracle_events.append(entry)
    out_fields={k:'integer' if type(v)is int else 'array:string' if isinstance(v,list) else 'string' for k,v in events[0]['fields'].items()}
    op=operation(name,anchor).__dict__;expected=reference(oracle_events,legacy['environment'],op)
    m={'schema_version':'legionlab.raw-semantic-fixture/1','generator_version':version,'operation':op,'seed':seed,'anchor':anchor,'sourcetype':'mscs:azure:eventhub:defender:advancedhunting' if vendor else source['sourcetype'],'index':'legionbench_dev','events':events,'fields':out_fields,'fixture_hash':digest(events),'oracle_events':oracle_events,'oracle_environment':legacy['environment'],'oracle':expected,'oracle_hash':digest(expected),'app_context':APP,'source_attribution':'VENDOR_TA derived process_name/dest plus native JSON event properties' if vendor else 'CUSTOM_TA aliases + calculation + lookup; built-in JSON scalar/multivalue fields','typed_contract':OPERATIONS[name][2],'normalization':"eval entity='properties.AccountName',amount=tonumber('properties.FileSize'),status=if('properties.ProcessTokenElevation'=\"TokenElevationTypeFull\",\"fail\",\"ok\"),item='properties.SHA256',partition='properties.AccountDomain',seq=tonumber('properties.ReportId'),epoch=_time" if vendor else normalization(),'semantic_field_meanings':{'status':'elevated token mapped to fail; default token mapped to ok' if vendor else 'customer access decision','amount':'process image FileSize bytes' if vendor else 'application byte count'}}
    m['scenario_id']='rawsem1_'+digest({k:v for k,v in m.items() if k!='events'})[:24];return m

def normalization():
    return 'eval entity=principal,amount=tonumber(bytes),status=decision,item=object_id,partition=zone,seq=tonumber(ordinal),epoch=_time,tags=\'labels{}\''

def qualify_fixture(m,config,state:Path):
    from decimal import Decimal
    import collections
    validate_window(m,config);live_gate(config,observe(config,fresh=True));persist(state/'semantics/fixtures'/(m['scenario_id']+'.json'),m)
    ledger=Ledger(state);run='rawsemantic-'+str(time.time_ns());ledger.create_run(run,7200,config['limits']['active_runs']);native=client(config,ledger,run);native.app_context=APP
    start=time.monotonic();r={'schema_version':'legionlab.raw-semantic-verification/1','run':run,'scenario_id':m['scenario_id'],'fixture_hash':m['fixture_hash'],'operation':m['operation']['name'],'oracle_hash':m['oracle_hash'],'status':'REJECTED','checks':{},'mutations':[],'source_attribution':m['source_attribution']}
    try:
        source='legionlab/'+run+'/'+m['scenario_id'];base='search index=legionbench_dev source='+json.dumps(source)
        if int(native.execute(base+' | stats count AS n')[0]['n']):raise GateError('Semantic source already exists')
        r['delivery']=ingest(config,ledger,lambda:observe(config),m,run)
        deadline=time.monotonic()+config['limits']['search_seconds'];rows=[]
        while time.monotonic()<deadline:
            rows=native.execute(base+' | eval legionlab_epoch=_time | table _raw legionlab_epoch index sourcetype source splunk_server '+' '.join(field(f) for f in m['fields']))
            if len(rows)>=len(m['events']):break
            time.sleep(.25)
        raw_ok=collections.Counter(x.get('_raw') for x in rows)==collections.Counter(e['raw'] for e in m['events']);byraw={e['raw']:e for e in m['events']}
        r['native_events']=rows;r['checks']={'raw':raw_ok,'count':len(rows)==len(m['events']),'metadata':bool(rows) and all(x.get('index')=='legionbench_dev' and x.get('sourcetype')==m['sourcetype'] and x.get('source')==source and x.get('splunk_server')in config['topology']['peers'] for x in rows),'timestamp':raw_ok and all(Decimal(str(x['legionlab_epoch']))==Decimal(str(byraw[x['_raw']]['time'])) for x in rows),'extraction':fields_match_events(m['events'],rows,m['fields'])}
        expected=reference(m['oracle_events'],m['oracle_environment'],m['operation'])
        if digest(expected)!=m['oracle_hash']:raise GateError('Raw operation oracle changed')
        if all(r['checks'].values()):
            normalized=base+' | '+m['normalization']+' | ';ref=pipeline(m['operation'],m['oracle_environment']);actual=native.execute(normalized+ref)
            r.update(reference_spl=normalized+ref,native_result=actual,oracle=expected);r['checks']['oracle_agreement']=rows_equal(expected,actual,m['typed_contract'],True)
            if r['checks']['oracle_agreement']:
                for mutation in mutations(m['operation'],m['oracle_environment']):
                    wrong=native.execute(normalized+mutation['pipeline']);r['mutations'].append(dict(mutation,native_result=wrong,status='SURVIVED' if rows_equal(expected,wrong,m['typed_contract'],True) else 'KILLED'))
        r['status']='ADMITTED' if all(r['checks'].values()) and len(r['mutations'])==2 and all(x['status']=='KILLED' for x in r['mutations']) else 'REJECTED';ledger.complete(run)
    except BaseException as error:r.update(status='ERROR',reason=str(error)[:1000]);ledger.stop(run);raise
    finally:
        r.update(elapsed_seconds=time.monotonic()-start,native_searches=native.queries,search_latencies_seconds=native.latencies,verified_at=time.time());persist(state/'semantics/receipts'/(run+'.json'),r);ledger.receipt(run,'raw_semantic_verification',r);ledger.db.close()
    return r
