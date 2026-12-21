"""Native raw/TA compatibility qualification. Queries contain no manual parsers."""
import collections,json,time,re
from decimal import Decimal,InvalidOperation
from pathlib import Path
from ..canonical import digest,write_json
from ..models import GateError,LabError
from ..safety import live_gate
from ..ledger import Ledger
from ..campaign import client
from ..observer import observe
from ..native import NativeError
from .transport import ingest,validate_window

def field(name):
 if not re.fullmatch(r'[A-Za-z_][\w.{}-]*',name):raise GateError('Unsafe declared field')
 return name

def normalized(value,kind):
 if value is None:
  if kind.endswith('?'):return None
  raise ValueError('required field absent')
 if kind.startswith('array:'):
  values=value if isinstance(value,list) else [value]
  return [normalized(v,kind.split(':',1)[1]) for v in values]
 kind=kind.removesuffix('?')
 if kind in ('integer','decimal'):
  if isinstance(value,(bool,float,list,dict)):raise ValueError('numeric precision/type')
  number=Decimal(str(value))
  if not number.is_finite() or (kind=='integer' and number!=number.to_integral_value()):raise ValueError('invalid numeric')
  return number
 if kind=='boolean':
  if value in (True,'true','1'):return True
  if value in (False,'false','0'):return False
  raise ValueError('invalid boolean')
 if kind=='string' and isinstance(value,str):return value
 raise ValueError('invalid wire type')

def rows_equal(expected,actual,contract,ordered=False):
 try:
  def norm(rows):
   out=[{k:normalized(r.get(k),kind) for k,kind in contract.items()} for r in rows]
   return out if ordered else sorted(out,key=repr)
  return norm(expected)==norm(actual)
 except (ValueError,InvalidOperation,TypeError):return False

def fields_match_events(events,rows,contract):
 """Bind expected fields to their raw event, not merely the same field multiset."""
 expected={}
 for event in events:
  raw=event['raw'];fields=event['fields']
  if raw in expected and not rows_equal([expected[raw]],[fields],contract):return False
  expected[raw]=fields
 return len(rows)==len(events) and all(row.get('_raw')in expected and rows_equal([expected[row['_raw']]],[row],contract)for row in rows)

def oracle(manifest):
 counter=collections.Counter(e['entity'] for e in manifest['events']);return [{'entity':k,'value':v} for k,v in sorted(counter.items())]

def qualify(config,state: Path,manifest: dict,profile: dict,receipt_subdir='sources/receipts'):
 if receipt_subdir not in ['sources/receipts','fidelity/timestamp-receipts']:raise GateError('Unsupported receipt namespace')
 if manifest.get('timestamp_contract'):
  from ..fidelity.timestamps import SnapshotContract
  SnapshotContract(**manifest['timestamp_contract']).validate()
 validate_window(manifest,config)
 if manifest['sourcetype'] in ['WinEventLog:Security','WinEventLog:System','WinEventLog:Application','XmlWinEventLog:Microsoft-Windows-Sysmon/Operational']:raise GateError('Vendor metadata fixup destroys source isolation; use the qualified canonical profile or an isolated collection path')
 snapshot=observe(config,fresh=True);live_gate(config,snapshot)
 if not manifest.get('safety',{}).get('native_approved'):raise GateError('Source profile has no scoped consumer-safety approval')
 ledger=Ledger(state);run='source-'+str(time.time_ns());ledger.create_run(run,config['retention']['run_ttl_seconds'],config['limits']['active_runs']);native=client(config,ledger,run)
 if manifest.get('app_context'):native.app_context=manifest['app_context']
 started=time.monotonic();source=f'legionlab/{run}/{manifest["scenario_id"]}';base='search index=legionbench_dev source='+json.dumps(source)
 result={'schema_version':'legionlab.source-verification/1','profile_id':profile['profile_id'],'sourcetype':profile['canonical_sourcetype'],'scenario_id':manifest['scenario_id'],'fixture_hash':manifest['fixture_hash'],'profile_hash':digest(profile),'profile_snapshot':profile,'backend_identity':{'native_endpoint':config['topology']['search_url'],'peer_versions':{k:v.get('backend_version') for k,v in snapshot['peers'].items()}},'oracle_hash':manifest['oracle_hash'],'run':run,'status':'REJECTED','checks':{},'mutations':[],'query_parsing':'native_configuration_only','manual_spath_or_rex':False}
 try:
  before=native.execute(base+' | stats count AS count')
  if len(before)!=1 or int(before[0]['count'])!=0:raise GateError('Nonempty unique source before ingestion')
  clocks=None
  if manifest.get('timestamp_contract'):
   from ..fidelity.timestamps import calibrate_clocks
   clocks=calibrate_clocks();result['independent_clock_calibration']=clocks
  delivery_began=time.time()
  delivery=ingest(config,ledger,lambda:observe(config),manifest,run)
  delivery_finished=time.time()
  limit=time.monotonic()+config['limits']['search_seconds'];rows=[]
  while time.monotonic()<limit:
   rows=native.execute(base+' | eval legionlab_epoch=_time,legionlab_indextime=_indextime | table _raw legionlab_epoch legionlab_indextime index source sourcetype splunk_server '+ ' '.join(field(f) for f in manifest['fields']))
   if len(rows)>=len(manifest['events']):break
   time.sleep(.25)
  result['native_events']=rows;result['delivery']=delivery
  result['checks']['event_boundaries']=len(rows)==len(manifest['events'])
  result['checks']['metadata']=bool(rows) and all(r.get('index')=='legionbench_dev' and r.get('source')==source and r.get('sourcetype')==manifest['sourcetype'] and r.get('splunk_server') in config['topology']['peers'] for r in rows)
  expected_raw=collections.Counter(e['raw'] for e in manifest['events']);actual_raw=collections.Counter(r.get('_raw','') for r in rows);result['checks']['exact_raw']=expected_raw==actual_raw
  expected_by_raw={e['raw']:e for e in manifest['events']}
  result['checks']['timestamp_extraction']=result['checks']['exact_raw'] and all(Decimal(str(r['legionlab_epoch']))==Decimal(str(expected_by_raw[r['_raw']]['time'])) for r in rows)
  if manifest.get('timestamp_contract'):
   from ..fidelity.timestamps import verify_collection
   result['timestamp_contract']=manifest['timestamp_contract'];result['delivery_interval']={'began':delivery_began,'finished':delivery_finished}
   result['checks']['timestamp_extraction']=verify_collection(rows,delivery_began,delivery_finished,manifest['timestamp_contract'],clocks)
  expected=[e['fields'] for e in manifest['events']];actual=[{k:r.get(k) for k in manifest['fields']} for r in rows]
  result['checks']['native_fields']=fields_match_events(manifest['events'],rows,manifest['fields'])
  result['checks']['raw_format']=manifest['raw_format_validated']
  result['checks']['cim']=True if not manifest.get('cim_expectations') else rows_equal([{k:e['fields'][k] for k in manifest['cim_expectations']} for e in manifest['events']],[{k:r.get(k) for k in manifest['cim_expectations']} for r in rows],manifest['cim_expectations'])
  if manifest.get('cim_eventtype'):
   eventtype=field(manifest['cim_eventtype']);tag_rows=native.execute(base+' eventtype='+eventtype+' tag=authentication | stats count AS count')
   result['checks']['cim_tags']=len(tag_rows)==1 and int(tag_rows[0]['count'])==len(manifest['events'])
  result['cim_scope']='DECLARED_FIELDS_ONLY' if manifest.get('cim_expectations') else 'NOT_APPLICABLE'
  if all(result['checks'].values()):
   expected_result=oracle(manifest)
   if digest(expected_result)!=manifest['oracle_hash']:raise GateError('Independent raw oracle identity changed')
   entity=field(manifest['entity_field']);reference=f'stats count AS value by {entity} | rename {entity} AS entity | sort 0 entity'
   native_result=native.execute(base+' | '+reference);result['native_result']=native_result
   contract={'entity':'string','value':'integer'};result['checks']['oracle_agreement']=rows_equal(expected_result,native_result,contract,True)
   if result['checks']['oracle_agreement']:
    mutations=[('distinct_not_total',reference.replace('count AS value',f'dc({entity}) AS value')),('wrong_sort_direction',reference.replace('sort 0 entity','sort 0 -entity'))]
    for identifier,pipeline in mutations:
     m={'id':identifier,'pipeline':pipeline,'status':'INCONCLUSIVE'}
     try:
      wrong=native.execute(base+' | '+pipeline);m['native_result']=wrong;m['status']='SURVIVED' if rows_equal(expected_result,wrong,contract,True) else 'KILLED'
     except NativeError as error:m.update(status='INVALID',reason=str(error))
     result['mutations'].append(m)
  admitted=all(result['checks'].values()) and len(result['mutations'])==2 and all(m['status']=='KILLED' for m in result['mutations'])
  result['status']='READY' if admitted else 'REJECTED';result['failure_codes']=[k.upper()+'_FAILED' for k,v in result['checks'].items() if not v]
  if not admitted and not result['failure_codes']:result['failure_codes']=['MUTATION_QUALIFICATION_FAILED']
  live_gate(config,observe(config));ledger.complete(run)
 except BaseException as error:
  result['status']='ERROR';result['failure_codes']=['HARNESS_OR_NATIVE_EXECUTION_ERROR'];result['error_type']=type(error).__name__;result['error']=str(error)[:800]
  ledger.stop(run);raise
 finally:
  result.update(search_latencies_seconds=native.latencies,native_searches=native.queries,elapsed_seconds=time.monotonic()-started,verified_at=time.time());ledger.receipt(run,'source_compatibility',result)
  write_json(state/receipt_subdir/(run+'.json'),result);ledger.db.close()
 return result
